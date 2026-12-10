import { ByteSink, canonical, check, cmp, hex, InputFault, listOf, MAX_TICK, nameOf, objectOf, ranged, sha, SliceReader } from '../binary/core.js';
import { MAX_AUDIT, openAudit } from './audit.js';
import { MAX_WINDOWS } from '../desk/registry.js';
import { reconcileRange, type ClaimedWindow, type ReconciledAudit } from '../desk/reconcile.js';

const DOC_BUDGET=4*1024*1024;
const CLAIMED_BUDGET=64000;
const MAX_RECORDS=12;
const RECORD_BUDGET=24*1024*1024;
export const MAX_HANDOVER=DOC_BUDGET+RECORD_BUDGET+MAX_RECORDS*(CLAIMED_BUDGET+80)+256;

export interface EmbeddedRecord {
  id:string;
  lost:boolean;
  claimed:ClaimedWindow[];
  detail:string|null;
  raw:Buffer;
}

function claimedOf(input:unknown):ClaimedWindow {
  const model=objectOf(input,['tag','start','end'],'claimed window');
  const start=ranged(model.start,1,MAX_TICK-1,'claimed start');
  return {tag:nameOf(model.tag,'window tag'),start,end:ranged(model.end,start+1,MAX_TICK,'claimed end')};
}

function viewOf(record:EmbeddedRecord):ReconciledAudit {
  if (record.lost) {
    return {id:record.id,lost:true,order:null,table:null,claimed:record.claimed,detail:record.detail,sections:[]};
  }
  check(hex(record.raw)===record.id,'integrity','handover record differs from its audit id');
  const proof=openAudit(record.raw);
  return {
    id:record.id,lost:false,order:proof.report.order,table:proof.report.table,
    claimed:proof.report.reviewed.map(row=>({tag:row.window,start:row.start,end:row.end})),
    detail:null,sections:proof.report.reviewed.flatMap(row=>row.sections),
  };
}

function genuinelyLost(record:EmbeddedRecord):boolean {
  if (hex(record.raw)!==record.id) {
    return true;
  }
  try {
    const proof=openAudit(record.raw);
    const actual=proof.report.reviewed.map(row=>({tag:row.window,start:row.start,end:row.end}));
    return !canonical(actual).equals(canonical(record.claimed));
  } catch(error) {
    if (!(error instanceof InputFault)) {
      throw error;
    }
    return true;
  }
}

function prepare(station:string,records:EmbeddedRecord[]):ReconciledAudit[] {
  nameOf(station,'receiving station');
  check(records.length>=1 && records.length<=MAX_RECORDS,'limit','handover record count invalid');
  const sorted=[...records].sort((a,b)=>cmp(a.id,b.id));
  check(new Set(sorted.map(row=>row.id)).size===sorted.length,'value','duplicate audit in handover');
  for (const record of sorted) {
    check(record.raw.length<=MAX_AUDIT,'limit','included audit exceeds its byte budget');
    check(record.claimed.length>=1 && record.claimed.length<=MAX_WINDOWS,'limit','claimed window count invalid');
    if (record.lost) {
      check(genuinelyLost(record),'value','record marked lost is still verifiable');
    }
  }
  return sorted.map(viewOf);
}

export function issueHandover(station:string,from:number,until:number,delivery:string|null,records:EmbeddedRecord[]) {
  const audits=prepare(station,records);
  const result=reconcileRange(station,from,until,audits,delivery);
  const doc={station,from,until,delivery,audits:result.audits,agreed:result.agreed,pending:result.pending,outside:result.outside};
  const docRaw=canonical(doc);
  check(docRaw.length<=DOC_BUDGET,'limit','handover document too large');
  const sorted=[...records].sort((a,b)=>cmp(a.id,b.id));
  const writer=new ByteSink(MAX_HANDOVER-32).append(Buffer.from('BCH1'));
  writer.u32(docRaw.length).append(docRaw).byte(sorted.length);
  for (const record of sorted) {
    const claimedRaw=canonical(record.claimed);
    check(claimedRaw.length<=CLAIMED_BUDGET,'limit','claimed ranges too large');
    writer.append(Buffer.from(record.id,'hex')).byte(record.lost?1:0);
    writer.u32(claimedRaw.length).append(claimedRaw).u32(record.raw.length).append(record.raw);
  }
  const body=writer.output();
  const raw=Buffer.concat([body,sha(body)]);
  return {raw,result:{...result,handover:hex(raw)}};
}

function json(reader:SliceReader,ceiling:number,label:string):unknown {
  const length=reader.u32();
  check(length<=ceiling,'limit',label+' is too large',reader.location-4);
  const at=reader.location;
  const raw=reader.read(length);
  let data;
  try {
    data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
  } catch(error) {
    check(false,'format',label+' includes invalid UTF-8 or JSON',at);
    throw error;
  }
  check(canonical(data).equals(raw),'format',label+' is not in canonical form',at);
  return data;
}

export function openHandover(raw:Buffer) {
  check(raw.length<=MAX_HANDOVER,'limit','handover file exceeds byte budget');
  check(raw.length>32,'short','handover summary is absent');
  const body=raw.subarray(0,-32);
  check(sha(body).equals(raw.subarray(-32)),'integrity','handover summary differs',body.length);
  const reader=new SliceReader(body);
  reader.token('BCH1');
  const document=json(reader,DOC_BUDGET,'handover document');
  const count=reader.byte();
  check(count>=1 && count<=MAX_RECORDS,'limit','handover record count invalid',reader.location-1);
  const records:EmbeddedRecord[]=[];
  let last='';
  for (let n=0;n<count;n++) {
    const id=reader.read(32).toString('hex');
    check(cmp(last,id)<0,'format','handover records are not unique and ordered',reader.location-32);
    last=id;
    const flag=reader.byte();
    check(flag<2,'format','unknown handover record state',reader.location-1);
    const claimed=listOf(json(reader,CLAIMED_BUDGET,'claimed ranges'),MAX_WINDOWS,'claimed windows',claimedOf);
    const size=reader.u32();
    check(size<=MAX_AUDIT,'limit','included audit exceeds its byte budget',reader.location-4);
    records.push({id,lost:flag===1,claimed,detail:null,raw:reader.read(size)});
  }
  reader.done();
  const model=objectOf(document,['station','from','until','delivery','audits','agreed','pending','outside'],'handover document');
  const station=nameOf(model.station,'receiving station');
  const from=ranged(model.from,1,MAX_TICK-1,'handover from');
  const until=ranged(model.until,from+1,MAX_TICK,'handover through');
  check(model.delivery===null || typeof model.delivery==='string' && /^[0-9a-f]{64}$/.test(model.delivery),
    'value','handover delivery reference is invalid');
  const delivery=model.delivery as string|null;
  const audits=prepare(station,records.map(record=>({...record,detail:findDetail(model.audits,record.id)})));
  const recomputed=reconcileRange(station,from,until,audits,delivery);
  const expected={station,from,until,delivery,audits:recomputed.audits,agreed:recomputed.agreed,pending:recomputed.pending,outside:recomputed.outside};
  check(canonical(expected).equals(canonical(document)),'integrity','handover claim does not match the embedded records');
  return {verified:true,handover:hex(raw),...recomputed};
}

function findDetail(audits:unknown,id:string):string|null {
  if (!Array.isArray(audits)) {
    return null;
  }
  for (const entry of audits) {
    if (entry && typeof entry==='object' && !Array.isArray(entry)
      && (entry as {id?:unknown}).id===id && typeof (entry as {detail?:unknown}).detail==='string') {
      return (entry as {detail:string}).detail;
    }
  }
  return null;
}
