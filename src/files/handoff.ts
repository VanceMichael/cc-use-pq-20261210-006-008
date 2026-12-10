import { ByteSink, canonical, check, cmp, hex, MAX_TICK, nameOf, sha, SliceReader } from '../binary/core.js';
import { MAX_AUDIT, openAudit } from './audit.js';
import { MAX_WINDOWS } from '../desk/registry.js';
import { summarizeInterval } from '../desk/inspection.js';
import type { ClaimedWindow } from '../desk/reconcile.js';

const MAX_BUNDLE=24*1024*1024;
const MAX_RECORDS=12;

export interface Receipted {
  station:string;
  id:string;
  claimed:ClaimedWindow[];
  raw:Buffer;
}

type Parsed=Receipted & { recordOffset:number };

function record(station:string,raw:Buffer):Receipted {
  const material=openAudit(raw);
  nameOf(station,'receiving station');
  const claimed=material.report.reviewed.map(row=>({tag:row.window,start:row.start,end:row.end}));
  return {station,id:material.archive,claimed,raw};
}

function key(item:Receipted):string {
  return item.station+'/'+item.id;
}

export function packDelivery(input:{station:string;raw:Buffer}[]):Buffer {
  check(input.length>=1 && input.length<=MAX_RECORDS,'limit','delivery audit count invalid');
  check(input.reduce((bytes,row)=>bytes+row.raw.length,0)<=MAX_BUNDLE-1200,'limit','delivery exceeds byte budget');
  const rows=input.map(row=>record(row.station,row.raw)).sort((a,b)=>cmp(key(a),key(b)));
  check(new Set(rows.map(key)).size===rows.length,'value','duplicate audit at one receiving station');
  const output=new ByteSink(MAX_BUNDLE-32).append(Buffer.from('BCD2')).byte(rows.length);
  for (const row of rows) {
    output.name(row.station,'receiving station').u32(row.raw.length).append(Buffer.from(row.id,'hex'));
    output.u16(row.claimed.length);
    for (const claim of row.claimed) {
      output.u32(claim.start).u32(claim.end).name(claim.tag,'window tag');
    }
    output.append(row.raw);
  }
  const body=output.output();
  return Buffer.concat([body,sha(body)]);
}

function parseDelivery(pack:Buffer):Parsed[] {
  check(pack.length<=MAX_BUNDLE,'limit','delivery file exceeds byte budget');
  check(pack.length>32,'short','delivery summary is absent');
  const body=pack.subarray(0,-32);
  check(sha(body).equals(pack.subarray(-32)),'integrity','delivery summary differs',body.length);
  const reader=new SliceReader(body);
  reader.token('BCD2');
  const count=reader.byte();
  check(count>=1 && count<=MAX_RECORDS,'limit','delivery record count invalid',reader.location-1);
  const result:Parsed[]=[];
  let last='';
  for (let n=0;n<count;n++) {
    const station=reader.name('receiving station');
    const size=reader.u32();
    check(size<=MAX_AUDIT,'limit','included audit exceeds its byte budget',reader.location-4);
    const id=reader.read(32).toString('hex');
    const claimedCount=reader.u16();
    check(claimedCount>=1 && claimedCount<=MAX_WINDOWS,'limit','claimed window count invalid',reader.location-2);
    const claimed:ClaimedWindow[]=[];
    for (let k=0;k<claimedCount;k++) {
      const start=reader.u32();
      const end=reader.u32();
      const at=reader.location-8;
      const tag=reader.name('window tag');
      check(start>=1 && end>start && end<=MAX_TICK,'value','claimed window bounds invalid',at);
      claimed.push({tag,start,end});
    }
    const start=reader.location;
    const raw=reader.read(size);
    const next=station+'/'+id;
    check(cmp(last,next)<0,'format','delivery receipt sequence is not unique and ordered',start);
    last=next;
    result.push({station,id,claimed,raw,recordOffset:start});
  }
  reader.done();
  return result;
}

function deliveryRecords(pack:Buffer):Parsed[] {
  const records=parseDelivery(pack);
  for (const row of records) {
    check(hex(row.raw)===row.id,'integrity','delivery item differs from its audit id',row.recordOffset);
  }
  return records;
}

function reviewedWindows(proof:ReturnType<typeof openAudit>) {
  return proof.report.reviewed.map(section=>({window:section.window,start:section.start,end:section.end}));
}

export function openDelivery(pack:Buffer) {
  const documents=deliveryRecords(pack).map(row=>{
    const proof=openAudit(row.raw);
    const reviewed=reviewedWindows(proof);
    const claimed=reviewed.map(row=>({tag:row.window,start:row.start,end:row.end}));
    check(canonical(claimed).equals(canonical(row.claimed)),'integrity','delivery claim ranges differ',row.recordOffset);
    return {
      station:row.station,
      id:row.id,
      table:proof.report.table,
      workOrder:proof.report.order,
      reviewed,
    };
  });
  return {id:hex(pack),documents};
}

export interface Surveyed {
  station:string;
  id:string;
  claimed:ClaimedWindow[];
  status:'trustworthy'|'lost';
  detail:string|null;
  raw:Buffer;
}

export function surveyDelivery(pack:Buffer) {
  const documents=parseDelivery(pack).map((row):Surveyed=>{
    const base={station:row.station,id:row.id,claimed:row.claimed,raw:row.raw};
    if (hex(row.raw)!==row.id) {
      return {...base,status:'lost',detail:'delivery item differs from its audit id'};
    }
    let proof;
    try {
      proof=openAudit(row.raw);
    } catch(error) {
      return {...base,status:'lost',detail:error instanceof Error?error.message:'audit could not be opened'};
    }
    const claimed=reviewedWindows(proof).map(item=>({tag:item.window,start:item.start,end:item.end}));
    if (!canonical(claimed).equals(canonical(row.claimed))) {
      return {...base,status:'lost',detail:'delivery claim ranges differ'};
    }
    return {...base,status:'trustworthy',detail:null};
  });
  return {id:hex(pack),documents};
}

export function stationReceipt(pack:Buffer, station:string, from:number, until:number) {
  nameOf(station,'receiving station');
  const selected=deliveryRecords(pack).filter(row=>row.station===station);
  check(selected.length>0,'value','delivery has no audits for that station');
  const audited=selected.map(entry=>{
    const audit=openAudit(entry.raw);
    return {id:entry.id,table:audit.report.table,order:audit.report.order,range:summarizeInterval(audit.report,from,until)};
  });
  const report={station,from,until,delivery:hex(pack),audited};
  return {...report,fingerprint:hex(canonical(report))};
}

export const DELIVERY_BOUNDS=Object.freeze({maximumBytes:MAX_BUNDLE,records:MAX_RECORDS});
