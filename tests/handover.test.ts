import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { hex, InputFault } from '../src/binary/core.js';
import { readReel } from '../src/binary/reel.js';
import { issueAudit, openAudit } from '../src/files/audit.js';
import { openDelivery, packDelivery, stationReceipt, surveyDelivery } from '../src/files/handoff.js';
import { issueHandover, openHandover } from '../src/files/handover.js';
import { command } from '../src/main.js';
import { bench, counter, reference, shipment } from './fixture.js';

const sha=(raw:Buffer)=>createHash('sha256').update(raw).digest();
const resign=(raw:Buffer)=>Buffer.concat([raw.subarray(0,-32),sha(raw.subarray(0,-32))]);

const originals=shipment('originals-a',[
  counter('reading-a',[[100,30],[140,50],[170,65]]),
  reference('pulse-a',100,170,[102,119,120,139,144,150,169]),
]);
const orderA={id:'order-a',table:'table-a',holdLimit:0,windows:[{tag:'morning',start:100,end:170}]};
const orderB={id:'order-b',table:'table-a',holdLimit:0,windows:[{tag:'early',start:100,end:140},{tag:'late',start:140,end:170}]};
const auditA=issueAudit([originals],[bench],orderA);
const auditB=issueAudit([originals],[{...bench,start:90}],orderB);
const idA=hex(auditA);
const idB=hex(auditB);

const rerecorded=shipment('originals-c',[
  counter('reading-c',[[140,50],[170,65]]),
  reference('pulse-c',140,170,[144,150,169]),
]);
const auditM=issueAudit([rerecorded],[bench],{id:'order-c',table:'table-a',holdLimit:0,windows:[{tag:'late',start:140,end:170}]});
const idM=hex(auditM);

const corroboration=shipment('corroboration',[
  counter('reading-b',[[140,50],[170,65]]),
  reference('pulse-b',140,170,[144,150,169]),
]);
const auditK=issueAudit([originals,corroboration],[bench],orderB);
const idK=hex(auditK);

const extended=shipment('originals-d',[
  counter('reading-d',[[140,50],[200,80]]),
  reference('pulse-d',140,200,[144,150,169,175,180,199]),
]);
const auditD=issueAudit([extended],[bench],{id:'order-d',table:'table-a',holdLimit:0,windows:[{tag:'shift-late',start:140,end:200}]});
const idD=hex(auditD);

function embedded(survey:ReturnType<typeof surveyDelivery>,station:string) {
  return survey.documents.filter(row=>row.station===station).map(row=>({
    id:row.id,lost:row.status==='lost',claimed:row.claimed,detail:row.detail,raw:row.raw,
  }));
}

function reconcile(pack:Buffer,station:string,from:number,until:number) {
  const survey=surveyDelivery(pack);
  return issueHandover(station,from,until,survey.id,embedded(survey,station)).result;
}

test('two credentials from the same originals agree and each count is handed over once',()=>{
  const pack=packDelivery([{station:'desk-a',raw:auditB},{station:'desk-a',raw:auditA}]);
  const result=reconcile(pack,'desk-a',100,170);
  assert.equal(result.agreed.length,1);
  const range=result.agreed[0]!;
  assert.deepEqual([range.start,range.end,range.ticks,range.counts],[100,170,70,35]);
  assert.deepEqual(range.confirming,[idA,idB].sort());
  assert.deepEqual(range.unconfirmed,[]);
  const fingerprints=readReel(originals).blocks.map(block=>block.fingerprint).sort();
  assert.deepEqual(range.basis,fingerprints);
  assert.deepEqual(result.pending,[]);
  assert.equal(result.outside,0);
  assert.deepEqual(result.audits.map(row=>row.status),['trustworthy','trustworthy']);
  const receipt=stationReceipt(pack,'desk-a',100,170);
  assert.equal(receipt.audited.length,2);
  assert.equal(receipt.audited.reduce((sum,row)=>sum+row.range.verified,0),140);
});

test('equal totals with different originals stay pending only where they overlap',()=>{
  const pack=packDelivery([{station:'desk-a',raw:auditB},{station:'desk-a',raw:auditM}]);
  const result=reconcile(pack,'desk-a',100,170);
  assert.equal(result.agreed.length,1);
  assert.deepEqual([result.agreed[0]!.start,result.agreed[0]!.end,result.agreed[0]!.counts],[100,140,20]);
  assert.deepEqual(result.agreed[0]!.confirming,[idB]);
  assert.equal(result.pending.length,1);
  const pending=result.pending[0]!;
  assert.deepEqual([pending.start,pending.end,pending.ticks],[140,170,30]);
  assert.deepEqual(pending.reasons,['basis-differs']);
  assert.equal(pending.claims.length,2);
  const byAudit=new Map(pending.claims.map(claim=>[claim.audit,claim]));
  assert.equal(byAudit.get(idB)?.measured,15);
  assert.equal(byAudit.get(idM)?.measured,15);
  assert.notDeepEqual(byAudit.get(idB)?.basis,byAudit.get(idM)?.basis);
  assert.deepEqual(byAudit.get(idM)?.span,[140,170]);
  assert.equal(result.outside,0);
});

test('extra corroborating originals still agree when one basis covers the other',()=>{
  const pack=packDelivery([{station:'desk-a',raw:auditA},{station:'desk-a',raw:auditK}]);
  const result=reconcile(pack,'desk-a',100,170);
  assert.equal(result.agreed.length,1);
  assert.deepEqual([result.agreed[0]!.start,result.agreed[0]!.end,result.agreed[0]!.counts],[100,170,35]);
  assert.deepEqual(result.agreed[0]!.confirming,[idA,idK].sort());
  assert.equal(result.agreed[0]!.basis.length,4);
  assert.deepEqual(result.pending,[]);
});

test('a partially received credential still explains the ranges it claimed',()=>{
  const pack=packDelivery([{station:'desk-a',raw:auditA},{station:'desk-a',raw:auditD}]);
  const altered=Buffer.from(pack);
  const at=altered.indexOf(auditD);
  assert.ok(at>0);
  altered[at+10]^=1;
  const damaged=resign(altered);
  assert.throws(()=>openDelivery(damaged),/delivery item differs/);
  const survey=surveyDelivery(damaged);
  const lost=survey.documents.find(row=>row.id===idD);
  assert.equal(lost?.status,'lost');
  assert.deepEqual(lost?.claimed,[{tag:'shift-late',start:140,end:200}]);
  const result=reconcile(damaged,'desk-a',100,200);
  assert.deepEqual(result.audits.find(row=>row.id===idD),
    {id:idD,status:'proof-lost',claimed:[{tag:'shift-late',start:140,end:200}],detail:'delivery item differs from its audit id'});
  assert.equal(result.agreed.length,1);
  assert.deepEqual([result.agreed[0]!.start,result.agreed[0]!.end,result.agreed[0]!.counts],[100,170,35]);
  assert.deepEqual(result.agreed[0]!.unconfirmed,[idD]);
  assert.equal(result.pending.length,1);
  const pending=result.pending[0]!;
  assert.deepEqual([pending.start,pending.end,pending.reasons],[170,200,['proof-lost']]);
  assert.deepEqual(pending.claims,[]);
  assert.deepEqual(pending.lost,[{audit:idD,span:[140,200]}]);
  assert.equal(result.outside,0);
});

test('packing order does not change the reconciliation or the credential',()=>{
  const one=packDelivery([{station:'desk-a',raw:auditA},{station:'desk-a',raw:auditB}]);
  const two=packDelivery([{station:'desk-a',raw:auditB},{station:'desk-a',raw:auditA}]);
  assert.deepEqual(one,two);
  const survey=surveyDelivery(one);
  const first=issueHandover('desk-a',100,170,survey.id,embedded(survey,'desk-a'));
  const swapped=issueHandover('desk-a',100,170,survey.id,embedded(survey,'desk-a').reverse());
  assert.deepEqual(swapped.raw,first.raw);
  assert.deepEqual(swapped.result,first.result);
  const again=issueHandover('desk-a',100,170,survey.id,embedded(surveyDelivery(two),'desk-a'));
  assert.deepEqual(again.raw,first.raw);
});

test('the handover credential reopens with the same explanation and resists edits',()=>{
  const pack=packDelivery([{station:'desk-a',raw:auditB},{station:'desk-a',raw:auditM}]);
  const survey=surveyDelivery(pack);
  const issued=issueHandover('desk-a',100,170,survey.id,embedded(survey,'desk-a'));
  const opened=openHandover(issued.raw);
  assert.equal(opened.verified,true);
  assert.equal(opened.handover,hex(issued.raw));
  assert.deepEqual(opened.agreed,issued.result.agreed);
  assert.deepEqual(opened.pending,issued.result.pending);
  assert.equal(opened.fingerprint,issued.result.fingerprint);
  assert.throws(()=>openHandover(issued.raw.subarray(0,-1)),InputFault);
  assert.throws(()=>openHandover(Buffer.concat([issued.raw,Buffer.of(0)])),InputFault);
  const docFlip=Buffer.from(issued.raw);
  docFlip[12]^=1;
  assert.throws(()=>openHandover(resign(docFlip)),InputFault);
  const recordFlip=Buffer.from(issued.raw);
  const at=recordFlip.indexOf(auditB);
  assert.ok(at>0);
  recordFlip[at+20]^=1;
  assert.throws(()=>openHandover(resign(recordFlip)),InputFault);
  assert.throws(()=>issueHandover('desk-a',100,170,null,[
    {id:idA,lost:true,claimed:[{tag:'morning',start:100,end:170}],detail:'pretext',raw:auditA},
  ]),/still verifiable/);
});

test('a tampered claimed-range header quarantines the record instead of failing the package',()=>{
  const pack=packDelivery([{station:'desk-a',raw:auditA}]);
  const claimedStartAt=4+1+(1+'desk-a'.length)+4+32+2;
  const altered=Buffer.from(pack);
  altered[claimedStartAt]^=1;
  const resigned=resign(altered);
  assert.throws(()=>openDelivery(resigned),/delivery claim ranges differ/);
  const survey=surveyDelivery(resigned);
  assert.equal(survey.documents[0]?.status,'lost');
  assert.equal(survey.documents[0]?.detail,'delivery claim ranges differ');
});

test('a handover credential embedding a lost record still verifies on another machine',()=>{
  const pack=packDelivery([{station:'desk-a',raw:auditA},{station:'desk-a',raw:auditD}]);
  const altered=Buffer.from(pack);
  altered[altered.indexOf(auditD)+10]^=1;
  const damaged=resign(altered);
  const survey=surveyDelivery(damaged);
  const issued=issueHandover('desk-a',100,200,survey.id,embedded(survey,'desk-a'));
  const opened=openHandover(issued.raw);
  assert.equal(opened.verified,true);
  assert.deepEqual(opened.audits,issued.result.audits);
  assert.deepEqual(opened.agreed,issued.result.agreed);
  assert.deepEqual(opened.pending,issued.result.pending);
  assert.equal(opened.pending[0]?.reasons[0],'proof-lost');
  const flipped=Buffer.from(issued.raw);
  flipped[12]^=1;
  assert.throws(()=>openHandover(resign(flipped)),InputFault);
});

test('reconcile, handover and explain commands work on files while old audits still open',async()=>{
  const root=await mkdtemp(join(tmpdir(),'bench-handover-'));
  try {
    const first=join(root,'first.bca');
    const second=join(root,'second.bca');
    const pack=join(root,'combined.bcd');
    const credential=join(root,'handover.bch');
    await writeFile(first,auditA);
    await writeFile(second,auditB);
    await command('handoff',[pack,'desk-a',first,'desk-a',second]);
    const preview=await command('reconcile',[pack,'desk-a','100','170']) as {agreed:{counts:number|null}[];pending:unknown[]};
    assert.equal(preview.agreed.length,1);
    assert.equal(preview.agreed[0]?.counts,35);
    assert.deepEqual(preview.pending,[]);
    const issued=await command('handover',[pack,'desk-a','100','170',credential]) as {handover:string;bytes:number};
    const raw=await readFile(credential);
    assert.equal(issued.handover,hex(raw));
    assert.equal(issued.bytes,raw.length);
    const explained=await command('explain',[credential]) as {verified:boolean;agreed:{counts:number|null}[]};
    assert.equal(explained.verified,true);
    assert.equal(explained.agreed[0]?.counts,35);
    const verified=openAudit(await readFile(first));
    assert.equal(verified.verified,true);
    assert.equal(verified.report.id,openAudit(auditA).report.id);
    await assert.rejects(()=>command('reconcile',[pack,'desk-c','100','170']),InputFault);
  } finally {
    await rm(root,{recursive:true,force:true});
  }
});
