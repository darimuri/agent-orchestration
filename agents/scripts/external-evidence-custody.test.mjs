import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {createCustodyStore,receiptProjection} from '../evidence-storage/custody-store.mjs';
import {PLAN_SCHEMA,OWNER_SCHEMA,ATTEMPT_SCHEMA} from '../evidence-storage/contract.mjs';
import {digest} from '../evidence-storage/readback.mjs';
const pin=c=>c.repeat(64),json=JSON.stringify;
function fill(s){if(s==='digest')return pin('a');if(s==='oid')return 'a'.repeat(40);if(s==='integer')return 1;if(s==='text')return 'synthetic';if(Object.hasOwn(s,'exact'))return s.exact;return Object.fromEntries(Object.entries(s).map(([k,v])=>[k,fill(v)]));}
function fixture(t){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'age72-custody-'));fs.chmodSync(root,0o700);t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const s=fs.statSync(root),identity={dev:s.dev,ino:s.ino,uid:s.uid,gid:s.gid},plan={...fill(PLAN_SCHEMA),key:'canary/'+pin('a')+'.evidence'},anchor={...fill(ATTEMPT_SCHEMA),version:2,attemptsUsed:0,originalPlanDigest:digest(plan),attemptId:plan.attemptId,nonce:plan.nonce};
 const options={root,identity,stage:'UPLOAD',planJSON:json(plan),attemptJSON:json(anchor),ownerJSON:json({...fill(OWNER_SCHEMA),version:2,profileDigest:plan.profileDigest,endpoint:'https://fixture.invalid',bucket:plan.bucket,prefix:'canary/'})};
 const record={attemptId:plan.attemptId,nonce:plan.nonce,originalPlanDigest:digest(plan),originalDeadlineMonotonicMs:plan.originalDeadlineMonotonicMs,planJSON:options.planJSON,attemptJSON:options.attemptJSON};return {root,options,record};
}
const result=()=>json({executionAuthorized:false,safeToResend:false,remoteQualification:'UNPROVEN',receipts:{writerObservation:{status:200,versionId:'v1',streamedBytes:6,secret:'SECRET_SENTINEL'}}});
test('durable original authority claim and sanitized receipt, create-only across fresh factories',t=>{
 const f=fixture(t),s=createCustodyStore(f.options);assert.equal(s.consume(f.record),true);assert.equal(s.persistResult(result()),true);
 const claim=JSON.parse(fs.readFileSync(f.root+'/claim.json'));assert.equal(claim.anchor.originalPlanDigest,f.record.originalPlanDigest);
 const receipt=fs.readFileSync(f.root+'/receipt.json','utf8');assert(!receipt.includes('SECRET_SENTINEL'));assert.equal(JSON.parse(receipt).result.receipts.writerObservation.versionId,'v1');
 assert.throws(()=>s.consume(f.record));assert.throws(()=>s.persistResult(result()));assert.throws(()=>createCustodyStore(f.options).consume(f.record));assert.deepEqual(fs.readdirSync(f.root).sort(),['claim.json','receipt.json']);
});
test('existing empty/corrupt claim is never repaired or adopted',t=>{
 const f=fixture(t);fs.writeFileSync(f.root+'/claim.json','{',{mode:0o600});assert.throws(()=>createCustodyStore(f.options).consume(f.record));assert.equal(fs.readFileSync(f.root+'/claim.json','utf8'),'{');
});
test('identity/mode/symlink/hardlink substitutions and changed authority/nonce refuse',t=>{
 for(const mutate of [f=>f.options.identity.ino++,f=>fs.chmodSync(f.root,0o755),f=>f.record.nonce=pin('b'),f=>f.record.planJSON='{}',f=>f.record.stage='READBACK']){const f=fixture(t);mutate(f);assert.throws(()=>createCustodyStore(f.options).consume(f.record));}
 const f=fixture(t);fs.writeFileSync(f.root+'/target','x');fs.symlinkSync('target',f.root+'/claim.json');assert.throws(()=>createCustodyStore(f.options).consume(f.record));assert.equal(fs.readFileSync(f.root+'/target','utf8'),'x');
 const g=fixture(t);fs.writeFileSync(g.root+'/target','x');fs.linkSync(g.root+'/target',g.root+'/claim.json');assert.throws(()=>createCustodyStore(g.options).consume(g.record));
});
test('crash/fault checkpoints preserve poisoned claim and prohibit restart PUT rights',t=>{
 for(const stop of ['created:claim.json','reserved:claim.json','write:claim.json','file-sync:claim.json','readback:claim.json','close:claim.json','directory-sync:claim.json']){
  const f=fixture(t),s=createCustodyStore({...f.options,checkpoint:p=>{if(p===stop)throw Error('fault');}});assert.throws(()=>s.consume(f.record));assert(fs.existsSync(f.root+'/claim.json'));assert.throws(()=>createCustodyStore(f.options).consume(f.record));assert.throws(()=>s.persistResult(result()));
 }
});
test('short writes handled, zero write/ENOSPC/fsync/close faults fail closed',t=>{
 const f=fixture(t);const io={...fs,writeSync(fd,b,o,n,pos){return fs.writeSync(fd,b,o,Math.min(n,7),pos);}};assert(createCustodyStore({...f.options,io}).consume(f.record));
 for(const method of ['writeSync','fsyncSync','readSync','closeSync']){
  const g=fixture(t);let once=true;const bad={...fs,[method](...a){if(once){once=false;if(method==='writeSync')return 0;throw Error('ENOSPC');}return fs[method](...a);}};
  assert.throws(()=>createCustodyStore({...g.options,io:bad}).consume(g.record));assert(fs.existsSync(g.root+'/claim.json'));assert.throws(()=>createCustodyStore(g.options).consume(g.record));
 }
});
test('receipt failures never release claim; reader-stage cannot consume uploader authority',t=>{
 const f=fixture(t),s=createCustodyStore({...f.options,checkpoint:p=>{if(p==='write:receipt.json')throw Error('fault');}});s.consume(f.record);assert.throws(()=>s.persistResult(result()));assert.throws(()=>s.persistResult(result()));assert.throws(()=>createCustodyStore(f.options).consume(f.record));
 const g=fixture(t),reader=createCustodyStore({...g.options,stage:'READBACK'});assert.throws(()=>reader.consume(g.record));
 assert.throws(()=>receiptProjection(json({executionAuthorized:false,safeToResend:false,remoteQualification:'UNPROVEN',receipts:{credentials:'SECRET_SENTINEL'}})));
});
const moduleURL=new URL('../evidence-storage/custody-store.mjs',import.meta.url).href;
function child(f,crash=false){
 const code=`import {createCustodyStore} from ${json(moduleURL)};let input='';for await(const b of process.stdin)input+=b;const f=JSON.parse(input);try{const s=createCustodyStore({...f.options,checkpoint:p=>{if(${crash}&&p==='file-sync:claim.json')process.exit(23);}});s.consume(f.record);process.exitCode=0;}catch{process.exitCode=19;}`;
 return new Promise((resolve,reject)=>{const p=spawn(process.execPath,['--input-type=module','--eval',code],{stdio:['pipe','ignore','pipe'],env:{PATH:process.env.PATH}});let err='';p.stderr.on('data',b=>{err+=b;});p.on('error',reject);p.on('exit',code=>resolve({code,err}));p.stdin.end(json(f));});
}
test('two real processes race one durable reservation; process death cannot resume',async t=>{
 const f=fixture(t),r=await Promise.all([child(f),child(f)]);assert.deepEqual(r.map(x=>x.code).sort((a,b)=>a-b),[0,19]);assert.throws(()=>createCustodyStore(f.options).consume(f.record));
 const g=fixture(t),killed=await child(g,true);assert.equal(killed.code,23);assert.throws(()=>createCustodyStore(g.options).consume(g.record));
});

test('closed authority inputs and expired signal refuse before any custody write',t=>{
 const f=fixture(t);const a=JSON.parse(f.options.ownerJSON);a.secret='DO_NOT_PERSIST';assert.throws(()=>createCustodyStore({...f.options,ownerJSON:json(a)}));assert.deepEqual(fs.readdirSync(f.root),[]);
 const g=fixture(t),a2=JSON.parse(g.options.ownerJSON);a2.endpoint='https://u:DO_NOT_PERSIST@fixture.invalid';assert.throws(()=>createCustodyStore({...g.options,ownerJSON:json(a2)}));
 const h=fixture(t),controller=new AbortController();controller.abort();assert.throws(()=>createCustodyStore(h.options).consume(h.record,controller.signal));assert.deepEqual(fs.readdirSync(h.root),[]);
});
