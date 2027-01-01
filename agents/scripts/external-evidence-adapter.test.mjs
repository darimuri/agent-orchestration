import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { createCustodyStore } from '../evidence-storage/custody-store.mjs';
import { PROFILE_SCHEMA, PLAN_SCHEMA } from '../evidence-storage/contract.mjs';
import { createUploader } from '../evidence-storage/adapter.mjs';
import { createByteReadback, createReadback, RUNTIME_SCHEMA, digest, decoded } from '../evidence-storage/readback.mjs';
const json=JSON.stringify, pin=c=>c.repeat(64), hash=b=>createHash('sha256').update(b).digest('hex');
function fill(s) {
 if(s==='integer')return 1;if(s==='digest')return pin('a');if(s==='oid')return 'a'.repeat(40);if(s==='text')return 'synthetic';
 if(Object.hasOwn(s,'exact'))return structuredClone(s.exact);
 return Object.fromEntries(Object.entries(s).map(([k,v])=>[k,fill(v)]));
}
function bind(f) {
 const p=f.p,plan=f.plan;
 f.owner={version:2,profileDigest:digest(p),endpoint:p.endpoint,bucket:p.bucket,prefix:p.prefix,caDigest:p.tls.approvedCaDigest,uploaderPrincipalDigest:p.uploader.principalDigest,uploaderCustodyDigest:p.uploader.custodyDigest,readerPrincipalDigest:p.reader.principalDigest,readerCustodyDigest:p.reader.custodyDigest,originalValidityEpochMs:p.validUntilEpochMs};
 plan.profileDigest=digest(p);
 f.attempt={version:2,originalPlanDigest:digest(plan),attemptId:plan.attemptId,nonce:plan.nonce,bootDigest:plan.bootDigest,originalIssuedEpochMs:plan.issuedEpochMs,originalIssuedMonotonicMs:plan.issuedMonotonicMs,originalDeadlineMonotonicMs:plan.originalDeadlineMonotonicMs,attemptsUsed:0};
 return f;
}
function fixture() {
 const p=fill(PROFILE_SCHEMA), runtime=fill(RUNTIME_SCHEMA);
 Object.assign(p,{endpoint:'https://evidence.example.invalid',bucket:'synthetic-evidence',prefix:'canary/',validUntilEpochMs:9000000000});
 p.retention.minimumDays=30;Object.assign(p.stream,{maximumBytes:131072,memoryBytes:67108864,deadlineMs:60000});
 p.reader.principalDigest=pin('b');p.reader.custodyDigest=pin('c');p.observer.principalDigest=pin('b');p.observer.custodyDigest=pin('c');
 for(const [role,source,n] of [['uploader','uploader','1'],['verifier','reader','2'],['observer','observer','3']])Object.assign(runtime[role],{providerRef:pin(n),transportRef:pin(n),principalDigest:p[source].principalDigest,custodyDigest:p[source].custodyDigest});
 const body=new Uint8Array(Buffer.from('abcdef'));
 const plan={...fill(PLAN_SCHEMA),sourceCommit:runtime.sourceCommit,sourceTree:runtime.sourceTree,attemptId:pin('e'),nonce:pin('f'),bootDigest:pin('d'),bucket:p.bucket,key:p.prefix+pin('e')+'.evidence',expectedBytes:body.length,expectedSha256:hash(body),issuedEpochMs:99999,issuedMonotonicMs:100,originalDeadlineMonotonicMs:60100};
 const f=bind({p,runtime,body,plan,time:{nowEpochMs:100000,timeEvidenceDigest:pin('a'),nowMonotonicMs:101,bootDigest:pin('d')},calls:[],consumptions:[],overrides:{}});
 f.clock=()=>json(f.time);
 f.store={persistResult:async()=>true,consume:async record=>{f.consumptions.push(record);return true;}};
 f.tls=()=>({endpoint:p.endpoint,caDigest:p.tls.approvedCaDigest,hostname:new URL(p.endpoint).hostname,chainVerified:true,hostnameVerified:true,redirected:false,evidenceDigest:pin('9')});
 f.response=(op)=> {
  const common={status:200,tls:f.tls()},versionId='fixture-v1';
  if(op==='PUT')return json({...common,versionId,streamedBytes:body.length,streamedSha256:hash(body),completeBody:true});
  if(op==='GET_EXACT_VERSION')return {metadataJSON:json({...common,versionId,contentLength:body.length,creationUpperBoundEpochMs:100000,creationEvidenceDigest:p.retention.creationEvidenceDigest}),body:(async function*(){yield body.slice(0,2);yield body.slice(2);})()};
  if(op==='GET_RETENTION_EXACT_VERSION')return json({...common,versionId,mode:'COMPLIANCE',retainUntilEpochMs:100000+31*86400000});
  if(op==='GET_BUCKET_VERSIONING')return json({...common,enabled:true,evidenceDigest:pin('8')});
  if(op==='GET_BUCKET_LOCK_CONFIG')return json({...common,enabled:true,mode:'COMPLIANCE',defaultDays:31,evidenceDigest:p.retention.defaultConfigEvidenceDigest});
  throw Error('unexpected operation');
 };
 for(const role of ['uploader','verifier','observer']) f[role]={provider:{providerRef:runtime[role].providerRef,principalDigest:runtime[role].principalDigest,custodyDigest:runtime[role].custodyDigest},transport:{transportRef:runtime[role].transportRef,request:async (d,o)=>{f.calls.push(d);assert.equal(o.provider,f[role].provider);assert.equal(d.retries,0);assert.equal(d.redirects,false);assert.equal(d.maxConnections,1);return f.overrides[d.operation]?f.overrides[d.operation](d,o):f.response(d.operation);}}};
 return f;
}
const args=f=>({runtimeJSON:json(f.runtime),profileJSON:json(f.p),ownerJSON:json(f.owner),clock:f.clock,attemptStore:f.store,uploader:f.uploader,verifier:f.verifier,observer:f.observer});
const input=f=>({planJSON:json(f.plan),attemptJSON:json(f.attempt),body:f.body});
const upload=f=>createUploader(args(f))(input(f));
async function read(f,ack){return createReadback(args(f))({...input(f),ackJSON:json(ack)});}
function unknown(r){assert.equal(r.consistency,'UNKNOWN_NONACCEPTANCE',json(r));assert.equal(r.safeToResend,false);assert.equal(r.executionAuthorized,false);assert.equal(r.remoteQualification,'UNPROVEN');assert(!json(r).includes('SECRET_SENTINEL'));}
function matched(r){assert.deepEqual(r.errors,[]);assert.equal(r.consistency,'MATCHED_UNVERIFIED');assert.equal(r.observationSource,'INJECTED_TRANSPORT_UNAUTHENTICATED');assert.equal(r.remoteQualification,'UNPROVEN');assert.equal(r.executionAuthorized,false);assert.equal(r.safeToResend,false);}
function alter(f,op,fn){f.overrides[op]=()=>{const r=f.response(op);if(typeof r==='string'){const v=JSON.parse(r);fn(v);return json(v);}fn(r);return r;};}

function byteMetadata(response, change = () => {}) {
 const metadata = JSON.parse(response.metadataJSON);
 delete metadata.creationUpperBoundEpochMs;
 delete metadata.creationEvidenceDigest;
 change(metadata);
 response.metadataJSON = json(metadata);
}

test('byte-only readback persists an exact-version match without retention or bucket requests',async t=>{
 const f=fixture(),u=await upload(f);
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'evidence-byte-readback-'));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const identity=fs.statSync(root);
 const readbackStore=()=>createCustodyStore({
  root,identity,stage:'READBACK',planJSON:json(f.plan),attemptJSON:json(f.attempt),ownerJSON:json(f.owner),
 });
 const options={...args(f),observer:undefined,attemptStore:readbackStore()};
 alter(f,'GET_EXACT_VERSION',byteMetadata);
 const i={...input(f),ackJSON:json(u.receipts.ack)};
 const verify=createByteReadback(options);
 const r=await verify(i);
 matched(r);
 const receipt=r.receipts.byteReadback;
 assert.equal(receipt.outcome,'BYTE_MATCH_ONLY');
 assert.equal(receipt.versionId,u.receipts.ack.versionId);
 assert.equal(receipt.bytes,f.body.length);
 assert.equal(receipt.sha256,hash(f.body));
 assert.equal(r.receipts.readback,undefined);
 const saved=JSON.parse(fs.readFileSync(path.join(root,'receipt.json'),'utf8'));
 assert.deepEqual(saved.result.receipts.byteReadback,receipt);
 unknown(await verify(i));
 unknown(await createByteReadback({...options,attemptStore:readbackStore()})(i));
 assert.deepEqual(f.calls.map(({operation})=>operation),['PUT','GET_EXACT_VERSION']);
 assert.equal(f.calls[1].versionId,u.receipts.ack.versionId);
});

test('byte-only readback rejects wrong versions, wrong bytes and failed receipt custody without replay',async()=>{
 for(const fault of ['version','hash','custody']){
  const f=fixture(),u=await upload(f);
  alter(f,'GET_EXACT_VERSION',r=>{
   byteMetadata(r,m=>{if(fault==='version')m.versionId='other-version';});
   if(fault==='hash')r.body=(async function*(){yield new Uint8Array(f.body.length);})();
  });
  if(fault==='custody')f.store.persistResult=async()=>false;
  const verify=createByteReadback(args(f));
  const i={...input(f),ackJSON:json(u.receipts.ack)};
  const r=await verify(i);
  unknown(r);
  assert(r.errors.some(e=>e.code===(fault==='custody'?'CUSTODY_UNKNOWN':'BODY_MISMATCH')));
  unknown(await verify(i));
  assert.deepEqual(f.calls.map(({operation})=>operation),['PUT','GET_EXACT_VERSION']);
 }
});

test('readback custody refuses to persist a byte receipt for a different ACK version',async t=>{
 const f=fixture(),u=await upload(f);
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'evidence-byte-readback-'));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const store=createCustodyStore({
  root,identity:fs.statSync(root),stage:'READBACK',planJSON:json(f.plan),
  attemptJSON:json(f.attempt),ownerJSON:json(f.owner),
 });
 alter(f,'GET_EXACT_VERSION',byteMetadata);
 const verify=createByteReadback({...args(f),attemptStore:{
  consume:store.consume,
  persistResult(raw,signal){
   const r=JSON.parse(raw);
   r.receipts.byteReadback.versionId='different-version';
   return store.persistResult(json(r),signal);
  },
 }});
 const r=await verify({...input(f),ackJSON:json(u.receipts.ack)});
 unknown(r);
 assert(r.errors.some(e=>e.code==='CUSTODY_UNKNOWN'));
 assert(!fs.existsSync(path.join(root,'receipt.json')));
 assert.deepEqual(f.calls.map(({operation})=>operation),['PUT','GET_EXACT_VERSION']);
});

test('single conditional PUT followed by independent exact-version byte/hash/retention/config reads',async()=>{
 const f=fixture(),u=await upload(f);matched(u);assert.equal(f.calls.length,1);assert.equal(f.calls[0].ifNoneMatch,'*');assert.equal(f.calls[0].contentLength,6);
 assert.equal(f.consumptions[0].planJSON,json(f.plan));assert.equal(f.consumptions[0].attemptJSON,json(f.attempt));
 const r=await read(f,u.receipts.ack);matched(r);assert.equal(r.receipts.readback.sha256,hash(f.body));
 assert.deepEqual(f.calls.map(d=>d.operation),['PUT','GET_EXACT_VERSION','GET_RETENTION_EXACT_VERSION','GET_BUCKET_VERSIONING','GET_BUCKET_LOCK_CONFIG']);
 for(const d of f.calls){assert.equal(d.endpoint,f.p.endpoint);assert.equal(d.bucket,f.p.bucket);assert.equal(d.caDigest,f.p.tls.approvedCaDigest);assert(d.verifyCertificate&&d.verifyHostname);if(d.operation.includes('EXACT_VERSION'))assert.equal(d.versionId,u.receipts.ack.versionId);}
 assert(f.calls.slice(1).every(d=>d.providerRef!==f.runtime.uploader.providerRef));assert(Object.isFrozen(r.receipts));
});
test('duplicate/concurrent calls and changed nonce/key never issue a second PUT',async()=>{
 const f=fixture(),fn=createUploader(args(f));const results=await Promise.all([fn(input(f)),fn(input(f))]);assert.equal(f.calls.length,1);assert.equal(results.filter(r=>r.errors.length===0).length,1);
 f.plan.attemptId=pin('9');f.plan.nonce=pin('8');f.plan.key=f.p.prefix+f.plan.attemptId+'.evidence';bind(f);unknown(await fn(input(f)));assert.equal(f.calls.length,1);
});
test('durable attempt denial and unknown consume stop before PUT, including new factory replay',async()=>{
 const f=fixture();let spent=false;f.store.consume=async()=>{if(spent)return false;spent=true;return true;};matched(await upload(f));unknown(await upload(f));assert.equal(f.calls.length,1);
 for(const value of [false,undefined]){const g=fixture();g.store.consume=async()=>value;unknown(await upload(g));assert.equal(g.calls.length,0);}
 const g=fixture();g.store.consume=async()=>{throw Error('SECRET_SENTINEL');};const fn=createUploader(args(g));unknown(await fn(input(g)));unknown(await fn(input(g)));assert.equal(g.calls.length,0);
});
test('disconnect, partial/lost ACK, 412 and invalid versions consume attempt without resend',async()=>{
 for(const fail of [()=>{throw {refusals:[{code:'SECRET_SENTINEL'}]};},()=>{throw Error('SECRET_SENTINEL');},()=>'',()=>'{',()=>json({status:412,versionId:'known-v',secret:'SECRET_SENTINEL'})]){
  const f=fixture();f.overrides.PUT=fail;const fn=createUploader(args(f)),r=await fn(input(f));unknown(r);unknown(await fn(input(f)));assert.equal(f.calls.length,1);if(r.receipts.writerObservation?.status===412)assert.equal(r.receipts.writerObservation.versionId,'known-v');
 }
 for(const change of [v=>v.versionId=null,v=>v.versionId='null',v=>v.versionId='bad/version',v=>delete v.versionId,v=>v.completeBody=false,v=>v.streamedBytes--,v=>v.streamedSha256=pin('f'),v=>v.mode='SECRET_SENTINEL',v=>v.mode='GOVERNANCE',v=>v.retainUntilEpochMs=1]){const f=fixture();alter(f,'PUT',change);unknown(await upload(f));assert.equal(f.calls.length,1);}
});
test('TLS/endpoint/CA/hostname and redirect observations reject on write and independent read',async()=>{
 for(const change of [v=>v.tls.endpoint='https://evil.invalid',v=>v.tls.caDigest=pin('f'),v=>v.tls.hostname='evil.invalid',v=>v.tls.chainVerified=false,v=>v.tls.hostnameVerified=false,v=>v.tls.redirected=true]){
  const f=fixture();alter(f,'PUT',change);unknown(await upload(f));assert.equal(f.calls.length,1);
  const g=fixture(),u=await upload(g);alter(g,'GET_EXACT_VERSION',v=>{const m=JSON.parse(v.metadataJSON);change(m);v.metadataJSON=json(m);});unknown(await read(g,u.receipts.ack));assert.equal(g.calls.length,2);
 }
});
test('malformed/mismatched ACK rejected before any independent read; no fabricated future receipt',async()=>{
 const f=fixture(),u=await upload(f);
 for(const change of [v=>v.versionId='null',v=>v.outcome='PARTIAL',v=>v.streamedSha256=pin('f'),v=>v.originalPlanDigest=pin('f'),v=>v.custodyDigest=pin('f'),v=>v.extra='SECRET_SENTINEL']){const a=structuredClone(u.receipts.ack);change(a);unknown(await read(f,a));}
 assert.equal(f.calls.length,1);
});
test('readback disconnect, truncated/extra/wrong bytes, oversized/empty chunks, and metadata version mismatch',async()=>{
 for(const chunks of [[new Uint8Array([1,2])],[new Uint8Array(7)],[new Uint8Array(6)],[new Uint8Array(65537)],[new Uint8Array()]]){
  const f=fixture(),u=await upload(f);alter(f,'GET_EXACT_VERSION',r=>{r.body=(async function*(){yield* chunks;})();});const r=await read(f,u.receipts.ack);unknown(r);assert(r.receipts.ack);assert.equal(f.calls.length,2);
 }
 for(const change of [r=>{r.body=(async function*(){yield new Uint8Array([1]);throw Error('SECRET_SENTINEL');})();},r=>{r.body={};},r=>{const m=JSON.parse(r.metadataJSON);m.versionId='other-version';r.metadataJSON=json(m);},r=>{const m=JSON.parse(r.metadataJSON);m.contentLength++;r.metadataJSON=json(m);}]){const f=fixture(),u=await upload(f);alter(f,'GET_EXACT_VERSION',change);unknown(await read(f,u.receipts.ack));assert.equal(f.calls.length,2);}
});
test('exact-version COMPLIANCE, sufficient retention and immutable bucket configuration required',async()=>{
 for(const [op,change] of [['GET_RETENTION_EXACT_VERSION',v=>v.versionId='other'],['GET_RETENTION_EXACT_VERSION',v=>v.mode='GOVERNANCE'],['GET_RETENTION_EXACT_VERSION',v=>v.retainUntilEpochMs=1],['GET_BUCKET_VERSIONING',v=>v.enabled=false],['GET_BUCKET_LOCK_CONFIG',v=>v.defaultDays=29],['GET_BUCKET_LOCK_CONFIG',v=>v.evidenceDigest=pin('f')]]){const f=fixture(),u=await upload(f);alter(f,op,change);const r=await read(f,u.receipts.ack);unknown(r);assert(r.receipts.bodyObservation);assert(f.calls.length<=5);}
});
test('strict policy/action/resource/key/endpoint and runtime source/custody expansion fail before transport',async()=>{
 for(const change of [f=>f.p.endpoint='http://example.invalid',f=>f.p.endpoint='https://x.invalid/path',f=>f.p.endpoint='https://u:p@x.invalid',f=>f.p.endpoint='https://x.invalid/%2f',f=>f.p.prefix='../',f=>f.p.uploader.actions.push('s3:ListBucket'),f=>f.p.reader.resource='*',f=>f.p.observer.adminAccess=true,f=>f.p.tls.verifyCertificate=false,f=>f.plan.key='other/key',f=>f.plan.bucket='other-bucket',f=>f.runtime.sourceTree='b'.repeat(40),f=>f.runtime.transport.automaticRetries=1,f=>f.runtime.transport.maxConnections=2,f=>f.runtime.verifier.providerRef=f.runtime.uploader.providerRef,f=>f.runtime.verifier.custodyDigest=f.runtime.uploader.custodyDigest,f=>f.runtime.transport.approvedCaDigest=pin('f')]){const f=fixture();change(f);bind(f);unknown(await upload(f));assert.equal(f.calls.length,0);}
});
test('actual injected provider and transport references cannot substitute declared roles',async()=>{
 for(const change of [f=>f.uploader.provider=f.verifier.provider,f=>f.uploader.transport=f.verifier.transport,f=>f.uploader.provider.providerRef=pin('f')]){const f=fixture();change(f);unknown(await upload(f));assert.equal(f.calls.length,0);}
 const f=fixture(),u=await upload(f);f.verifier.provider=f.uploader.provider;unknown(await read(f,u.receipts.ack));assert.equal(f.calls.length,1);
});
test('original anchor/source/body/clock/memory bounds reject before PUT',async()=>{
 for(const change of [f=>f.attempt.originalPlanDigest=pin('f'),f=>f.attempt.originalDeadlineMonotonicMs++,f=>f.attempt.attemptsUsed=1,f=>f.body=new Uint8Array(2),f=>f.body[0]++,f=>f.time.nowEpochMs=1,f=>f.time.nowMonotonicMs=99,f=>f.time.bootDigest=pin('f'),f=>f.time.nowMonotonicMs=f.plan.originalDeadlineMonotonicMs,f=>f.time.nowEpochMs=f.p.validUntilEpochMs,f=>{f.p.stream.memoryBytes=1048576;bind(f);},f=>{f.plan.expectedBytes=f.p.stream.maximumBytes+1;bind(f);},f=>{f.p.retention.clockEvidenceDigest=pin('f');bind(f);},f=>{f.plan.originalDeadlineMonotonicMs++;bind(f); }]){const f=fixture();change(f);unknown(await upload(f));assert.equal(f.calls.length,0);}
});
test('regressed clock after possible write is UNKNOWN; ACK/readback never renew original deadline',async()=>{
 const f=fixture();f.overrides.PUT=()=>{f.time.nowEpochMs--;return f.response('PUT');};unknown(await upload(f));assert.equal(f.calls.length,1);
 const g=fixture(),u=await upload(g);g.time.nowMonotonicMs=g.plan.originalDeadlineMonotonicMs;unknown(await read(g,u.receipts.ack));assert.equal(g.calls.length,1);
});
test('slow transport, consume, and body iteration terminate at finite original deadline with abort',async()=>{
 for(const stage of ['consume','PUT','GET_EXACT_VERSION','body']){
  const f=fixture();f.plan.originalDeadlineMonotonicMs=125;bind(f);let signal;
  const hang=(_d,o)=>{signal=o.signal;return new Promise(()=>{});};
  if(stage==='consume')f.store.consume=(_r,s)=>{signal=s;return new Promise(()=>{});};else if(stage==='PUT')f.overrides.PUT=hang;
  const u=await upload(f);
  if(stage==='consume'||stage==='PUT')unknown(u);else{matched(u);if(stage==='body')alter(f,'GET_EXACT_VERSION',r=>{r.body={[Symbol.asyncIterator](){return {next:()=>new Promise(()=>{})};}};});else f.overrides.GET_EXACT_VERSION=hang;unknown(await read(f,u.receipts.ack));}
  if(signal)assert.equal(signal.aborted,true);assert.equal(f.calls.length,stage==='consume'?0:stage==='PUT'?1:2);assert(f.calls.filter(d=>d.operation==='PUT').length<=1);
 }
});
test('readback duplicate/concurrent attempts have finite calls and never upload',async()=>{
 const f=fixture(),u=await upload(f),fn=createReadback(args(f)),i={...input(f),ackJSON:json(u.receipts.ack)};
 const r=await Promise.all([fn(i),fn(i)]);assert.equal(r.filter(x=>!x.errors.length).length,1);assert.equal(f.calls.length,5);
});
test('inert example rejects UNKNOWN selections; imports select no client, credentials or network',()=>{
 const raw=fs.readFileSync(new URL('../evidence-storage/runtime-profile.example.json',import.meta.url),'utf8');assert.throws(()=>decoded(raw,RUNTIME_SCHEMA));
 for(const name of ['adapter.mjs','readback.mjs']){const s=fs.readFileSync(new URL('../evidence-storage/'+name,import.meta.url),'utf8');assert(!/from ['"]node:(fs|net|http|https|child_process|os)['"]|process\.|fetch\(|Date\.|performance\./.test(s));}
});

test('raw runtime/plan/attempt JSON bounds and duplicate keys refuse without transport',async()=>{
 const f=fixture();
 for(const field of ['runtimeJSON','profileJSON','ownerJSON']){const a=args(f);a[field]='{"version":1,"version":1}';unknown(await createUploader(a)(input(f)));}
 for(const field of ['planJSON','attemptJSON']){const i=input(f);i[field]=' '.repeat(32769);unknown(await createUploader(args(f))(i));}
 assert.equal(f.calls.length,0);
});

test('partial independent read keeps known byte/hash receipt; oversized metadata and excessive chunks stop',async()=>{
 const f=fixture(),u=await upload(f);
 alter(f,'GET_EXACT_VERSION',r=>{r.body=(async function*(){yield f.body.slice(0,2);throw Error('SECRET_SENTINEL');})();});
 const r=await read(f,u.receipts.ack);unknown(r);assert.deepEqual(r.receipts.bodyObservation,{bytes:2,sha256:hash(f.body.slice(0,2)),completeBody:false});
 const g=fixture(),v=await upload(g);alter(g,'GET_EXACT_VERSION',r=>{r.metadataJSON=' '.repeat(8193);});unknown(await read(g,v.receipts.ack));assert.equal(g.calls.length,2);
 const h=fixture();h.body=new Uint8Array(1025);h.plan.expectedBytes=1025;h.plan.expectedSha256=hash(h.body);bind(h);
 // Synthetic writer response must describe the same larger canary.
 h.overrides.PUT=()=>json({status:200,tls:h.tls(),versionId:'fixture-v1',streamedBytes:1025,streamedSha256:hash(h.body),completeBody:true});
 const w=await upload(h);matched(w);
 h.overrides.GET_EXACT_VERSION=()=>({metadataJSON:json({status:200,tls:h.tls(),versionId:'fixture-v1',contentLength:1025,creationUpperBoundEpochMs:100000,creationEvidenceDigest:h.p.retention.creationEvidenceDigest}),body:(async function*(){for(let n=0;n<1025;n++)yield new Uint8Array(1);})()});
 const bad=await read(h,w.receipts.ack);unknown(bad);assert.equal(bad.receipts.bodyObservation.bytes,1024);assert.equal(h.calls.length,2);
});

test('returned PUT metadata survives post-response clock regression and deadline equality without acceptance or resend',async()=>{
 for(const extra of [false,true])for(const change of [f=>f.time.nowEpochMs--,f=>f.time.nowMonotonicMs=f.plan.originalDeadlineMonotonicMs]){
  const f=fixture();f.overrides.PUT=()=>{const raw=JSON.parse(f.response('PUT'));if(extra)raw.secret='SECRET_SENTINEL';change(f);return json(raw);};
  const fn=createUploader(args(f)),r=await fn(input(f));unknown(r);
  assert(r.errors.some(e=>e.code==='DEADLINE_OR_CLOCK'));
  assert.deepEqual(r.receipts.writerObservation,{status:200,versionId:'fixture-v1',streamedBytes:6});
  assert.equal(r.receipts.ack,undefined);assert.equal(f.calls.length,1);
  // Restore supplied clock only to prove the attempt remains burned.
  Object.assign(f.time,{nowEpochMs:100000,nowMonotonicMs:101});
  unknown(await fn(input(f)));assert.equal(f.calls.length,1);
 }
});

test('P3 returned exact-version GET metadata survives clock refusal without acceptance',async()=>{
 for(const change of [f=>f.time.nowEpochMs--,f=>f.time.nowMonotonicMs=f.plan.originalDeadlineMonotonicMs]){
  const f=fixture(),u=await upload(f);f.overrides.GET_EXACT_VERSION=()=>{const r=f.response('GET_EXACT_VERSION');change(f);return r;};
  const r=await read(f,u.receipts.ack);unknown(r);assert(r.receipts.ack);assert.equal(r.receipts.getObservation.versionId,'fixture-v1');assert.equal(r.receipts.getObservation.contentLength,6);assert.equal(f.calls.length,2);
 }
});

test('durable receipt handoff failure is UNKNOWN and preserves known ACK without another PUT',async()=>{
 const f=fixture();f.store.persistResult=async()=>{throw Error('SECRET_SENTINEL');};const fn=createUploader(args(f)),r=await fn(input(f));unknown(r);assert(r.receipts.ack);assert(r.errors.some(e=>e.code==='CUSTODY_UNKNOWN'));unknown(await fn(input(f)));assert.equal(f.calls.length,1);
 const g=fixture();delete g.store.persistResult;unknown(await upload(g));assert.equal(g.calls.length,0);
});

test('integrated orchestration persists original claims and receipts through real isolated local stores',async t=>{
 const f=fixture();const make=stage=>{const root=fs.mkdtempSync(path.join(os.tmpdir(),'age72-integrated-'));fs.chmodSync(root,0o700);t.after(()=>fs.rmSync(root,{recursive:true,force:true}));const s=fs.statSync(root);return {root,store:createCustodyStore({root,identity:{dev:s.dev,ino:s.ino,uid:s.uid,gid:s.gid},stage,planJSON:json(f.plan),attemptJSON:json(f.attempt),ownerJSON:json(f.owner)})};};
 const writer=make('UPLOAD');f.store=writer.store;const u=await upload(f);matched(u);assert.equal(JSON.parse(fs.readFileSync(writer.root+'/receipt.json')).result.receipts.ack.versionId,'fixture-v1');
 const reader=make('READBACK');f.store=reader.store;const r=await read(f,u.receipts.ack);matched(r);assert.equal(JSON.parse(fs.readFileSync(reader.root+'/receipt.json')).result.receipts.readback.sha256,hash(f.body));
 assert.equal(f.calls.filter(d=>d.operation==='PUT').length,1);assert.equal(f.calls.length,5);
 for(const root of [writer.root,reader.root]){assert.deepEqual(fs.readdirSync(root).sort(),['claim.json','receipt.json']);assert(!fs.readFileSync(root+'/receipt.json','utf8').includes('abcdef'));}
});
