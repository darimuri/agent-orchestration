import test from 'node:test';
import assert from 'node:assert/strict';
import {Readable} from 'node:stream';
import {createHash} from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createAwsCapability,PROVIDER_SCHEMA} from '../evidence-storage/aws-sdk-provider.mjs';
import {PROFILE_SCHEMA,PLAN_SCHEMA} from '../evidence-storage/contract.mjs';
import {RUNTIME_SCHEMA,digest} from '../evidence-storage/readback.mjs';
import {createUploader} from '../evidence-storage/adapter.mjs';
import {createReadback} from '../evidence-storage/readback.mjs';
import {createCustodyStore} from '../evidence-storage/custody-store.mjs';
const json=JSON.stringify,pin=c=>c.repeat(64),hash=b=>createHash('sha256').update(b).digest('hex');
function fill(s){if(s==='digest')return pin('a');if(s==='oid')return 'a'.repeat(40);if(s==='integer')return 1;if(s==='text')return 'synthetic';if(s.oneOf)return s.oneOf[0];if(Object.hasOwn(s,'exact'))return structuredClone(s.exact);return Object.fromEntries(Object.entries(s).map(([k,v])=>[k,fill(v)]));}
function fixture(role='uploader',payloadSize=6){
 const body=payloadSize===6?Buffer.from('abcdef'):Buffer.alloc(payloadSize,0x61);
 const ca=Buffer.from('SYNTHETIC_CA_NOT_DEPLOYABLE'),now=Date.now();
 const c={...fill(PROVIDER_SCHEMA),role,endpoint:'https://evidence.example.invalid:8443',region:'us-east-1',bucket:'synthetic-evidence',key:'canary/'+pin('e')+'.evidence',caDigest:hash(ca),expectedBytes:body.length,expectedSha256:hash(body),memoryBytes:67108864,issuedMonotonicMs:100,originalDeadlineMonotonicMs:60100,validUntilEpochMs:now+120000};
 const f={c,ca,body,time:{nowEpochMs:now,nowMonotonicMs:101,bootDigest:c.bootDigest,timeEvidenceDigest:c.clockEvidenceDigest},sent:[],credentialCalls:0,destroyed:0};
 f.tls=()=>({endpoint:c.endpoint,caDigest:c.caDigest,hostname:new URL(c.endpoint).hostname,chainVerified:true,hostnameVerified:true,redirected:false,evidenceDigest:pin('9')});
 f.respond=req=>{
  let bytes=Buffer.alloc(0),headers={},statusCode=200;
  if(req.method==='PUT')headers={'x-amz-version-id':'v1'};
  else if(Object.hasOwn(req.query,'retention'))bytes=Buffer.from('<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>'+new Date(now+30*86400000).toISOString()+'</RetainUntilDate></Retention>');
  else if(Object.hasOwn(req.query,'versioning'))bytes=Buffer.from('<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>');
  else if(Object.hasOwn(req.query,'object-lock'))bytes=Buffer.from('<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>');
  else {bytes=body;headers={'x-amz-version-id':'v1'};}
  return {requestBodyComplete:true,response:{statusCode,headers:{...headers,'content-length':String(bytes.length)},body:Readable.from(bytes.length?[bytes]:[])},tls:f.tls()};
 };
 f.handler={handle:async(req,opts)=>{f.sent.push(req);return f.respond(req,opts);},destroy(){f.destroyed++;}};
 f.options=()=>({configJSON:json(c),caBytes:ca,clock:()=>json(f.time),credentials:async()=>{f.credentialCalls++;return {accessKeyId:'SYNTHETICACCESSKEY',secretAccessKey:'synthetic-fixture-not-real',expiration:new Date(c.validUntilEpochMs)};},creationEvidence:async d=>json({bucket:d.bucket,key:d.key,versionId:d.versionId,upperBoundEpochMs:now,evidenceDigest:c.creationEvidenceDigest}),testHandler:f.handler});
 f.cap=()=>createAwsCapability(f.options());
 f.descriptor=(op='PUT')=>({operation:op,endpoint:c.endpoint,bucket:c.bucket,key:op.startsWith('GET_BUCKET_')?null:c.key,versionId:c.role==='verifier'?'v1':null,providerRef:c.providerRef,transportRef:c.transportRef,principalDigest:c.principalDigest,custodyDigest:c.custodyDigest,caDigest:c.caDigest,verifyCertificate:true,verifyHostname:true,redirects:false,retries:0,maxConnections:1,maxResponseBytes:op==='GET_EXACT_VERSION'?body.length:8192,originalDeadlineMonotonicMs:c.originalDeadlineMonotonicMs,contentLength:op==='PUT'?body.length:null,ifNoneMatch:op==='PUT'?'*':null});
 f.call=(cap,op='PUT',signal=new AbortController().signal)=>cap.transport.request(f.descriptor(op),{provider:cap.provider,signal,...(op==='PUT'?{body}: {})});return f;
}
function integrated(payloadSize){
 const f=fixture('uploader',payloadSize),p=fill(PROFILE_SCHEMA),runtime=fill(RUNTIME_SCHEMA);
 Object.assign(p,{endpoint:f.c.endpoint,bucket:f.c.bucket,prefix:'canary/',validUntilEpochMs:f.c.validUntilEpochMs});p.tls.approvedCaDigest=f.c.caDigest;
 Object.assign(p.retention,{minimumDays:30,creationEvidenceDigest:f.c.creationEvidenceDigest,clockEvidenceDigest:f.c.clockEvidenceDigest,defaultConfigEvidenceDigest:digest({enabled:true,mode:'COMPLIANCE',defaultDays:30})});
 Object.assign(p.stream,{maximumBytes:131072,memoryBytes:67108864,deadlineMs:60000});p.reader.principalDigest=pin('b');p.reader.custodyDigest=pin('c');p.observer.principalDigest=pin('b');p.observer.custodyDigest=pin('c');runtime.transport.approvedCaDigest=f.c.caDigest;
 const caps=[];for(const[role,source,n]of [['uploader','uploader','1'],['verifier','reader','2'],['observer','observer','3']]){
  Object.assign(runtime[role],{providerRef:pin(n),transportRef:pin(n),principalDigest:p[source].principalDigest,custodyDigest:p[source].custodyDigest});
  const options=f.options();options.configJSON=json({...f.c,role,...runtime[role]});f[role+'Config']=options.configJSON;
 }
 const plan={...fill(PLAN_SCHEMA),profileDigest:digest(p),sourceCommit:runtime.sourceCommit,sourceTree:runtime.sourceTree,attemptId:pin('e'),nonce:pin('f'),bootDigest:f.time.bootDigest,bucket:p.bucket,key:f.c.key,expectedBytes:f.body.length,expectedSha256:hash(f.body),issuedEpochMs:f.time.nowEpochMs-1,issuedMonotonicMs:100,originalDeadlineMonotonicMs:60100};
 const attempt={version:2,originalPlanDigest:digest(plan),attemptId:plan.attemptId,nonce:plan.nonce,bootDigest:plan.bootDigest,originalIssuedEpochMs:plan.issuedEpochMs,originalIssuedMonotonicMs:100,originalDeadlineMonotonicMs:60100,attemptsUsed:0};
 const owner={version:2,profileDigest:digest(p),endpoint:p.endpoint,bucket:p.bucket,prefix:p.prefix,caDigest:p.tls.approvedCaDigest,uploaderPrincipalDigest:p.uploader.principalDigest,uploaderCustodyDigest:p.uploader.custodyDigest,readerPrincipalDigest:p.reader.principalDigest,readerCustodyDigest:p.reader.custodyDigest,originalValidityEpochMs:p.validUntilEpochMs};
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'age72-sdk-integrated-'));fs.chmodSync(root,0o700);
 const store=stage=>{const dir=path.join(root,stage);fs.mkdirSync(dir,{mode:0o700});const s=fs.statSync(dir);return createCustodyStore({root:dir,identity:{dev:s.dev,ino:s.ino,uid:s.uid,gid:s.gid},stage,planJSON:json(plan),attemptJSON:json(attempt),ownerJSON:json(owner)});};
 f.args=stage=>({runtimeJSON:json(runtime),profileJSON:json(p),ownerJSON:json(owner),clock:()=>json(f.time),attemptStore:store(stage),uploader:f.uploader,verifier:f.verifier,observer:f.observer});
 f.input={planJSON:json(plan),attemptJSON:json(attempt),body:f.body};f.root=root;f.cleanup=()=>{caps.forEach(c=>c.destroy());fs.rmSync(root,{recursive:true,force:true});};return f;
}

import {fork} from 'node:child_process';
import {createEvidenceRunner} from '../evidence-storage/runner.mjs';
import {createRuntimeBoundary} from '../evidence-storage/runtime-boundary.mjs';
// Child receives only its own role configuration. Credentials/evidence functions
// are created in this bootstrap, with conspicuously synthetic values, never in
// the runner. No real socket, metadata service, endpoint or credential is used.
const workerModule=new URL('../evidence-storage/role-worker.mjs',import.meta.url).href;
const bootstrap=`
import {Readable} from 'node:stream';
import {appendFileSync} from 'node:fs';
import {createRoleWorker,serveRoleWorker} from ${JSON.stringify(workerModule)};
const {role,original,configJSON,ca,now,mode,telemetryPath}=JSON.parse(process.argv[1]);
const config=JSON.parse(configJSON);
const body=config.expectedBytes===6?Buffer.from('abcdef'):Buffer.alloc(config.expectedBytes,0x61);
let raw,socketAttempts=0;
// One shared O_APPEND stream orders bounded synthetic events across ALL workers.
// This instrumentation is independent of provider facts and parent gate counters.
const record=(event,id,operation)=>appendFileSync(telemetryPath,JSON.stringify({event,role,pid:process.pid,id,operation})+'\\n');
const testHooks={rawSocket(){const id=++socketAttempts;record('attempt',id);const socket=new Readable({read(){}});let closing=false;socket.on('connect',()=>record('connect',id));socket.on('close',()=>record('close',id));socket.connect=()=>{queueMicrotask(()=>socket.emit('connect'));return socket;};socket.destroy=()=>{if(closing)return socket;closing=true;record('closing',id);const close=()=>socket.emit('close');if(mode==='slowClose')setTimeout(close,15);else queueMicrotask(close);return socket;};raw=socket;return socket;},tlsSocket:o=>o.socket,handler:agent=>({async handle(req){record('dispatch',socketAttempts+1,req.method==='PUT'?'PUT':Object.hasOwn(req.query,'retention')?'GET_RETENTION_EXACT_VERSION':Object.hasOwn(req.query,'versioning')?'GET_BUCKET_VERSIONING':Object.hasOwn(req.query,'object-lock')?'GET_BUCKET_LOCK_CONFIG':'GET_EXACT_VERSION');agent.createConnection({});
 if(mode==='crash')process.exit(17);
 if(mode==='lostACK')throw Error('SECRET_SENTINEL');
 let bytes=Buffer.alloc(0),headers={};
 if(req.method==='PUT')headers={'x-amz-version-id':mode==='version'?'null':'v1'};
 else if(Object.hasOwn(req.query,'retention'))bytes=Buffer.from('<Retention><Mode>'+ (mode==='retention'?'GOVERNANCE':'COMPLIANCE')+'</Mode><RetainUntilDate>'+new Date(now+30*86400000).toISOString()+'</RetainUntilDate></Retention>');
 else if(Object.hasOwn(req.query,'versioning'))bytes=Buffer.from('<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>');
 else if(Object.hasOwn(req.query,'object-lock'))bytes=Buffer.from('<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>');
 else{bytes=mode==='body'?Buffer.from('ghijkl'):body;headers={'x-amz-version-id':'v1'};}
 const chunks=[];
 for(let offset=0;offset<bytes.length;offset+=65536)chunks.push(bytes.subarray(offset,offset+65536));
 return {requestBodyComplete:true,response:{statusCode:200,headers:{...headers,'content-length':String(bytes.length)},body:Readable.from(chunks)},tls:{endpoint:config.endpoint,caDigest:config.caDigest,hostname:new URL(config.endpoint).hostname,chainVerified:true,hostnameVerified:true,redirected:false,evidenceDigest:'9'.repeat(64)}};
 },destroy(){raw?.destroy();}})};
const worker=createRoleWorker({role,...original,configJSON,caBytes:Buffer.from(ca),credentials:async()=>({accessKeyId:'SYNTHETIC',secretAccessKey:'SYNTHETIC',expiration:new Date(config.validUntilEpochMs)}),clock:()=>JSON.stringify({nowEpochMs:now,nowMonotonicMs:101,bootDigest:config.bootDigest,timeEvidenceDigest:config.clockEvidenceDigest}),creationEvidence:async d=>{
 if(original.byteOnly)throw Error('unexpected creation evidence request');
 return JSON.stringify({bucket:d.bucket,key:d.key,versionId:d.versionId,upperBoundEpochMs:now,evidenceDigest:config.creationEvidenceDigest});
},testHooks,onUnknown:()=>{}});
serveRoleWorker({channel:process,worker});
`;
async function runFixture(t,mode,failStore=false,{
 byteOnly=false,missingByteSupport=false,failTeardown=false,failRetirementAt,payloadSize,
}={}) {
 const f=integrated(payloadSize);t.after(f.cleanup);const children=[],pids=[],opened=[],bounds=[];
 let shutdown,retirements=0;
 const stopChild=child=>{
  if(child.exitCode!==null||child.signalCode!==null)return;
  const exited=new Promise(resolve=>child.once('exit',resolve));
  child.kill();
  return exited;
 };
 const reap=()=>shutdown??=Promise.all(children.map(stopChild));
 const originalPlan=f.input.planJSON,telemetryPath=path.join(f.root,'SOCKET_EVENTS.ndjson');
 const watchdog={async admitProcessDomain(bound,onUnknown){bounds.push(bound);return {synthetic:true,verifyEnforcement:async()=>true,async abortAll(){
  await reap();
  if(failTeardown)throw Error('synthetic teardown proof missing');
 },async reapRole(child){
  assert(children.includes(child));
  await stopChild(child);
  if(++retirements===failRetirementAt)return false;
  return child.exitCode!==null||child.signalCode!==null;
 },async openRole(role,original){
  assert.equal(original.planJSON,originalPlan);opened.push(role);
  if(byteOnly)assert(children.every(child=>child.exitCode!==null||child.signalCode!==null));
  if(missingByteSupport&&role==='verifier')original={...original,byteOnly:false};
  const child=fork('-e',[bootstrap,JSON.stringify({role,original,configJSON:f[role+'Config'],ca:[...f.ca],now:f.time.nowEpochMs,mode:mode?.[role],telemetryPath})],{execArgv:['--input-type=module'],env:{PATH:process.env.PATH},stdio:['ignore','ignore','ignore','ipc'],serialization:'advanced'});children.push(child);pids.push(child.pid);return child;
 }};}};
 t.after(reap);
 const plan=JSON.parse(f.input.planJSON),boundary=createRuntimeBoundary({watchdog,clock:()=>json(f.time),plan,synthetic:true,byteOnly});
 const upload=f.args('UPLOAD'),readback=f.args('READBACK');if(failStore)upload.attemptStore={consume:upload.attemptStore.consume,persistResult(){throw Error('SECRET_SENTINEL');}};
 const runner=createEvidenceRunner({runtimeJSON:upload.runtimeJSON,profileJSON:upload.profileJSON,ownerJSON:upload.ownerJSON,clock:upload.clock,uploadStore:upload.attemptStore,readbackStore:readback.attemptStore,boundary});
 return {f,runner,boundary,children,pids,opened,bounds,telemetryPath};
}
test('byte-only runner uses two SDK requests and persists the exact-version byte receipt',async t=>{
 const x=await runFixture(t,{},false,{byteOnly:true,payloadSize:131072});
 const r=await x.runner(x.f.input);
 assert.deepEqual(r.errors,[],json(r));
 assert.equal(r.executionAuthorized,false);
 assert.equal(r.remoteQualification,'UNPROVEN');
 assert.equal(r.receipts.byteReadback.outcome,'BYTE_MATCH_ONLY');
 assert.equal(r.receipts.byteReadback.versionId,'v1');
 assert.equal(r.receipts.byteReadback.bytes,131072);
 assert.equal(r.receipts.byteReadback.sha256,hash(x.f.body));
 assert.equal(r.receipts.readback,undefined);
 assert.deepEqual(x.opened,['verifier','uploader','verifier']);
 assert.equal(new Set(x.pids).size,3);
 assert(x.children.every(child=>child.exitCode!==null||child.signalCode!==null));
 assert.equal(x.boundary.snapshot().socketAttemptsObserved,2);
 const frames=fs.readFileSync(x.telemetryPath,'utf8').trim().split('\n').map(JSON.parse);
 assert.deepEqual(frames.filter(f=>f.event==='dispatch').map(f=>f.operation),['PUT','GET_EXACT_VERSION']);
 assert.equal(frames.filter(f=>f.event==='close').length,2);
 const saved=JSON.parse(fs.readFileSync(path.join(x.f.root,'READBACK','receipt.json'),'utf8'));
 assert.deepEqual(saved.result.receipts.byteReadback,r.receipts.byteReadback);
});

test('missing SDK byte-only verifier capability refuses before any request',async t=>{
 const x=await runFixture(t,{},false,{byteOnly:true,missingByteSupport:true});
 const r=await x.runner(x.f.input);
 assert(r.errors.length);
 assert.equal(r.safeToResend,false);
 assert.deepEqual(x.opened,['verifier']);
 assert.equal(x.boundary.snapshot().operationsUsed,0);
 assert.equal(fs.existsSync(x.telemetryPath),false);
 assert.equal(fs.existsSync(path.join(x.f.root,'UPLOAD','claim.json')),true);
});

test('byte-only runtime and SDK refuse without disconnected test capability',()=>{
 const f=fixture('verifier');
 assert.throws(()=>createAwsCapability({...f.options(),testHandler:undefined,byteOnly:true}),/TRANSPORT_UNKNOWN/);
 assert.throws(()=>createRuntimeBoundary({byteOnly:true}),/RUNTIME_UNKNOWN/);
 assert.equal(f.credentialCalls,0);
});

test('byte-only role retirement failure prevents the next role and any replay',async t=>{
 for(const failRetirementAt of [1,2]){
  const x=await runFixture(t,{},false,{byteOnly:true,failRetirementAt});
  const r=await x.runner(x.f.input);
  assert.equal(r.consistency,'UNKNOWN_NONACCEPTANCE');
  assert.equal(r.safeToResend,false);
  assert.equal(x.boundary.snapshot().operationsUsed,failRetirementAt-1);
  assert.deepEqual(x.opened,['verifier','uploader'].slice(0,failRetirementAt));
  if(failRetirementAt===2)assert.equal(r.receipts.ack.versionId,'v1');
  await x.runner(x.f.input);
  assert.equal(x.boundary.snapshot().operationsUsed,failRetirementAt-1);
 }
});

test('missing byte-only teardown proof leaves the outcome unknown after a byte match',async t=>{
 const x=await runFixture(t,{},false,{byteOnly:true,failTeardown:true});
 const r=await x.runner(x.f.input);
 assert.equal(r.consistency,'UNKNOWN_NONACCEPTANCE');
 assert.equal(r.safeToResend,false);
 assert.equal(r.receipts.byteReadback.outcome,'BYTE_MATCH_ONLY');
 assert(x.children.every(child=>child.exitCode!==null||child.signalCode!==null));
 await x.runner(x.f.input);
 assert.equal(x.boundary.snapshot().operationsUsed,2);
});

test('isolated role processes hand off durable sanitized ACK/full readback under original authority',async t=>{
 const x=await runFixture(t);const r=await x.runner(x.f.input);assert.deepEqual(r.errors,[],json(r));assert.equal(r.receipts.readback.sha256,hash(x.f.body));assert.equal(r.remoteQualification,'UNPROVEN');assert.equal(r.executionAuthorized,false);assert.equal(r.safeToResend,false);assert.deepEqual(x.opened,['uploader','verifier','observer']);assert.equal(new Set(x.pids).size,3);assert(x.pids.every(pid=>pid!==process.pid));assert.equal(x.boundary.snapshot().operationsUsed,5);assert.equal(x.boundary.snapshot().socketAttemptsObserved,5);assert.equal(x.bounds[0].memoryBytes,67108864);
 for(const stage of ['UPLOAD','READBACK']){const raw=fs.readFileSync(path.join(x.f.root,stage,'receipt.json'),'utf8');assert(!raw.includes('abcdef'));assert(!raw.includes('SYNTHETIC'));assert(!raw.includes('SECRET_SENTINEL'));}
 const replay=await x.runner(x.f.input);assert(replay.errors.length);assert.equal(x.boundary.snapshot().operationsUsed,5);
});
test('worker crash/lost ACK/version/body/retention failure permanently stop and forbid replay',async t=>{
 for(const [role,mode]of [['uploader','crash'],['uploader','lostACK'],['uploader','version'],['verifier','body'],['verifier','retention']]){
  const x=await runFixture(t,{[role]:mode}),r=await x.runner(x.f.input);assert(r.errors.length,role+':'+mode);assert.equal(r.safeToResend,false);assert(fs.existsSync(path.join(x.f.root,'UPLOAD','claim.json')));const used=x.boundary.snapshot().operationsUsed;assert(used<=5);await x.runner(x.f.input);assert.equal(x.boundary.snapshot().operationsUsed,used);assert(!json(r).includes('SECRET_SENTINEL'));
 }
});
test('durable receipt failure preserves known ACK and prevents verifier dispatch',async t=>{
 const x=await runFixture(t,{},true),r=await x.runner(x.f.input);assert(r.errors.some(e=>e.code==='CUSTODY_UNKNOWN'));assert.equal(r.receipts.ack.versionId,'v1');assert.deepEqual(x.opened,['uploader']);assert.equal(x.boundary.snapshot().operationsUsed,1);
});
test('foreign boundary authority and changed bytes cannot dispatch PUT',async t=>{
 const x=await runFixture(t);x.f.input.body=new Uint8Array(2);const r=await x.runner(x.f.input);assert(r.errors.length);assert.equal(x.boundary.snapshot().operationsUsed,0);assert(!fs.existsSync(path.join(x.f.root,'UPLOAD','claim.json')));
});
test('external admission refusal permanently consumes original durable authority before any role',async t=>{
 const f=integrated();t.after(f.cleanup);const args=f.args('UPLOAD');let opened=0;
 const boundary=createRuntimeBoundary({watchdog:{async admitProcessDomain(){opened++;throw Error('SECRET_SENTINEL');}},clock:args.clock,plan:JSON.parse(f.input.planJSON),synthetic:true});
 const runner=createEvidenceRunner({runtimeJSON:args.runtimeJSON,profileJSON:args.profileJSON,ownerJSON:args.ownerJSON,clock:args.clock,uploadStore:args.attemptStore,readbackStore:{},boundary});
 assert((await runner(f.input)).errors.length);assert.equal(opened,1);assert(fs.existsSync(path.join(f.root,'UPLOAD','claim.json')));assert(!fs.existsSync(path.join(f.root,'UPLOAD','receipt.json')));
 // A fresh runner/store cannot adopt the consumed claim after a parent restart.
 const dir=path.join(f.root,'UPLOAD'),s=fs.statSync(dir),store=createCustodyStore({root:dir,identity:{dev:s.dev,ino:s.ino,uid:s.uid,gid:s.gid},stage:'UPLOAD',planJSON:f.input.planJSON,attemptJSON:f.input.attemptJSON,ownerJSON:args.ownerJSON});
 const retry=createEvidenceRunner({runtimeJSON:args.runtimeJSON,profileJSON:args.profileJSON,ownerJSON:args.ownerJSON,clock:args.clock,uploadStore:store,readbackStore:{},boundary});assert((await retry(f.input)).errors.length);assert.equal(opened,1);
});

function aggregateSocketEvidence(events) {
 const active=new Map(),seen=new Set(),operations=[];let maximumLive=0,attempts=0;
 for(const frame of events) {
  assert(['attempt','connect','closing','close','dispatch'].includes(frame.event));
  assert(['uploader','verifier','observer'].includes(frame.role));
  assert(Number.isSafeInteger(frame.pid)&&frame.pid>0);
  assert(Number.isSafeInteger(frame.id)&&frame.id>0);
  const id=frame.pid+':'+frame.id;
  if(frame.event==='dispatch'){operations.push(frame.operation);continue;}
  if(frame.event==='attempt') {
   assert(!seen.has(id));seen.add(id);active.set(id,'connecting');attempts++;
   maximumLive=Math.max(maximumLive,active.size);assert(active.size<=1,'aggregate socket overlap');
  }else if(frame.event==='connect'){assert.equal(active.get(id),'connecting');active.set(id,'connected');}
  else if(frame.event==='closing'){assert(['connecting','connected'].includes(active.get(id)));active.set(id,'closing');}
  else{assert.equal(active.get(id),'closing');active.delete(id);}
 }
 assert.equal(active.size,0);assert.equal(attempts,5);assert.equal(maximumLive,1);
 assert.deepEqual(operations,['PUT','GET_EXACT_VERSION','GET_RETENTION_EXACT_VERSION','GET_BUCKET_VERSIONING','GET_BUCKET_LOCK_CONFIG']);
 assert.equal(operations.filter(x=>x==='PUT').length,1);
 return {attempts,dispatches:operations.length,putDispatches:1,maximumLive,overlap:0};
}
test('independent shared telemetry observes zero aggregate socket overlap across three workers including slow close',async t=>{
 for(const delayed of [false,true]) {
  const modes=delayed?{uploader:'slowClose',verifier:'slowClose',observer:'slowClose'}:{};
  const x=await runFixture(t,modes),r=await x.runner(x.f.input);assert.deepEqual(r.errors,[],json(r));
  const events=fs.readFileSync(x.telemetryPath,'utf8').trim().split('\n').map(JSON.parse);
  assert.equal(new Set(events.map(event=>event.pid)).size,3);
  const aggregate=aggregateSocketEvidence(events);t.diagnostic(json({delayed,...aggregate}));
  // Ensure the independent observer detects overlap instead of only printing it.
  const first=events.find(event=>event.event==='attempt'),other=events.find(event=>event.event==='attempt'&&event.pid!==first.pid);
  assert.throws(()=>aggregateSocketEvidence([first,other]),/aggregate socket overlap/);
 }
});
