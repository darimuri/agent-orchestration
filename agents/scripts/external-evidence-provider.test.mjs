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
function fixture(role='uploader'){
 const body=Buffer.from('abcdef'),ca=Buffer.from('SYNTHETIC_CA_NOT_DEPLOYABLE'),now=Date.now();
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
test('pinned real SDK serializes one conditional fixed-length SHA256 PUT with no retention/ACL mutation',async()=>{
 const f=fixture(),cap=f.cap(),r=JSON.parse(await f.call(cap));assert.equal(r.status,200);assert.equal(r.versionId,'v1');assert.equal(r.streamedSha256,hash(f.body));assert.equal(f.sent.length,1);assert.equal(f.credentialCalls,1);
 const req=f.sent[0],h=req.headers;assert.equal(req.method,'PUT');assert.equal(req.hostname,'evidence.example.invalid');assert.equal(req.port,8443);assert.equal(h['if-none-match'],'*');assert.equal(h['content-length'],'6');assert.equal(h['x-amz-content-sha256'],hash(f.body));assert(!Object.keys(h).some(k=>k.startsWith('x-amz-object-lock')));assert.equal(cap.transport.observationSource,'SYNTHETIC_SDK_HANDLER');
 await assert.rejects(()=>f.call(cap));assert.equal(f.sent.length,1);cap.destroy();
});
test('guarded SDK calls refuse before credentials or sockets when the role guard is absent or lost',async()=>{
 for(const role of ['uploader','verifier']){
  const f=fixture(role),network={endpoint:f.c.endpoint,address:'192.0.2.1',maxTxBytes:8192,maxRxBytes:8192};
  const options={...f.options(),testHandler:undefined,network,byteOnly:role==='verifier'};
  assert.throws(()=>createAwsCapability(options),/TRANSPORT_UNKNOWN/);
  assert.throws(()=>createAwsCapability({...options,verifyRoleNetwork:()=>true,testHandler:f.handler}),/TRANSPORT_UNKNOWN/);
  const cap=createAwsCapability({...options,verifyRoleNetwork:async()=>false});
  let token;
  await assert.rejects(()=>cap.transport.request(f.descriptor(role==='uploader'?'PUT':'GET_EXACT_VERSION'),{
   provider:cap.provider,signal:new AbortController().signal,body:role==='uploader'?f.body:undefined,
   onLifecycle:value=>{token=value;},
  }));
  assert.equal((await cap.awaitLifecycle(token)).socketAttempts,0);
  assert.equal(f.credentialCalls,0);
  cap.destroy();
 }
});
test('exact-version SDK GET/retention and observer XML mapping use only approved operations',async()=>{
 const f=fixture('verifier'),cap=f.cap(),get=await f.call(cap,'GET_EXACT_VERSION');const m=JSON.parse(get.metadataJSON);assert.equal(m.versionId,'v1');assert.equal(m.creationUpperBoundEpochMs,f.time.nowEpochMs);let bytes=Buffer.alloc(0);for await(const b of get.body)bytes=Buffer.concat([bytes,b]);assert(bytes.equals(f.body));
 const retention=JSON.parse(await f.call(cap,'GET_RETENTION_EXACT_VERSION'));assert.equal(retention.mode,'COMPLIANCE');assert.equal(retention.retainUntilEpochMs,f.time.nowEpochMs+30*86400000);assert(f.sent.every(r=>r.query.versionId==='v1'));assert.equal(f.credentialCalls,1);
 const o=fixture('observer'),observer=o.cap();assert.equal(JSON.parse(await o.call(observer,'GET_BUCKET_VERSIONING')).enabled,true);const lock=JSON.parse(await o.call(observer,'GET_BUCKET_LOCK_CONFIG'));assert.equal(lock.defaultDays,30);assert.equal(lock.evidenceDigest,digest({enabled:true,mode:'COMPLIANCE',defaultDays:30}));assert.equal(o.sent.length,2);
});
test('301/307/region errors/412/throttling/connection loss never cause a second handler dispatch',async()=>{
 for(const status of [301,307,400,412,429,503]){const f=fixture();f.respond=()=>({response:{statusCode:status,headers:{'content-length':'0','x-amz-bucket-region':'other','location':'https://other.invalid'},body:Readable.from([])},tls:f.tls()});const cap=f.cap(),r=JSON.parse(await f.call(cap));assert.equal(r.status,status);assert.equal(r.completeBody,undefined);assert.equal(f.sent.length,1);await assert.rejects(()=>f.call(cap));assert.equal(f.sent.length,1);}
 const f=fixture();f.respond=()=>{throw Error('SECRET_SENTINEL');};const cap=f.cap();await assert.rejects(()=>f.call(cap),e=>e.message==='TRANSPORT_UNKNOWN');assert.equal(f.sent.length,1);await assert.rejects(()=>f.call(cap));
});
test('closed config/CA/role descriptor/provider identity/body and expiry reject without socket or fallback',async()=>{
 for(const mutate of [f=>f.c.endpoint='http://example.invalid',f=>f.c.endpoint='https://u:p@example.invalid',f=>f.c.caDigest=pin('f'),f=>f.c.addressing='virtual',f=>f.c.memoryBytes=1048576,f=>f.c.extra='SECRET_SENTINEL']){const f=fixture();mutate(f);assert.throws(()=>f.cap());assert.equal(f.sent.length,0);}
 const f=fixture();f.options=()=>({configJSON:json(f.c),caBytes:f.ca,clock:()=>json(f.time),credentials:async()=>{throw Error('SECRET_SENTINEL');},testHandler:f.handler});const cap=f.cap();await assert.rejects(()=>f.call(cap),e=>e.message==='TRANSPORT_UNKNOWN');assert.equal(f.sent.length,0);
 const g=fixture(),cg=g.cap();await assert.rejects(()=>cg.transport.request({...g.descriptor(),key:'other'},{provider:cg.provider,body:g.body,signal:new AbortController().signal}));assert.equal(g.sent.length,0);
 await assert.rejects(()=>cg.transport.request(g.descriptor(),{provider:{...cg.provider},body:g.body,signal:new AbortController().signal}));assert.equal(g.sent.length,0);
 const h=fixture();const opts=h.options();opts.credentials=async()=>({accessKeyId:'synthetic',secretAccessKey:'synthetic',expiration:new Date(h.time.nowEpochMs)});await assert.rejects(()=>h.call(createAwsCapability(opts)));assert.equal(h.sent.length,0);
});
test('actual handler-observation TLS mismatches never acquire acceptance assertions',async()=>{
 for(const change of [t=>t.hostname='evil.invalid',t=>t.caDigest=pin('f'),t=>t.chainVerified=false,t=>t.hostnameVerified=false,t=>t.redirected=true]){const f=fixture(),original=f.respond;f.respond=r=>{const response=original(r);change(response.tls);return response;};const r=JSON.parse(await f.call(f.cap()));assert.equal(r.status,200);assert.equal(r.completeBody,undefined);assert.equal(r.tls,undefined);assert.equal(f.sent.length,1);}
});
test('missing/malformed version, body/metadata overflow and mismatches fail closed',async()=>{
 for(const v of [undefined,'null','bad/version']){const f=fixture(),original=f.respond;f.respond=r=>{const response=original(r);if(v===undefined)delete response.response.headers['x-amz-version-id'];else response.response.headers['x-amz-version-id']=v;return response;};const r=JSON.parse(await f.call(f.cap()));assert.equal(r.completeBody,undefined);}
 const f=fixture('verifier'),original=f.respond;f.respond=r=>{const response=original(r);response.response.body=Readable.from([Buffer.alloc(7)]);return response;};const get=await f.call(f.cap(),'GET_EXACT_VERSION');await assert.rejects(async()=>{for await(const _ of get.body){}});
 const g=fixture(),old=g.respond;g.respond=r=>{const out=old(r);out.response.headers.overflow='x'.repeat(8193);return out;};await assert.rejects(()=>g.call(g.cap()));
});
test('abort and slow credential/transport/body await remain finite and preserve no-resend',async()=>{
 for(const stage of ['credentials','transport','body']){
  const f=fixture(stage==='body'?'verifier':'uploader');f.c.originalDeadlineMonotonicMs=151;
  const opts=f.options();if(stage==='credentials')opts.credentials=()=>new Promise(()=>{});if(stage==='transport')f.respond=()=>new Promise(()=>{});if(stage==='body'){const old=f.respond;f.respond=r=>{const out=old(r);out.response.body=Readable.from((async function*(){await new Promise(()=>{});yield Buffer.alloc(1);})());return out;};}
  const cap=createAwsCapability(opts);if(stage==='body'){const out=await f.call(cap,'GET_EXACT_VERSION');await assert.rejects(async()=>{for await(const _ of out.body){}});}else await assert.rejects(()=>f.call(cap));assert(f.sent.length<=1);cap.destroy();
 }
 const f=fixture(),cap=f.cap(),controller=new AbortController();controller.abort();await assert.rejects(()=>f.call(cap,'PUT',controller.signal));assert.equal(f.sent.length,0);
});
function integrated(){
 const f=fixture(),p=fill(PROFILE_SCHEMA),runtime=fill(RUNTIME_SCHEMA);
 Object.assign(p,{endpoint:f.c.endpoint,bucket:f.c.bucket,prefix:'canary/',validUntilEpochMs:f.c.validUntilEpochMs});p.tls.approvedCaDigest=f.c.caDigest;
 Object.assign(p.retention,{minimumDays:30,creationEvidenceDigest:f.c.creationEvidenceDigest,clockEvidenceDigest:f.c.clockEvidenceDigest,defaultConfigEvidenceDigest:digest({enabled:true,mode:'COMPLIANCE',defaultDays:30})});
 Object.assign(p.stream,{maximumBytes:131072,memoryBytes:67108864,deadlineMs:60000});p.reader.principalDigest=pin('b');p.reader.custodyDigest=pin('c');p.observer.principalDigest=pin('b');p.observer.custodyDigest=pin('c');runtime.transport.approvedCaDigest=f.c.caDigest;
 const caps=[];for(const[role,source,n]of [['uploader','uploader','1'],['verifier','reader','2'],['observer','observer','3']]){
  Object.assign(runtime[role],{providerRef:pin(n),transportRef:pin(n),principalDigest:p[source].principalDigest,custodyDigest:p[source].custodyDigest});
  const options=f.options();options.configJSON=json({...f.c,role,...runtime[role]});f[role]=createAwsCapability(options);caps.push(f[role]);
 }
 const plan={...fill(PLAN_SCHEMA),profileDigest:digest(p),sourceCommit:runtime.sourceCommit,sourceTree:runtime.sourceTree,attemptId:pin('e'),nonce:pin('f'),bootDigest:f.time.bootDigest,bucket:p.bucket,key:f.c.key,expectedBytes:f.body.length,expectedSha256:hash(f.body),issuedEpochMs:f.time.nowEpochMs-1,issuedMonotonicMs:100,originalDeadlineMonotonicMs:60100};
 const attempt={version:2,originalPlanDigest:digest(plan),attemptId:plan.attemptId,nonce:plan.nonce,bootDigest:plan.bootDigest,originalIssuedEpochMs:plan.issuedEpochMs,originalIssuedMonotonicMs:100,originalDeadlineMonotonicMs:60100,attemptsUsed:0};
 const owner={version:2,profileDigest:digest(p),endpoint:p.endpoint,bucket:p.bucket,prefix:p.prefix,caDigest:p.tls.approvedCaDigest,uploaderPrincipalDigest:p.uploader.principalDigest,uploaderCustodyDigest:p.uploader.custodyDigest,readerPrincipalDigest:p.reader.principalDigest,readerCustodyDigest:p.reader.custodyDigest,originalValidityEpochMs:p.validUntilEpochMs};
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'age72-sdk-integrated-'));fs.chmodSync(root,0o700);
 const store=stage=>{const dir=path.join(root,stage);fs.mkdirSync(dir,{mode:0o700});const s=fs.statSync(dir);return createCustodyStore({root:dir,identity:{dev:s.dev,ino:s.ino,uid:s.uid,gid:s.gid},stage,planJSON:json(plan),attemptJSON:json(attempt),ownerJSON:json(owner)});};
 f.args=stage=>({runtimeJSON:json(runtime),profileJSON:json(p),ownerJSON:json(owner),clock:()=>json(f.time),attemptStore:store(stage),uploader:f.uploader,verifier:f.verifier,observer:f.observer});
 f.input={planJSON:json(plan),attemptJSON:json(attempt),body:f.body};f.root=root;f.cleanup=()=>{caps.forEach(c=>c.destroy());fs.rmSync(root,{recursive:true,force:true});};return f;
}
test('real durable custody and pinned SDK integrate one PUT with independent full-byte/version/retention readback',async()=>{
 const f=integrated();try{
  const upload=createUploader(f.args('UPLOAD')),u=await upload(f.input);assert.deepEqual(u.errors,[]);assert.equal(u.safeToResend,false);assert.equal(f.sent.length,1);
  const r=await createReadback(f.args('READBACK'))({...f.input,ackJSON:json(u.receipts.ack)});assert.deepEqual(r.errors,[]);assert.equal(r.consistency,'MATCHED_UNVERIFIED');assert.equal(r.remoteQualification,'UNPROVEN');assert.equal(r.executionAuthorized,false);assert.equal(r.receipts.readback.sha256,hash(f.body));assert.equal(f.sent.length,5);
  for(const stage of ['UPLOAD','READBACK']){const claim=JSON.parse(fs.readFileSync(path.join(f.root,stage,'claim.json')));assert.equal(claim.plan.expectedSha256,hash(f.body));const receipt=fs.readFileSync(path.join(f.root,stage,'receipt.json'),'utf8');assert(!receipt.includes('synthetic-fixture-not-real'));assert(!receipt.includes('abcdef'));}
  assert.equal((await upload(f.input)).safeToResend,false);assert.equal(f.sent.length,5);
 }finally{f.cleanup();}
});
test('durable claim survives SDK lost ACK and receipt failure without re-dispatch',async()=>{
 for(const failure of ['lostACK','receipt']){const f=integrated();try{
  const args=f.args('UPLOAD');if(failure==='lostACK')f.respond=()=>{throw Error('SECRET_SENTINEL');};else args.attemptStore={consume:args.attemptStore.consume,persistResult:()=>{throw Error('SECRET_SENTINEL');}};
  const upload=createUploader(args),r=await upload(f.input);assert.equal(r.consistency,'UNKNOWN_NONACCEPTANCE');assert.equal(r.safeToResend,false);assert.equal(f.sent.length,1);assert(fs.existsSync(path.join(f.root,'UPLOAD','claim.json')));assert(!json(r).includes('SECRET_SENTINEL'));
  if(failure==='receipt')assert.equal(r.receipts.ack.versionId,'v1');await upload(f.input);assert.equal(f.sent.length,1);
 }finally{f.cleanup();}}
});
test('incomplete request write and hostile bounded XML retain only nonaccepting observations',async()=>{
 const f=fixture(),old=f.respond;f.respond=r=>({...old(r),requestBodyComplete:false});const out=JSON.parse(await f.call(f.cap()));assert.equal(out.status,200);assert.equal(out.versionId,'v1');assert.equal(out.completeBody,undefined);
 const g=fixture('observer');g.respond=()=>({response:{statusCode:200,headers:{},body:Readable.from([Buffer.from('<!DOC'),Buffer.from('TYPE x [<!ENTITY y "bad">]>')])},tls:g.tls()});const r=JSON.parse(await g.call(g.cap(),'GET_BUCKET_VERSIONING'));assert.equal(r.enabled,undefined);assert.equal(g.sent.length,1);
});

// These doubles exercise the provider's OWN pre-connect factory and close path.
// They never create a real socket and cannot qualify Node/OS/network behavior.
function lifecycleFixture(role='uploader') {
 const f=fixture(role);f.sockets=[];f.agents=[];
 f.socketMode='normal';f.closeQueue=[];
 f.options=()=>({configJSON:json(f.c),caBytes:f.ca,clock:()=>json(f.time),credentials:async()=>({accessKeyId:'SYNTHETIC',secretAccessKey:'SYNTHETIC',expiration:new Date(f.c.validUntilEpochMs)}),creationEvidence:async d=>json({bucket:d.bucket,key:d.key,versionId:d.versionId,upperBoundEpochMs:f.time.nowEpochMs,evidenceDigest:f.c.creationEvidenceDigest}),testHooks:{
  rawSocket(){
   const socket=new Readable({read(){}});socket.closedObserved=false;
   socket.connect=options=>{assert.equal(options.autoSelectFamily,false);queueMicrotask(()=>socket.emit('connect'));return socket;};
   socket.destroy=()=>{if(socket.closedObserved)return socket;const end=()=>{if(socket.closedObserved)return;socket.closedObserved=true;socket.emit('close');};if(f.socketMode==='slow')f.closeQueue.push(end);else if(f.socketMode!=='missing')queueMicrotask(end);return socket;};
   f.sockets.push(socket);return socket;
  },
  tlsSocket(options){assert.equal(options.autoSelectFamily,false);if(f.socketMode==='TLS')throw Error('SECRET_SENTINEL');return options.socket;},
  handler(agent){f.agents.push(agent);let socket;return {async handle(req,opts){socket=agent.createConnection({});f.sent.push(req);if(f.socketMode==='second')agent.createConnection({});return f.respond(req,opts);},destroy(){if(f.socketMode==='destroy')throw Error('SECRET_SENTINEL');socket?.destroy();}};}
 }});
 f.withToken=async(cap,op=role==='uploader'?'PUT':'GET_EXACT_VERSION')=>{
  let token;const value=await cap.transport.request(f.descriptor(op),{provider:cap.provider,signal:new AbortController().signal,...(op==='PUT'?{body:f.body}:{}),onLifecycle:t=>{assert.equal(token,undefined);token=t;}});return {value,token};
 };
 return f;
}
test('opaque provider-owned lifecycle waits for actual close after ACK, rejects forged/replayed tokens',async()=>{
 const f=lifecycleFixture();f.socketMode='slow';const cap=f.cap(),r=await f.withToken(cap);
 assert.equal(JSON.parse(r.value).versionId,'v1');assert.throws(()=>json(r.token));assert.throws(()=>structuredClone(r.token));
 let settled=false;const terminal=cap.awaitLifecycle(r.token).then(v=>{settled=true;return v;});await new Promise(r=>setImmediate(r));assert.equal(settled,false);
 for(const close of f.closeQueue)close();const facts=await terminal;assert.equal(facts.state,'TERMINAL');assert.equal(facts.socketAttempts,1);assert.equal(facts.connected,1);assert.equal(facts.closed,1);assert.equal(facts.dispatches,1);
 await assert.rejects(()=>cap.awaitLifecycle(r.token));await assert.rejects(()=>cap.awaitLifecycle({...facts}));await assert.rejects(()=>f.cap().awaitLifecycle(r.token));
 assert(!json(facts).includes('versionId'));assert(json(facts).length<256);
});
test('missing close, TLS failure, cleanup throw and attempted second socket never enable resend',async()=>{
 for(const mode of ['missing','TLS','destroy','second']) {
  const f=lifecycleFixture();f.socketMode=mode;f.c.originalDeadlineMonotonicMs=150;const cap=f.cap();let token;
  try{await cap.transport.request(f.descriptor(),{provider:cap.provider,signal:new AbortController().signal,body:f.body,onLifecycle:t=>{token=t;}});}catch{}
  const facts=await cap.awaitLifecycle(token);assert.equal(facts.state,'UNKNOWN');assert.equal(facts.socketAttempts,1);assert.equal(f.sockets.length,1);assert(f.sent.length<=1);await assert.rejects(()=>f.call(cap));
 }
});
test('credential synchronous failure has attributable zero-socket lifecycle installed first',async()=>{
 const f=lifecycleFixture(),opts=f.options();let token,registered=false;opts.credentials=()=>{assert(registered);throw Error('SECRET_SENTINEL');};const cap=createAwsCapability(opts);
 await assert.rejects(()=>cap.transport.request(f.descriptor(),{provider:cap.provider,signal:new AbortController().signal,body:f.body,onLifecycle:t=>{token=t;registered=true;}}));
 const facts=await cap.awaitLifecycle(token);assert.equal(facts.state,'TERMINAL');assert.equal(facts.socketAttempts,0);assert.equal(facts.dispatches,0);assert.equal(f.sockets.length,0);
});
test('GET lifecycle stays pending until full consumption; partial body abort cannot prove success',async()=>{
 const f=lifecycleFixture('verifier'),cap=f.cap(),r=await f.withToken(cap);let done=false;const terminal=cap.awaitLifecycle(r.token).then(v=>{done=true;return v;});await new Promise(r=>setImmediate(r));assert.equal(done,false);for await(const chunk of r.value.body)assert(chunk.length);assert.equal((await terminal).state,'TERMINAL');
 const g=lifecycleFixture('verifier'),cg=g.cap(),rg=await g.withToken(cg);for await(const chunk of rg.value.body){assert(chunk.length);break;}const facts=await cg.awaitLifecycle(rg.token);assert(['TERMINAL','UNKNOWN'].includes(facts.state));assert.equal(facts.socketAttempts,1);assert.equal(g.sent.length,1);
});

test('actual pinned NodeHttpHandler and HTTPS Agent bind pre-connect factory and parser close without network',async()=>{
 const {Duplex}=await import('node:stream');const f=fixture();let attempts=0,writes=0;
 class SyntheticSocket extends Duplex {
  constructor(){super();this.connecting=true;this.encrypted=true;this.authorized=true;this.input=Buffer.alloc(0);this.responded=false;}
  connect(options){assert.equal(options.autoSelectFamily,false);queueMicrotask(()=>{this.connecting=false;this.emit('connect');this.emit('secureConnect');});return this;}
  setTimeout(){return this;}setNoDelay(){return this;}setKeepAlive(){return this;}ref(){return this;}unref(){return this;}
  _read(){}
  _write(chunk,encoding,callback){writes++;this.input=Buffer.concat([this.input,chunk]);callback();const marker=this.input.indexOf('\r\n\r\n');if(marker>=0&&this.input.length>=marker+4+f.body.length&&!this.responded){this.responded=true;queueMicrotask(()=>{this.push(Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 0\r\nx-amz-version-id: v1\r\nConnection: close\r\n\r\n'));this.push(null);});}}
 }
 const options=f.options();delete options.testHandler;options.testHooks={rawSocket(){attempts++;return new SyntheticSocket();},tlsSocket:o=>o.socket,tlsObservation:()=>f.tls()};
 const cap=createAwsCapability(options);let token;
 const value=JSON.parse(await cap.transport.request(f.descriptor(),{provider:cap.provider,signal:new AbortController().signal,body:f.body,onLifecycle:t=>{token=t;}}));
 assert.equal(value.versionId,'v1');assert.equal(value.completeBody,true);assert(writes>0);const facts=await cap.awaitLifecycle(token);assert.equal(facts.state,'TERMINAL');assert.equal(facts.socketAttempts,1);assert.equal(facts.closed,1);assert.equal(attempts,1);assert.equal(facts.synthetic,true);
});

test('initial invalid signal/descriptor and missing explicit credentials still register finite lifecycle without socket',async()=>{
 const f=lifecycleFixture();const opts=f.options();delete opts.credentials;assert.throws(()=>createAwsCapability(opts));assert.equal(f.sockets.length,0);
 for(const options of [{signal:{}},{descriptor:{}}]){
  const cap=f.cap();let token;
  await assert.rejects(()=>cap.transport.request(options.descriptor??f.descriptor(),{provider:cap.provider,signal:options.signal??new AbortController().signal,body:f.body,onLifecycle:t=>{token=t;}}));
  const facts=await cap.awaitLifecycle(token);assert.equal(facts.socketAttempts,0);assert.equal(facts.dispatches,0);assert.equal(facts.state,'TERMINAL');
 }
});
test('duplicate and late provider socket events revoke authority without creating another socket',async()=>{
 const f=lifecycleFixture();let unknown=0,token;const cap=f.cap();
 await cap.transport.request(f.descriptor(),{provider:cap.provider,signal:new AbortController().signal,body:f.body,onLifecycle:t=>{token=t;},onUnknown:()=>{unknown++;}});await cap.awaitLifecycle(token);
 f.sockets[0].emit('close');assert(unknown>0);await assert.rejects(()=>f.call(cap));assert.equal(f.sockets.length,1);
});
test('signing/header construction failure and close-before-listener cannot fabricate socket-zero success',async()=>{
 const f=fixture();f.c.originalDeadlineMonotonicMs=151;const opts=f.options();delete opts.testHandler;let attempts=0,token;
 opts.credentials=async()=>({accessKeyId:'SYNTHETIC\nINVALID',secretAccessKey:'SYNTHETIC',expiration:new Date(f.c.validUntilEpochMs)});
 opts.testHooks={rawSocket(){attempts++;throw Error('SECRET_SENTINEL');},tlsSocket(){throw Error('SECRET_SENTINEL');}};
 const cap=createAwsCapability(opts);await assert.rejects(()=>cap.transport.request(f.descriptor(),{provider:cap.provider,signal:new AbortController().signal,body:f.body,onLifecycle:t=>{token=t;}}));
 const facts=await cap.awaitLifecycle(token);assert.equal(attempts,0);assert.equal(facts.state,'UNKNOWN');assert.equal(facts.socketAttempts,0);
 const g=lifecycleFixture(),o=g.options();o.testHooks.rawSocket=()=>({closed:true,on(){},destroy(){}});const cg=createAwsCapability(o);let t;
 await assert.rejects(()=>cg.transport.request(g.descriptor(),{provider:cg.provider,signal:new AbortController().signal,body:g.body,onLifecycle:x=>{t=x;}}));assert.equal((await cg.awaitLifecycle(t)).state,'UNKNOWN');
});

test('raw TCP connect throw is distinct from TLS failure: one observed attempt, zero connect, no TLS or retry',async()=>{
 const f=lifecycleFixture(),options=f.options();let rawFactories=0,tlsFactories=0,connects=0,closes=0,unknown=0,token;
 const original=options.testHooks.rawSocket;
 options.testHooks.rawSocket=()=>{
  rawFactories++;const socket=original();
  socket.on('connect',()=>{connects++;});socket.on('close',()=>{closes++;});
  socket.connect=()=>{throw Error('SYNTHETIC_RAW_CONNECT_REFUSAL');};return socket;
 };
 options.testHooks.tlsSocket=()=>{tlsFactories++;throw Error('UNEXPECTED_TLS');};
 const cap=createAwsCapability(options);
 await assert.rejects(()=>cap.transport.request(f.descriptor(),{provider:cap.provider,signal:new AbortController().signal,body:f.body,onLifecycle:t=>{token=t;},onUnknown:()=>{unknown++;}}));
 const facts=await cap.awaitLifecycle(token);await new Promise(r=>setImmediate(r));
 assert.equal(facts.state,'UNKNOWN');assert.equal(facts.socketAttempts,1);assert.equal(facts.connected,0);assert.equal(facts.dispatches,1);
 assert.equal(rawFactories,1);assert.equal(connects,0);assert.equal(tlsFactories,0);assert.equal(closes,1);assert(unknown>0);
 await assert.rejects(()=>f.call(cap));assert.equal(rawFactories,1);assert.equal(tlsFactories,0);
});
test('distinct raw TCP and TLS wrapper must both close before lifecycle terminal',async()=>{
 const f=lifecycleFixture();f.socketMode='slow';const options=f.options();let closeTLS,tlsFactories=0;
 options.testHooks.tlsSocket=({socket})=>{
  tlsFactories++;assert.equal(socket,f.sockets[0]);
  const secure=new Readable({read(){}});let closing=false;
  secure.destroy=()=>{if(!closing){closing=true;closeTLS=()=>secure.emit('close');}return secure;};return secure;
 };
 const cap=createAwsCapability(options);let token;
 await cap.transport.request(f.descriptor(),{provider:cap.provider,signal:new AbortController().signal,body:f.body,onLifecycle:t=>{token=t;}});
 let terminal=false;const completion=cap.awaitLifecycle(token).then(facts=>{terminal=true;return facts;});
 for(const closeRaw of f.closeQueue)closeRaw();await new Promise(r=>setImmediate(r));assert.equal(terminal,false);
 closeTLS();const facts=await completion;
 assert.equal(facts.state,'TERMINAL');assert.equal(facts.socketAttempts,1);assert.equal(facts.connected,1);assert.equal(facts.closed,2);assert.equal(tlsFactories,1);
});
