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
