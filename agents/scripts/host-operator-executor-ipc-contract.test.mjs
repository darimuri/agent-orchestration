import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { createSupervisedRevisionIssuer } from '../host-operator-auth/supervised-revision.mjs';
import { createRevisionEvidenceStore, canonicalEvidence } from '../host-operator-auth/revision-evidence.mjs';
import { createFileEventPlacer } from '../host-operator-auth/event-placement.mjs';
import { schnorr } from '../host-operator-auth/node_modules/@noble/curves/secp256k1.js';
import { createExecutorIpcContract } from '../host-operator-auth/executor-ipc-contract.mjs';
import { createAuthorizationAdapter } from '../host-operator-auth/authorization.mjs';
import { createRevisionCompletionVerifier } from '../host-operator-auth/revision-completion.mjs';
import { HostOperatorJournal } from './host-operator-journal.mjs';
import { digest,descriptor } from './host-operator-protocol.mjs';
// Public BIP340 vector0, not a live key or policy authority.
const key=Buffer.from('0'.repeat(63)+'3','hex'),ownerPubkey='f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9';
const now=1800000000000,targetPubkey='e'.repeat(64),channelId='00000000-0000-0000-0000-000000000001',threadId='d'.repeat(64);
const source={repository:'test-org/project',baseRef:'main',baseSha:'b'.repeat(40),workspaceId:'fixture',sourceDigest:'c'.repeat(64)};
const r={version:1,requestId:'one',taskId:'task',jobId:'job',repository:source.repository,baseRef:source.baseRef,baseSha:source.baseSha,operationId:'status.revision',channelId,threadId};
function signed(changes={}){const req={...r,...changes},e={pubkey:ownerPubkey,kind:9,created_at:now/1000,tags:[['h',channelId],['e',threadId,'','root'],['p',targetPubkey]],content:JSON.stringify({type:'host-operator.request',version:1,request:req,descriptorDigest:digest(descriptor(req,source)),expiresAt:now+600000})};e.id=createHash('sha256').update(JSON.stringify([0,e.pubkey,e.created_at,e.kind,e.tags,e.content])).digest('hex');e.sig=Buffer.from(schnorr.sign(Buffer.from(e.id,'hex'),key,new Uint8Array(32))).toString('hex');return JSON.stringify(e);}
function fixture(t){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'ipc-contract-'));fs.chmodSync(root,0o700);const directory=root+'/journal';fs.mkdirSync(directory,{mode:0o700});t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 let time=now,enabled=true,proof=null,resolves=0;const raw=signed(),event=JSON.parse(raw),request={...r,authorizationEventId:event.id};
 const context={source,ownerPubkey,requesterId:'owner',mentionPubkey:ownerPubkey,targetPubkey,channelId,threadId};
 const currentJob=(q,who,d)=>({...Object.fromEntries(['taskId','jobId','repository','baseRef','baseSha','operationId','channelId','threadId'].map(k=>[k,q[k]])),requesterId:'owner',role:'owner',ownerPubkey,mentionPubkey:ownerPubkey,targetPubkey,workspaceId:d.workspaceId,sourceDigest:d.sourceDigest,descriptorDigest:digest(d),requestHash:digest(q),enabled,status:'active',requesterMember:true,ownerAllowed:true,allowedOperations:['status.revision'],verifiedAt:time,expiresAt:now+600000});
 const resolveEvent=id=>{assert.equal(id,event.id);return raw;},clock=()=>{if(time==='fault')throw Error('SECRET_CANARY');return time;},authorityId='synthetic-independent-authority',resolveCompletion=ref=>{resolves++;assert.equal(ref,'proof');if(!proof)throw Error('SECRET_CANARY');return proof;};
 const verify=createRevisionCompletionVerifier({source,authorityId,resolveCompletion,clock});
 const journal=new HostOperatorJournal({directory,source,ownerPubkey,authorize:createAuthorizationAdapter({...context,currentJob,resolveEvent,clock}),verifyReceipt:verify,verifyRevisionCompletion:verify,clock});
 const options={...context,currentJob,resolveEvent,clock,authorityId,resolveCompletion,journal},contract=createExecutorIpcContract(options);
 const plan=journal.next(request),locator={intentId:plan.intent.intentId,intentDigest:plan.intentDigest};
 const response=(frame,status='terminal',evidence={ref:'proof',digest:proof?digest(proof):'f'.repeat(64)})=>{const f=JSON.parse(frame);return JSON.stringify({version:1,type:'host-operator.executor-response',intentId:f.intent.intentId,intentDigest:f.intentDigest,requestHash:f.intent.requestHash,status,evidence:status==='terminal'?evidence:null});};
 function terminal(outcome='success',changes={}){const i=plan.intent;proof={version:1,type:'host-operator.revision-completion',authorityId,completionId:'completion',requestHash:digest(request),intentId:i.intentId,intentDigest:digest(i),descriptorDigest:i.descriptorDigest,startedAt:now,finishedAt:now,outcome,execution:{kind:'in_process_read_only',settled:true,descendants:0},resultDigest:'f'.repeat(64),summary:{passed:0,failed:0,skipped:0,exitCode:null,signal:null},...changes};}
 return {root,raw,request,plan,locator,options,contract,journal,response,terminal,time:x=>time=x,enable:x=>enabled=x,resolves:()=>resolves,disk:()=>fs.readFileSync(directory+'/state.json','utf8')};
}
function denied(fn){assert.throws(fn,e=>e.code==='executor_ipc_contract_denied'&&e.stack===e.code&&!JSON.stringify(e).includes('SECRET_CANARY'));}
const change=(text,fn)=>{const v=JSON.parse(text);fn(v);return JSON.stringify(v);};
test('versioned status-only request reuses signed admission and non-consuming journal; success/failed require terminal proof',t=>{
 for(const outcome of ['success','failed']){const f=fixture(t),before=f.disk(),p=f.contract.prepare(f.raw,f.locator);assert.equal(p.status,'request');assert.equal(f.disk(),before);const frame=JSON.parse(p.frame),d=frame.intent.payload.descriptor;assert.equal(d.operationId,'status.revision');assert.equal(d.privilege,'read_only');assert.equal(d.timeoutMs,5000);assert.equal(d.outputBytes,4096);assert.equal(d.userActionId,null);f.terminal(outcome);const result=f.contract.accept(f.response(p.frame),p.frame);assert.equal(result.status,outcome);assert(Object.isFrozen(result.receipt));assert.equal(Object.values(JSON.parse(f.disk()).entries)[0].effects.length,1);assert.equal(f.contract.prepare(f.raw,f.locator).status,'UNKNOWN');assert.equal(Object.values(JSON.parse(f.disk()).entries)[0].effects.length,1);}
});
test('pending timeout cancellation expiry unknown are UNKNOWN, no proof lookup or retry and unchanged reservation',t=>{
 for(const status of ['pending','timeout','cancelled','expired','unknown']){const f=fixture(t),p=f.contract.prepare(f.raw,f.locator),before=f.disk();const out=f.contract.accept(f.response(p.frame,status),p.frame);assert.equal(out.status,'UNKNOWN');assert.equal(out.code,status);assert.equal(f.resolves(),0);assert.equal(f.disk(),before);}
 const f=fixture(t),p=f.contract.prepare(f.raw,f.locator);f.terminal();f.time(now+5000);assert.equal(f.contract.accept(f.response(p.frame),p.frame).code,'expired');assert.equal(f.resolves(),0);
});
test('needs_user, generic done, raw proof and arbitrary execution knobs are denied before proof resolution',t=>{
 const f=fixture(t),p=f.contract.prepare(f.raw,f.locator),before=f.disk();
 for(const status of ['needs_user','done','success','resume'])denied(()=>f.contract.accept(f.response(p.frame,status),p.frame));
 for(const key of ['argv','path','env','socket','uid','operationId']){denied(()=>f.contract.accept(change(f.response(p.frame),v=>v[key]='SECRET_CANARY'),p.frame));denied(()=>f.contract.accept(f.response(p.frame),change(p.frame,v=>v[key]='SECRET_CANARY')));}
 denied(()=>f.contract.accept(f.response(p.frame,'terminal',{settled:true}),p.frame));assert.equal(f.resolves(),0);assert.equal(f.disk(),before);
});
test('wrong signature/operation/scope and revoked policy never produce request frames',t=>{
 const f=fixture(t),before=f.disk();for(const raw of [change(f.raw,v=>v.sig='0'.repeat(128)),signed({operationId:'validate.node'}),signed({taskId:'other'})])denied(()=>f.contract.prepare(raw,f.locator));f.enable(false);denied(()=>f.contract.prepare(f.raw,f.locator));assert.equal(f.disk(),before);
});
test('forged terminal, wrong request/intent/proof binding, unsettled evidence and provider faults retain UNKNOWN',t=>{
 for(const changes of [{},{execution:{kind:'in_process_read_only',settled:false,descendants:1}},{intentDigest:'0'.repeat(64)},{outcome:'needs_user'}]){const f=fixture(t),p=f.contract.prepare(f.raw,f.locator),before=f.disk();if(Object.keys(changes).length)f.terminal('success',changes);assert.equal(f.contract.accept(f.response(p.frame),p.frame).status,'UNKNOWN');assert.equal(f.disk(),before);}
 const f=fixture(t),p=f.contract.prepare(f.raw,f.locator);f.terminal();for(const key of ['intentId','intentDigest','requestHash'])denied(()=>f.contract.accept(change(f.response(p.frame),v=>v[key]=key==='intentId'?'foreign':'0'.repeat(64)),p.frame));
});
test('bounded compact frames reject duplicate keys, malformed UTF8 strings, depth, extras, getters and proxies without disclosure',t=>{
 const f=fixture(t),p=f.contract.prepare(f.raw,f.locator);let called=0;const bad={get intentId(){called++;return 'x';}};
 for(const input of [null,Buffer.from(f.raw),new Proxy({},{}),bad])denied(()=>f.contract.prepare(input,f.locator));denied(()=>f.contract.prepare(f.raw,bad));assert.equal(called,0);
 const response=f.response(p.frame);for(const raw of [response+' ',response.replace('"version":1','"version":1,"version":1'),'x'.repeat(8193),'\ufeff'+response,'\ud800','{','['.repeat(100)+']'.repeat(100)])denied(()=>f.contract.accept(raw,p.frame));
 denied(()=>f.contract.prepare(f.raw,f.locator,{}));denied(()=>f.contract.accept(response,p.frame,{}));for(const key of ['socket','uid','env'])denied(()=>createExecutorIpcContract({...f.options,[key]:'SECRET_CANARY'}));
});
test('expiry cannot be extended by caller and pending lookup/revocation blocks fake resume',t=>{
 const f=fixture(t),p=f.contract.prepare(f.raw,f.locator);denied(()=>f.contract.accept(f.response(p.frame),change(p.frame,v=>v.expiresAt+=1)));f.terminal();f.enable(false);assert.equal(f.contract.accept(f.response(p.frame),p.frame).status,'UNKNOWN');denied(()=>f.contract.prepare(signed({requestId:'different'}),f.locator));
});

test('clock rollback, missing pending intent and persistence faults cannot produce terminal success',t=>{
 const f=fixture(t),p=f.contract.prepare(f.raw,f.locator);f.terminal();f.time(now-1);assert.equal(f.contract.accept(f.response(p.frame),p.frame).status,'UNKNOWN');
 const g=fixture(t),q=g.contract.prepare(g.raw,g.locator);g.terminal();const record=g.journal.record;g.journal.record=()=>{throw Error('SECRET_CANARY');};
 try{assert.equal(g.contract.accept(g.response(q.frame),q.frame).status,'UNKNOWN');}finally{g.journal.record=record;}
 assert.equal(Object.values(JSON.parse(g.disk()).entries)[0].effects[0].receipt,null);
 denied(()=>g.contract.prepare('x'.repeat(16385),g.locator));
});

for(const outcome of ['success','failed'])for(const fault of ['deadline','throw','invalid','backward'])
test(`post-record ${fault} returns UNKNOWN for ${outcome} and retains durable receipt`,t=>{
 const f=fixture(t),p=f.contract.prepare(f.raw,f.locator);f.terminal(outcome);
 const original=f.journal.record;let calls=0,persisted;
 f.journal.record=function(...args){
  calls++;const result=original.apply(this,args);persisted=f.disk();
  f.time({deadline:now+5000,throw:'fault',invalid:NaN,backward:now-1}[fault]);return result;
 };
 try{
  const response=f.response(p.frame),result=f.contract.accept(response,p.frame);
  assert.equal(result.status,'UNKNOWN');assert.equal(calls,1);
  assert.equal(Object.values(JSON.parse(persisted).entries)[0].effects[0].receipt.outcome,outcome);
  assert.equal(f.disk(),persisted);assert.equal(Object.values(JSON.parse(f.disk()).entries)[0].effects.length,1);
  assert.equal(f.contract.accept(response,p.frame).status,'UNKNOWN');assert.equal(calls,1);assert.equal(f.disk(),persisted);
 }finally{f.journal.record=original;}
});

const artifact=name=>createHash('sha256').update(fs.readFileSync(new URL('../host-operator-auth/'+name,import.meta.url))).digest('hex');
// Real fixed worker and retained producer evidence; supervisor settlement claims
// below are synthetic test inputs, never proof of kernel/cgroup quiescence.
function supervisedFixture(t){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'ipc-supervised-'));fs.chmodSync(root,0o700);t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const dirs=Object.fromEntries(['events','journal','source','evidence'].map(n=>{const p=root+'/'+n;fs.mkdirSync(p,{mode:0o700});return [n,p];}));
 fs.mkdirSync(dirs.source+'/.git',{mode:0o700});fs.writeFileSync(dirs.source+'/.git/HEAD',source.baseSha+'\n',{mode:0o600});
 for(const n of ['claims','objects'])fs.mkdirSync(dirs.evidence+'/'+n,{mode:0o700});
 const raw=signed(),event=JSON.parse(raw),request={...r,authorizationEventId:event.id},clock=()=>{if(time==='fault')throw Error('SECRET_CANARY');return time;};let time=now,runs=0,alter=()=>{};
 const context={source,ownerPubkey,requesterId:'owner',mentionPubkey:ownerPubkey,targetPubkey,channelId,threadId};
 const currentJob=(q,who,d)=>({...Object.fromEntries(['taskId','jobId','repository','baseRef','baseSha','operationId','channelId','threadId'].map(k=>[k,q[k]])),requesterId:'owner',role:'owner',ownerPubkey,mentionPubkey:ownerPubkey,targetPubkey,workspaceId:d.workspaceId,sourceDigest:d.sourceDigest,descriptorDigest:digest(d),requestHash:digest(q),enabled:true,status:'active',requesterMember:true,ownerAllowed:true,allowedOperations:['status.revision'],verifiedAt:time,expiresAt:now+600000});
 const uid=process.getuid(),pins={issuerArtifactDigest:artifact('supervised-revision.mjs'),workerArtifactDigest:artifact('supervised-revision-worker.mjs'),clockId:'fixture-clock'},authorityId='synthetic-independent-authority';
 assert.equal(createFileEventPlacer({directory:dirs.events,uid,ownerPubkey,targetPubkey,channelId,threadId,source,clock}).place(raw).status,'confirmed');
 const store=createRevisionEvidenceStore({directory:dirs.evidence,uid,source,authorityId,...pins});
 const options={...context,currentJob,resolveEvent:id=>{assert.equal(id,event.id);return raw;},resolveCompletion:store.resolveCompletion,authorityId,clock,supervised:pins};
 const makeJournal=(overrides={})=>{const o={...options,...overrides},verify=createRevisionCompletionVerifier({source,authorityId,resolveCompletion:o.resolveCompletion,clock,supervised:o.supervised});return new HostOperatorJournal({directory:dirs.journal,source,ownerPubkey,authorize:createAuthorizationAdapter(o),verifyReceipt:verify,verifyRevisionCompletion:verify,clock});};
 const journal=makeJournal(),plan=journal.next(request),locator={intentId:plan.intent.intentId,intentDigest:plan.intentDigest};options.journal=journal;
 const contract=createExecutorIpcContract(options),prepared=contract.prepare(raw,locator);assert.equal(prepared.status,'request');
 const issuerOptions={...context,currentJob,uid,eventDirectory:dirs.events,journalDirectory:dirs.journal,sourceDirectory:dirs.source,evidenceDirectory:dirs.evidence,authorityId,...pins,clock,monotonic:()=>0,settlementWaitMs:5000,supervisor:{async run(spec){
  runs++;const child=spawn(spec.executable,[spec.entry],{env:spec.env,stdio:['pipe','pipe','pipe']});let stdout='',stderr='';child.stdout.on('data',b=>stdout+=b);child.stderr.on('data',b=>stderr+=b);child.stdin.end(spec.input);
  const terminal=await new Promise((resolve,reject)=>{child.once('error',reject);child.once('close',(exitCode,signal)=>resolve({exitCode,signal}));});
  const answer={status:'settled',stdout,stderr,boundary:{version:1,runId:spec.runId,boundaryId:'synthetic-'+child.pid,requestHash:spec.requestHash,intentDigest:spec.intentDigest,workerArtifactDigest:spec.workerArtifactDigest,clockId:spec.clockId,startedAt:spec.startedAt,leaderExitedAt:spec.startedAt,settledAt:spec.startedAt,leaderReaped:true,noEscape:true,sealed:true,populated:0,...terminal}};alter(answer);return answer;
 }}};
 const issuer=createSupervisedRevisionIssuer(issuerOptions);
 const response=evidence=>JSON.stringify({version:1,type:'host-operator.executor-response',intentId:plan.intent.intentId,intentDigest:plan.intentDigest,requestHash:digest(request),status:'terminal',evidence});
 return {directory:dirs.journal,options,pins,store,contract,journal,plan,raw,locator,request,frame:prepared.frame,issuer,issuerOptions,response,makeJournal,runs:()=>runs,alter:fn=>alter=fn,time:x=>time=x,disk:()=>fs.readFileSync(dirs.journal+'/state.json','utf8'),objects:dirs.evidence+'/objects',claims:dirs.evidence+'/claims'};
}
for(const outcome of ['success','failed'])test(`supervised v2 ${outcome} producer evidence records through contract and survives restart without resend`,async t=>{
 const f=supervisedFixture(t);if(outcome==='failed')f.alter(a=>a.boundary.exitCode=1);
 const issued=await f.issuer.issue(f.raw,f.locator);assert.equal(issued.status,'issued');assert.equal(issued.outcome,outcome);
 const proof=f.store.resolveCompletion(issued.evidence.ref);assert.equal(proof.version,2);
 const answer=f.contract.accept(f.response(issued.evidence),f.frame);assert.equal(answer.status,outcome);assert.equal(answer.receipt.evidenceDigest,digest(proof));assert.equal(answer.receipt.receiptId,proof.execution.runId);
 const disk=f.disk();assert.equal(Object.values(JSON.parse(disk).entries)[0].effects[0].receipt.outcome,outcome);
 assert.equal(f.contract.accept(f.response(issued.evidence),f.frame).status,'UNKNOWN');
 const restarted=createExecutorIpcContract({...f.options,journal:f.makeJournal()});assert.equal(restarted.prepare(f.raw,f.locator).status,'UNKNOWN');assert.equal(restarted.accept(f.response(issued.evidence),f.frame).status,'UNKNOWN');
 assert.equal((await createSupervisedRevisionIssuer(f.issuerOptions).issue(f.raw,f.locator)).status,'unknown');assert.equal(f.runs(),1);assert.equal(f.disk(),disk);
});
test('supervised constructor pins are exact detached data; v1 remains accepted when opted in',t=>{
 const f=fixture(t),pins={issuerArtifactDigest:'a'.repeat(64),workerArtifactDigest:'b'.repeat(64),clockId:'fixture-clock'};
 for(const supervised of [null,undefined,{}, {...pins,clockId:''},{...pins,issuerArtifactDigest:'bad'},{...pins,extra:true},new Proxy(pins,{})])denied(()=>createExecutorIpcContract({...f.options,supervised}));
 let calls=0;denied(()=>createExecutorIpcContract({...f.options,supervised:{...pins,get clockId(){calls++;return 'clock';}}}));assert.equal(calls,0);
 const contract=createExecutorIpcContract({...f.options,supervised:pins});pins.clockId='changed';const p=contract.prepare(f.raw,f.locator);f.terminal();assert.equal(contract.accept(f.response(p.frame),p.frame).status,'success');
});
for(const mode of ['absent','issuer','worker','clock','unbranded','journal-default'])test(`v2 rejects ${mode} configuration without recording`,async t=>{
 const f=supervisedFixture(t),issued=await f.issuer.issue(f.raw,f.locator);assert.equal(issued.status,'issued');const options={...f.options,supervised:{...f.pins}};
 if(mode==='absent')delete options.supervised;
 if(mode==='issuer')options.supervised.issuerArtifactDigest='0'.repeat(64);
 if(mode==='worker')options.supervised.workerArtifactDigest='0'.repeat(64);
 if(mode==='clock')options.supervised.clockId='other-clock';
 if(mode==='unbranded')options.resolveCompletion=ref=>f.store.resolveCompletion(ref);
 if(mode==='journal-default'){const verify=createRevisionCompletionVerifier({source,authorityId:options.authorityId,clock:options.clock,resolveCompletion:options.resolveCompletion});options.journal=new HostOperatorJournal({directory:f.directory,source,ownerPubkey,authorize:createAuthorizationAdapter(options),verifyReceipt:verify,verifyRevisionCompletion:verify,clock:options.clock});}
 const before=f.disk(),contract=createExecutorIpcContract(options);assert.equal(contract.accept(f.response(issued.evidence),f.frame).status,'UNKNOWN');assert.equal(f.disk(),before);
});
for(const point of ['request','intent','intentId','descriptor','run','clock','issuer','worker','descendants','missing','digest','result','boundary','claim'])test(`retained v2 ${point} mismatch cannot record`,async t=>{
 const f=supervisedFixture(t),issued=await f.issuer.issue(f.raw,f.locator);assert.equal(issued.status,'issued');let evidence={...issued.evidence};const file=f.objects+'/'+evidence.ref+'.json',bundle=JSON.parse(fs.readFileSync(file));
 if(point==='missing')fs.unlinkSync(file);
 else if(point==='digest')evidence.digest='0'.repeat(64);
 else if(point==='claim'){const claim=f.claims+'/'+f.plan.intentDigest+'.json',v=JSON.parse(fs.readFileSync(claim));v.runId='other';fs.writeFileSync(claim,canonicalEvidence(v));}
 else {if(point==='issuer')bundle.proof.issuerArtifactDigest='0'.repeat(64);if(point==='worker')bundle.proof.execution.workerArtifactDigest='0'.repeat(64);if(point==='intentId')bundle.proof.intentId='other';if(point==='request')bundle.proof.requestHash='0'.repeat(64);if(point==='intent')bundle.proof.intentDigest='0'.repeat(64);if(point==='descriptor')bundle.proof.descriptorDigest='0'.repeat(64);if(point==='run')bundle.proof.execution.runId='other';if(point==='clock')bundle.proof.clockId='other';if(point==='descendants')bundle.proof.execution.descendants=1;if(point==='result')bundle.result.observedSha='0'.repeat(40);if(point==='boundary')bundle.boundary.populated=1;
 fs.unlinkSync(file);evidence={ref:digest(bundle.proof),digest:digest(bundle.proof)};fs.writeFileSync(f.objects+'/'+evidence.ref+'.json',canonicalEvidence(bundle),{mode:0o600});}
 const before=f.disk();assert.equal(f.contract.accept(f.response(evidence),f.frame).status,'UNKNOWN');assert.equal(f.disk(),before);
});
test('unsettled descendants consume producer claim without proof or restart retry',async t=>{
 const f=supervisedFixture(t);f.alter(a=>a.boundary.populated=1);const before=f.disk();assert.equal((await f.issuer.issue(f.raw,f.locator)).status,'unknown');assert.equal(fs.readdirSync(f.objects).length,0);assert.equal((await createSupervisedRevisionIssuer(f.issuerOptions).issue(f.raw,f.locator)).status,'unknown');assert.equal(f.runs(),1);assert.equal(f.disk(),before);
});
for(const fault of ['deadline','throw','invalid','backward'])test(`v2 post-record ${fault} retains receipt and returns UNKNOWN`,async t=>{
 const f=supervisedFixture(t),issued=await f.issuer.issue(f.raw,f.locator);assert.equal(issued.status,'issued');const original=f.journal.record;let persisted;
 f.journal.record=function(...args){const value=original.apply(this,args);persisted=f.disk();f.time({deadline:now+5000,throw:'fault',invalid:NaN,backward:now-1}[fault]);return value;};
 assert.equal(f.contract.accept(f.response(issued.evidence),f.frame).status,'UNKNOWN');assert.equal(f.disk(),persisted);assert.equal(Object.values(JSON.parse(persisted).entries)[0].effects[0].receipt.outcome,'success');
});
test('v2 deadline before acceptance records nothing; pins cannot enter wire frames',async t=>{
 const f=supervisedFixture(t),issued=await f.issuer.issue(f.raw,f.locator),response=f.response(issued.evidence),before=f.disk();
 denied(()=>f.contract.accept(change(response,v=>v.supervised=f.pins),f.frame));denied(()=>f.contract.accept(response,change(f.frame,v=>v.supervised=f.pins)));
 f.time(now+5000);assert.equal(f.contract.accept(response,f.frame).code,'expired');assert.equal(f.disk(),before);
});

test('v2 pins remain detached after trusted constructor returns',async t=>{
 const f=supervisedFixture(t);f.pins.clockId='mutated';f.pins.workerArtifactDigest='0'.repeat(64);
 const issued=await f.issuer.issue(f.raw,f.locator);assert.equal(issued.status,'issued');assert.equal(f.contract.accept(f.response(issued.evidence),f.frame).status,'success');
});
