import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { schnorr } from '../host-operator-auth/node_modules/@noble/curves/secp256k1.js';
import { createExecutorIpcContract } from '../host-operator-auth/executor-ipc-contract.mjs';
import { createAuthorizationAdapter } from '../host-operator-auth/authorization.mjs';
import { createRevisionCompletionVerifier } from '../host-operator-auth/revision-completion.mjs';
import { HostOperatorJournal } from './host-operator-journal.mjs';
import { digest,descriptor } from './host-operator-protocol.mjs';
import { createExecutorIpcExchange as buildExchange } from '../host-operator-auth/executor-ipc-exchange.mjs';
import { createExecutorDispatchFence, reserveExecutorDispatch } from '../host-operator-auth/executor-dispatch-fence.mjs';
import { spawnSync, spawn } from 'node:child_process';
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
const storeRoots=[],storeFor=new WeakMap(),generation='a'.repeat(64);
function makeFence(directory,clock=()=>now,currentExecutor=()=>({executorId:'fixture-executor',policyGeneration:generation})){
 return createExecutorDispatchFence({directory,executorId:'fixture-executor',policyGeneration:generation,currentExecutor,clock});
}
function createExecutorIpcExchange(contract,clock){
 if(!storeFor.has(contract)){const directory=fs.mkdtempSync(path.join(os.tmpdir(),'dispatch-fence-'));fs.chmodSync(directory,0o700);storeRoots.push(directory);storeFor.set(contract,makeFence(directory,clock));}
 return buildExchange(contract,clock,storeFor.get(contract));
}
test.after(()=>{for(const directory of storeRoots)fs.rmSync(directory,{recursive:true,force:true});});
const frame=body=>{const b=Buffer.from(body),h=Buffer.alloc(4);h.writeUInt32BE(b.length);return Buffer.concat([h,b]);};
let nextId=0;
function fake({size=40,prepareStatus='request',accept=()=>({status:'success'}),deadline=now+5000,id='synthetic-'+(++nextId)}={}){
 const intent={intentId:id,step:'execution',deadline,requestHash:digest({}),descriptorDigest:digest({}),payload:{descriptor:{}}};
 const value={version:1,type:'host-operator.executor-request',expiresAt:deadline,intent,intentDigest:digest(intent),request:{},padding:'x'.repeat(size)};
 return Object.freeze({prepare:()=>({status:prepareStatus,frame:JSON.stringify(value)}),accept});
}
function pipe(bytes,options={}){
 let offset=0,writes=0,reads=0,ends=0,closes=0,cancels=0;const sent=[];
 const capability=Object.freeze({
  async write(b){writes++;options.onWrite?.();if(options.writeError)throw Error('secret');if(options.stallWrite)return new Promise(()=>{});const n=options.writeCount??Math.min(b.length,options.short??b.length);if(n>0)sent.push(Buffer.from(b.subarray(0,n)));return n;},
  async end(){ends++;return options.endResult??true;},
  async read(max){reads++;options.onRead?.();if(options.readError)throw Error('secret');if(offset>=bytes.length)return options.stallEOF?new Promise(()=>{}):null;const count=Math.min(max,options.chunk??max,bytes.length-offset);const b=bytes.subarray(offset,offset+count);offset+=count;return b;},
  async close(){closes++;options.onClose?.();if(options.closeError)throw Error('secret');return options.closeResult??true;},
  cancel(){cancels++;return true;}
 });
 return {capability,sent:()=>Buffer.concat(sent),counts:()=>({writes,reads,ends,closes,cancels})};
}
const run=async(c,p,clock=()=>now)=>createExecutorIpcExchange(c,clock).exchange('raw',{},p.capability);
test('golden one request/response, strict EOF then close then accept',async()=>{
 let accepted=0;const response='{"ok":true}',c=fake({accept:(r,q)=>{accepted++;assert.equal(r,response);assert.equal(typeof JSON.parse(q).intent.intentId,'string');return {status:'success'};}}),p=pipe(frame(response));
 assert.equal((await run(c,p)).status,'success');assert.equal(accepted,1);assert.deepEqual(p.sent(),frame(c.prepare().frame));assert.equal(p.counts().closes,1);assert.equal(p.counts().cancels,0);
});
test('every response split size and every short-write size round trips exactly once',async()=>{
 const response='{"text":"한글🙂"}';
 const patterns=[...Array.from({length:frame(response).length},(_,n)=>({chunk:n+1,short:1})),...Array.from({length:frame(fake({id:'split-probe'}).prepare().frame).length},(_,n)=>({chunk:1,short:n+1}))];
 for(const {chunk,short} of patterns){
  const c=fake(),p=pipe(frame(response),{chunk,short});assert.equal((await run(c,p)).status,'success');assert.deepEqual(p.sent(),frame(c.prepare().frame));assert.equal(p.counts().ends,1);
 }
});
test('both payload limits, +1, zero and uint32 overflow reject before allocation/accept',async()=>{
 for(const limit of [16384,16385]){const base=fake({size:0,id:'boundary-'+limit}).prepare().frame.length,c=fake({size:limit-base,id:'boundary-'+limit}),p=pipe(frame('x'));assert.equal(Buffer.byteLength(c.prepare().frame),limit);assert.equal((await run(c,p)).status,limit===16384?'success':'UNKNOWN');if(limit>16384)assert.equal(p.counts().writes,0);}
 for(const n of [8192,8193,0,0xffffffff]){let calls=0;const c=fake({accept:()=>{calls++;return {status:'success'};}}),header=Buffer.alloc(4);header.writeUInt32BE(n);const p=pipe(n===8192?Buffer.concat([header,Buffer.alloc(n,120)]):header);assert.equal((await run(c,p)).status,n===8192?'success':'UNKNOWN');assert.equal(calls,n===8192?1:0);}
});
test('all truncations, invalid UTF8, BOM, trailing bytes and second frame fail closed',async()=>{
 const good=frame('{"ok":true}');
 for(let n=0;n<good.length;n++){const p=pipe(good.subarray(0,n));assert.equal((await run(fake(),p)).status,'UNKNOWN');}
 for(const bad of [frame(Buffer.from([0xc0,0xaf])),Buffer.concat([good,Buffer.from([0])]),Buffer.concat([good,good])]){
  let calls=0;const p=pipe(bad),c=fake({accept:()=>{calls++;return {status:'success'};}});assert.equal((await run(c,p)).status,'UNKNOWN');assert.equal(calls,0);
 }
});
test('prepare UNKNOWN/throw causes zero capability I/O; caller endpoint knobs rejected',async()=>{
 for(const c of [fake({prepareStatus:'UNKNOWN'}),Object.freeze({prepare(){throw Error('secret');},accept(){throw Error('unused');}})]){
  const p=pipe(frame('x'));assert.equal((await run(c,p)).status,'UNKNOWN');assert.deepEqual(p.counts(),{writes:0,reads:0,ends:0,closes:0,cancels:0});
 }
 for(const name of ['path','url','uid','socket']){const p=pipe(frame('x')),cap=Object.freeze({...p.capability,[name]:'forbidden'});assert.equal((await createExecutorIpcExchange(fake(),()=>now).exchange('raw',{},cap)).status,'UNKNOWN');assert.equal(p.counts().writes,0);}
});
test('single-instance reentry and wrappers over same contract fence concurrent/duplicate send',async()=>{
 let release;const c=fake(),a=createExecutorIpcExchange(c,()=>now),b=createExecutorIpcExchange(c,()=>now),p=pipe(frame('x'));
 const cap=Object.freeze({...p.capability,write:async bytes=>{await new Promise(resolve=>release=resolve);return p.capability.write(bytes);}});
 const first=a.exchange('raw',{},cap);await new Promise(resolve=>setImmediate(resolve));
 assert.equal((await b.exchange('raw',{},p.capability)).status,'UNKNOWN');release();assert.equal((await first).status,'success');
 const count=p.counts().writes;assert.equal((await a.exchange('raw',{},p.capability)).status,'UNKNOWN');assert.equal(p.counts().writes,count);
});
test('deadline before/during write/read/close/accept and clock faults are UNKNOWN',async()=>{
 for(const phase of ['before','write','read','close','accept','fault','backward']){
  let time=phase==='before'?now+5000:now,accepted=0;
  const c=fake({accept:()=>{accepted++;time=now+5000;return {status:'success'};}}),p=pipe(frame('x'),{
   onWrite:()=>{if(phase==='write')time=now+5000;if(phase==='fault')time=NaN;if(phase==='backward')time=now-1;},
   onRead:()=>{if(phase==='read')time=now+5000;},onClose:()=>{if(phase==='close')time=now+5000;}
  });
  assert.equal((await run(c,p,()=>time)).status,'UNKNOWN');assert.equal(accepted,phase==='accept'?1:0);if(phase==='before')assert.equal(p.counts().writes,0);
 }
});
test('lost response, read/write errors, half-close and uncertain close never accept or resend',async()=>{
 for(const options of [{readError:true},{writeError:true},{endResult:false},{closeResult:false},{closeError:true},{writeCount:0},{writeCount:100000}]){
  let accepts=0;const c=fake({accept:()=>{accepts++;return {status:'success'};}}),p=pipe(frame('x'),options),x=createExecutorIpcExchange(c,()=>now);
  assert.equal((await x.exchange('raw',{},p.capability)).status,'UNKNOWN');assert.equal(accepts,0);const count=p.counts().writes;
  assert.equal((await x.exchange('raw',{},p.capability)).status,'UNKNOWN');assert.equal(p.counts().writes,count);
 }
 const c=fake(),p=pipe(Buffer.alloc(0));assert.equal((await run(c,p)).status,'UNKNOWN');assert.equal((await run(c,pipe(frame('x')))).status,'UNKNOWN');
 // New contract has no restart fence: caller must reconcile UNKNOWN, never invoke automatic retry.
});
test('unsettled byte-stream waits are bounded by original deadline, cancellation is best effort',async()=>{
 for(const options of [{stallWrite:true},{stallEOF:true}]){
  const start=Date.now(),c=fake({deadline:start+30}),p=pipe(frame('x'),options);
  assert.equal((await run(c,p,()=>Date.now())).status,'UNKNOWN');assert(Date.now()-start<1000);assert.equal(p.counts().cancels,1);
 }
});
test('actual existing contract verifies genuine terminal evidence and preserves recorded UNKNOWN',async t=>{
 for(const outcome of ['success','failed','unknown-after-record','forged','mismatched','needs_user','bom']){
  const f=fixture(t),prepared=f.contract.prepare(f.raw,f.locator);f.terminal(outcome==='failed'?'failed':'success');
  let response=f.response(prepared.frame);
  if(outcome==='needs_user')response=f.response(prepared.frame,'needs_user');
  if(outcome==='bom')response='\ufeff'+response;
  if(outcome==='forged')response=f.response(prepared.frame,'terminal',{ref:'proof',digest:'0'.repeat(64)});
  if(outcome==='mismatched'){const r=JSON.parse(response);r.intentDigest='0'.repeat(64);response=JSON.stringify(r);}
  if(outcome==='unknown-after-record'){const record=f.journal.record;f.journal.record=function(...args){const r=record.apply(this,args);f.time(now+5000);return r;};}
  const p=pipe(frame(response),{chunk:1,short:7}),x=createExecutorIpcExchange(f.contract,()=>now),result=await x.exchange(f.raw,f.locator,p.capability);
  assert.equal(result.status,['forged','mismatched','unknown-after-record','needs_user','bom'].includes(outcome)?'UNKNOWN':outcome);
  const disk=f.disk(),count=p.counts().writes;assert.equal((await x.exchange(f.raw,f.locator,p.capability)).status,'UNKNOWN');assert.equal(f.disk(),disk);assert.equal(p.counts().writes,count);
  if(outcome==='unknown-after-record')assert.equal(Object.values(JSON.parse(disk).entries)[0].effects[0].receipt.outcome,'success');
 }
});

test('same intent across distinct contract instances is fenced in this module',async()=>{
 const id='cross-contract-intent',p=pipe(frame('x'));assert.equal((await run(fake({id}),p)).status,'success');
 const q=pipe(frame('x'));assert.equal((await run(fake({id}),q)).status,'UNKNOWN');assert.equal(q.counts().writes,0);
});
test('over-returning/empty reads and cancellation rejection cannot escape UNKNOWN',async()=>{
 for(const value of [new Uint8Array(0),new Uint8Array(5),'bytes',undefined]){
  const p=pipe(frame('x')),cap=Object.freeze({...p.capability,read:async()=>value,cancel:async()=>{throw Error('secret');}});
  assert.equal((await createExecutorIpcExchange(fake(),()=>now).exchange('raw',{},cap)).status,'UNKNOWN');
 }
});
test('every two-part response boundary, including UTF8 and prefix boundaries',async()=>{
 const bytes=frame('{"message":"한글🙂"}');
 for(let split=1;split<bytes.length;split++){
  let offset=0;const p=pipe(bytes),cap=Object.freeze({...p.capability,read:async max=>{
   if(offset===bytes.length)return null;const end=Math.min(offset+max,offset<split?split:bytes.length),part=bytes.subarray(offset,end);offset=end;return part;
  }});
  assert.equal((await createExecutorIpcExchange(fake(),()=>now).exchange('raw',{},cap)).status,'success');
 }
});
function privateStore(t){const parent=fs.mkdtempSync(path.join(os.tmpdir(),'dispatch-test-'));fs.chmodSync(parent,0o700);const directory=parent+'/store';fs.mkdirSync(directory,{mode:0o700});t.after(()=>fs.rmSync(parent,{recursive:true,force:true}));return {parent,directory};}
const worker=`
import fs from 'node:fs';
import {createExecutorDispatchFence} from './agents/host-operator-auth/executor-dispatch-fence.mjs';
import {createExecutorIpcExchange} from './agents/host-operator-auth/executor-ipc-exchange.mjs';
const c=JSON.parse(process.argv[1]),clock=()=>c.now,peer=()=>({executorId:'fixture-executor',policyGeneration:'a'.repeat(64)});
const fence=createExecutorDispatchFence({directory:c.directory,executorId:'fixture-executor',policyGeneration:'a'.repeat(64),currentExecutor:peer,clock});
if(c.fault){const [method,number,kind]=c.fault,original=fs[method];let n=0;fs[method]=function(...args){if(++n===number){if(kind==='kill')process.kill(process.pid,'SIGKILL');throw Error('synthetic fault');}return original.apply(this,args);};}
let writes=0,read=0;const body=Buffer.from('x'),framed=Buffer.from([0,0,0,1,120]);
const cap=Object.freeze({write:async b=>{writes++;if(writes===1)fs.appendFileSync(c.parent+'/sends','send\\n');if(c.kill==='send')process.kill(process.pid,'SIGKILL');return b.length;},end:async()=>true,read:async max=>{if(c.kill==='response')process.kill(process.pid,'SIGKILL');if(read===framed.length)return null;const b=framed.subarray(read,read+max);read+=b.length;return b;},close:async()=>true,cancel:()=>true});
const contract=Object.freeze({prepare:()=>({status:'request',frame:c.frame}),accept:()=>{if(c.kill==='accept')process.kill(process.pid,'SIGKILL');return {status:'UNKNOWN'};}});
async function go(){const out=await createExecutorIpcExchange(contract,clock,fence).exchange('raw',{},cap);console.log(JSON.stringify({status:out.status,writes}));}
if(c.wait){console.log('READY');process.stdin.once('data',()=>go());}else await go();
`;
function childArgs(directory,parent,frame,extra={}){return ['--input-type=module','-e',worker,JSON.stringify({directory,parent,frame,now,...extra})];}
function runChild(directory,parent,frame,extra={}){return spawnSync(process.execPath,childArgs(directory,parent,frame,extra),{encoding:'utf8',timeout:10000});}
test('two independent processes race: one reservation, at most one send, restart sends zero',async t=>{
 const {directory,parent}=privateStore(t),frame=fake({id:'process-race'}).prepare().frame;
 const children=[0,1].map(()=>spawn(process.execPath,childArgs(directory,parent,frame,{wait:true}),{stdio:['pipe','pipe','pipe']}));
 const outputs=children.map(child=>{let output='',error='';return new Promise((resolve,reject)=>{child.stdout.on('data',b=>output+=b);child.stderr.on('data',b=>error+=b);child.on('error',reject);child.on('close',code=>resolve({code,output,error}));});});
 await Promise.all(children.map(child=>new Promise(resolve=>{child.stdout.on('data',b=>{if(String(b).includes('READY'))resolve();});})));
 children.forEach(child=>child.stdin.end('go'));const out=await Promise.all(outputs);out.forEach(r=>assert.equal(r.code,0,r.error));
 const counts=out.map(r=>JSON.parse(r.output.trim().split('\n').at(-1)).writes);assert.deepEqual(counts.sort(),[0,1]);assert.equal(fs.readFileSync(parent+'/sends','utf8'),'send\n');
 const before=fs.readdirSync(directory).map(name=>[name,fs.readFileSync(directory+'/'+name,'utf8')]);
 const restarted=runChild(directory,parent,frame);assert.equal(restarted.status,0,restarted.stderr);assert.equal(JSON.parse(restarted.stdout).writes,0);assert.deepEqual(fs.readdirSync(directory).map(name=>[name,fs.readFileSync(directory+'/'+name,'utf8')]),before);
});
test('write/fsync/close failure and SIGKILL retain barrier; restart cannot retry',t=>{
 for(const [method,n] of [['writeSync',1],['writeSync',2],['fsyncSync',1],['fsyncSync',6],['closeSync',1],['closeSync',11],['closeSync',15]])for(const kind of ['throw','kill']){
  const {directory,parent}=privateStore(t),frame=fake({id:`fault-${method}-${n}-${kind}`}).prepare().frame;
  const first=runChild(directory,parent,frame,{fault:[method,n,kind]});if(kind==='kill')assert.equal(first.signal,'SIGKILL');else assert.equal(first.status,0,first.stderr);
  assert(fs.existsSync(directory+'/writer.unsettled'));assert(!fs.existsSync(parent+'/sends'));
  const names=fs.readdirSync(directory),restart=runChild(directory,parent,frame);assert.equal(restart.status,0,restart.stderr);assert.equal(JSON.parse(restart.stdout).writes,0);assert.deepEqual(fs.readdirSync(directory),names);assert(!fs.existsSync(parent+'/sends'));
 }
});
test('kills after first send, response and accept preserve UNSETTLED and never resend',t=>{
 for(const kill of ['send','response','accept']){
  const {directory,parent}=privateStore(t),frame=fake({id:'kill-'+kill}).prepare().frame;
  const first=runChild(directory,parent,frame,{kill});assert.equal(first.signal,'SIGKILL');assert.equal(fs.readFileSync(parent+'/sends','utf8'),'send\n');
  const restart=runChild(directory,parent,frame);assert.equal(restart.status,0,restart.stderr);assert.equal(JSON.parse(restart.stdout).writes,0);assert.equal(fs.readFileSync(parent+'/sends','utf8'),'send\n');
 }
});
test('preexisting corruption, partial lock, hardlink, symlink and capacity block all I/O',async t=>{
 for(const kind of ['partial','corrupt','hardlink','symlink','full','mode']){
  const {directory,parent}=privateStore(t),target=directory+'/writer.unsettled';
  if(kind==='full')for(let n=0;n<3;n++)fs.writeFileSync(directory+'/'+n,'x',{mode:0o600});
  else if(kind==='symlink')fs.symlinkSync(parent+'/missing',target);
  else{fs.writeFileSync(target,kind==='partial'?'':'corrupt',{mode:kind==='mode'?0o644:0o600});if(kind==='hardlink')fs.linkSync(target,parent+'/linked');}
  const c=fake(),p=pipe(frame('x')),x=buildExchange(c,()=>now,makeFence(directory));assert.equal((await x.exchange('raw',{},p.capability)).status,'UNKNOWN');assert.equal(p.counts().writes,0);assert.equal(p.counts().cancels,0);
 }
});
test('unsafe ancestry/leaf/symlink and synthetic wrong-owner metadata are rejected',t=>{
 const {directory,parent}=privateStore(t);fs.chmodSync(directory,0o750);assert.throws(()=>makeFence(directory));fs.chmodSync(directory,0o700);
 const alias=parent+'/alias';fs.symlinkSync(directory,alias);assert.throws(()=>makeFence(alias));
 fs.chmodSync(parent,0o777);assert.throws(()=>makeFence(directory));fs.chmodSync(parent,0o700);
 const original=fs.fstatSync;fs.fstatSync=function(...args){const s=original.apply(this,args);Object.defineProperty(s,'uid',{value:123456});return s;};try{assert.throws(()=>makeFence(directory));}finally{fs.fstatSync=original;}
});
test('replaced ancestor/root after bootstrap, epoch changes, fake approval and altered tuple deny send',async t=>{
 for(const kind of ['inode','epoch','fake','tuple']){
  const {directory,parent}=privateStore(t);let gen=generation;const fence=makeFence(directory,()=>now,()=>({executorId:'fixture-executor',policyGeneration:gen}));
  let c=fake();if(kind==='inode'){fs.renameSync(directory,parent+'/old');fs.mkdirSync(directory,{mode:0o700});}if(kind==='epoch')gen='b'.repeat(64);
  if(kind==='tuple'){const frame=JSON.parse(c.prepare().frame);frame.intentDigest='0'.repeat(64);c=Object.freeze({prepare:()=>({status:'request',frame:JSON.stringify(frame)}),accept:()=>({status:'success'})});}
  const p=pipe(frame('x')),x=buildExchange(c,()=>now,kind==='fake'?Object.freeze({approved:true}):fence);assert.equal((await x.exchange('raw',{},p.capability)).status,'UNKNOWN');assert.equal(p.counts().writes,0);
 }
});
test('post-reserve revocation and expiry create retained evidence but no transport callback',async t=>{
 for(const kind of ['job','epoch','deadline','inode']){
  const f=fixture(t),{directory,parent}=privateStore(t);let calls=0,time=now,gen=generation;
  const fence=makeFence(directory,()=>time,()=>{calls++;if(calls===2){if(kind==='job')f.enable(false);if(kind==='epoch')gen='b'.repeat(64);if(kind==='deadline'){time=now+5000;f.time(time);}if(kind==='inode'){fs.renameSync(directory,parent+'/old');fs.mkdirSync(directory,{mode:0o700});}}return {executorId:'fixture-executor',policyGeneration:gen};});
  const p=pipe(frame('x')),x=buildExchange(f.contract,()=>time,fence);assert.equal((await x.exchange(f.raw,f.locator,p.capability)).status,'UNKNOWN');assert.equal(p.counts().writes,0);assert.equal(p.counts().cancels,0);assert.equal(Object.values(JSON.parse(f.disk()).entries)[0].effects[0].receipt,null);
  assert(fs.existsSync((kind==='inode'?parent+'/old':directory)+'/writer.unsettled'));
 }
});
test('late pending write after timeout cannot release namespace for a new intent',async t=>{
 const {directory}=privateStore(t),start=Date.now(),c=fake({deadline:start+100}),fence=makeFence(directory,()=>Date.now());let release,writes=0,late=0;
 const p=pipe(frame('x')),cap=Object.freeze({...p.capability,write:bytes=>{writes++;return new Promise(resolve=>release=()=>{late++;resolve(bytes.length);});}});
 const first=await buildExchange(c,()=>Date.now(),fence).exchange('raw',{},cap);assert.equal(first.status,'UNKNOWN');assert.equal(writes,1);release();await new Promise(resolve=>setImmediate(resolve));
 const next=fake({deadline:Date.now()+1000}),q=pipe(frame('x'));assert.equal((await buildExchange(next,()=>Date.now(),makeFence(directory,()=>Date.now())).exchange('raw',{},q.capability)).status,'UNKNOWN');assert.equal(q.counts().writes,0);assert.equal(writes,1);assert.equal(late,1);
});
test('success and response/close/cancel uncertainty permanently block a DIFFERENT intent',async t=>{
 for(const kind of ['success','write','response','close','cancel']){
  const {directory}=privateStore(t),c=fake(),p=pipe(frame('x'),kind==='write'?{writeError:true}:kind==='response'?{readError:true}:kind==='close'?{closeError:true}:{});
  const cap=kind==='cancel'?Object.freeze({...p.capability,read:async()=>{throw Error('cancelled');},cancel:async()=>{throw Error('cancel unconfirmed');}}):p.capability;
  const first=await buildExchange(c,()=>now,makeFence(directory)).exchange('raw',{},cap);assert.equal(first.status,kind==='success'?'success':'UNKNOWN');
  const before=fs.readdirSync(directory).map(n=>[n,fs.readFileSync(directory+'/'+n,'utf8')]),q=pipe(frame('x'));
  assert.equal((await buildExchange(fake(),()=>now,makeFence(directory)).exchange('raw',{},q.capability)).status,'UNKNOWN');assert.equal(q.counts().writes,0);assert.deepEqual(fs.readdirSync(directory).map(n=>[n,fs.readFileSync(directory+'/'+n,'utf8')]),before);
 }
});
test('durable record mode/hardlink replacement before first send is detected',async t=>{
 for(const kind of ['mode','hardlink','corrupt']){
  const {directory,parent}=privateStore(t),original=fake();let count=0;
  const contract=Object.freeze({prepare(){const p=original.prepare();if(++count===2){const name=fs.readdirSync(directory).find(n=>n.endsWith('.json')),file=directory+'/'+name;if(kind==='mode')fs.chmodSync(file,0o644);if(kind==='hardlink')fs.linkSync(file,parent+'/link');if(kind==='corrupt')fs.writeFileSync(file,'x');}return p;},accept:original.accept});
  const cap=pipe(frame('x'));assert.equal((await buildExchange(contract,()=>now,makeFence(directory)).exchange('raw',{},cap.capability)).status,'UNKNOWN');assert.equal(cap.counts().writes,0);assert.equal(cap.counts().cancels,0);assert(fs.existsSync(directory+'/writer.unsettled'));
 }
});
test('sync-time clock faults/rollback/expiry preserve reserve and permit zero callbacks',async t=>{
 for(const fault of [NaN,now-1,now+5000]){
  const {directory}=privateStore(t);let time=now;
  const fence=makeFence(directory,()=>time),p=pipe(frame('x')),original=fs.fsyncSync;
  fs.fsyncSync=function(...args){const out=original.apply(this,args);time=fault;return out;};
  try{assert.equal((await buildExchange(fake(),()=>time,fence).exchange('raw',{},p.capability)).status,'UNKNOWN');}finally{fs.fsyncSync=original;}
  assert.equal(p.counts().writes,0);assert.equal(p.counts().cancels,0);assert(fs.existsSync(directory+'/writer.unsettled'));
 }
});
test('Executor epoch change around accept returns UNKNOWN and retains any stored receipt',async t=>{
 for(const phase of ['before','after']){
  const f=fixture(t),{directory}=privateStore(t),request=f.contract.prepare(f.raw,f.locator);f.terminal();let checks=0;
  const fence=makeFence(directory,()=>now,()=>({executorId:'fixture-executor',policyGeneration:++checks>=(phase==='before'?4:5)?'b'.repeat(64):generation}));
  const p=pipe(frame(f.response(request.frame))),result=await buildExchange(f.contract,()=>now,fence).exchange(f.raw,f.locator,p.capability);
  assert.equal(result.status,'UNKNOWN');assert(p.counts().writes>0);const disk=f.disk();
  const receipt=Object.values(JSON.parse(disk).entries)[0].effects[0].receipt;assert.equal(receipt?.outcome??null,phase==='after'?'success':null);
  const q=pipe(frame('x'));assert.equal((await buildExchange(fake(),()=>now,makeFence(directory)).exchange('raw',{},q.capability)).status,'UNKNOWN');assert.equal(q.counts().writes,0);assert.equal(f.disk(),disk);
 }
});
test('unrelated ancestor sibling mkdir/rmdir do not invalidate reservation or lease',t=>{
 for(const mutation of ['mkdir','rmdir']){
  const {directory,parent}=privateStore(t),sibling=parent+'/sibling';
  if(mutation==='rmdir')fs.mkdirSync(sibling,{mode:0o700});
  const fence=makeFence(directory),before=fs.statSync(parent);
  if(mutation==='mkdir')fs.mkdirSync(sibling,{mode:0o700});else fs.rmdirSync(sibling);
  const after=fs.statSync(parent);assert.equal(after.ino,before.ino);assert.notEqual(after.nlink,before.nlink);
  const lease=reserveExecutorDispatch(fence,fake().prepare().frame);
  lease.revalidate();
  if(mutation==='mkdir')fs.rmdirSync(sibling);else fs.mkdirSync(sibling,{mode:0o700});
  lease.revalidate();lease.end();
 }
});
test('sibling directory changes during receipt persistence preserve genuine success/failed',async t=>{
 for(const outcome of ['success','failed'])for(const mutation of ['mkdir','rmdir']){
  const f=fixture(t),{directory,parent}=privateStore(t),sibling=parent+'/sibling';f.terminal(outcome);
  if(mutation==='rmdir')fs.mkdirSync(sibling,{mode:0o700});
  const request=f.contract.prepare(f.raw,f.locator),fence=makeFence(directory),record=f.journal.record;
  f.journal.record=function(...args){const r=record.apply(this,args);if(mutation==='mkdir')fs.mkdirSync(sibling,{mode:0o700});else fs.rmdirSync(sibling);return r;};
  const p=pipe(frame(f.response(request.frame))),result=await buildExchange(f.contract,()=>now,fence).exchange(f.raw,f.locator,p.capability);
  assert.equal(result.status,outcome);assert.equal(Object.values(JSON.parse(f.disk()).entries)[0].effects[0].receipt.outcome,outcome);
 }
});
test('pinned directory mode and synthetic owner changes remain denied',async t=>{
 for(const kind of ['mode','owner']){
  const {directory,parent}=privateStore(t),fence=makeFence(directory),p=pipe(frame('x')),original=fs.fstatSync;
  if(kind==='mode')fs.chmodSync(parent,0o750);
  else fs.fstatSync=function(...args){const s=original.apply(this,args);if(s.ino===fs.statSync(directory).ino)Object.defineProperty(s,'uid',{value:123456});return s;};
  try{assert.equal((await buildExchange(fake(),()=>now,fence).exchange('raw',{},p.capability)).status,'UNKNOWN');assert.equal(p.counts().writes,0);}finally{fs.fstatSync=original;}
 }
});
