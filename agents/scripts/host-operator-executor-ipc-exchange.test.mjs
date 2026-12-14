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
import { createExecutorIpcExchange } from '../host-operator-auth/executor-ipc-exchange.mjs';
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
const frame=body=>{const b=Buffer.from(body),h=Buffer.alloc(4);h.writeUInt32BE(b.length);return Buffer.concat([h,b]);};
let nextId=0;
function fake({size=40,prepareStatus='request',accept=()=>({status:'success'}),deadline=now+5000,id='synthetic-'+(++nextId)}={}){
 const value={expiresAt:deadline,intent:{intentId:id},padding:'x'.repeat(size)};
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
 for(let chunk=1;chunk<=frame(response).length;chunk++)for(let short=1;short<=frame(fake({id:'split-probe'}).prepare().frame).length;short++){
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
