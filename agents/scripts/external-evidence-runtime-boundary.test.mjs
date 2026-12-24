import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {createRuntimeBoundary,isRuntimeBoundary} from '../evidence-storage/runtime-boundary.mjs';
import {serveRoleWorker} from '../evidence-storage/role-worker.mjs';
const plan={bootDigest:'b'.repeat(64),issuedMonotonicMs:100,originalDeadlineMonotonicMs:60100};
const time={nowEpochMs:1000,nowMonotonicMs:101,bootDigest:plan.bootDigest,timeEvidenceDigest:'c'.repeat(64)};
const clock=()=>JSON.stringify(time);
function pair(){const a=new EventEmitter(),b=new EventEmitter();a.send=(frame,cb)=>{queueMicrotask(()=>b.emit('message',frame));cb?.();};b.send=(frame,cb)=>{queueMicrotask(()=>a.emit('message',frame));cb?.();};return [a,b];}
function setup({settle=async()=>({version:1,state:'TERMINAL',socketAttempts:1,connected:1,closed:1,dispatches:1,synthetic:true}),request}={}){
 const channels=[],calls=[];let aborts=0;
 const watchdog={async admitProcessDomain(bounds,onUnknown){assert.equal(bounds.memoryBytes,67108864);assert.equal(bounds.deadlineMonotonicMs,60100);assert(bounds.includeParent&&bounds.includeDescendants);return {synthetic:true,verifyEnforcement:async()=>true,abortAll(){aborts++;},openRole(role,original){const [parent,child]=pair();channels.push(parent);serveRoleWorker({channel:child,worker:{request:request??(async d=>{calls.push(d.operation);return {value:'synthetic',settle};}),close(){}}});return parent;}};}};
 const boundary=createRuntimeBoundary({watchdog,clock,plan,synthetic:true});return {boundary,channels,calls,get aborts(){return aborts;}};
}
test('missing external watchdog, declaration-only or mismatched domain fails closed',async()=>{
 assert.throws(()=>createRuntimeBoundary({clock,plan}));assert.throws(()=>createRuntimeBoundary({watchdog:{totalMs:60000,memoryBytes:67108864},clock,plan}));
 for(const domain of [{synthetic:true,openRole(){},abortAll(){}},{synthetic:false,openRole(){},abortAll(){},verifyEnforcement:()=>true}]){const b=createRuntimeBoundary({watchdog:{admitProcessDomain:async()=>domain},clock,plan,synthetic:true});await assert.rejects(()=>b.open());assert.equal(b.snapshot().state,'UNKNOWN');}
 assert.equal(isRuntimeBoundary({open(){}}),false);
});
test('global admission retains permit through slow close and concurrency poisons without another dispatch',async()=>{
 let resolve;const f=setup({settle:()=>new Promise(r=>{resolve=r;})});await f.boundary.open();const worker=await f.boundary.role('uploader',{});
 const first=f.boundary.request(worker,'uploader',{operation:'PUT'},{});while(!resolve)await new Promise(r=>setImmediate(r));assert.equal(f.boundary.snapshot().state,'BUSY');
 await assert.rejects(()=>f.boundary.request(worker,'uploader',{operation:'PUT'},{}));resolve({version:1,state:'TERMINAL',socketAttempts:1,connected:1,closed:1,dispatches:1,synthetic:true});await first;assert.equal(f.boundary.snapshot().permitRetained,true);assert.equal(f.boundary.snapshot().state,'UNKNOWN');assert.deepEqual(f.calls,['PUT']);
});
test('unknown/missing/extra/forged lifecycle facts never release global permit',async()=>{
 for(const change of [x=>x.state='UNKNOWN',x=>x.socketAttempts=0,x=>x.socketAttempts=2,x=>x.dispatches=2,x=>x.closed=0,x=>x.synthetic=false,x=>x.extra='SECRET',x=>delete x.connected]) {
  const facts={version:1,state:'TERMINAL',socketAttempts:1,connected:1,closed:1,dispatches:1,synthetic:true};change(facts);
  const f=setup({settle:async()=>facts});await f.boundary.open();const w=await f.boundary.role('uploader',{});await f.boundary.request(w,'uploader',{operation:'PUT'},{});
  assert.equal(f.boundary.snapshot().state,'UNKNOWN');assert(f.boundary.snapshot().permitRetained);await assert.rejects(()=>f.boundary.request(w,'verifier',{operation:'GET_EXACT_VERSION'},{}));assert.deepEqual(f.calls,['PUT']);
 }
});
test('private-channel worker crash, replayed RPC, and late unsolicited callback poison admission',async()=>{
 for(const mode of ['exit','replay','late']){
  const f=setup();await f.boundary.open();const w=await f.boundary.role('uploader',{});await f.boundary.request(w,'uploader',{operation:'PUT'},{});
  if(mode==='exit')f.channels[0].emit('exit',1);else f.channels[0].emit('message',{id:mode==='replay'?1:99,type:'terminal',facts:{}});
  assert.equal(f.boundary.snapshot().state,'UNKNOWN');await assert.rejects(()=>f.boundary.request(w,'verifier',{operation:'GET_EXACT_VERSION'},{}));assert.equal(f.calls.length,1);
 }
});
test('original deadline, clock regression and role/API budget substitution refuse',async()=>{
 for(const mutate of [()=>time.nowMonotonicMs=60100,()=>time.nowMonotonicMs=100,()=>time.nowEpochMs=999]){
  const f=setup();await f.boundary.open();mutate();assert.throws(()=>f.boundary.check());Object.assign(time,{nowEpochMs:1000,nowMonotonicMs:101});
 }
 const f=setup();await f.boundary.open();const w=await f.boundary.role('observer',{});await assert.rejects(()=>f.boundary.request(w,'observer',{operation:'GET_BUCKET_VERSIONING'},{}));assert.equal(f.calls.length,0);
});
test('forged worker/role capabilities cannot release permit or spend another role budget',async()=>{
 const f=setup();await f.boundary.open();await assert.rejects(()=>f.boundary.request({request:async()=>({value:'forged',settle:async()=>({})})},'uploader',{operation:'PUT'},{}));assert.equal(f.calls.length,0);assert.equal(f.boundary.snapshot().state,'UNKNOWN');
 const g=setup();await g.boundary.open();const worker=await g.boundary.role('uploader',{});await assert.rejects(()=>g.boundary.request(worker,'verifier',{operation:'PUT'},{}));assert.equal(g.calls.length,0);
});

test('drained GET with UNKNOWN/malformed/throw settlement immediately poisons and retains permit',async()=>{
 for(const mode of ['UNKNOWN','malformed','throw']) {
  const dispatches=[];
  const facts={version:1,state:'TERMINAL',socketAttempts:1,connected:1,closed:1,dispatches:1,synthetic:true};
  const f=setup({request:async d=>{
   dispatches.push(d.operation);
   const get=d.operation==='GET_EXACT_VERSION';
   return {value:get?{metadataJSON:'synthetic',body:(async function*(){yield new Uint8Array([1]);})()}:'synthetic',settle:async()=>{
    if(!get)return facts;
    if(mode==='throw')throw Error('SYNTHETIC_SETTLEMENT_FAILURE');
    return mode==='UNKNOWN'?{...facts,state:'UNKNOWN'}:{...facts,closed:0};
   }};
  }});
  await f.boundary.open();
  const uploader=await f.boundary.role('uploader',{}),verifier=await f.boundary.role('verifier',{});
  await f.boundary.request(uploader,'uploader',{operation:'PUT'},{});
  const get=await f.boundary.request(verifier,'verifier',{operation:'GET_EXACT_VERSION'},{});
  await assert.rejects(async()=>{for await(const _ of get.body){};});
  // Inspect immediately: no runner catch/check/next request may supply poison.
  assert.equal(f.boundary.snapshot().state,'UNKNOWN',mode);
  assert.equal(f.boundary.snapshot().permitRetained,true,mode);
  assert.equal(f.boundary.snapshot().operationsUsed,2,mode);
  assert(f.aborts>0,mode);
  assert.throws(()=>f.boundary.check());
  await assert.rejects(()=>f.boundary.request(verifier,'verifier',{operation:'GET_RETENTION_EXACT_VERSION'},{}));
  assert.deepEqual(dispatches,['PUT','GET_EXACT_VERSION']);
 }
});
