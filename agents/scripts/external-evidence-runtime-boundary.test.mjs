import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {spawnSync} from 'node:child_process';
import {createRuntimeBoundary,isRuntimeBoundary} from '../evidence-storage/runtime-boundary.mjs';
import {serveRoleWorker} from '../evidence-storage/role-worker.mjs';
import {digest} from '../evidence-storage/readback.mjs';
import {byteNetworkPolicy} from '../evidence-storage/byte-network.mjs';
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

const network={endpoint:'https://fixture.invalid',address:'192.0.2.1',maxTxBytes:5000,maxRxBytes:5000};
const bytePlan={...plan,expectedBytes:128};
const original={planJSON:JSON.stringify(bytePlan)};
function byteBoundary({verify=()=>true,change=()=>{},policy=network,approval=true,persist=true}={}) {
 const opened=[],calls=[],receipts=[];
 const facts={version:1,state:'TERMINAL',socketAttempts:1,connected:1,closed:1,dispatches:1,synthetic:false};
 let sealed=false;
 const domain={
  synthetic:false,verifyEnforcement:()=>true,reapRole:()=>true,
  verifyNetworkEnforcement(binding){
   assert.equal(binding.dns,false);
   assert.equal(binding.maxOpenConnections,1);
   assert.equal(binding.maxConnectionAttempts,2);
   assert.equal(binding.address,network.address);
   assert.match(binding.originalPlanDigest,/^[a-f0-9]{64}$/);
   return verify(binding);
  },
  networkSnapshot(binding){
   const status={bindingDigest:digest(binding),enforced:true,refused:false,sealed,activeConnections:0,connectionAttempts:calls.length,
    dnsRequests:0,txBytes:calls.length*500,rxBytes:calls.length*500};
   change(status);
   return status;
  },
  persistNetworkReceipt(receipt){receipts.push(receipt);return persist;},
  abortAll(){sealed=true;},
  openRole(role,input){
   assert.deepEqual(input.network,network);
   opened.push(role);
   const [parent,child]=pair();
   serveRoleWorker({channel:child,worker:{
    byteOnly:role==='verifier',confirmByteOnly(){},close(){},
    async request(descriptor){
     calls.push(descriptor.operation);
     const value=role==='uploader'?'ack':{metadataJSON:'data',body:(async function*(){yield new Uint8Array([1]);})()};
     return {value,settle:async()=>facts};
    },
   }});
   return parent;
  },
 };
 const boundary=createRuntimeBoundary({
  watchdog:{admitProcessDomain:()=>domain,readNetworkApproval:()=>approval&&({
   originalPlanDigest:digest(bytePlan),policyDigest:digest(byteNetworkPolicy(network,bytePlan.expectedBytes)),
  })},clock,plan:bytePlan,byteOnly:true,network:policy,
 });
 return {boundary,opened,calls,domain,receipts};
}

test('closing before or during admission prevents a domain from becoming usable',async()=>{
 let admitted=0,release,aborts=0;
 const domain={synthetic:true,verifyEnforcement:()=>true,openRole(){throw Error('UNEXPECTED_ROLE');},abortAll(){aborts++;}};
 const watchdog={admitProcessDomain(){admitted++;return new Promise(resolve=>{release=()=>resolve(domain);});}};
 const never=createRuntimeBoundary({watchdog,clock,plan,synthetic:true});
 await never.close();
 await assert.rejects(()=>never.open());
 assert.equal(admitted,0);

 const pending=createRuntimeBoundary({watchdog,clock,plan,synthetic:true});
 const opened=pending.open();
 const rejected=assert.rejects(opened);
 assert.equal((await pending.close()).state,'UNKNOWN');
 release();
 await rejected;
 assert(aborts>0);
 await assert.rejects(()=>pending.role('uploader',{}));
});

test('closing during role open prevents use and also aborts a late channel',async()=>{
 const f=byteBoundary();
 let release,aborts=0;
 const openRole=f.domain.openRole.bind(f.domain);
 const abort=f.domain.abortAll.bind(f.domain);
 f.domain.openRole=(...args)=>new Promise(resolve=>{release=()=>resolve(openRole(...args));});
 f.domain.abortAll=()=>{aborts++;abort();};
 await f.boundary.open();
 const pending=assert.rejects(f.boundary.role('verifier',original));
 assert.equal((await f.boundary.close()).state,'UNKNOWN');
 const before=aborts;
 release();
 await pending;
 assert(aborts>before);
 await assert.rejects(()=>f.boundary.role('uploader',original));
 assert.deepEqual(f.calls,[]);
 assert.deepEqual(f.receipts,[]);
});

test('a live byte-only role cannot dispatch without a verified network enforcer and a zero-traffic start',async()=>{
 assert.throws(()=>createRuntimeBoundary({watchdog:{admitProcessDomain(){}},clock,plan:bytePlan,byteOnly:true}));
 assert.throws(()=>createRuntimeBoundary({watchdog:{admitProcessDomain(){}},clock,plan:bytePlan,byteOnly:true,
  network:{...network,address:'fixture.invalid'}}));
 for(const f of [
  byteBoundary({verify:()=>false}),
  byteBoundary({approval:false}),
  byteBoundary({policy:{...network,address:'192.0.2.2'}}),
  byteBoundary({policy:{...network,maxTxBytes:network.maxTxBytes+1}}),
  byteBoundary({change:x=>x.txBytes=1}),
  byteBoundary({change:x=>x.dnsRequests=1}),
  byteBoundary({change:x=>x.bindingDigest='wrong attempt'}),
 ]){
  await assert.rejects(()=>f.boundary.open());
  assert.equal(f.boundary.snapshot().state,'UNKNOWN');
  assert.deepEqual(f.opened,[]);
  assert.deepEqual(f.calls,[]);
 }
 const f=byteBoundary();
 assert.throws(()=>f.boundary.checkEndpoint('https://different.invalid'));
});

test('live byte-only requests require in-budget settlement and independent final receipt custody',async()=>{
 for(const fault of ['none','bytes','connection','sealed','custody']){
  const f=byteBoundary({persist:fault!=='custody',change:x=>{
   if(fault==='bytes'&&x.connectionAttempts===1)x.rxBytes=5001;
   if(fault==='connection'&&x.connectionAttempts===1)x.connectionAttempts=2;
   if(fault==='sealed'&&x.sealed)x.sealed=false;
  }});
  await f.boundary.open();
  await f.boundary.role('verifier',original);
  await f.boundary.retireByteRole();
  const uploader=await f.boundary.role('uploader',original);
  await f.boundary.request(uploader,'uploader',{operation:'PUT'},{});
  if(fault==='bytes'||fault==='connection'){
   assert.equal(f.boundary.snapshot().state,'UNKNOWN');
   await assert.rejects(()=>f.boundary.retireByteRole());
   assert.deepEqual(f.calls,['PUT']);
   continue;
  }
  await f.boundary.retireByteRole();
  const verifier=await f.boundary.role('verifier',original);
  const get=await f.boundary.request(verifier,'verifier',{operation:'GET_EXACT_VERSION'},{});
  for await(const _ of get.body){}
  const state=await f.boundary.close();
  assert.equal(state.state,fault==='none'?'IDLE':'UNKNOWN');
  assert.equal(state.network.sealed,fault!=='sealed');
  await f.boundary.close();
  assert.equal(f.receipts.length,fault==='sealed'?0:1);
  if(f.receipts.length){
   assert.equal(f.receipts[0].originalPlanDigest,digest(bytePlan));
   assert.equal(f.receipts[0].policyDigest,digest(byteNetworkPolicy(network,bytePlan.expectedBytes)));
   assert.equal(f.receipts[0].bindingDigest,state.network.bindingDigest);
   assert.equal(f.receipts[0].socketAttempts,2);
   assert.equal(f.receipts[0].txBytes,1000);
  }
  assert.deepEqual(f.opened,['verifier','uploader','verifier']);
  assert.deepEqual(f.calls,['PUT','GET_EXACT_VERSION']);
 }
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


test('the supervisor can load without loading the role-only SDK',()=>{
 const entry=new URL('../evidence-storage/supervised-storage-attempt.mjs',import.meta.url).href;
 const code=`
  import {registerHooks} from 'node:module';
  registerHooks({resolve(specifier,context,next){
   if(specifier==='@aws-sdk/client-s3'||specifier==='@smithy/node-http-handler')
    throw Error('ROLE_SDK_IMPORTED');
   return next(specifier,context);
  }});
  const supervisor=await import(process.argv[1]);
  if(typeof supervisor.createSupervisedStorageAttempt!=='function')process.exit(1);
 `;
 const child=spawnSync(process.execPath,['--input-type=module','-e',code,entry],
  {encoding:'utf8',timeout:5000});
 assert.ifError(child.error);
 assert.equal(child.status,0,child.stderr);
});
