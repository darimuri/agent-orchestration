// Inert, credential-free admission. watchdog is trusted owner-supplied CODE,
// installed outside this package, not a JSON assertion or a Node timer.
// No built-in supervisor exists: absent external process-domain enforcement denies.
import {performance} from 'node:perf_hooks';
import {decoded} from './readback.mjs';
import {bindRoleChannel} from './role-worker.mjs';
import {CLOCK_SCHEMA} from './contract.mjs';
const deny=()=>{throw Error('RUNTIME_UNKNOWN');};
const operations=Object.freeze(['PUT','GET_EXACT_VERSION','GET_RETENTION_EXACT_VERSION','GET_BUCKET_VERSIONING','GET_BUCKET_LOCK_CONFIG']);
const roles=Object.freeze(['uploader','verifier','verifier','observer','observer']);
const boundaries=new WeakSet();
export function isRuntimeBoundary(value){return boundaries.has(value);}
export function createRuntimeBoundary({watchdog,clock,plan,synthetic=false}) {
 if(typeof synthetic!=='boolean'||typeof clock!=='function'||!plan||typeof watchdog?.admitProcessDomain!=='function')deny();
 plan=Object.freeze(structuredClone(plan));
 const start=decoded(clock(),CLOCK_SCHEMA);
 if(!Number.isSafeInteger(plan.issuedMonotonicMs)||plan.issuedMonotonicMs<0||!Number.isSafeInteger(plan.originalDeadlineMonotonicMs)||plan.originalDeadlineMonotonicMs<=plan.issuedMonotonicMs||start.bootDigest!==plan.bootDigest||start.nowMonotonicMs<plan.issuedMonotonicMs||start.nowMonotonicMs>=plan.originalDeadlineMonotonicMs||plan.originalDeadlineMonotonicMs-plan.issuedMonotonicMs>60000)deny();
 let last=start,domain,poisoned=false,permit=null,index=0,opened=false,socketAttemptsObserved=0;
 const workers=new WeakMap(),liveWorkers=new Set(),openedRoles=new Set();
 const realDeadline=performance.now()+plan.originalDeadlineMonotonicMs-start.nowMonotonicMs;
 const poison=()=>{if(poisoned)return;poisoned=true;try{domain?.abortAll()?.catch?.(()=>{});}catch{}};
 const check=()=>{
  let t;try{t=decoded(clock(),CLOCK_SCHEMA);}catch{poison();deny();}
  if(performance.now()>=realDeadline||poisoned||t.bootDigest!==start.bootDigest||t.timeEvidenceDigest!==start.timeEvidenceDigest||t.nowEpochMs<last.nowEpochMs||t.nowMonotonicMs<last.nowMonotonicMs||t.nowMonotonicMs>=plan.originalDeadlineMonotonicMs){poison();deny();}last=t;
 };
 const api=Object.freeze({
  binding(){return JSON.stringify(plan);},
  async open() {
   if(opened){poison();deny();}opened=true;check();
   try {
    // The trusted adapter must validate REAL supervisor admission before returning
    // this live channel. Matching fields alone are explicitly not verification.
    domain=await watchdog.admitProcessDomain(Object.freeze({version:1,bootDigest:plan.bootDigest,issuedMonotonicMs:plan.issuedMonotonicMs,deadlineMonotonicMs:plan.originalDeadlineMonotonicMs,memoryBytes:67108864,includeParent:true,includeDescendants:true,synthetic}),poison);
    if(!domain||typeof domain.openRole!=='function'||typeof domain.abortAll!=='function'||typeof domain.verifyEnforcement!=='function'||await domain.verifyEnforcement()!==true)deny();
    if(domain.synthetic!==synthetic)deny();check();return true;
   }catch{poison();try{domain?.abortAll()?.catch?.(()=>{});}catch{}deny();}
  },
  async role(role,original) {
   check();if(!domain||!roles.includes(role)||openedRoles.has(role)){poison();deny();}openedRoles.add(role);
   try {const channel=await domain.openRole(role,original,poison);check();const worker=bindRoleChannel(channel,poison);liveWorkers.add(worker);const handle=Object.freeze(Object.assign(function opaqueRole(){deny();},{toJSON(){deny();}}));workers.set(handle,{role,worker});return handle;}catch{poison();deny();}
  },
  async request(worker,role,descriptor,options) {
   check();
   if(!domain||workers.get(worker)?.role!==role||permit||index>=5||roles[index]!==role||operations[index]!==descriptor?.operation){poison();deny();}
   // Take permit synchronously before any await. UNKNOWN never releases it.
   const active=Object.freeze({index:index++,role});permit=active;
   try {
    const response=await workers.get(worker).worker.request(descriptor,options);if(descriptor.operation!=='PUT')check();
    if(!response||typeof response.settle!=='function')deny();
    let finished=false;
    const finish=async()=>{
     if(finished){poison();deny();}finished=true;
     const facts=await response.settle();check();
     const keys=['version','state','socketAttempts','connected','closed','dispatches','synthetic'];
     if(!facts||Object.keys(facts).length!==keys.length||Object.keys(facts).some(k=>!keys.includes(k))||facts.version!==1||facts.state!=='TERMINAL'||facts.synthetic!==synthetic||facts.socketAttempts!==1||facts.dispatches!==1||!Number.isInteger(facts.connected)||facts.connected<0||facts.connected>1||!Number.isInteger(facts.closed)||facts.closed<1||facts.closed>2||permit!==active)deny();
     socketAttemptsObserved+=facts.socketAttempts;permit=null;
    };
    const value=response.value;
    if(descriptor.operation==='GET_EXACT_VERSION') {
     const source=value?.body;
     if(!source?.[Symbol.asyncIterator])deny();
     return {metadataJSON:value.metadataJSON,body:(async function*(){let complete=false;try{for await(const chunk of source){check();yield chunk;}await finish();complete=true;}finally{if(!complete){poison();try{await source.return?.();}catch{}}}})()};
    }
    try{await finish();}catch{poison();if(descriptor.operation!=='PUT')throw Error('RUNTIME_UNKNOWN');}return value;
   }catch{poison();deny();}
  },
  check,
  poison,
  snapshot(){return Object.freeze({version:1,state:poisoned?'UNKNOWN':permit?'BUSY':'IDLE',operationsUsed:index,socketAttemptsObserved,permitRetained:permit!==null,synthetic});},
  async close(){if(permit)poison();for(const worker of liveWorkers){try{worker.close();}catch{poison();}}try{await domain?.abortAll();}catch{poison();}return api.snapshot();}
 });
 boundaries.add(api);return api;
}
