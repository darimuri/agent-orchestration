// Inert, credential-free admission. watchdog is trusted owner-supplied CODE,
// installed outside this package, not a JSON assertion or a Node timer.
// No built-in supervisor exists: absent external process-domain enforcement denies.
import {performance} from 'node:perf_hooks';
import {decoded,digest} from './readback.mjs';
import {bindRoleChannel} from './role-channel.mjs';
import {CLOCK_SCHEMA} from './contract.mjs';
import {byteNetworkPolicy} from './byte-network.mjs';
const deny=()=>{throw Error('RUNTIME_UNKNOWN');};
const operations=Object.freeze(['PUT','GET_EXACT_VERSION','GET_RETENTION_EXACT_VERSION','GET_BUCKET_VERSIONING','GET_BUCKET_LOCK_CONFIG']);
const roles=Object.freeze(['uploader','verifier','verifier','observer','observer']);
const byteRoles=Object.freeze(['verifier','uploader','verifier']);
const boundaries=new WeakSet();
export function isRuntimeBoundary(value){return boundaries.has(value);}
export function createRuntimeBoundary({watchdog,clock,plan,synthetic=false,byteOnly=false,network}) {
 if(typeof synthetic!=='boolean'||typeof byteOnly!=='boolean'||
  ((network!==undefined)!==(byteOnly&&!synthetic))||
  typeof clock!=='function'||!plan||typeof watchdog?.admitProcessDomain!=='function')deny();
 const operationCount=byteOnly?2:operations.length;
 plan=Object.freeze(structuredClone(plan));
 const start=decoded(clock(),CLOCK_SCHEMA);
 if(!Number.isSafeInteger(plan.issuedMonotonicMs)||plan.issuedMonotonicMs<0||!Number.isSafeInteger(plan.originalDeadlineMonotonicMs)||plan.originalDeadlineMonotonicMs<=plan.issuedMonotonicMs||start.bootDigest!==plan.bootDigest||start.nowMonotonicMs<plan.issuedMonotonicMs||start.nowMonotonicMs>=plan.originalDeadlineMonotonicMs||plan.originalDeadlineMonotonicMs-plan.issuedMonotonicMs>60000)deny();
 let last=start,domain,poisoned=false,permit=null,index=0,opened=false,closed=false,closing,socketAttemptsObserved=0;
 let pendingTransitions=0,ready=false;
 let bytePhase=0,byteRoleOpen=false,byteWorker,byteOriginal;
 const networkConfig=network===undefined?undefined:Object.freeze({...network});
 const networkPolicy=networkConfig===undefined?undefined:byteNetworkPolicy(networkConfig,plan.expectedBytes);
 const networkBinding=networkPolicy&&Object.freeze({
  ...networkPolicy,policyDigest:digest(networkPolicy),bootDigest:plan.bootDigest,originalPlanDigest:digest(plan),
  deadlineMonotonicMs:plan.originalDeadlineMonotonicMs,
 });
 const networkBindingDigest=networkBinding&&digest(networkBinding);
 let networkCounters=Object.freeze({txBytes:0,rxBytes:0,sealed:false});
 const workers=new WeakMap(),liveWorkers=new Set(),openedRoles=new Set();
 const realDeadline=performance.now()+plan.originalDeadlineMonotonicMs-start.nowMonotonicMs;
 const poison=()=>{if(poisoned)return;poisoned=true;try{domain?.abortAll()?.catch?.(()=>{});}catch{}};
 const check=(duringClose=false)=>{
  let t;try{t=decoded(clock(),CLOCK_SCHEMA);}catch{poison();deny();}
  if(performance.now()>=realDeadline||poisoned||(closed&&!duringClose)||t.bootDigest!==start.bootDigest||t.timeEvidenceDigest!==start.timeEvidenceDigest||t.nowEpochMs<last.nowEpochMs||t.nowMonotonicMs<last.nowMonotonicMs||t.nowMonotonicMs>=plan.originalDeadlineMonotonicMs){poison();deny();}last=t;
 };
 async function checkNetwork(attempts,sealed=false) {
  if(!networkBinding)return;
  const counters=await domain.networkSnapshot(networkBinding);
  check(sealed);
  if(counters?.bindingDigest!==networkBindingDigest||counters.enforced!==true||counters.refused!==false||counters.sealed!==sealed||
   counters.activeConnections!==0||counters.connectionAttempts!==attempts||
   counters.dnsRequests!==0||!Number.isSafeInteger(counters.txBytes)||!Number.isSafeInteger(counters.rxBytes)||
   counters.txBytes<networkCounters.txBytes||counters.rxBytes<networkCounters.rxBytes||
   counters.txBytes>networkPolicy.maxTxBytes||counters.rxBytes>networkPolicy.maxRxBytes||
   (attempts===0&&(counters.txBytes!==0||counters.rxBytes!==0)))deny();
  networkCounters=Object.freeze({txBytes:counters.txBytes,rxBytes:counters.rxBytes,sealed});
 }
 async function closeDomain() {
  if(permit||pendingTransitions)poison();
  for(const worker of liveWorkers){try{worker.close();}catch{poison();}}
  try{
   await domain?.abortAll();
   if(domain&&!poisoned){
    await checkNetwork(socketAttemptsObserved,true);
    if(networkBinding){
     const receipt=Object.freeze({version:1,originalPlanDigest:networkBinding.originalPlanDigest,
      policyDigest:networkBinding.policyDigest,bindingDigest:networkBindingDigest,
      deadlineMonotonicMs:plan.originalDeadlineMonotonicMs,remoteQualification:'UNPROVEN',
      socketAttempts:socketAttemptsObserved,...networkCounters});
     const remaining=Math.floor(Math.min(realDeadline-performance.now(),
      plan.originalDeadlineMonotonicMs-last.nowMonotonicMs));
     if(remaining<=0||await domain.persistNetworkReceipt(receipt,AbortSignal.timeout(remaining))!==true)deny();
     check(true);
    }
   }
  }catch{poison();}
  return api.snapshot();
 }
 const api=Object.freeze({
  byteOnly,
  checkEndpoint(endpoint){if(networkPolicy&&networkPolicy.endpoint!==endpoint)deny();},
  binding(){return JSON.stringify(plan);},
  async open() {
   if(opened){poison();deny();}opened=true;check();
   pendingTransitions++;
   try {
    if(networkBinding){
     if(typeof watchdog.readNetworkApproval!=='function')deny();
     const approval=await watchdog.readNetworkApproval(networkBinding.originalPlanDigest);
     check();
     if(approval?.originalPlanDigest!==networkBinding.originalPlanDigest||
      approval.policyDigest!==networkBinding.policyDigest)deny();
    }
    // The trusted adapter must validate REAL supervisor admission before returning
    // this live channel. Matching fields alone are explicitly not verification.
    domain=await watchdog.admitProcessDomain(Object.freeze({version:1,bootDigest:plan.bootDigest,issuedMonotonicMs:plan.issuedMonotonicMs,deadlineMonotonicMs:plan.originalDeadlineMonotonicMs,memoryBytes:67108864,includeParent:true,includeDescendants:true,synthetic}),poison);
    check();
    if(!domain||typeof domain.openRole!=='function'||typeof domain.abortAll!=='function'||
     (byteOnly&&typeof domain.reapRole!=='function')||
     typeof domain.verifyEnforcement!=='function'||await domain.verifyEnforcement()!==true)deny();
    check();
    if(domain.synthetic!==synthetic)deny();
    if(networkBinding){
     if(typeof domain.verifyNetworkEnforcement!=='function'||typeof domain.networkSnapshot!=='function'||
      typeof domain.persistNetworkReceipt!=='function'||
      await domain.verifyNetworkEnforcement(networkBinding)!==true)deny();
     check();
     await checkNetwork(0);
    }
    check();ready=true;return true;
   }catch{poison();try{await domain?.abortAll();}catch{}deny();}
   finally{pendingTransitions--;}
  },
  async role(role,original) {
   check();
   pendingTransitions++;
   try {
    if(!ready)deny();
    if(byteOnly){
     if(byteRoleOpen||byteRoles[bytePhase]!==role)deny();
     const {runtimeJSON,profileJSON,ownerJSON,planJSON,attemptJSON}=original;
     const originalBinding=JSON.stringify([runtimeJSON,profileJSON,ownerJSON,planJSON,attemptJSON]);
     if(planJSON!==JSON.stringify(plan)||(byteOriginal!==undefined&&originalBinding!==byteOriginal))deny();
     byteOriginal=originalBinding;byteRoleOpen=true;
    }else{
     if(!roles.includes(role)||openedRoles.has(role))deny();
     openedRoles.add(role);
    }
    const roleInput=networkBinding?Object.freeze({...original,network:networkConfig}):original;
    const channel=await domain.openRole(role,roleInput,poison);check();
    const worker=bindRoleChannel(channel,poison);liveWorkers.add(worker);
    if(byteOnly&&role==='verifier'){await worker.confirmByteOnly();check();}
    const handle=Object.freeze(Object.assign(function opaqueRole(){deny();},{toJSON(){deny();}}));
    workers.set(handle,{role,worker,channel});
    if(byteOnly)byteWorker=handle;
    return handle;
   }catch{poison();if(closed){try{await domain?.abortAll();}catch{}}deny();}
   finally{pendingTransitions--;}
  },
  async retireByteRole() {
   check();
   const handle=byteWorker, entry=workers.get(handle);
   if(!byteOnly||!entry||permit||bytePhase>=2||index!==bytePhase){poison();deny();}
   // Keep the next role blocked until the external adapter observes exit.
   byteWorker=undefined;workers.delete(handle);
   pendingTransitions++;
   try {
    entry.worker.close();
    if(await domain.reapRole(entry.channel)!==true)deny();
    check();liveWorkers.delete(entry.worker);
    bytePhase++;byteRoleOpen=false;
   }catch{poison();deny();}
   finally{pendingTransitions--;}
  },
  async request(worker,role,descriptor,options) {
   check();
   if(!ready||(byteOnly&&(byteWorker!==worker||bytePhase!==index+1))||workers.get(worker)?.role!==role||
    permit||index>=operationCount||roles[index]!==role||operations[index]!==descriptor?.operation){poison();deny();}
   // Take permit synchronously before any await. UNKNOWN never releases it.
   const active=Object.freeze({index:index++,role});permit=active;
   try {
    await checkNetwork(active.index);
    check();
    const response=await workers.get(worker).worker.request(descriptor,options);if(descriptor.operation!=='PUT')check();
    if(!response||typeof response.settle!=='function')deny();
    let finished=false;
    const finish=async()=>{
     if(finished){poison();deny();}finished=true;
     const facts=await response.settle();check();
     const keys=['version','state','socketAttempts','connected','closed','dispatches','synthetic'];
     if(!facts||Object.keys(facts).length!==keys.length||Object.keys(facts).some(k=>!keys.includes(k))||facts.version!==1||facts.state!=='TERMINAL'||facts.synthetic!==synthetic||facts.socketAttempts!==1||facts.dispatches!==1||!Number.isInteger(facts.connected)||facts.connected<0||facts.connected>1||!Number.isInteger(facts.closed)||facts.closed<1||facts.closed>2||permit!==active)deny();
     await checkNetwork(active.index+1);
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
  check(){check();},
  poison,
  snapshot(){return Object.freeze({version:1,state:poisoned?'UNKNOWN':permit?'BUSY':'IDLE',operationsUsed:index,
   socketAttemptsObserved,permitRetained:permit!==null,synthetic,...(networkBindingDigest?{
    network:Object.freeze({bindingDigest:networkBindingDigest,...networkCounters}),
   }:{})});},
  close(){closed=true;return closing??=Promise.resolve().then(closeDomain);}
 });
 boundaries.add(api);return api;
}
