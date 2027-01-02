import { CLOCK_SCHEMA, PLAN_SCHEMA } from './contract.mjs';
import { decoded, digest, failure, frozen, result } from './readback.mjs';
import { createEvidenceRunner } from './runner.mjs';
import { createRuntimeBoundary } from './runtime-boundary.mjs';
import { validateStoragePreflight } from './storage-preflight.mjs';

const exact=value=>({exact:value});
const networkSchema={endpoint:'text',address:'text',maxTxBytes:'integer',maxRxBytes:'integer'};
const handoffSchema={
 originalPlanDigest:'digest',bootDigest:'digest',timeEvidenceDigest:'digest',networkBindingDigest:'digest',
 byteReceiptDigest:'digest',observedEpochMs:'integer',observedMonotonicMs:'integer',
};
const accountingSchema={
 handoffDigest:'digest',bootDigest:'digest',settledMonotonicMs:'integer',
 workerEmpty:exact(true),hostAccountingSettled:exact(true),domainsDisjoint:exact(true),
 workerCpuUsec:'integer',hostCpuUsec:'integer',evidenceDigest:'digest',
};
const unknown = (code,receipts) => result([{path:'supervisor',code}],receipts);

// Trusted host code supplies the watchdog, clock and role custody. A worker
// hands off evidence and exits before an independent collector can settle CPU.
export function createSupervisedStorageAttempt({
 runtimeJSON,profileJSON,ownerJSON,planJSON,attemptJSON,approvalJSON,networkJSON,evidenceJSON,
 clock,watchdog,uploadStore,readbackStore,
}) {
 let consumed=false;
 return async body=>{
  if(consumed)return failure(Error('ATTEMPT_CONSUMED'));
  consumed=true;
  let runResult;
  try {
   const initialClock=clock();
   const preflight=validateStoragePreflight({
    profileJSON,ownerJSON,planJSON,attemptJSON,approvalJSON,networkJSON,evidenceJSON,clockJSON:initialClock,
   });
   if(preflight.status!=='EVIDENCE_MATCHED_UNVERIFIED')return unknown('PREFLIGHT_REFUSED');
   const plan=decoded(planJSON,PLAN_SCHEMA);
   const initial=decoded(initialClock,CLOCK_SCHEMA);
   const network=decoded(networkJSON,networkSchema);
   const boundary=createRuntimeBoundary({watchdog,clock,plan,byteOnly:true,network});
   const run=createEvidenceRunner({runtimeJSON,profileJSON,ownerJSON,clock,uploadStore,readbackStore,boundary});
   runResult=await run({planJSON,attemptJSON,body});
   if(runResult.errors.length)return runResult;

   const state=boundary.snapshot();
   if(state.state!=='IDLE'||state.network?.sealed!==true||state.socketAttemptsObserved!==2||
    !runResult.receipts.byteReadback)return unknown('TEARDOWN_UNVERIFIED',runResult.receipts);
   const current=decoded(clock(),CLOCK_SCHEMA);
   if(current.bootDigest!==plan.bootDigest||current.timeEvidenceDigest!==initial.timeEvidenceDigest||
    current.nowEpochMs<initial.nowEpochMs||current.nowMonotonicMs<initial.nowMonotonicMs||
    current.nowMonotonicMs>=plan.originalDeadlineMonotonicMs)
    return unknown('HANDOFF_CLOCK_INVALID',runResult.receipts);
   const handoff={
    originalPlanDigest:digest(plan),bootDigest:plan.bootDigest,timeEvidenceDigest:initial.timeEvidenceDigest,
    networkBindingDigest:state.network.bindingDigest,byteReceiptDigest:digest(runResult.receipts.byteReadback),
    observedEpochMs:current.nowEpochMs,observedMonotonicMs:current.nowMonotonicMs,
   };
   return frozen({...runResult,consistency:'PENDING_ACCOUNTING',handoff});
  }catch{
   return unknown('SUPERVISOR_UNKNOWN',runResult?.receipts);
  }
 };
}

// Call outside the worker and host accounting domains. The collector must
// establish the measurement, identities and teardown independently.
export function validateFinalStorageAccounting({planJSON,handoffJSON,accountingJSON,clockJSON}={}) {
 try {
  const plan=decoded(planJSON,PLAN_SCHEMA);
  const handoff=decoded(handoffJSON,handoffSchema);
  const accounting=decoded(accountingJSON,accountingSchema);
  const clock=decoded(clockJSON,CLOCK_SCHEMA);
  if(handoff.originalPlanDigest!==digest(plan)||handoff.bootDigest!==plan.bootDigest||
   accounting.handoffDigest!==digest(handoff)||accounting.bootDigest!==plan.bootDigest||
   clock.bootDigest!==plan.bootDigest||clock.timeEvidenceDigest!==handoff.timeEvidenceDigest||
   handoff.observedEpochMs<plan.issuedEpochMs||clock.nowEpochMs<handoff.observedEpochMs||
   handoff.observedMonotonicMs<plan.issuedMonotonicMs||
   accounting.settledMonotonicMs<handoff.observedMonotonicMs||accounting.settledMonotonicMs>clock.nowMonotonicMs||
   clock.nowMonotonicMs>=plan.originalDeadlineMonotonicMs)
   return unknown('FINAL_ACCOUNTING_MISMATCH');
  const total=accounting.workerCpuUsec+accounting.hostCpuUsec;
  if(!Number.isSafeInteger(total)||total>2000000)return unknown('STORAGE_CPU_LIMIT');
  return frozen({...result(),finalAccounting:{...accounting,totalCpuUsec:total}});
 }catch{
  return unknown('FINAL_ACCOUNTING_UNAVAILABLE');
 }
}
