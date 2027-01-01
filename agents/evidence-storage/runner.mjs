// One caller-owned authority, one durable upload claim, one readback claim.
// No credentials, process launching, filesystem, network or ambient discovery here.
import {createHash} from 'node:crypto';
import {createUploader} from './adapter.mjs';
import {createByteReadback,createReadback,context,failure,result} from './readback.mjs';
import {isRuntimeBoundary} from './runtime-boundary.mjs';
export function createEvidenceRunner({runtimeJSON,profileJSON,ownerJSON,clock,uploadStore,readbackStore,boundary}) {
 let used=false;
 return async ({planJSON,attemptJSON,body})=>{
  if(used)return failure(Error('ATTEMPT_CONSUMED'));used=true;
  let c,upload,readback,outcome;
  const unknown=()=>result([{path:'runner',code:'TRANSPORT_UNKNOWN'}],readback?.receipts??upload?.receipts??{});
  try {
   if(!isRuntimeBoundary(boundary))throw Error('TRANSPORT_UNKNOWN');
   c=context(runtimeJSON,profileJSON,ownerJSON,planJSON,attemptJSON,clock);
   boundary.checkEndpoint(c.profile.endpoint);
   if(boundary.binding()!==JSON.stringify(c.plan))throw Error('ORIGINAL_ATTEMPT_MISMATCH');
   if(!(body instanceof Uint8Array)||body.byteLength!==c.plan.expectedBytes||createHash('sha256').update(body).digest('hex')!==c.plan.expectedSha256)throw Error('BODY_MISMATCH');
   // Burn durable authority before external admission/worker startup. The adapter
   // receives a one-use view of this SAME claim, never a second claim or a reset.
   const claim=Object.freeze({attemptId:c.plan.attemptId,nonce:c.plan.nonce,originalPlanDigest:c.attempt.originalPlanDigest,originalDeadlineMonotonicMs:c.plan.originalDeadlineMonotonicMs,planJSON,attemptJSON});
   if(typeof uploadStore?.consume!=='function'||typeof uploadStore?.persistResult!=='function'||await c.wait(()=>uploadStore.consume(claim,c.signal))!==true)throw Error('CUSTODY_UNKNOWN');
   let handed=false;
   const claimedStore=Object.freeze({consume(record){if(handed||JSON.stringify(record)!==JSON.stringify(claim))throw Error('CUSTODY_UNKNOWN');handed=true;return true;},persistResult:(raw,signal)=>uploadStore.persistResult(raw,signal)});
   await c.wait(()=>boundary.open());
   const original=Object.freeze({runtimeJSON,profileJSON,ownerJSON,planJSON,attemptJSON});
   const capability=async role=>{
    const roleInput=boundary.byteOnly&&role==='verifier'?Object.freeze({...original,byteOnly:true}):original;
    const worker=await c.wait(()=>boundary.role(role,roleInput));
    const r=c.runtime[role];return Object.freeze({provider:Object.freeze({providerRef:r.providerRef,principalDigest:r.principalDigest,custodyDigest:r.custodyDigest}),transport:Object.freeze({transportRef:r.transportRef,request:(descriptor,options)=>boundary.request(worker,role,descriptor,options)})});
   };
   // Prove readiness before PUT, then release the preflight process. Readback
   // starts with a fresh verifier after the uploader has exited.
   if(boundary.byteOnly){
    await capability('verifier');
    await c.wait(()=>boundary.retireByteRole());
   }
   const uploader=await capability('uploader');
   upload=await createUploader({runtimeJSON,profileJSON,ownerJSON,clock,attemptStore:claimedStore,uploader})({planJSON,attemptJSON,body});
   if(upload.errors.length||!upload.receipts.ack){boundary.poison();outcome=upload;}
   else {
    boundary.check();
    if(boundary.byteOnly)await c.wait(()=>boundary.retireByteRole());
    const verifier=await capability('verifier');
    const observer=boundary.byteOnly?undefined:await capability('observer');
    const createVerifier=boundary.byteOnly?createByteReadback:createReadback;
    readback=await createVerifier({runtimeJSON,profileJSON,ownerJSON,clock,attemptStore:readbackStore,verifier,observer})({planJSON,attemptJSON,ackJSON:JSON.stringify(upload.receipts.ack)});
    if(readback.errors.length){boundary.poison();outcome=readback;}else{boundary.check();outcome=readback;}
   }
  }catch{boundary?.poison?.();outcome=unknown();}
  finally {
   try{if(c&&isRuntimeBoundary(boundary)){const state=await c.wait(()=>boundary.close());if(state.state==='UNKNOWN'&&!outcome?.errors.length)outcome=unknown();}}catch{if(!outcome?.errors.length)outcome=unknown();}
   c?.close();
  }
  return outcome??unknown();
 };
}
