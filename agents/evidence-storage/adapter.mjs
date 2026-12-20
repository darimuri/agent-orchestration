// Stage A source-only uploader orchestration. Importing this module does nothing.
// API: createUploader({runtimeJSON,profileJSON,ownerJSON,uploader,attemptStore,
// clock}) returns async ({planJSON,attemptJSON,body:Uint8Array}). One attempt per
// factory; no reset/resend. See readback.mjs for injected capability/store duties.
// Store must retain original plan+anchor before dispatch; caller retains returned
// sanitized receipts under approved custody. Source buffers never go to disk.
// No real transport/credential provider is selected; the explicit role-bound
// capability must enforce TLS, exact-object IAM, no SDK retries, cancellation and
// OS resources independently. JSON declarations never authenticate that capability.
import { createHash } from 'node:crypto';
import { context, observation, version, binding, result, failure, refuse, capabilityCheck, knownObservation } from './readback.mjs';
export function createUploader({ runtimeJSON, profileJSON, ownerJSON, uploader, attemptStore, clock }) {
 let consumedLocally = false;
 return async ({ planJSON, attemptJSON, body }) => {
  let c; const receipts = {};
  try {
   c = context(runtimeJSON, profileJSON, ownerJSON, planJSON, attemptJSON, clock);
   capabilityCheck(uploader,c.runtime.uploader);
   if(!(body instanceof Uint8Array)||body.byteLength!==c.plan.expectedBytes||createHash('sha256').update(body).digest('hex')!==c.plan.expectedSha256)refuse('BODY_MISMATCH');
   // Consume locally before awaiting anything: concurrent callers cannot race.
   // External store must atomically consume BOTH IDs durably across processes;
   // unknown/timeout consumes the local attempt forever, without release/resume.
   if(consumedLocally)refuse('ATTEMPT_CONSUMED');
   consumedLocally=true;
   const payload=new Uint8Array(body);
   const consumed=await c.wait(()=>attemptStore.consume(Object.freeze({attemptId:c.plan.attemptId,nonce:c.plan.nonce,originalPlanDigest:c.attempt.originalPlanDigest,originalDeadlineMonotonicMs:c.plan.originalDeadlineMonotonicMs,planJSON,attemptJSON}),c.signal));
   if(consumed!==true)refuse('ATTEMPT_CONSUMED');
   // Bytes held in memory only; no retention headers or policy mutation. The
   // frozen plan is retained first by caller/store, ACK is constructed only later.
   const raw=await c.request(uploader,'uploader','PUT',null,payload,
    returned => { receipts.writerObservation=knownObservation(returned); });
   const ack=observation(raw,{status:{exact:200},versionId:'text',streamedBytes:'integer',streamedSha256:'digest',completeBody:{exact:true},mode:'text',retainUntilEpochMs:'integer'},c);
   version(ack.versionId);
   if(createHash('sha256').update(payload).digest('hex')!==c.plan.expectedSha256)refuse('BODY_MISMATCH');
   if(ack.streamedBytes!==c.plan.expectedBytes||ack.streamedSha256!==c.plan.expectedSha256)refuse('BODY_MISMATCH');
   if(ack.mode!=='COMPLIANCE'||ack.retainUntilEpochMs!==c.plan.retainUntilEpochMs)refuse('RETENTION_MISMATCH');
   receipts.writerObservation={status:ack.status,versionId:ack.versionId,streamedBytes:ack.streamedBytes,streamedSha256:ack.streamedSha256,mode:ack.mode,retainUntilEpochMs:ack.retainUntilEpochMs,tlsEvidenceDigest:ack.tls.evidenceDigest};
   receipts.ack={...binding(c,'uploader'),outcome:'ACKNOWLEDGED',versionId:ack.versionId,streamedBytes:ack.streamedBytes,streamedSha256:ack.streamedSha256,completeBody:true,mode:ack.mode,retainUntilEpochMs:ack.retainUntilEpochMs,tlsEvidenceDigest:ack.tls.evidenceDigest};
   return result([],receipts);
  }catch(e){return failure(e,receipts);}finally{c?.close();}
 };
}
