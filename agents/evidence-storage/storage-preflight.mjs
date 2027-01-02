// Pure validation of a previously collected evidence packet. The caller
// supplies the original approval from trusted custody and the current clock.
import {
 ATTEMPT_SCHEMA, CLOCK_SCHEMA, OWNER_SCHEMA, PLAN_SCHEMA, PROFILE_SCHEMA, validateStoragePolicy,
} from './contract.mjs';
import { byteNetworkPolicy } from './byte-network.mjs';
import { decoded, digest, frozen } from './readback.mjs';

const exact = value => ({exact:value});
const pin = 'digest';
const approvalSchema = {
 version:exact(1), kind:exact('age70_storage_preflight'), executionAuthorized:exact(false),
 originalPlanDigest:pin, policyDigest:pin, bootDigest:pin, deadlineMonotonicMs:'integer',
 evidence:{supervisor:pin,network:pin,roles:pin,custody:pin},
};
const attestationSchema = {
 originalPlanDigest:pin, bootDigest:pin, observedMonotonicMs:'integer',
 validUntilMonotonicMs:'integer', evidenceDigest:pin,
};
const evidenceSchemas = {
 supervisor:{...attestationSchema, enforcementDigest:pin, fallbackDigest:pin},
 network:{...attestationSchema, policyDigest:pin, namespaceDigest:pin, rulesetDigest:pin},
 roles:{...attestationSchema, uploaderPrincipalDigest:pin, uploaderCustodyDigest:pin,
  readerPrincipalDigest:pin, readerCustodyDigest:pin, isolationDigest:pin},
 custody:{...attestationSchema, networkCustodyDigest:pin, finalCollectorDigest:pin},
};
const networkSchema = {endpoint:'text',address:'text',maxTxBytes:'integer',maxRxBytes:'integer'};

export function validateStoragePreflight({
 profileJSON,ownerJSON,planJSON,attemptJSON,approvalJSON,networkJSON,evidenceJSON,clockJSON,
}={}) {
 const errors=[];
 const invalid=(name,code)=>errors.push({path:name,code});
 const read=(raw,schema,name)=>{
  try{return decoded(raw,schema);}
  catch{invalid(name,raw===undefined?'MISSING_EVIDENCE':'INVALID_EVIDENCE');return null;}
 };
 const profile=read(profileJSON,PROFILE_SCHEMA,'profile');
 const owner=read(ownerJSON,OWNER_SCHEMA,'owner');
 const plan=read(planJSON,PLAN_SCHEMA,'plan');
 const attempt=read(attemptJSON,ATTEMPT_SCHEMA,'attempt');
 const approval=read(approvalJSON,approvalSchema,'approval');
 const network=read(networkJSON,networkSchema,'networkPolicy');
 const clock=read(clockJSON,CLOCK_SCHEMA,'clock');
 const evidence=read(evidenceJSON,evidenceSchemas,'evidence');
 let originalPlanDigest,policyDigest;
 if(plan){
  originalPlanDigest=digest(plan);
  if(plan.originalDeadlineMonotonicMs<=plan.issuedMonotonicMs||
   plan.originalDeadlineMonotonicMs-plan.issuedMonotonicMs>(profile?.stream.deadlineMs??60000))
   invalid('plan','INVALID_DEADLINE');
  if(clock&&(clock.bootDigest!==plan.bootDigest||clock.nowEpochMs<plan.issuedEpochMs||
   clock.nowMonotonicMs<plan.issuedMonotonicMs||clock.nowMonotonicMs>=plan.originalDeadlineMonotonicMs))
   invalid('clock','ATTEMPT_EXPIRED_OR_CLOCK_CHANGED');
  if(attempt&&(attempt.originalPlanDigest!==originalPlanDigest||attempt.attemptId!==plan.attemptId||
   attempt.nonce!==plan.nonce||attempt.bootDigest!==plan.bootDigest||
   attempt.originalIssuedEpochMs!==plan.issuedEpochMs||attempt.originalIssuedMonotonicMs!==plan.issuedMonotonicMs||
   attempt.originalDeadlineMonotonicMs!==plan.originalDeadlineMonotonicMs))
   invalid('attempt','ORIGINAL_ATTEMPT_MISMATCH');
  if(profile&&(plan.profileDigest!==digest(profile)||plan.bucket!==profile.bucket||
   plan.key!==profile.prefix+plan.attemptId+'.evidence'||plan.expectedBytes>profile.stream.maximumBytes))
   invalid('plan','PROFILE_SCOPE_MISMATCH');
  if(network){
   try{policyDigest=digest(byteNetworkPolicy(network,plan.expectedBytes));}
   catch{invalid('networkPolicy','INVALID_NETWORK_POLICY');}
  }
 }
 if(profile&&network&&profile.endpoint!==network.endpoint)invalid('networkPolicy','ENDPOINT_MISMATCH');
 if(profile&&owner&&clock&&validateStoragePolicy(profileJSON,ownerJSON,clockJSON).errors.length)
  invalid('profile','STORAGE_POLICY_REFUSED');
 if(approval&&plan&&(approval.originalPlanDigest!==originalPlanDigest||approval.bootDigest!==plan.bootDigest||
  approval.deadlineMonotonicMs!==plan.originalDeadlineMonotonicMs))invalid('approval','PLAN_BINDING_MISMATCH');
 if(approval&&policyDigest&&approval.policyDigest!==policyDigest)invalid('approval','NETWORK_POLICY_MISMATCH');
 if(evidence){
  for(const [name,entry] of Object.entries(evidence)){
   if(approval&&digest(entry)!==approval.evidence[name])invalid(name,'EVIDENCE_DIGEST_MISMATCH');
   if(plan&&(entry.originalPlanDigest!==originalPlanDigest||entry.bootDigest!==plan.bootDigest||
    entry.observedMonotonicMs<plan.issuedMonotonicMs||
    entry.validUntilMonotonicMs>plan.originalDeadlineMonotonicMs))invalid(name,'EVIDENCE_BOUNDARY_MISMATCH');
   if(clock&&(entry.observedMonotonicMs>clock.nowMonotonicMs||
    entry.validUntilMonotonicMs<=clock.nowMonotonicMs))invalid(name,'EVIDENCE_NOT_CURRENT');
  }
  if(policyDigest&&evidence.network.policyDigest!==policyDigest)invalid('network','NETWORK_POLICY_MISMATCH');
  const {roles,custody}=evidence;
  if(profile&&(roles.uploaderPrincipalDigest!==profile.uploader.principalDigest||
   roles.uploaderCustodyDigest!==profile.uploader.custodyDigest||
   roles.readerPrincipalDigest!==profile.reader.principalDigest||
   roles.readerCustodyDigest!==profile.reader.custodyDigest||
   [roles.uploaderCustodyDigest,roles.readerCustodyDigest].includes(custody.networkCustodyDigest)))
   invalid('roles','ROLE_OR_CUSTODY_MISMATCH');
 }
 return frozen({
  status:errors.length?'UNKNOWN':'EVIDENCE_MATCHED_UNVERIFIED', executionAuthorized:false,
  remoteQualification:'UNPROVEN', safeToResend:false, errors,
 });
}
