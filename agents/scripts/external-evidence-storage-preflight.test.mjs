import assert from 'node:assert/strict';
import test from 'node:test';
import { PROFILE_SCHEMA, PLAN_SCHEMA } from '../evidence-storage/contract.mjs';
import { byteNetworkPolicy } from '../evidence-storage/byte-network.mjs';
import { digest } from '../evidence-storage/readback.mjs';
import { validateStoragePreflight } from '../evidence-storage/storage-preflight.mjs';

const pin=char=>char.repeat(64);
function fill(schema) {
 if(schema==='digest')return pin('a');
 if(schema==='text')return 'fixture';
 if(schema==='integer')return 1;
 if(schema==='oid')return 'a'.repeat(40);
 if(Object.hasOwn(schema,'exact'))return structuredClone(schema.exact);
 return Object.fromEntries(Object.entries(schema).map(([name,child])=>[name,fill(child)]));
}
function fixture(){
 const network={endpoint:'https://evidence.test:18443',address:'127.0.0.1',maxTxBytes:262144,maxRxBytes:262144};
 const profile=fill(PROFILE_SCHEMA);
 Object.assign(profile,{endpoint:network.endpoint,bucket:'synthetic-evidence',prefix:'qualification/',validUntilEpochMs:99999});
 Object.assign(profile.retention,{minimumDays:30});
 Object.assign(profile.stream,{maximumBytes:131072,memoryBytes:67108864,deadlineMs:5000});
 Object.assign(profile.reader,{principalDigest:pin('b'),custodyDigest:pin('c')});
 Object.assign(profile.observer,{principalDigest:pin('b'),custodyDigest:pin('c')});
 const plan={...fill(PLAN_SCHEMA),profileDigest:digest(profile),bucket:profile.bucket,
  key:profile.prefix+pin('e')+'.evidence',attemptId:pin('e'),bootDigest:pin('d'),
  issuedEpochMs:900,issuedMonotonicMs:100,originalDeadlineMonotonicMs:190,expectedBytes:131072};
 const clock={bootDigest:plan.bootDigest,nowEpochMs:1000,nowMonotonicMs:140,timeEvidenceDigest:pin('a')};
 const planDigest=digest(plan),policyDigest=digest(byteNetworkPolicy(network,plan.expectedBytes));
 const owner={version:2,profileDigest:plan.profileDigest,endpoint:network.endpoint,bucket:profile.bucket,prefix:profile.prefix,
  caDigest:profile.tls.approvedCaDigest,originalValidityEpochMs:profile.validUntilEpochMs,
  uploaderPrincipalDigest:profile.uploader.principalDigest,uploaderCustodyDigest:profile.uploader.custodyDigest,
  readerPrincipalDigest:profile.reader.principalDigest,readerCustodyDigest:profile.reader.custodyDigest};
 const attempt={version:2,originalPlanDigest:planDigest,attemptsUsed:0,attemptId:plan.attemptId,nonce:plan.nonce,
  bootDigest:plan.bootDigest,originalIssuedEpochMs:plan.issuedEpochMs,
  originalIssuedMonotonicMs:plan.issuedMonotonicMs,originalDeadlineMonotonicMs:plan.originalDeadlineMonotonicMs};
 const common={originalPlanDigest:planDigest,bootDigest:plan.bootDigest,observedMonotonicMs:130,
  validUntilMonotonicMs:180,evidenceDigest:pin('f')};
 const evidence={
  supervisor:{...common,enforcementDigest:pin('a'),fallbackDigest:pin('b')},
  network:{...common,policyDigest,namespaceDigest:pin('a'),rulesetDigest:pin('b')},
  roles:{...common,uploaderPrincipalDigest:owner.uploaderPrincipalDigest,uploaderCustodyDigest:owner.uploaderCustodyDigest,
   readerPrincipalDigest:owner.readerPrincipalDigest,readerCustodyDigest:owner.readerCustodyDigest,isolationDigest:pin('b')},
  custody:{...common,networkCustodyDigest:pin('d'),finalCollectorDigest:pin('c')},
 };
 const approval={version:1,kind:'age70_storage_preflight',executionAuthorized:false,originalPlanDigest:planDigest,
  policyDigest,bootDigest:plan.bootDigest,deadlineMonotonicMs:plan.originalDeadlineMonotonicMs,
  evidence:Object.fromEntries(Object.entries(evidence).map(([name,value])=>[name,digest(value)]))};
 return {profile,owner,plan,attempt,approval,network,evidence,clock};
}
function args(f){return Object.fromEntries(Object.entries(f).map(([k,v])=>[k+'JSON',JSON.stringify(v)]));}
function check(f,status,code) {
 const r=validateStoragePreflight(args(f));
 assert.equal(r.status,status,JSON.stringify(r.errors));
 assert.equal(r.executionAuthorized,false);
 assert.equal(r.remoteQualification,'UNPROVEN');
 assert.equal(r.safeToResend,false);
 if(code)assert(r.errors.some(error=>error.code===code),JSON.stringify(r.errors));
}
test('matching sealed evidence stays unverified and grants no execution authority',()=>{
 check(fixture(),'EVIDENCE_MATCHED_UNVERIFIED');
});
test('missing custody, rule substitution and changed network policy are refused',()=>{
 for(const [change,code] of [
  [f=>delete f.evidence,'MISSING_EVIDENCE'],
  [f=>delete f.evidence.supervisor,'INVALID_EVIDENCE'],
  [f=>{f.evidence.network.namespaceDigest=pin('9');},'EVIDENCE_DIGEST_MISMATCH'],
  [f=>{f.evidence.network.rulesetDigest=pin('9');},'EVIDENCE_DIGEST_MISMATCH'],
  [f=>{f.network.address='127.0.0.2';},'NETWORK_POLICY_MISMATCH'],
  [f=>{f.network.maxRxBytes++;},'NETWORK_POLICY_MISMATCH'],
  [f=>{f.attempt.nonce=pin('9');},'ORIGINAL_ATTEMPT_MISMATCH'],
 ]){
  const f=fixture();change(f);check(f,'UNKNOWN',code);
 }
});
test('freshness, boot, and independent custody are checked even with matching approval hashes',()=>{
 for(const [change,code] of [
  [f=>{f.clock.nowMonotonicMs=190;},'ATTEMPT_EXPIRED_OR_CLOCK_CHANGED'],
  [f=>{f.clock.bootDigest=pin('9');},'ATTEMPT_EXPIRED_OR_CLOCK_CHANGED'],
  [f=>{f.evidence.roles.observedMonotonicMs=141;},'EVIDENCE_NOT_CURRENT'],
  [f=>{f.evidence.network.validUntilMonotonicMs=140;},'EVIDENCE_NOT_CURRENT'],
  [f=>{f.evidence.custody.networkCustodyDigest=f.profile.reader.custodyDigest;},'ROLE_OR_CUSTODY_MISMATCH'],
  [f=>{f.evidence.supervisor.validUntilMonotonicMs=191;},'EVIDENCE_BOUNDARY_MISMATCH'],
 ]){
  const f=fixture();change(f);
  for(const [name,value] of Object.entries(f.evidence))f.approval.evidence[name]=digest(value);
  check(f,'UNKNOWN',code);
 }
});
test('duplicate keys and caller assertions cannot substitute for approval',()=>{
 const input=args(fixture());
 input.approvalJSON=input.approvalJSON.replace('"version":1','"version":1,"version":1');
 assert.equal(validateStoragePreflight(input).status,'UNKNOWN');
 const f=fixture();f.approval.executionAuthorized=true;
 check(f,'UNKNOWN','INVALID_EVIDENCE');
});
