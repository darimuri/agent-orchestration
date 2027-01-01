// Linux, explicit pre-provisioned private per-authority root only. No import IO.
// A claim can NEVER be released/repaired/adopted. Root replacement/rollback/root
// access is outside these filesystem assumptions and needs independent custody.
import fs from 'node:fs';
import path from 'node:path';
import { parseContractJSON, PLAN_SCHEMA, ACK_SCHEMA, READBACK_SCHEMA, OWNER_SCHEMA, ATTEMPT_SCHEMA } from './contract.mjs';
import { BYTE_READBACK_SCHEMA, decoded, digest, knownObservation, version } from './readback.mjs';
const deny = () => { throw Error('CUSTODY_UNKNOWN'); };
const same = (a,b) => a.dev===b.dev && a.ino===b.ino;
const hashText = x => /^[a-f0-9]{64}$/.test(x) && !/^0+$/.test(x);
const NETWORK_RECEIPT = {
 version:{exact:1},originalPlanDigest:'digest',policyDigest:'digest',bindingDigest:'digest',
 namespaceDigest:'digest',rulesetDigest:'digest',instanceDigest:'digest',
 socketAttempts:'integer',txBytes:'integer',rxBytes:'integer',sealed:{exact:true},
 deadlineMonotonicMs:'integer',remoteQualification:{exact:'UNPROVEN'},
};
// result projection never persists arbitrary exception text, diagnostics or bodies.
export function receiptProjection(raw) {
 const r=parseContractJSON(raw); if(!r || !r.receipts || r.executionAuthorized!==false || r.safeToResend!==false || r.remoteQualification!=='UNPROVEN')deny();
 const out={version:2,executionAuthorized:false,remoteQualification:'UNPROVEN',safeToResend:false,receipts:{}};
 for(const [k,v] of Object.entries(r.receipts)) {
  if(k==='ack')out.receipts[k]=decoded(JSON.stringify(v),ACK_SCHEMA);
  else if(k==='readback')out.receipts[k]=decoded(JSON.stringify(v),READBACK_SCHEMA);
  else if(k==='byteReadback') {
   const receipt=decoded(JSON.stringify(v),BYTE_READBACK_SCHEMA);
   version(receipt.versionId);
   out.receipts[k]=receipt;
  }
  else if(k==='writerObservation'||k==='getObservation')out.receipts[k]=knownObservation(JSON.stringify(v));
  else if(k==='bodyObservation') {
   if(!Number.isSafeInteger(v.bytes)||v.bytes<0||v.bytes>4194304||!hashText(v.sha256)||typeof v.completeBody!=='boolean')deny();
   out.receipts[k]={bytes:v.bytes,sha256:v.sha256,completeBody:v.completeBody};
  } else if(k==='retentionObservation') {
   if(typeof v.versionId!=='string'||!/^[A-Za-z0-9._~-]{1,256}$/.test(v.versionId)||v.versionId==='null'||v.mode!=='COMPLIANCE'||!Number.isSafeInteger(v.retainUntilEpochMs)||v.retainUntilEpochMs<0)deny();
   out.receipts[k]={versionId:v.versionId,mode:v.mode,retainUntilEpochMs:v.retainUntilEpochMs};
  } else if(k==='configurationObservation') {
   if(!hashText(v.versioningEvidenceDigest)||!hashText(v.lockConfigEvidenceDigest))deny();
   out.receipts[k]={versioningEvidenceDigest:v.versioningEvidenceDigest,lockConfigEvidenceDigest:v.lockConfigEvidenceDigest};
  } else deny();
 }
 return out;
}
export function createCustodyStore({root,identity,stage,planJSON,attemptJSON,ownerJSON,networkApproval,
 networkClock,io=fs,checkpoint=()=>{}}) {
 if(!['UPLOAD','READBACK','NETWORK'].includes(stage)||typeof root!=='string'||!path.isAbsolute(root)||path.resolve(root)!==root||root==='/')deny();
 const plan=decoded(planJSON,PLAN_SCHEMA),anchor=decoded(attemptJSON,ATTEMPT_SCHEMA),owner=decoded(ownerJSON,OWNER_SCHEMA);
 // These must be supplied by a trusted custodian, not reconstructed from receipts.
 if(anchor.version!==2||anchor.attemptsUsed!==0||anchor.originalPlanDigest!==digest(plan)||anchor.attemptId!==plan.attemptId||anchor.nonce!==plan.nonce||owner.version!==2||owner.profileDigest!==plan.profileDigest||anchor.bootDigest!==plan.bootDigest||anchor.originalIssuedEpochMs!==plan.issuedEpochMs||anchor.originalIssuedMonotonicMs!==plan.issuedMonotonicMs||anchor.originalDeadlineMonotonicMs!==plan.originalDeadlineMonotonicMs)deny();
 if(!identity||!Number.isSafeInteger(identity.uid)||!Number.isSafeInteger(identity.gid)||!Number.isSafeInteger(identity.dev)||!Number.isSafeInteger(identity.ino))deny();
 const endpoint=new URL(owner.endpoint);if(endpoint.protocol!=='https:'||endpoint.origin!==owner.endpoint||endpoint.username||endpoint.password||owner.bucket!==plan.bucket||plan.key!==owner.prefix+plan.attemptId+'.evidence')deny();
 const approval=stage==='NETWORK'?decoded(networkApproval,{
  bindingDigest:'digest',policyDigest:'digest',namespaceDigest:'digest',rulesetDigest:'digest',
  maxTxBytes:'integer',maxRxBytes:'integer',
 }):undefined;
 if(approval&&(approval.maxTxBytes<=plan.expectedBytes||approval.maxRxBytes<=plan.expectedBytes||
  typeof networkClock!=='function'))deny();
 const original=JSON.stringify({version:2,stage,plan:parseContractJSON(planJSON),anchor,owner,
  ...(approval?{networkApproval:approval}:{})});if(Buffer.byteLength(original)>32768)deny();
 let consumed=false,claimed=false,receiptTried=false;
 function opened(fn) {
  let dir;
  try {
   for(let p=root;;p=path.dirname(p)){const s=io.lstatSync(p);if(!s.isDirectory()||s.isSymbolicLink())deny();if(p==='/')break;}
   dir=io.openSync(root,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW);
   const check=()=>{const a=io.fstatSync(dir),b=io.lstatSync(root);if(!same(a,b)||!same(a,identity)||a.uid!==identity.uid||a.gid!==identity.gid||(a.mode&0o7777)!==0o700)deny();};
   check();const result=fn(dir,check);check();return result;
  } catch {deny();} finally {if(dir!==undefined){try{io.closeSync(dir);}catch{deny();}}}
 }
 function createRecord(name,raw,signal,checkDeadline=()=>{}) {
  const checkTime=()=>{if(signal?.aborted)deny();checkDeadline();};
  checkTime();
  if(Buffer.byteLength(raw)>32768)deny();
  return opened((dir,check)=>{
   let fd;
   try {
    // Fixed filename under held directory descriptor: no caller key/path lookup.
    fd=io.openSync(`/proc/self/fd/${dir}/${name}`,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_RDWR|fs.constants.O_NOFOLLOW,0o600);
    checkpoint('created:'+name);io.fsyncSync(dir);checkpoint('reserved:'+name);
    const bytes=Buffer.from(raw);let offset=0;
    while(offset<bytes.length){checkTime();const n=io.writeSync(fd,bytes,offset,bytes.length-offset,offset);if(!Number.isInteger(n)||n<=0||n>bytes.length-offset)deny();offset+=n;checkpoint('write:'+name);}
    checkTime();io.fsyncSync(fd);checkpoint('file-sync:'+name);checkTime();
    const s=io.fstatSync(fd);if(!s.isFile()||s.nlink!==1||s.uid!==identity.uid||s.gid!==identity.gid||(s.mode&0o7777)!==0o600||s.size!==bytes.length)deny();
    const read=Buffer.alloc(bytes.length);let n=0;while(n<read.length){const count=io.readSync(fd,read,n,read.length-n,n);if(count<=0)deny();n+=count;}
    if(!read.equals(bytes))deny();checkpoint('readback:'+name);check();
    const named=io.lstatSync(`/proc/self/fd/${dir}/${name}`);if(!same(s,named)||named.nlink!==1)deny();
    const closing=fd;fd=undefined;io.closeSync(closing);checkpoint('close:'+name);io.fsyncSync(dir);checkpoint('directory-sync:'+name);
    checkTime();return true;
   } finally {if(fd!==undefined)io.closeSync(fd);}
  });
 }
 return Object.freeze({
  consume(record,signal) {
   if(consumed)deny();consumed=true; // consume local invocation even if FS fails
   if((record.stage??'UPLOAD')!==stage||record.attemptId!==plan.attemptId||record.nonce!==plan.nonce||record.originalPlanDigest!==anchor.originalPlanDigest)deny();
   if(stage==='UPLOAD'&&(record.planJSON!==planJSON||record.attemptJSON!==attemptJSON||record.originalDeadlineMonotonicMs!==plan.originalDeadlineMonotonicMs))deny();
   claimed=createRecord('claim.json',original,signal);return claimed;
  },
  persistResult(raw,signal) {
   if(stage==='NETWORK'||!claimed||receiptTried)deny();receiptTried=true;
   const result=receiptProjection(raw);
   for(const r of Object.values(result.receipts)) if(r.originalPlanDigest!==undefined && (r.originalPlanDigest!==anchor.originalPlanDigest||r.profileDigest!==plan.profileDigest||r.attemptId!==plan.attemptId||r.bucket!==plan.bucket||r.key!==plan.key))deny();
   const {ack,byteReadback}=result.receipts;
   if(byteReadback && (stage!=='READBACK'||byteReadback.principalDigest!==owner.readerPrincipalDigest||
    byteReadback.custodyDigest!==owner.readerCustodyDigest||byteReadback.versionId!==ack?.versionId||
    byteReadback.bytes!==plan.expectedBytes||byteReadback.sha256!==plan.expectedSha256))deny();
   return createRecord('receipt.json',JSON.stringify({version:2,stage,originalPlanDigest:anchor.originalPlanDigest,result}),signal);
  },
  persistNetworkReceipt(raw,signal) {
   if(stage!=='NETWORK'||!claimed||receiptTried)deny();receiptTried=true;
   const result=decoded(JSON.stringify(raw),NETWORK_RECEIPT);
   if(result.originalPlanDigest!==anchor.originalPlanDigest||result.socketAttempts>2||
    result.deadlineMonotonicMs!==plan.originalDeadlineMonotonicMs||!(signal instanceof AbortSignal)||
    result.txBytes>approval.maxTxBytes||result.rxBytes>approval.maxRxBytes||
    ['bindingDigest','policyDigest','namespaceDigest','rulesetDigest'].some(key=>result[key]!==approval[key]))deny();
   let last=plan.issuedMonotonicMs;
   const checkDeadline=()=>{
    const {bootDigest,nowMonotonicMs}=networkClock();
    if(bootDigest!==plan.bootDigest||!Number.isSafeInteger(nowMonotonicMs)||
     nowMonotonicMs<last||nowMonotonicMs>=plan.originalDeadlineMonotonicMs)deny();
    last=nowMonotonicMs;
   };
   return createRecord('receipt.json',JSON.stringify({version:2,stage,originalPlanDigest:anchor.originalPlanDigest,result}),signal,checkDeadline);
  }
 });
}
