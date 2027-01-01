// Inert orchestration. Injected capabilities are trusted code, never JSON authentication.
// The optional concrete SDK provider remains externally unqualified; no ambient IO.
// OS isolation, effective IAM, TLS implementation, CPU/RSS enforcement and durable
// nonce custody must be independently qualified before any owner-run live gate.
import { createHash } from 'node:crypto';
import { parseContractJSON, validateStoragePolicy, validateStorageReceipt, PLAN_SCHEMA, ACK_SCHEMA } from './contract.mjs';
export const canonical = v => JSON.stringify(v && typeof v === 'object' ? Array.isArray(v) ? v.map(x => JSON.parse(canonical(x))) : Object.fromEntries(Object.keys(v).sort().map(k => [k, JSON.parse(canonical(v[k]))])) : v);
export const digest = v => createHash('sha256').update(canonical(v)).digest('hex');
export const frozen = v => { if (v && typeof v === 'object') { Object.values(v).forEach(frozen); Object.freeze(v); } return v; };
const exact = v => ({ exact: v });
const ref = { providerRef: 'digest', transportRef: 'digest', principalDigest: 'digest', custodyDigest: 'digest' };
export const RUNTIME_SCHEMA = frozen({ version: exact(2), stage: exact('SOURCE_ONLY'), executionAuthorized: exact(false),
 sourceCommit: 'oid', sourceTree: 'oid', qualifiedSourceDigest: 'digest',
 uploader: ref, verifier: ref, observer: ref,
 transport: { automaticRetries: exact(0), redirects: exact(false), defaultCredentialChain: exact(false),
  verifyCertificate: exact(true), verifyHostname: exact(true), approvedCaDigest: 'digest',
  maxConnections: exact(1), maxCalls: exact(5), maxChunkBytes: exact(65536), overheadBytes: exact(33554432),
  isolatedMemoryEnforcement: exact(true), cancellationRequired: exact(true) }
});
export function refuse(code) { throw Error(code); }
export function inspect(v, s, path = 'input', errors = []) {
 if (v === undefined || v === null) {
  if (s && typeof s === 'object' && !Object.hasOwn(s, 'exact')) for (const [k, child] of Object.entries(s)) inspect(undefined, child, path + '.' + k, errors);
  else errors.push({ path, code: 'MISSING_OR_UNKNOWN' });
 } else if (s === 'integer') { if (!Number.isSafeInteger(v) || v < 0 || Object.is(v, -0)) errors.push({ path, code: 'INVALID_INTEGER' }); }
 else if (s === 'digest' || s === 'oid') { if (typeof v !== 'string' || !(s === 'oid' ? /^[a-f0-9]{40}$/ : /^[a-f0-9]{64}$/).test(v) || /^0+$/.test(v)) errors.push({ path, code: 'INVALID_DIGEST' }); }
 else if (s === 'text') { if (typeof v !== 'string' || !v.length || v.length > 1024 || /[\x00-\x20\x7f]/.test(v)) errors.push({ path, code: 'INVALID_TEXT' }); }
 else if (Object.hasOwn(s, 'exact')) { if (canonical(v) !== canonical(s.exact)) errors.push({ path, code: 'POLICY_EXPANSION' }); }
 else if (Object.hasOwn(s, 'oneOf')) { if (!s.oneOf.includes(v)) errors.push({path,code:'INVALID_OUTCOME'}); }
 else if (typeof v !== 'object' || Array.isArray(v)) errors.push({ path, code: 'EXPECTED_OBJECT' });
 else { for (const k of Object.keys(v)) if (!Object.hasOwn(s, k)) errors.push({ path, code: 'UNKNOWN_PROPERTY' }); for (const [k, child] of Object.entries(s)) inspect(v[k], child, path + '.' + k, errors); }
 return errors;
}
const schemaFailures = new WeakSet();
export function decoded(raw, schema) {
 let v; try { v = parseContractJSON(raw); } catch { refuse('INVALID_JSON_OR_BOUND'); }
 const errors = inspect(v, schema); if (errors.length) { const e = Error('SCHEMA_REFUSAL'); e.refusals = errors; schemaFailures.add(e); throw e; } return v;
}
const CLOCK = { nowEpochMs: 'integer', nowMonotonicMs: 'integer', bootDigest: 'digest', timeEvidenceDigest: 'digest' };
const ATTEMPT = { version: exact(2), originalPlanDigest: 'digest', attemptId: 'digest', nonce: 'digest', bootDigest: 'digest', originalIssuedEpochMs: 'integer', originalIssuedMonotonicMs: 'integer', originalDeadlineMonotonicMs: 'integer', attemptsUsed: exact(0) };
export function result(errors = [], receipts = {}) { return frozen({ consistency: errors.length ? 'UNKNOWN_NONACCEPTANCE' : 'MATCHED_UNVERIFIED',
 executionAuthorized: false, remoteQualification: 'UNPROVEN', safeToResend: false,
 observationSource: 'INJECTED_TRANSPORT_UNAUTHENTICATED', errors, receipts,
 blockers: ['SELECTED_TRANSPORT_AND_PEER_NOT_EXTERNALLY_QUALIFIED', 'PROVIDER_TLS_IAM_OS_RESOURCE_AND_DURABLE_ATTEMPT_CUSTODY_UNPROVEN', 'NO_LIVE_QUALIFICATION_OR_AGE70_AUTHORITY'] }); }
export function failure(e, receipts = {}) {
 const allowed = new Set(['INVALID_JSON_OR_BOUND','SCHEMA_REFUSAL','RUNTIME_BINDING','SOURCE_MISMATCH','ORIGINAL_ATTEMPT_MISMATCH','DEADLINE_OR_CLOCK','POLICY_REFUSAL','PLAN_SCOPE','RESOURCE_BOUND','CUSTODY_SUBSTITUTION','ATTEMPT_CONSUMED','TRANSPORT_UNKNOWN','TLS_OBSERVATION','STATUS_UNKNOWN','VERSION_REQUIRED','BODY_MISMATCH','CONFIG_MISMATCH','RETENTION_MISMATCH','RECEIPT_REFUSAL','CUSTODY_UNKNOWN']);
 return result(schemaFailures.has(e) ? e.refusals : [{ path: 'adapter', code: allowed.has(e?.message) ? e.message : 'TRANSPORT_UNKNOWN' }], receipts);
}
// Profile/owner/plan are immutable raw JSON; all syntax and scope checks precede IO.
export function context(runtimeJSON, profileJSON, ownerJSON, planJSON, attemptJSON, clock) {
 const runtime = frozen(decoded(runtimeJSON, RUNTIME_SCHEMA)), profile = parseContractJSON(profileJSON), plan = decoded(planJSON, PLAN_SCHEMA), attempt = decoded(attemptJSON, ATTEMPT);
 const initial = decoded(clock(), CLOCK);
 if (validateStoragePolicy(profileJSON, ownerJSON, JSON.stringify(initial)).errors.length) refuse('POLICY_REFUSAL');
 if (runtime.qualifiedSourceDigest !== profile.qualifiedSourceDigest || runtime.transport.approvedCaDigest !== profile.tls.approvedCaDigest) refuse('RUNTIME_BINDING');
 if (runtime.sourceCommit !== plan.sourceCommit || runtime.sourceTree !== plan.sourceTree) refuse('SOURCE_MISMATCH');
 for (const [r, p] of [['uploader','uploader'],['verifier','reader'],['observer','observer']]) for (const k of ['principalDigest','custodyDigest']) if (runtime[r][k] !== profile[p][k]) refuse('CUSTODY_SUBSTITUTION');
 for (const r of ['verifier','observer']) for (const k of ['providerRef','transportRef','principalDigest','custodyDigest']) if (runtime.uploader[k] === runtime[r][k]) refuse('CUSTODY_SUBSTITUTION');
 if (plan.profileDigest !== digest(profile) || plan.bucket !== profile.bucket || plan.key !== profile.prefix + plan.attemptId + '.evidence' || !plan.expectedBytes || plan.expectedBytes > profile.stream.maximumBytes) refuse('PLAN_SCOPE');
 if (profile.stream.memoryBytes < runtime.transport.overheadBytes + 2 * plan.expectedBytes + 2 * runtime.transport.maxChunkBytes) refuse('RESOURCE_BOUND');
 const bindings = { originalPlanDigest: digest(plan), attemptId: plan.attemptId, nonce: plan.nonce, bootDigest: plan.bootDigest, originalIssuedEpochMs: plan.issuedEpochMs, originalIssuedMonotonicMs: plan.issuedMonotonicMs, originalDeadlineMonotonicMs: plan.originalDeadlineMonotonicMs };
 for (const [k,v] of Object.entries(bindings)) if (attempt[k] !== v) refuse('ORIGINAL_ATTEMPT_MISMATCH');
 let lastEpoch = initial.nowEpochMs, lastMono = initial.nowMonotonicMs;
 const checkClock = () => {
  const c = decoded(clock(), CLOCK);
  if (c.bootDigest !== plan.bootDigest || c.nowEpochMs < lastEpoch || c.nowMonotonicMs < lastMono || c.nowEpochMs < plan.issuedEpochMs || c.nowMonotonicMs < plan.issuedMonotonicMs || c.nowMonotonicMs >= plan.originalDeadlineMonotonicMs || plan.originalDeadlineMonotonicMs <= plan.issuedMonotonicMs || plan.originalDeadlineMonotonicMs - plan.issuedMonotonicMs > profile.stream.deadlineMs || c.nowEpochMs >= profile.validUntilEpochMs || c.timeEvidenceDigest !== profile.retention.clockEvidenceDigest) refuse('DEADLINE_OR_CLOCK');
  lastEpoch = c.nowEpochMs; lastMono = c.nowMonotonicMs; return c;
 };
 checkClock();
 frozen(profile); frozen(plan); frozen(attempt);
 const controller = new AbortController();
 // One original real-time budget, including attempt consumption and all overhead.
 const remaining = plan.originalDeadlineMonotonicMs - initial.nowMonotonicMs;
 let timer; const timeout = new Promise((_, reject) => { timer = setTimeout(() => { controller.abort(); reject(Error('DEADLINE_OR_CLOCK')); }, remaining); });
 let calls = 0;
 // Record bounded returned observations before a post-response clock refusal.
 // This hook retains reconciliation metadata only; it cannot authorize acceptance.
 const wait = async (fn, onReturned) => { checkClock(); const v = await Promise.race([Promise.resolve().then(fn), timeout]); onReturned?.(v); checkClock(); return v; };
 const request = async (capability, role, operation, versionId = null, body = undefined, onReturned) => {
  const operations={uploader:['PUT'],verifier:['GET_EXACT_VERSION','GET_RETENTION_EXACT_VERSION'],observer:['GET_BUCKET_VERSIONING','GET_BUCKET_LOCK_CONFIG']};
  if (!operations[role]?.includes(operation)) refuse('PLAN_SCOPE');
  if (role==='verifier') version(versionId); else if(versionId!==null) refuse('PLAN_SCOPE');
  if (operation!=='PUT' && body!==undefined) refuse('PLAN_SCOPE');
  capabilityCheck(capability, runtime[role]);
  if (++calls > (role === 'uploader' ? 1 : 4)) refuse('RESOURCE_BOUND');
  const descriptor = frozen({ operation, endpoint: profile.endpoint, bucket: profile.bucket,
   key: operation.startsWith('GET_BUCKET_') ? null : plan.key, versionId,
   providerRef: runtime[role].providerRef, transportRef: runtime[role].transportRef,
   principalDigest: runtime[role].principalDigest, custodyDigest: runtime[role].custodyDigest,
   caDigest: profile.tls.approvedCaDigest, verifyCertificate: true, verifyHostname: true,
   redirects: false, retries: 0, maxConnections: 1, maxResponseBytes: operation === 'GET_EXACT_VERSION' ? plan.expectedBytes : 8192,
   originalDeadlineMonotonicMs: plan.originalDeadlineMonotonicMs,
   contentLength: operation === 'PUT' ? plan.expectedBytes : null, ifNoneMatch: operation === 'PUT' ? '*' : null });
  // Role-bound transport owns its provider. It returns sanitized observations only;
  // it must not hand credentials to adapter/caller or invoke another role's provider.
  return wait(() => capability.transport.request(descriptor, { signal: controller.signal, body, provider: capability.provider }), onReturned);
 };
 return { runtime, profile, plan, attempt, checkClock, wait, request, signal: controller.signal,
  close: () => { clearTimeout(timer); controller.abort(); }, profileJSON, ownerJSON, planJSON, attemptJSON };
}
// Provider objects are opaque role-bound capabilities, never credential values.
// Matching references are necessary, not proof of OS custody or effective IAM.
export function capabilityCheck(capability, expected) {
 if (!capability || !capability.provider || !capability.transport || typeof capability.transport.request !== 'function') refuse('CUSTODY_SUBSTITUTION');
 for (const k of ['providerRef','principalDigest','custodyDigest']) if (capability.provider[k] !== expected[k]) refuse('CUSTODY_SUBSTITUTION');
 if (capability.transport.transportRef !== expected.transportRef) refuse('CUSTODY_SUBSTITUTION');
}
export function validateAck(raw, c) {
 const ack = decoded(raw, ACK_SCHEMA); version(ack.versionId);
 const expected = {...binding(c,'uploader'), outcome:'ACKNOWLEDGED', streamedBytes:c.plan.expectedBytes,
  streamedSha256:c.plan.expectedSha256, completeBody:true};
 for (const [k,v] of Object.entries(expected)) if (ack[k] !== v) refuse('RECEIPT_REFUSAL');
 return frozen(ack);
}
const TLS = { endpoint: 'text', caDigest: 'digest', hostname: 'text', chainVerified: exact(true), hostnameVerified: exact(true), redirected: exact(false), evidenceDigest: 'digest' };
// Keep only bounded nonsecret receipt fields, including a known failure status.
export function knownObservation(raw) {
 const out = {}; try {
  if (typeof raw !== 'string' || Buffer.byteLength(raw)>8192) return out;
  const v=parseContractJSON(raw);
  if (Number.isInteger(v?.status) && v.status>=100 && v.status<=599) out.status=v.status;
  if (typeof v?.versionId==='string' && /^[A-Za-z0-9._~-]{1,256}$/.test(v.versionId) && v.versionId!=='null') out.versionId=v.versionId;
  for (const k of ['streamedBytes','contentLength']) if (Number.isSafeInteger(v?.[k]) && v[k]>=0 && v[k]<=4194304) out[k]=v[k];
 } catch {} return out;
}
export function observation(raw, schema, c) {
 if (typeof raw !== 'string' || Buffer.byteLength(raw) > 8192) refuse('RESOURCE_BOUND');
 const v = decoded(raw, { ...schema, tls: TLS });
 if (v.tls.endpoint !== c.profile.endpoint || v.tls.caDigest !== c.profile.tls.approvedCaDigest || v.tls.hostname !== new URL(c.profile.endpoint).hostname) refuse('TLS_OBSERVATION'); return v;
}
export function version(v) { if (typeof v !== 'string' || !/^[A-Za-z0-9._~-]{1,256}$/.test(v) || v === 'null') refuse('VERSION_REQUIRED'); return v; }
export function binding(c, role) { const p = c.plan, r = c.runtime[role]; return { version: 2, originalPlanDigest: digest(p), profileDigest: p.profileDigest, attemptId: p.attemptId, principalDigest: r.principalDigest, custodyDigest: r.custodyDigest, bucket: p.bucket, key: p.key }; }
export const BYTE_READBACK_SCHEMA = frozen({
 version: exact(2), originalPlanDigest: 'digest', profileDigest: 'digest',
 attemptId: 'digest', principalDigest: 'digest', custodyDigest: 'digest',
 bucket: 'text', key: 'text', outcome: exact('BYTE_MATCH_ONLY'),
 versionId: 'text', bytes: 'integer', sha256: 'digest', completeBody: exact(true),
 tlsEvidenceDigest: 'digest',
});
// API: createReadback({runtimeJSON,profileJSON,ownerJSON,verifier,observer,
// attemptStore,clock}) returns async ({planJSON,attemptJSON,ackJSON}). Each factory
// is single-use. clock returns bounded raw CLOCK JSON. attemptStore.consume must
// durably retain the original authority, atomically burn its attempt AND nonce
// before returning true, and reject restart/replay/new-key substitutions. Readback
// has a separate stage-scoped consume ledger. No raw body is persisted.
// Capability shape: {provider:{providerRef,principalDigest,custodyDigest,...},
// transport:{transportRef,request(descriptor,{signal,body,provider})}}. Providers
// remain opaque; request must honor cancellation/connection/response byte limits,
// validate the actual TLS chain+hostname against the approved CA, enforce exact
// action/resource IAM, and disable retries/default chains. No selected transport
// or custody proof exists here: these are Stage B/C qualification obligations.
// Original plan/anchor/ACK must remain under independently approved caller custody.
// Independent factory receives verifier/observer capability only, never uploader.
// No reconciliation/list/retry API. Caller retains original plan and known ACK.
export function createReadback(options) {
 return readbackFactory(options, false);
}

// Source-only, injected byte verifier for disconnected qualification. Deliberately
// not selected by the production-shaped runner, worker or SDK provider.
export function createByteReadback(options) {
 return readbackFactory(options, true);
}

function readbackFactory({ runtimeJSON, profileJSON, ownerJSON, verifier, observer, attemptStore, clock }, byteOnly) {
 let consumedLocally = false;
 return async ({ planJSON, attemptJSON, ackJSON }) => {
  let c, bodyHash, readBytes=0; const receipts = {};
  let claimed=false;
  const finish=async r=>{
   if(!claimed)return r;
   try{if(await c.wait(()=>attemptStore.persistResult(JSON.stringify(r),c.signal))!==true)refuse('CUSTODY_UNKNOWN');return r;}
   catch{return result([...r.errors,{path:'custody',code:'CUSTODY_UNKNOWN'}],r.receipts);}
  };
  try {
   c = context(runtimeJSON, profileJSON, ownerJSON, planJSON, attemptJSON, clock);
   if(typeof attemptStore?.consume!=='function'||typeof attemptStore?.persistResult!=='function')refuse('CUSTODY_UNKNOWN');
   capabilityCheck(verifier,c.runtime.verifier);
   if (!byteOnly) {
    capabilityCheck(observer,c.runtime.observer);
    if (verifier.provider === observer.provider && c.runtime.verifier.providerRef !== c.runtime.observer.providerRef) refuse('CUSTODY_SUBSTITUTION');
   }
   const ack = validateAck(ackJSON,c);
   receipts.ack=ack; if(consumedLocally) refuse('ATTEMPT_CONSUMED'); consumedLocally=true;
   if(await c.wait(()=>attemptStore.consume(Object.freeze({stage:'READBACK',attemptId:c.plan.attemptId,nonce:c.plan.nonce,originalPlanDigest:c.attempt.originalPlanDigest}),c.signal))!==true)refuse('ATTEMPT_CONSUMED');claimed=true;
   const get = await c.request(verifier,'verifier','GET_EXACT_VERSION',ack.versionId,undefined,
    returned => { receipts.getObservation=knownObservation(returned?.metadataJSON); });
   const objectMetadata = {status:exact(200),versionId:'text',contentLength:'integer'};
   const meta = observation(get?.metadataJSON, byteOnly ? objectMetadata : {
    ...objectMetadata, creationUpperBoundEpochMs:'integer', creationEvidenceDigest:'digest',
   },c);
   if(version(meta.versionId)!==ack.versionId || meta.contentLength!==c.plan.expectedBytes) refuse('BODY_MISMATCH');
   const iterator=get.body?.[Symbol.asyncIterator]?.(); if(!iterator) refuse('BODY_MISMATCH');
   receipts.getObservation={versionId:meta.versionId,contentLength:meta.contentLength,tlsEvidenceDigest:meta.tls.evidenceDigest};
   const hash=createHash('sha256'); bodyHash=hash; let bytes=0, chunks=0;
   for(;;){ const item=await c.wait(()=>iterator.next()); if(item.done)break;
    const chunk=item.value;if(!(chunk instanceof Uint8Array)||!chunk.byteLength||chunk.byteLength>c.runtime.transport.maxChunkBytes||++chunks>1024)refuse('RESOURCE_BOUND');
    bytes+=chunk.byteLength;if(bytes>c.plan.expectedBytes)refuse('RESOURCE_BOUND');hash.update(chunk);readBytes=bytes;
   }
   const sha256=hash.digest('hex'); receipts.bodyObservation={bytes,sha256,completeBody:true}; if(bytes!==c.plan.expectedBytes||sha256!==c.plan.expectedSha256)refuse('BODY_MISMATCH');
   if (byteOnly) {
    receipts.byteReadback = {
     ...binding(c,'verifier'), outcome:'BYTE_MATCH_ONLY', versionId:meta.versionId,
     bytes, sha256, completeBody:true, tlsEvidenceDigest:meta.tls.evidenceDigest,
    };
    return await finish(result([],receipts));
   }
   const retention=observation(await c.request(verifier,'verifier','GET_RETENTION_EXACT_VERSION',ack.versionId),{status:{exact:200},versionId:'text',mode:'text',retainUntilEpochMs:'integer'},c);
   if(retention.versionId!==ack.versionId||retention.mode!=='COMPLIANCE'||meta.creationEvidenceDigest!==c.profile.retention.creationEvidenceDigest||meta.creationUpperBoundEpochMs>c.checkClock().nowEpochMs||!Number.isSafeInteger(meta.creationUpperBoundEpochMs+c.profile.retention.minimumDays*86400000)||retention.retainUntilEpochMs<meta.creationUpperBoundEpochMs+c.profile.retention.minimumDays*86400000||retention.retainUntilEpochMs<=c.checkClock().nowEpochMs)refuse('RETENTION_MISMATCH');
   receipts.retentionObservation={versionId:retention.versionId,mode:retention.mode,retainUntilEpochMs:retention.retainUntilEpochMs};
   const ver=observation(await c.request(observer,'observer','GET_BUCKET_VERSIONING'),{status:{exact:200},enabled:{exact:true},evidenceDigest:'digest'},c);
   const lock=observation(await c.request(observer,'observer','GET_BUCKET_LOCK_CONFIG'),{status:{exact:200},enabled:{exact:true},mode:{exact:'COMPLIANCE'},defaultDays:'integer',evidenceDigest:'digest'},c);
   if(lock.defaultDays<c.profile.retention.minimumDays||lock.evidenceDigest!==c.profile.retention.defaultConfigEvidenceDigest)refuse('CONFIG_MISMATCH');
   const readback={...binding(c,'verifier'),outcome:'COMPLETE_READBACK',versionId:ack.versionId,getMethod:'GET_EXACT_VERSION',retentionMethod:'GET_RETENTION_EXACT_VERSION',bytes,sha256,completeBody:true,mode:retention.mode,retainUntilEpochMs:retention.retainUntilEpochMs,creationUpperBoundEpochMs:meta.creationUpperBoundEpochMs,creationEvidenceDigest:meta.creationEvidenceDigest,observedEpochMs:c.checkClock().nowEpochMs,tlsEvidenceDigest:meta.tls.evidenceDigest,versioningEvidenceDigest:ver.evidenceDigest,lockConfigEvidenceDigest:lock.evidenceDigest};
   receipts.configurationObservation={versioningEvidenceDigest:ver.evidenceDigest,lockConfigEvidenceDigest:lock.evidenceDigest};
   receipts.readback=readback;
   const checked=validateStorageReceipt(profileJSON,ownerJSON,planJSON,attemptJSON,ackJSON,JSON.stringify(readback),JSON.stringify(c.checkClock()));
   return await finish(result(checked.errors,receipts));
  } catch(e){
   if(bodyHash && !receipts.bodyObservation) receipts.bodyObservation={bytes:readBytes,sha256:bodyHash.digest('hex'),completeBody:false};
   return await finish(failure(e,receipts));
  } finally{c?.close();}
 };
}
