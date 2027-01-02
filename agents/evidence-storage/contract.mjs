// Source-only contract. No SDK, registration, IO, clock, credential or network use.
import { createHash } from 'node:crypto';
const freeze = v => { if (v && typeof v === 'object') { Object.values(v).forEach(freeze); Object.freeze(v); } return v; };
const exact = value => ({ exact: value });
const oneOf = (...values) => ({ oneOf: values });
const integer = 'integer', digest = 'digest', text = 'text';
export const LIMITS = freeze({ jsonBytes: 32768, jsonDepth: 10, jsonNodes: 1024, stringBytes: 2048, streamBytes: 4194304, memoryBytes: 67108864, deadlineMs: 60000, minimumRetentionDays: 30 });
const role = actions => ({ principalDigest: digest, custodyDigest: digest, policyEvidenceDigest: digest, actions: exact(actions), resource: exact('EXACT_PLAN_OBJECT_ONLY'), rootAccess: exact(false), adminAccess: exact(false) });
export const PROFILE_SCHEMA = freeze({
 version: exact(2), kind: exact('inert_external_evidence_storage_policy'), executionAuthorized: exact(false),
 endpoint: text, bucket: text, prefix: text,
 tls: { verifyCertificate: exact(true), verifyHostname: exact(true), redirects: exact(false), httpFallback: exact(false), approvedCaDigest: digest, caCustodianDigest: digest, qualificationEvidenceDigest: digest },
 retention: { creationEvidenceDigest: digest, clockEvidenceDigest: digest, rule: exact('CREATION_UPPER_BOUND_PLUS_MINIMUM_DAYS'), mode: exact('COMPLIANCE'), minimumDays: integer, defaultConfigEvidenceDigest: digest, exactVersionReadbackRequired: exact(true) },
 uploader: role(['s3:PutObject']), reader: role(['s3:GetObjectVersion', 's3:GetObjectRetention']),
 observer: { principalDigest: digest, custodyDigest: digest, actions: exact(['s3:GetBucketObjectLockConfiguration', 's3:GetBucketVersioning']), resource: exact('EXACT_APPROVED_BUCKET_ONLY'), rootAccess: exact(false), adminAccess: exact(false) },
 stream: { maximumBytes: integer, memoryBytes: integer, deadlineMs: integer, maxAttempts: exact(1), retry: exact(false), resume: exact(false), localRawSpool: exact(false), conditionalCreate: exact('If-None-Match:*'), multipart: exact(false), copy: exact(false), overwrite: exact(false), listing: exact(false) },
 qualifiedSourceDigest: digest, ownerApprovalEvidenceDigest: digest, validUntilEpochMs: integer
});
const OWNER = freeze({ version: exact(2), profileDigest: digest, endpoint: text, bucket: text, prefix: text, caDigest: digest, uploaderPrincipalDigest: digest, uploaderCustodyDigest: digest, readerPrincipalDigest: digest, readerCustodyDigest: digest, originalValidityEpochMs: integer });
const CLOCK = freeze({ nowEpochMs: integer, nowMonotonicMs: integer, bootDigest: digest, timeEvidenceDigest: digest });
export const PLAN_SCHEMA = freeze({ version: exact(2), profileDigest: digest, sourceCommit: 'oid', sourceTree: 'oid', attemptId: digest, nonce: digest, bootDigest: digest, bucket: text, key: text, expectedBytes: integer, expectedSha256: digest, issuedEpochMs: integer, issuedMonotonicMs: integer, originalDeadlineMonotonicMs: integer, retentionRule: exact('CREATION_UPPER_BOUND_PLUS_MINIMUM_DAYS'), attempt: exact(1), retry: exact(false), conditionalCreate: exact('If-None-Match:*') });
const ATTEMPT = freeze({ version: exact(2), originalPlanDigest: digest, attemptId: digest, nonce: digest, bootDigest: digest, originalIssuedEpochMs: integer, originalIssuedMonotonicMs: integer, originalDeadlineMonotonicMs: integer, attemptsUsed: exact(0) });
// ACK is a writer statement, NOT storage acceptance. Readback must be a separate
// exact-version GET + retention query under independent runtime custody.
export const ACK_SCHEMA = freeze({ version: exact(2), outcome: oneOf('ACKNOWLEDGED', 'LOST_REPLY', 'PARTIAL', 'FAILED', 'UNKNOWN'), originalPlanDigest: digest, profileDigest: digest, attemptId: digest, principalDigest: digest, custodyDigest: digest, bucket: text, key: text, versionId: text, streamedBytes: integer, streamedSha256: digest, completeBody: exact(true), tlsEvidenceDigest: digest });
export const READBACK_SCHEMA = freeze({ version: exact(2), outcome: oneOf('COMPLETE_READBACK', 'FAILED', 'PARTIAL', 'UNKNOWN'), originalPlanDigest: digest, profileDigest: digest, attemptId: digest, principalDigest: digest, custodyDigest: digest, bucket: text, key: text, versionId: text, getMethod: exact('GET_EXACT_VERSION'), retentionMethod: exact('GET_RETENTION_EXACT_VERSION'), bytes: integer, sha256: digest, completeBody: exact(true), mode: text, retainUntilEpochMs: integer, creationUpperBoundEpochMs: integer, creationEvidenceDigest: digest, observedEpochMs: integer, tlsEvidenceDigest: digest, versioningEvidenceDigest: digest, lockConfigEvidenceDigest: digest });
function canonical(v) { return JSON.stringify(v && typeof v === 'object' ? Array.isArray(v) ? v.map(x => JSON.parse(canonical(x))) : Object.fromEntries(Object.keys(v).sort().map(k => [k, JSON.parse(canonical(v[k]))])) : v); }
function hash(v) { return createHash('sha256').update(canonical(v)).digest('hex'); }
// Accept raw JSON only to retain duplicate-key provenance and reject objects /
// proxies / accessors without executing them. Error codes never echo values.
export function parseContractJSON(raw) {
 return parseBoundedJSON(raw,LIMITS.jsonDepth);
}
export function parseNftJSON(raw) {
 // nft match expressions nest payload and flag selectors more deeply.
 return parseBoundedJSON(raw,16);
}
function parseBoundedJSON(raw,maxDepth) {
 if (typeof raw !== 'string' || Buffer.byteLength(raw) > LIMITS.jsonBytes) throw Error('INPUT_BOUND');
 let pos = 0, nodes = 0;
 const ws = () => { while (pos < raw.length && /[\x20\x09\x0a\x0d]/.test(raw[pos])) pos++; };
 const string = () => {
  const start = pos++; let escaped = false;
  while (pos < raw.length) {
   const c = raw[pos++];
   if (c === '"' && !escaped) { const v = JSON.parse(raw.slice(start, pos)); if (Buffer.byteLength(v) > LIMITS.stringBytes || /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(v)) throw Error('STRING_BOUND'); return v; }
   if (c === '\\' && !escaped) escaped = true; else escaped = false;
  }
  throw Error('JSON_SYNTAX');
 };
 const value = depth => {
  if (++nodes > LIMITS.jsonNodes || depth > maxDepth) throw Error('STRUCTURE_BOUND'); ws();
  if (raw[pos] === '"') return string();
  if (raw[pos] === '{') {
   pos++; ws(); const out = Object.create(null), keys = new Set(); if (raw[pos] === '}') { pos++; return out; }
   for (;;) { ws(); if (raw[pos] !== '"') throw Error('JSON_SYNTAX'); const k = string(); if (keys.has(k)) throw Error('DUPLICATE_KEY'); keys.add(k); ws(); if (raw[pos++] !== ':') throw Error('JSON_SYNTAX'); out[k] = value(depth + 1); ws(); const c = raw[pos++]; if (c === '}') return out; if (c !== ',') throw Error('JSON_SYNTAX'); }
  }
  if (raw[pos] === '[') { pos++; ws(); const out = []; if (raw[pos] === ']') { pos++; return out; } for (;;) { out.push(value(depth + 1)); ws(); const c = raw[pos++]; if (c === ']') return out; if (c !== ',') throw Error('JSON_SYNTAX'); } }
  for (const [token, v] of [['true', true], ['false', false], ['null', null]]) if (raw.startsWith(token, pos)) { pos += token.length; return v; }
  const n = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(raw.slice(pos)); if (n) { pos += n[0].length; const v = Number(n[0]); if (!Number.isFinite(v)) throw Error('NUMBER_BOUND'); return v; }
  throw Error('JSON_SYNTAX');
 };
 const out = value(0); ws(); if (pos !== raw.length) throw Error('JSON_SYNTAX'); return out;
}
function inspect(v, s, path, errors) {
 const fail = code => errors.push({ path, code });
 if (v === undefined || v === null) {
  if (s && typeof s === 'object' && !Object.hasOwn(s, 'exact') && !Object.hasOwn(s, 'oneOf')) for (const [k, child] of Object.entries(s)) inspect(undefined, child, path + '.' + k, errors);
  else fail('MISSING_OR_UNKNOWN'); return;
 }
 if (s === integer) { if (!Number.isSafeInteger(v) || v < 0 || Object.is(v, -0)) fail('INVALID_INTEGER'); return; }
 if (s === digest || s === 'oid') { const re = s === digest ? /^[a-f0-9]{64}$/ : /^[a-f0-9]{40}$/; if (typeof v !== 'string' || !re.test(v) || /^0+$/.test(v)) fail('INVALID_DIGEST'); return; }
 if (s === text) { if (typeof v !== 'string' || !v.length || v.length > 1024 || /[\x00-\x20\x7f]/.test(v)) fail('INVALID_TEXT'); return; }
 if (Object.hasOwn(s, 'exact')) { if (canonical(v) !== canonical(s.exact)) fail('FORBIDDEN_POLICY_EXPANSION'); return; }
 if (Object.hasOwn(s, 'oneOf')) { if (!s.oneOf.includes(v)) fail('INVALID_OUTCOME'); return; }
 if (typeof v !== 'object' || Array.isArray(v)) { fail('EXPECTED_OBJECT'); return; }
 for (const k of Object.keys(v)) if (!Object.hasOwn(s, k)) fail('UNKNOWN_PROPERTY');
 for (const [k, child] of Object.entries(s)) inspect(v[k], child, path + '.' + k, errors);
}
function inputs(rows, errors) { return rows.map(([label, raw, schema]) => { try { const v = parseContractJSON(raw); inspect(v, schema, label, errors); return v; } catch { errors.push({ path: label, code: 'INVALID_JSON_OR_BOUND' }); return null; } }); }
function check(errors, ok, path, code) { if (!ok) errors.push({ path, code }); }
function validEndpoint(endpoint) { try { const u = new URL(endpoint); return !/[\\%]/.test(endpoint) && u.protocol === 'https:' && !!u.hostname && !u.username && !u.password && !u.search && !u.hash && u.origin === endpoint; } catch { return false; } }
function validPrefix(prefix) { return prefix.length <= 256 && prefix.endsWith('/') && prefix.slice(0, -1).split('/').every(s => /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$/.test(s) && s !== '.' && s !== '..'); }
function policyChecks(p, a, c, errors) {
 const ck = (ok, path, code) => check(errors, ok, path, code);
 ck(validEndpoint(p.endpoint), 'profile.endpoint', 'HTTPS_CANONICAL_ORIGIN_REQUIRED');
 ck(/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(p.bucket), 'profile.bucket', 'INVALID_BUCKET');
 ck(validPrefix(p.prefix), 'profile.prefix', 'INVALID_PREFIX');
 ck(a.profileDigest === hash(p), 'owner.profileDigest', 'OWNER_PROFILE_MISMATCH');
 for (const [k, expected] of Object.entries({ endpoint: p.endpoint, bucket: p.bucket, prefix: p.prefix, caDigest: p.tls.approvedCaDigest, uploaderPrincipalDigest: p.uploader.principalDigest, uploaderCustodyDigest: p.uploader.custodyDigest, readerPrincipalDigest: p.reader.principalDigest, readerCustodyDigest: p.reader.custodyDigest, originalValidityEpochMs: p.validUntilEpochMs })) ck(a[k] === expected, 'owner.' + k, 'OWNER_POLICY_MISMATCH');
 ck(p.uploader.principalDigest !== p.reader.principalDigest && p.uploader.custodyDigest !== p.reader.custodyDigest && p.uploader.principalDigest !== p.observer.principalDigest && p.uploader.custodyDigest !== p.observer.custodyDigest, 'profile.reader', 'INDEPENDENT_CUSTODY_REQUIRED');
 ck(p.retention.minimumDays >= 30 && p.retention.minimumDays <= 36500, 'profile.retention', 'RETENTION_MINIMUM_30_DAYS');
 ck(p.stream.maximumBytes > 0 && p.stream.maximumBytes <= LIMITS.streamBytes && p.stream.memoryBytes > 0 && p.stream.memoryBytes <= LIMITS.memoryBytes && p.stream.deadlineMs > 0 && p.stream.deadlineMs <= LIMITS.deadlineMs, 'profile.stream', 'FINITE_LIMITS_REQUIRED');
 ck(c.timeEvidenceDigest === p.retention.clockEvidenceDigest, 'clock.timeEvidenceDigest', 'CLOCK_EVIDENCE_MISMATCH');
 ck(c.nowEpochMs < p.validUntilEpochMs, 'profile.validUntilEpochMs', 'POLICY_EXPIRED');
}
function result(errors, stage) { return freeze({ version: 2, stage, consistency: errors.length ? 'UNKNOWN_NONACCEPTANCE' : 'MATCHED_UNVERIFIED', executionAuthorized: false, remoteQualification: 'UNPROVEN', safeToResend: false, errors, blockers: ['OWNER_ANCHOR_CLOCK_AND_RUNTIME_CREDENTIAL_CUSTODY_EXTERNAL', 'TLS_CONDITIONAL_PUT_VERSION_GET_AND_COMPLIANCE_REQUIRE_ADAPTER_VERIFICATION', 'API_WORM_DOES_NOT_PROTECT_AGAINST_HOST_ROOT_VOLUME_DELETE_OR_ROLLBACK', 'NO_LIVE_RUSTFS_OR_DURABILITY_QUALIFICATION', 'NO_AGE70_AUTHORITY_GRANTED'] }); }
export function validateStoragePolicy(profileJSON, ownerAnchorJSON, clockJSON) {
 const errors = []; const [p, a, c] = inputs([['profile', profileJSON, PROFILE_SCHEMA], ['owner', ownerAnchorJSON, OWNER], ['clock', clockJSON, CLOCK]], errors);
 if (!errors.length) policyChecks(p, a, c, errors); return result(errors, 'PRE_UPLOAD_POLICY');
}
export function validateStorageReceipt(profileJSON, ownerAnchorJSON, planJSON, attemptAnchorJSON, ackJSON, readbackJSON, clockJSON) {
 const errors = []; const [p, a, plan, attempt, ack, readback, c] = inputs([['profile', profileJSON, PROFILE_SCHEMA], ['owner', ownerAnchorJSON, OWNER], ['plan', planJSON, PLAN_SCHEMA], ['attempt', attemptAnchorJSON, ATTEMPT], ['ack', ackJSON, ACK_SCHEMA], ['readback', readbackJSON, READBACK_SCHEMA], ['clock', clockJSON, CLOCK]], errors);
 if (!errors.length) {
  policyChecks(p, a, c, errors); const ck = (ok, path, code) => check(errors, ok, path, code), planDigest = hash(plan);
  ck(plan.profileDigest === hash(p), 'plan.profileDigest', 'PLAN_PROFILE_MISMATCH');
  ck(attempt.originalPlanDigest === planDigest, 'attempt.originalPlanDigest', 'ORIGINAL_PLAN_MISMATCH');
  for (const [k, v] of Object.entries({ attemptId: plan.attemptId, nonce: plan.nonce, bootDigest: plan.bootDigest, originalIssuedEpochMs: plan.issuedEpochMs, originalIssuedMonotonicMs: plan.issuedMonotonicMs, originalDeadlineMonotonicMs: plan.originalDeadlineMonotonicMs })) ck(attempt[k] === v, 'attempt.' + k, 'ORIGINAL_ATTEMPT_RENEWED_OR_MISMATCH');
  ck(plan.bootDigest === c.bootDigest, 'plan.bootDigest', 'CLOCK_BOOT_MISMATCH');
  ck(plan.originalDeadlineMonotonicMs > plan.issuedMonotonicMs && plan.originalDeadlineMonotonicMs - plan.issuedMonotonicMs <= p.stream.deadlineMs && c.nowMonotonicMs >= plan.issuedMonotonicMs && c.nowMonotonicMs < plan.originalDeadlineMonotonicMs && c.nowEpochMs >= plan.issuedEpochMs, 'plan', 'DEADLINE_EXPIRED_OR_RENEWED');
  ck(plan.expectedBytes > 0 && plan.expectedBytes <= p.stream.maximumBytes, 'plan.expectedBytes', 'STREAM_LIMIT_EXCEEDED');
  ck(plan.bucket === p.bucket && plan.key === p.prefix + plan.attemptId + '.evidence', 'plan.key', 'EXACT_APPROVED_KEY_REQUIRED');
  ck(readback.creationEvidenceDigest === p.retention.creationEvidenceDigest && readback.creationUpperBoundEpochMs <= readback.observedEpochMs, 'readback.creationUpperBoundEpochMs', 'CREATION_EVIDENCE_REQUIRED');
  const minimum = readback.creationUpperBoundEpochMs + p.retention.minimumDays * 86400000;
  ck(Number.isSafeInteger(minimum) && readback.mode === 'COMPLIANCE' && readback.retainUntilEpochMs >= minimum && readback.retainUntilEpochMs > c.nowEpochMs, 'readback.retainUntilEpochMs', 'INSUFFICIENT_CREATION_RETENTION_OR_EXPIRED');
  ck(ack.outcome === 'ACKNOWLEDGED', 'ack.outcome', 'UPLOAD_OUTCOME_UNKNOWN_NO_RESEND');
  ck(readback.outcome === 'COMPLETE_READBACK', 'readback.outcome', 'READBACK_UNKNOWN_NO_RESEND');
  for (const [label, v, who] of [['ack', ack, p.uploader], ['readback', readback, p.reader]]) {
   for (const [k, expected] of Object.entries({ originalPlanDigest: planDigest, profileDigest: plan.profileDigest, attemptId: plan.attemptId, principalDigest: who.principalDigest, custodyDigest: who.custodyDigest, bucket: plan.bucket, key: plan.key })) ck(v[k] === expected, label + '.' + k, 'RECEIPT_BINDING_MISMATCH');
   ck(/^[A-Za-z0-9._~-]{1,256}$/.test(v.versionId) && v.versionId !== 'null', label + '.versionId', 'EXACT_VERSION_REQUIRED');
  }
  ck(ack.versionId === readback.versionId, 'readback.versionId', 'VERSION_DISAGREEMENT');
  ck(ack.streamedBytes === plan.expectedBytes && ack.streamedSha256 === plan.expectedSha256, 'ack', 'STREAM_LENGTH_OR_SHA256_MISMATCH');
  ck(readback.bytes === plan.expectedBytes && readback.sha256 === plan.expectedSha256, 'readback', 'REMOTE_LENGTH_OR_SHA256_MISMATCH');
  ck(readback.observedEpochMs >= plan.issuedEpochMs && readback.observedEpochMs <= c.nowEpochMs, 'readback.observedEpochMs', 'READBACK_CLOCK_MISMATCH');
 }
 return result(errors, 'POST_UPLOAD_RECEIPTS');
}

// Shared closed descriptors for the custody boundary; parsing remains IO-free.
export { OWNER as OWNER_SCHEMA, ATTEMPT as ATTEMPT_SCHEMA, CLOCK as CLOCK_SCHEMA };
