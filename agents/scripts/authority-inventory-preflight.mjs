// Pure, inert source preflight. Never imports IO/process/network/environment APIs.
import { createHash } from 'node:crypto';
const freeze = v => { if (v && typeof v === 'object') { Object.values(v).forEach(freeze); Object.freeze(v); } return v; };
export const FIXED = freeze({
  "sourceBase": "2d4a91e1818ad5a80e3488d93dc6f6a745a68994",
  "sourceTree": "7ae54df2149727f6d832e13a89a4e6ef7b3f7366",
  "legacyProtocolBase": "d71e6f18731846e7028d4a1ff14306a1d1e6d9f9",
  "guardianProtocolBase": "577b630ca513dcc3a085faa7792b02cf505fc353",
  "guardianProtocolTree": "ee1ad156c1d5ed45fe1c75850fd897bff0dfbe36",
  "commands": [
    {
      "id": "identity_user",
      "argv": [
        "/usr/bin/getent",
        "passwd",
        "buzz-host-authority"
      ],
      "maxInvocations": 1
    },
    {
      "id": "identity_group",
      "argv": [
        "/usr/bin/getent",
        "group",
        "buzz-host-authority"
      ],
      "maxInvocations": 1
    },
    {
      "id": "install_metadata",
      "argv": [
        "/usr/bin/stat",
        "--printf=%n|%F|%u|%g|%a|%d|%i\\n",
        "--",
        "/opt/buzz/host-executor-authority"
      ],
      "maxInvocations": 1
    },
    {
      "id": "state_metadata",
      "argv": [
        "/usr/bin/stat",
        "--printf=%n|%F|%u|%g|%a|%d|%i\\n",
        "--",
        "/var/lib/buzz/host-executor-authority"
      ],
      "maxInvocations": 1
    },
    {
      "id": "install_ancestry",
      "argv": [
        "/usr/bin/namei",
        "-l",
        "--",
        "/opt/buzz/host-executor-authority"
      ],
      "maxInvocations": 1
    },
    {
      "id": "state_ancestry",
      "argv": [
        "/usr/bin/namei",
        "-l",
        "--",
        "/var/lib/buzz/host-executor-authority"
      ],
      "maxInvocations": 1
    },
    {
      "id": "install_mount",
      "argv": [
        "/usr/bin/findmnt",
        "--json",
        "--target",
        "/opt/buzz/host-executor-authority",
        "--output",
        "TARGET,SOURCE,FSTYPE,OPTIONS"
      ],
      "maxInvocations": 1
    },
    {
      "id": "state_mount",
      "argv": [
        "/usr/bin/findmnt",
        "--json",
        "--target",
        "/var/lib/buzz/host-executor-authority",
        "--output",
        "TARGET,SOURCE,FSTYPE,OPTIONS"
      ],
      "maxInvocations": 1
    }
  ],
  "limits": {
    "wall_ms_per_command": 5000,
    "wall_ms_total": 60000,
    "cpu_seconds_per_command": 2,
    "memory_bytes": 67108864,
    "processes_total": 8,
    "output_bytes_per_command": 16384,
    "output_bytes_total": 131072,
    "disk_write_bytes_on_target": 0,
    "new_sockets_listeners": 0
  },
  "environment": {
    "LANG": "C",
    "LC_ALL": "C",
    "TZ": "UTC"
  },
  "cwd": "/",
  "shell": false,
  "stdin": "closed",
  "maxAttempts": 1,
  "retry": false,
  "resumeAfterRestart": false,
  "disposablePaths": [],
  "disposableTests": [],
  "sourceBlobs": {
    "agents/scripts/native/authority-inventory-collector.c": "49ea2a6e2781ac7b29426700558adf662c221a45",
    "agents/scripts/native/authority-inventory-guardian.c": "31b151efe03927216c4764660924cb24270d37b1",
    "agents/scripts/build-authority-inventory-collector.mjs": "d13196ccd39112f404ccfa3d41768041aa6c2631",
    "agents/tests/host-operator/authority-readiness-manifest.json": "caf6f11074cf82fc9b1536f187e894553cabe024"
  }
});
const proof = type => ({ type: { const: type }, classification: { const: 'independently_verified' }, evidenceDigest: 'digest', verifierDigest: 'digest', bindingDigest: 'digest', expiresAtMonotonicMs: 'integer' });
const digest = value => createHash('sha256').update(value).digest('hex');
const canonical = value => JSON.stringify(value && typeof value === 'object' ? Array.isArray(value) ? value.map(v => JSON.parse(canonical(v))) : Object.fromEntries(Object.keys(value).sort().map(k => [k, JSON.parse(canonical(value[k]))])) : value);
const core = {
 host: { hostDigest: 'digest', bootDigest: 'digest', sessionDigest: 'digest', nonce: 'digest', uid: 'integer', gid: 'integer', clockDigest: 'digest' },
 timing: { issuedAtMonotonicMs: 'integer', deadlineMonotonicMs: 'integer', expiresAtMonotonicMs: 'integer' },
 execution: { attempt: { const: 1 }, attemptsUsed: { const: 0 }, retry: { const: false }, resume: { const: false } },
 artifacts: { collectorDigest: 'digest', guardianDigest: 'digest', runtimeDigest: 'digest', profileDigest: 'digest' },
 launcher: { identityDigest: 'digest', custodyDigest: 'digest', watchdogIdentityDigest: 'digest' },
 resource: { domainDigest: 'digest', accountingDigest: 'digest', escapePolicyDigest: 'digest' },
 closure: { executables: { tuple: FIXED.commands.map(c => ({ id: { const: c.id }, digest: 'digest' })) }, loaderDigest: 'digest', librarySetDigest: 'digest', nssConfigDigest: 'digest', nssProviderDigest: 'digest', immutableViewDigest: 'digest', effectsDigest: 'digest' },
 sink: { sinkDigest: 'digest', retentionUntilEpochMs: 'integer', independentReaderDigest: 'digest', uploaderIdentityDigest: 'digest', uploaderCustodyDigest: 'digest', receiptVerifierDigest: 'digest' }
};
export const OWNER_SELECTION_SCHEMA = freeze({
 version: { const: 1 }, kind: { const: 'inert_owner_selection_preflight' }, executionAuthorized: { const: false }, fixed: { const: FIXED },
 selection: core,
 proofs: Object.fromEntries(['identity', 'launcher_custody', 'os_watchdog', 'resource_accounting', 'immutable_closure', 'nss_effects', 'worm_retention', 'independent_reader', 'uploader_custody', 'continuity', 'owner_approval', 'independent_review'].map(k => [k, proof(k)])),
 receipt: { sessionDigest: 'digest', nonce: 'digest', profileDigest: 'digest', bindingDigest: 'digest', sinkDigest: 'digest', retentionUntilEpochMs: 'integer', verifierDigest: 'digest', evidenceDigest: 'digest' }
});
const ANCHOR = freeze({ version: { const: 1 }, sourceBase: { const: FIXED.sourceBase }, sourceTree: { const: FIXED.sourceTree }, originalSelectionDigest: 'digest', bindingDigest: 'digest', sessionDigest: 'digest', nonce: 'digest', hostDigest: 'digest', bootDigest: 'digest', issuedAtMonotonicMs: 'integer', originalDeadlineMonotonicMs: 'integer', attemptsUsed: { const: 0 }, receiptDigest: 'digest' });
const CLOCK = freeze({ monotonicMs: 'integer', epochMs: 'integer', bootDigest: 'digest' });
// Raw JSON input only: a JS object cannot retain duplicate-key provenance and
// could contain proxies/getters. No coercion, reviver, eval or IO is performed.
export function parsePreflightJSON(text) {
 if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > 65536) throw Error('input_bound');
 let at = 0, nodes = 0;
 const ws = () => { while (/[\x20\x09\x0a\x0d]/.test(text[at] ?? '') && at < text.length) at++; };
 const str = () => {
  const start = at++; let escaped = false;
  while (at < text.length) {
   const c = text[at++];
   if (c === '"' && !escaped) { const v = JSON.parse(text.slice(start, at)); if (Buffer.byteLength(v) > 4096 || /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(v)) throw Error('string_bound'); return v; }
   if (c === '\\' && !escaped) escaped = true; else escaped = false;
  }
  throw Error('syntax');
 };
 const value = depth => {
  if (++nodes > 4096 || depth > 12) throw Error('structure_bound'); ws();
  const c = text[at];
  if (c === '"') return str();
  if (c === '{') {
   at++; ws(); const o = Object.create(null), keys = new Set();
   if (text[at] === '}') { at++; return o; }
   for (;;) {
    ws(); if (text[at] !== '"') throw Error('syntax'); const k = str();
    if (keys.has(k)) throw Error('duplicate_key'); keys.add(k); ws();
    if (text[at++] !== ':') throw Error('syntax'); o[k] = value(depth + 1); ws();
    const end = text[at++]; if (end === '}') return o; if (end !== ',') throw Error('syntax');
   }
  }
  if (c === '[') {
   at++; ws(); const a = []; if (text[at] === ']') { at++; return a; }
   for (;;) { a.push(value(depth + 1)); ws(); const end = text[at++]; if (end === ']') return a; if (end !== ',') throw Error('syntax'); }
  }
  for (const [token, v] of [['true', true], ['false', false], ['null', null]]) if (text.startsWith(token, at)) { at += token.length; return v; }
  const number = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(at));
  if (number) { at += number[0].length; const v = Number(number[0]); if (!Number.isFinite(v)) throw Error('number_bound'); return v; }
  throw Error('syntax');
 };
 const result = value(0); ws(); if (at !== text.length) throw Error('syntax'); return result;
}
function inspect(v, spec, path, errors) {
 const error = code => errors.push({ path, code });
 if (v === null || v === undefined) {
  if (spec && typeof spec === 'object' && !Object.hasOwn(spec, 'const') && !Object.hasOwn(spec, 'tuple')) for (const k of Object.keys(spec)) inspect(undefined, spec[k], path + '.' + k, errors);
  else error('MISSING_OR_UNKNOWN'); return;
 }
 if (spec === 'digest') { if (typeof v !== 'string' || !/^[a-f0-9]{64}$/.test(v) || /^0+$/.test(v)) error('INVALID_DIGEST'); return; }
 if (spec === 'integer') { if (!Number.isSafeInteger(v) || v < 0 || Object.is(v, -0)) error('INVALID_INTEGER'); return; }
 if (Object.hasOwn(spec, 'const')) { if (canonical(v) !== canonical(spec.const)) error('FIXED_CONTRACT_MISMATCH'); return; }
 if (Object.hasOwn(spec, 'tuple')) {
  if (!Array.isArray(v)) { error('EXPECTED_ARRAY'); return; }
  if (v.length !== spec.tuple.length) error('EXACT_COUNT_REQUIRED');
  spec.tuple.forEach((s, i) => inspect(v[i], s, path + '[' + i + ']', errors)); return;
 }
 if (typeof v !== 'object' || Array.isArray(v)) { error('EXPECTED_OBJECT'); return; }
 for (const k of Object.keys(v)) if (!Object.hasOwn(spec, k)) error('UNKNOWN_PROPERTY');
 for (const k of Object.keys(spec)) inspect(v[k], spec[k], path + '.' + k, errors);
}
// This pure function compares SUPPLIED evidence only. The original anchor and
// clock must be independently verified by a future launcher; callers can lie.
// No result, including a structurally complete bundle, authorizes execution.
export function validateInventoryPreflight(selectionJSON, anchorJSON, clockJSON) {
 const errors = [], parsed = [];
 for (const [label, raw, spec] of [['bundle', selectionJSON, OWNER_SELECTION_SCHEMA], ['anchor', anchorJSON, ANCHOR], ['clock', clockJSON, CLOCK]]) {
  try { const v = parsePreflightJSON(raw); parsed.push(v); inspect(v, spec, label, errors); }
  catch { parsed.push(null); errors.push({ path: label, code: 'INVALID_JSON_OR_INPUT_BOUND' }); }
 }
 const [b, a, clock] = parsed;
 if (!errors.length) {
  const s = b.selection, binding = digest(canonical({ fixed: b.fixed, selection: s }));
  const check = (ok, path, code) => { if (!ok) errors.push({ path, code }); };
  check(a.originalSelectionDigest === digest(canonical(b)), 'anchor.originalSelectionDigest', 'ORIGINAL_BUNDLE_MISMATCH');
  check(a.bindingDigest === binding, 'anchor.bindingDigest', 'BINDING_MISMATCH');
  for (const k of ['sessionDigest', 'nonce', 'hostDigest', 'bootDigest']) check(a[k] === s.host[k], 'anchor.' + k, 'IDENTITY_MISMATCH');
  check(clock.bootDigest === s.host.bootDigest, 'clock.bootDigest', 'CLOCK_BOOT_MISMATCH');
  check(s.host.uid <= 4294967294 && s.host.gid <= 4294967294, 'bundle.selection.host', 'INVALID_UID_GID');
  const t = s.timing;
  check(t.issuedAtMonotonicMs === a.issuedAtMonotonicMs && t.deadlineMonotonicMs === a.originalDeadlineMonotonicMs, 'bundle.selection.timing', 'ORIGINAL_DEADLINE_RENEWED');
  check(t.deadlineMonotonicMs > t.issuedAtMonotonicMs && t.deadlineMonotonicMs - t.issuedAtMonotonicMs <= FIXED.limits.wall_ms_total, 'bundle.selection.timing', 'WALL_BUDGET_MISMATCH');
  check(clock.monotonicMs >= t.issuedAtMonotonicMs && clock.monotonicMs < t.deadlineMonotonicMs && clock.monotonicMs < t.expiresAtMonotonicMs && t.expiresAtMonotonicMs <= t.deadlineMonotonicMs, 'bundle.selection.timing', 'EXPIRED_OR_CLOCK_MISMATCH');
  check(clock.epochMs < s.sink.retentionUntilEpochMs, 'bundle.selection.sink.retentionUntilEpochMs', 'RETENTION_EXPIRED');
  for (const [role, p] of Object.entries(b.proofs)) {
   check(p.bindingDigest === binding, 'bundle.proofs.' + role, 'PROOF_BINDING_MISMATCH');
   check(p.expiresAtMonotonicMs > clock.monotonicMs && p.expiresAtMonotonicMs <= t.expiresAtMonotonicMs, 'bundle.proofs.' + role, 'PROOF_EXPIRED_OR_RENEWED');
  }
  check(b.proofs.independent_review.verifierDigest !== b.proofs.owner_approval.verifierDigest, 'bundle.proofs.independent_review', 'REVIEW_NOT_INDEPENDENT');
  check(s.sink.independentReaderDigest !== s.sink.uploaderIdentityDigest, 'bundle.selection.sink', 'READER_NOT_INDEPENDENT');
  for (const [k, expected] of Object.entries({ sessionDigest: s.host.sessionDigest, nonce: s.host.nonce, profileDigest: s.artifacts.profileDigest, bindingDigest: binding, sinkDigest: s.sink.sinkDigest, retentionUntilEpochMs: s.sink.retentionUntilEpochMs, verifierDigest: s.sink.receiptVerifierDigest })) check(b.receipt[k] === expected, 'bundle.receipt.' + k, 'RECEIPT_MISMATCH');
  check(a.receiptDigest === digest(canonical(b.receipt)), 'anchor.receiptDigest', 'ORIGINAL_RECEIPT_MISMATCH');
 }
 return freeze({ version: 1, sourceReadiness: 'SOURCE_ONLY_FOR_REVIEW', selectionReadiness: errors.length ? 'BLOCKED' : 'COMPLETE_UNVERIFIED', b1ExecutionReadiness: 'BLOCKED', executionAuthorized: false, errors, residualBlockers: ['INDEPENDENT_EVIDENCE_AUTHENTICITY_NOT_VERIFIED_BY_PURE_VALIDATOR', 'ORIGINAL_ANCHOR_CLOCK_AND_DURABLE_ATTEMPT_CUSTODY_EXTERNAL', 'COLLECTOR_AND_GUARDIAN_PRODUCTION_DISABLED', 'OWNER_HOST_DOMAIN_CLOSURE_WATCHDOG_WORM_SELECTION_AND_EXECUTION_APPROVAL_REQUIRED'] });
}
