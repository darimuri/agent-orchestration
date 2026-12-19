// Inert source-only API: no reads, command execution, upload, discovery or CLI.
import { createHash } from 'node:crypto';
import { FIXED, parsePreflightJSON } from './authority-inventory-preflight.mjs';
const freeze = v => { if (v && typeof v === 'object') { Object.values(v).forEach(freeze); Object.freeze(v); } return v; };
const eq = v => ({ exact: v });
const integer = 'integer', digest = 'digest';
const observation = (id, readPath, maxBytes, fields) => ({ id, argv: ['/usr/bin/head', '-c', String(maxBytes + 1), '--', readPath], readPath, fields, maxBytes, sentinelBytes: maxBytes + 1, maxInvocations: 1, privilege: 'ordinary', effects: 'read_only', required: true });
export const QUALIFICATION_PLAN = freeze({
 source: { base: '56b27e8c5ddbaf12b255516614a7dc448973d409', tree: '70cf206837907bbcc7ba8a43cbe12bf683428495' },
 candidate: { host: 'thinkcentre01', identity: 'buzz-host-authority', install: '/opt/buzz/host-executor-authority', state: '/var/lib/buzz/host-executor-authority', backend: 'systemd+cgroup-v2', classification: 'CANDIDATE_NOT_PROOF' },
 observations: [
  observation('hostname', '/proc/sys/kernel/hostname', 256, ['hostname']),
  observation('boot_id', '/proc/sys/kernel/random/boot_id', 64, ['boot_uuid']),
  observation('process_cgroup', '/proc/self/cgroup', 4096, ['hierarchy_id', 'controllers', 'cgroup_path']),
  observation('process_mountinfo', '/proc/self/mountinfo', 16384, ['mount_id', 'parent_id', 'device', 'root', 'mountpoint', 'options', 'separator', 'fstype', 'source', 'super_options']),
  observation('available_controllers', '/sys/fs/cgroup/cgroup.controllers', 4096, ['controller_tokens']),
  { id: 'systemd_version', argv: ['/usr/bin/systemctl', '--version'], readPath: null, fields: ['version', 'build_features'], maxBytes: 8192, sentinelBytes: null, maxInvocations: 1, privilege: 'ordinary', effects: 'read_only', required: true }
 ],
 ownerSudoObservations: [],
 budget: { ...FIXED.limits, maxInvocations: 6, shell: false, stdin: 'closed', environment: FIXED.environment, cwd: '/', retry: false, resume: false, maxAttempts: 1 },
 b1PlanRef: { module: 'agents/scripts/authority-inventory-preflight.mjs', export: 'FIXED.commands', commandCount: 8, executionAuthorized: false, relationship: 'SEPARATE_PLAN_NOT_MERGED' }
});
const context = {
 hostDigest: digest, bootDigest: digest, sessionDigest: digest, nonce: digest, clockDigest: digest,
 runnerArtifactDigest: digest, runnerClosureDigest: digest, watchdogProofDigest: digest,
 resourceDomainDigest: digest, accountingProofDigest: digest, unitDigest: digest,
 sink: { identityDigest: digest, retentionUntilEpochMs: integer, uploaderCustodyDigest: digest, uploaderIdentityDigest: digest, independentReaderDigest: digest, receiptVerifierDigest: digest }
};
export const QUALIFICATION_SCHEMA = freeze({
 version: eq(1), kind: eq('inert_read_only_qualification_packet'), source: eq(QUALIFICATION_PLAN.source), candidate: eq(QUALIFICATION_PLAN.candidate),
 executionAuthorized: eq(false), verdict: eq('BLOCKED'), observations: eq(QUALIFICATION_PLAN.observations), ownerSudoObservations: eq([]), budget: eq(QUALIFICATION_PLAN.budget), b1PlanRef: eq(QUALIFICATION_PLAN.b1PlanRef),
 context, timing: { issuedMonotonicMs: integer, deadlineMonotonicMs: integer, expiresMonotonicMs: integer }, attempt: { number: eq(1), used: eq(0) },
 evidence: { tuple: QUALIFICATION_PLAN.observations.map(o => ({ id: eq(o.id), sequence: integer, stdoutBytes: integer, stderrBytes: integer, truncated: eq(false), exitCode: eq(0), signal: eq(null), outputDigest: digest, bindingDigest: digest })) },
 receipt: { bindingDigest: digest, transcriptDigest: digest, sinkDigest: digest, retentionUntilEpochMs: integer, independentReaderDigest: digest, uploaderIdentityDigest: digest, verifierDigest: digest, objectVersionDigest: digest }
});
const anchorSchema = { version: eq(1), source: eq(QUALIFICATION_PLAN.source), originalPacketDigest: digest, bindingDigest: digest, transcriptDigest: digest, receiptDigest: digest, hostDigest: digest, bootDigest: digest, sessionDigest: digest, nonce: digest, issuedMonotonicMs: integer, originalDeadlineMonotonicMs: integer, attemptsUsed: eq(0) };
const clockSchema = { monotonicMs: integer, epochMs: integer, bootDigest: digest };
function canonical(v) { return JSON.stringify(v && typeof v === 'object' ? Array.isArray(v) ? v.map(x => JSON.parse(canonical(x))) : Object.fromEntries(Object.keys(v).sort().map(k => [k, JSON.parse(canonical(v[k]))])) : v); }
function hash(v) { return createHash('sha256').update(canonical(v)).digest('hex'); }
function inspect(v, s, path, errors) {
 const fail = code => errors.push({ path, code });
 if (s && typeof s === 'object' && Object.hasOwn(s, 'exact')) {
  if (v === undefined) fail('MISSING_OR_UNKNOWN'); else if (canonical(v) !== canonical(s.exact)) fail('FIXED_CONTRACT_MISMATCH'); return;
 }
 if (v === null || v === undefined) {
  if (s && typeof s === 'object' && !Object.hasOwn(s, 'tuple')) for (const [k, child] of Object.entries(s)) inspect(undefined, child, path + '.' + k, errors);
  else fail('MISSING_OR_UNKNOWN'); return;
 }
 if (s === digest) { if (typeof v !== 'string' || !/^[a-f0-9]{64}$/.test(v) || /^0+$/.test(v)) fail('INVALID_DIGEST'); return; }
 if (s === integer) { if (!Number.isSafeInteger(v) || v < 0 || Object.is(v, -0)) fail('INVALID_INTEGER'); return; }
 if (Object.hasOwn(s, 'tuple')) {
  if (!Array.isArray(v)) { fail('EXPECTED_ARRAY'); return; }
  if (v.length !== s.tuple.length) fail('EXACT_COUNT_REQUIRED');
  s.tuple.forEach((child, i) => inspect(v[i], child, path + '[' + i + ']', errors)); return;
 }
 if (typeof v !== 'object' || Array.isArray(v)) { fail('EXPECTED_OBJECT'); return; }
 for (const k of Object.keys(v)) if (!Object.hasOwn(s, k)) fail('UNKNOWN_PROPERTY');
 for (const [k, child] of Object.entries(s)) inspect(v[k], child, path + '.' + k, errors);
}
// All three arguments are raw JSON strings; original anchor/clock trust and
// durable attempt custody are external. No supplied digest is authenticated here.
export function validateQualificationPacket(packetJSON, originalAnchorJSON, clockJSON) {
 const errors = [], values = [];
 for (const [label, raw, schema] of [['packet', packetJSON, QUALIFICATION_SCHEMA], ['anchor', originalAnchorJSON, anchorSchema], ['clock', clockJSON, clockSchema]]) {
  try { const v = parsePreflightJSON(raw); values.push(v); inspect(v, schema, label, errors); }
  catch { values.push(null); errors.push({ path: label, code: 'INVALID_JSON_OR_INPUT_BOUND' }); }
 }
 const [p, a, clock] = values;
 if (!errors.length) {
  const check = (ok, path, code) => { if (!ok) errors.push({ path, code }); };
  const binding = hash({ plan: QUALIFICATION_PLAN, context: p.context, timing: p.timing, attempt: p.attempt });
  const transcript = hash(p.evidence);
  check(a.originalPacketDigest === hash(p), 'anchor.originalPacketDigest', 'ORIGINAL_PACKET_MISMATCH');
  check(a.bindingDigest === binding, 'anchor.bindingDigest', 'BINDING_MISMATCH');
  for (const k of ['hostDigest', 'bootDigest', 'sessionDigest', 'nonce']) check(a[k] === p.context[k], 'anchor.' + k, 'IDENTITY_MISMATCH');
  check(clock.bootDigest === p.context.bootDigest, 'clock.bootDigest', 'CLOCK_BOOT_MISMATCH');
  const t = p.timing;
  check(t.issuedMonotonicMs === a.issuedMonotonicMs && t.deadlineMonotonicMs === a.originalDeadlineMonotonicMs, 'packet.timing', 'ORIGINAL_DEADLINE_RENEWED');
  check(t.deadlineMonotonicMs > t.issuedMonotonicMs && t.deadlineMonotonicMs - t.issuedMonotonicMs <= QUALIFICATION_PLAN.budget.wall_ms_total, 'packet.timing', 'WALL_BUDGET_MISMATCH');
  check(clock.monotonicMs >= t.issuedMonotonicMs && clock.monotonicMs < t.expiresMonotonicMs && t.expiresMonotonicMs <= t.deadlineMonotonicMs, 'packet.timing', 'EXPIRED_OR_CLOCK_MISMATCH');
  let total = 0;
  p.evidence.forEach((e, i) => {
   const path = 'packet.evidence[' + i + ']';
   check(e.sequence === i, path, 'EVIDENCE_ORDER_MISMATCH');
   check(e.bindingDigest === binding, path, 'EVIDENCE_BINDING_MISMATCH');
   // Subtraction avoids unsafe addition of attacker-supplied safe integers.
   const cap = Math.min(QUALIFICATION_PLAN.observations[i].maxBytes, QUALIFICATION_PLAN.budget.output_bytes_per_command);
   const fits = e.stdoutBytes <= cap && e.stderrBytes <= cap - e.stdoutBytes;
   check(fits, path, 'OUTPUT_OVERFLOW_OR_SENTINEL');
   if (fits) total += e.stdoutBytes + e.stderrBytes;
  });
  check(total <= QUALIFICATION_PLAN.budget.output_bytes_total, 'packet.evidence', 'TOTAL_OUTPUT_OVERFLOW');
  check(a.transcriptDigest === transcript, 'anchor.transcriptDigest', 'TRANSCRIPT_MISMATCH');
  check(a.receiptDigest === hash(p.receipt), 'anchor.receiptDigest', 'ORIGINAL_RECEIPT_MISMATCH');
  for (const [k, expected] of Object.entries({ bindingDigest: binding, transcriptDigest: transcript, sinkDigest: p.context.sink.identityDigest, retentionUntilEpochMs: p.context.sink.retentionUntilEpochMs, independentReaderDigest: p.context.sink.independentReaderDigest, uploaderIdentityDigest: p.context.sink.uploaderIdentityDigest, verifierDigest: p.context.sink.receiptVerifierDigest })) check(p.receipt[k] === expected, 'packet.receipt.' + k, 'RECEIPT_MISMATCH');
  check(clock.epochMs < p.context.sink.retentionUntilEpochMs, 'packet.context.sink', 'RETENTION_EXPIRED');
  check(p.context.sink.independentReaderDigest !== p.context.sink.uploaderIdentityDigest, 'packet.context.sink', 'READER_NOT_INDEPENDENT');
 }
 return freeze({ version: 1, sourceReadiness: 'SOURCE_ONLY_FOR_REVIEW', packetReadiness: errors.length ? 'BLOCKED' : 'COMPLETE_UNVERIFIED', verdict: 'BLOCKED', executionAuthorized: false, errors, residualBlockers: ['CANDIDATES_ARE_NOT_HOST_PROOF', 'HOST_SESSION_CLOCK_ANCHOR_AND_ATTEMPT_CUSTODY_UNVERIFIED', 'RUNNER_CLOSURE_OS_WATCHDOG_DOMAIN_ACCOUNTING_UNVERIFIED', 'WORM_RETENTION_UPLOADER_READER_RECEIPT_AUTHENTICITY_UNVERIFIED', 'UNIT_DOMAIN_AND_EXPLICIT_EXECUTION_APPROVAL_REQUIRED', 'PRODUCTION_COLLECTOR_GUARDIAN_DISABLED_B1_SEPARATE'] });
}
