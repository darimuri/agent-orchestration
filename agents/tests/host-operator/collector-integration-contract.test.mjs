// Inline synthetic data only. No collector execution, storage or host probes.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { descriptor as revisionDescriptor, receipt as revisionReceipt } from '../../scripts/host-operator-protocol.mjs';

let api, result, collector;
await test('cold imports perform no filesystem, identity or output actions', async () => {
  const saved = [];
  const block = (object, key) => {
    saved.push([object, key, object[key]]);
    object[key] = () => { throw Error('forbidden_side_effect:' + key); };
  };
  try {
    const readSource = fs.readFileSync;
    const sourcePaths = ['collector-integration-contract.mjs', 'collector-result.mjs', 'custodian-existing-evidence.mjs']
      .map(name => new URL('../../host-operator-auth/' + name, import.meta.url).pathname);
    const sourceBytes = new Map(sourcePaths.map(path => [path, readSource(path)]));
    for (const k of ['openSync', 'readSync', 'writeFileSync', 'statSync', 'lstatSync', 'readlinkSync', 'opendirSync']) block(fs, k);
    saved.push([fs, 'readFileSync', readSource]);
    fs.readFileSync = (path, ...args) => {
      assert.ok(sourcePaths.includes(path instanceof URL ? path.pathname : String(path)), 'only ESM source loading is allowed');
      const bytes = sourceBytes.get(path instanceof URL ? path.pathname : String(path));
      const encoding = typeof args[0] === 'string' ? args[0] : args[0]?.encoding;
      return encoding ? bytes.toString(encoding) : Buffer.from(bytes);
    };
    for (const k of ['getuid', 'getgid']) block(process, k);
    block(process.stdout, 'write'); block(process.stderr, 'write');
    api = await import('../../host-operator-auth/collector-integration-contract.mjs');
    result = await import('../../host-operator-auth/collector-result.mjs');
    collector = await import('../../host-operator-auth/custodian-existing-evidence.mjs');
  } finally { for (const [o, k, value] of saved.reverse()) o[k] = value; }
});
const hash = v => createHash('sha256').update(v).digest('hex');
const sorted = v => v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map(k => [k, sorted(v[k])])) : v;
const digest = v => hash(JSON.stringify(sorted(v)));
const freeze = v => { if (v && typeof v === 'object') { Object.values(v).forEach(freeze); Object.freeze(v); } return v; };
const refs = { operatorRef: 'operator:synthetic', hostRef: 'host:synthetic', sessionRef: 'session:synthetic',
  custodyRef: 'custody:synthetic', upstreamPremiseRef: 'premise:synthetic' };
function fixture() {
  const d = { schema: 'age30-collector-descriptor-v1', version: 1, operation: 'collect.existing-evidence',
    taskId: 'synthetic-task', jobId: 'synthetic-job', repository: 'synthetic/repository', baseSha: '1'.repeat(40),
    sourceDigest: '2'.repeat(64), collectorIdentity: { uid: '1000', gid: '1000' }, references: { ...refs }, attempts: 1, scope: 'COLLECTOR_ONLY',
    closure: Object.fromEntries(['collector', 'runtime', 'dependencies', 'loader', 'configuration', 'environment',
      'cwd', 'supervisor', 'receiver', 'transport', 'enforcer', 'custody'].map((k, i) => [k, hash('synthetic-' + i)])),
    bounds: { wholeAttemptMs: 800, phasesMs: Object.fromEntries(['authorization', 'startup', 'stdin', 'observation',
      'serialization', 'drain', 'receiver', 'settlement'].map(k => [k, 100])), deadlineMode: 'NONRESETTING',
    coverage: 'WHOLE_CHAIN', mechanismRef: 'mechanism:synthetic-only', cpuMs: 100, memoryBytes: 1048576,
    processes: 1, fds: 16, stdinBytes: 4096, stdoutBytes: 262144, stderrBytes: 4096, bufferBytes: 524288,
    controlBytes: 1024, controlFrames: 8, receiverBytes: 524288, enforcerBytes: 524288 } };
  const g = { schema: 'age30-collector-grant-v1', version: 1, operation: d.operation, descriptorDigest: digest(d),
    taskId: d.taskId, jobId: d.jobId, repository: d.repository, baseSha: d.baseSha,
    references: { ...refs }, issuedAtMs: 0, expiresAtMs: 1000, attempts: 1 };
  const c = { schema: 'age30-collector-binding-context-v1', grantId: 'a'.repeat(64), grantDigest: digest(g),
    nowMs: 100, revoked: false, assignment: { taskId: d.taskId, jobId: d.jobId, repository: d.repository, baseSha: d.baseSha },
    reservation: { attemptId: 'synthetic-attempt', state: 'RESERVED', priorAttempts: 0 } };
  const req = api.deriveCollectorRequest(d, g, c);
  const report = { schema: collector.SCHEMA, requestEvent: c.grantId,
    collector: { ...refs, uid: '1000', gid: '1000', provenance: 'MODEL_ONLY_NOT_AUTHENTICATED', startPermitted: 0, missing: '31' },
    context: { bootBefore: null, bootAfter: null, kernel: { ostype: null, release: null, version: null },
      pid1: Object.fromEntries(['name', 'pid', 'ppid', 'uid', 'gid', 'capEff', 'noNewPrivs', 'startBefore', 'startAfter'].map(k => [k, null])),
      links: [], mounts: [], rootCorrelation: 'NOT_ASSESSED', namespaceCorrelation: 'NOT_ASSESSED',
      securityMetadata: 'UNSUPPORTED', upstreamAuthentication: 'NOT_ESTABLISHED' },
    observationWindow: { startedMonoNs: '1', endedMonoNs: '2', startedUTC: '2026-12-06T00:00:00.000Z',
      endedUTC: '2026-12-06T00:00:00.000Z', inputBytes: '0', completeness: 'INCOMPLETE' }, records: [],
    proposedComponents: { unit: 'OWNER_REPORTED_NOT_CREATED', nativeGate: 'OWNER_REPORTED_NOT_CREATED',
      exactName: 'UNSPECIFIED', exactAbsence: 'NOT_ASSESSED' }, limits: { ...collector.LIMITS }, result: 'INCOMPLETE',
    unresolved: ['UPSTREAM_OWNER_OS_SESSION_PREMISE', 'HOST_IDENTITY_NOT_SELF_AUTHENTICATED', 'FULL_PID1_CLOSURE_MISSING',
      'UNIT_GATE_NOT_CREATED', 'SUBJECT_LIFETIME_STABILITY_MISSING', 'OUTSIDE_ENFORCEMENT_MISSING',
      'CUSTODY_NOT_ESTABLISHED', 'EXECUTION_DISABLED', 'R5_SEPARATE'] };
  const stream = (name, text) => ({ channel: name, dataHex: Buffer.from(text).toString('hex'),
    byteCount: Buffer.byteLength(text), sha256: hash(text), eof: true, truncated: false, endedAtMs: 60 });
  const e = { schema: 'age30-collector-attempt-v1', version: 1, operation: d.operation,
    descriptorDigest: digest(d), grantId: c.grantId, attemptId: c.reservation.attemptId, closureDigest: digest(d.closure),
    request: { text: req.text, byteCount: req.byteCount, sha256: req.sha256, eof: true, endedAtMs: 30 },
    stdout: stream('stdout', collector.serializeReport(report)), stderr: stream('stderr', ''),
    status: { exitCode: 1, signal: null, timedOut: false, controlLost: false },
    settlement: { scope: 'COLLECTOR_ONLY', state: 'SETTLED', atMs: 70 },
    timing: { startedAtMs: 20, finishedAtMs: 80, clockRegressed: false }, custody: { receiptRef: 'receipt:synthetic' } };
  return { d, g, c, e, report, stream };
}
const validate = f => result.validateCollectorResult(f.d, f.g, f.c, f.e);
const refused = mutate => { const f = fixture(); mutate(f); assert.throws(() => validate(f)); };
const blocked = mutate => { const f = fixture(); mutate(f); assert.equal(validate(f).evidence, 'UNKNOWN_BLOCKED'); return validate(f); };
const reportChange = (f, mutate) => { mutate(f.report); f.e.stdout = f.stream('stdout', JSON.stringify(f.report) + '\n'); };

test('matching frozen synthetic values produce incomplete evidence only, without mutation or authority', () => {
  const f = fixture(), before = JSON.stringify(f);
  freeze(f.d); freeze(f.g); freeze(f.c); freeze(f.e);
  const r = validate(f);
  assert.equal(r.reportSyntax, 'VALID'); assert.equal(r.reportBinding, 'MATCH'); assert.equal(r.evidence, 'INCOMPLETE');
  for (const k of ['authority', 'custody', 'qualification']) assert.equal(r[k], 'NOT_ESTABLISHED');
  assert.equal(r.grant, null); assert.equal(JSON.stringify(f), before); assert.ok(Object.isFrozen(r));
  const b = api.validateCollectorGrantBinding(f.d, f.g, f.c); assert.equal(b.grant, null);
  const d = api.validateCollectorDescriptor(f.d); assert.ok(Object.isFrozen(d.bounds.phasesMs));
});
test('N1/N2 closed domains, versions, closure and exact tuple refuse substitutions', () => {
  for (const change of [f => f.d.operation = 'status.revision', f => f.d.version = 2, f => f.d.collectorIdentity.uid = '0', f => f.d.extra = true,
    f => delete f.d.closure.enforcer, f => f.d.closure.runtime = 'UNKNOWN', f => f.d.references.hostRef = 'other:host',
    f => f.g.descriptorDigest = 'b'.repeat(64), f => f.g.references.sessionRef = 'other:session',
    f => f.c.assignment.jobId = 'other-job', f => f.e.closureDigest = 'c'.repeat(64), f => f.e.version = 2,
    f => f.e.operation = 'status.revision', f => f.e.extra = true, f => f.e.status.extra = true]) refused(change);
});
test('N3/N4/N6 no missing, nonfinite, reset, cooperative-only or uncovered bounds; no defaults', () => {
  for (const key of Object.keys(fixture().d.bounds)) refused(f => { delete f.d.bounds[key]; });
  for (const change of [b => b.wholeAttemptMs = Infinity, b => b.cpuMs = NaN, b => b.stderrBytes = 0,
    b => b.deadlineMode = 'RESET_PER_PHASE', b => b.coverage = 'COOPERATIVE_30000MS',
    b => b.phasesMs.observation = 801, b => delete b.phasesMs.authorization,
    b => b.stdoutBytes = 262145, b => b.stdinBytes = 4097, b => b.receiverBytes = null,
    b => b.enforcerBytes = 'UNKNOWN']) refused(f => change(f.d.bounds));
  assert.equal(blocked(f => f.e.timing.finishedAtMs = 900).transport, 'TRANSPORT_INCOMPLETE_UNKNOWN_BLOCKED');
});
test('N7 grant ID is external to grant content; circularity, stale, revoked and substituted grants refuse', () => {
  for (const change of [f => f.g.requestEvent = f.c.grantId, f => f.g.requestHash = 'b'.repeat(64),
    f => f.c.grantId = 'bad', f => f.c.grantId = 'b'.repeat(64), f => f.c.grantDigest = 'b'.repeat(64),
    f => f.c.nowMs = 1000, f => f.c.nowMs = -1, f => f.c.revoked = true, f => f.g = null]) refused(change);
  const f = fixture(), r = api.deriveCollectorRequest(f.d, f.g, f.c);
  assert.deepEqual(Object.keys(r.request), ['requestEvent', ...Object.keys(refs)]);
  assert.equal(r.text, JSON.stringify(r.request) + '\n'); assert.equal(r.byteCount, Buffer.byteLength(r.text));
  assert.equal(r.sha256, hash(r.text)); assert.deepEqual(collector.parseRequest(r.text), r.request);
});
test('N7 canonical LF/EOF, duplicates, unknowns, UTF8, order and total byte ceiling', () => {
  const f = fixture(), text = f.e.request.text;
  for (const s of [text.trimEnd(), '\ufeff' + text, text + '\n', text.replace('"operatorRef":', '"operatorRef":"x","operatorRef":'),
    JSON.stringify({ ...JSON.parse(text), extra: 1 }) + '\n', JSON.stringify({ ...JSON.parse(text), hostRef: '☃' }) + '\n',
    JSON.stringify(Object.fromEntries(Object.entries(JSON.parse(text)).reverse())) + '\n', 'x'.repeat(4097)]) {
    refused(v => { v.e.request.text = s; v.e.request.byteCount = Buffer.byteLength(s); v.e.request.sha256 = hash(s); });
    assert.throws(() => collector.parseRequest(s));
  }
  assert.equal(blocked(v => v.e.request.eof = false).transport, 'TRANSPORT_INCOMPLETE_UNKNOWN_BLOCKED');
  blocked(v => v.e.request.endedAtMs = 850);
  refused(v => v.d.references.hostRef = 'a'.repeat(129));
});
test('N5 clocks, control loss, timeouts and uncertain settlement remain transport-incomplete/unknown/blocked', () => {
  for (const change of [f => f.e.timing.clockRegressed = true, f => f.e.timing.finishedAtMs = 10,
    f => f.e.status.controlLost = true, f => f.e.status.timedOut = true,
    f => f.e.settlement.atMs = 40, f => f.e.stdout.endedAtMs = 900]) {
    assert.equal(blocked(change).transport, 'TRANSPORT_INCOMPLETE_UNKNOWN_BLOCKED');
  }
  const unknown = blocked(f => f.e.settlement.state = 'UNKNOWN');
  assert.equal(unknown.settlement, 'UNKNOWN'); assert.equal(unknown.transport, 'TRANSPORT_INCOMPLETE_UNKNOWN_BLOCKED');
});
test('N6/N8 complete distinct streams bind bytes/count/hash and do not accept prefixes or merged channels', () => {
  for (const change of [f => f.e.stdout.byteCount++, f => f.e.stderr.sha256 = 'b'.repeat(64),
    f => f.e.stdout.channel = 'stderr', f => f.e.stderr = f.e.stdout,
    f => f.e.stderr = f.stream('stderr', 'x'.repeat(4097)), f => f.e.stdout.dataHex = 'ff0']) refused(change);
  for (const change of [f => f.e.stdout.eof = false, f => f.e.stderr.eof = false, f => f.e.stdout.truncated = true]) {
    assert.equal(blocked(change).transport, 'TRANSPORT_INCOMPLETE_UNKNOWN_BLOCKED');
  }
  for (const suffix of ['trailing', '\n', 'INCOMPLETE\n']) {
    const r = blocked(f => f.e.stdout = f.stream('stdout', Buffer.from(f.e.stdout.dataHex, 'hex').toString() + suffix));
    assert.equal(r.reportSyntax, 'INVALID');
  }
  blocked(f => f.e.stdout = f.stream('stdout', '{'));
  blocked(f => f.e.stdout = f.stream('stdout', Buffer.from([255])));
});
test('N8/N9 report bindings, ambiguous exit1, null refusal, exit0 and OBSERVATIONS_COMPLETE cannot qualify', () => {
  for (const change of [f => f.e.status.exitCode = 0, f => f.e.status.exitCode = null,
    f => { f.e.status.exitCode = null; f.e.status.signal = 'SIGKILL'; },
    f => f.e.stdout = f.stream('stdout', ''), f => f.e.stdout = f.stream('stdout', 'INCOMPLETE\n'),
    f => reportChange(f, r => r.requestEvent = null), f => reportChange(f, r => r.collector.hostRef = 'wrong:host'),
    f => reportChange(f, r => r.result = 'OBSERVATIONS_COMPLETE'), f => reportChange(f, r => r.collector.uid = '0'), f => reportChange(f, r => r.collector.uid = '1001')]) blocked(change);
});
test('N10 collector-only termination scope; no candidate quiescence claims', () => {
  refused(f => f.e.settlement.scope = 'CANDIDATE'); refused(f => f.e.settlement.candidateQuiescent = true);
  refused(f => f.d.scope = 'HOST');
});
test('N11 replay/restart/uncertain consumed attempt records refuse; this is not durable prevention', () => {
  for (const change of [f => f.c.reservation.priorAttempts = 1, f => f.c.reservation.state = 'UNKNOWN',
    f => f.c.reservation.state = 'CONSUMED', f => f.c.reservation.state = 'RETRY',
    f => f.e.attemptId = 'other-attempt', f => f.c.reservation.attemptId = 'new-run']) refused(change);
  const f = fixture(); assert.deepEqual(validate(f), validate(f)); // no hidden replay state or side effects
});
test('N12 missing external custody receipt remains blocked; labels never prove custody or authority', () => {
  blocked(f => f.e.custody.receiptRef = null);
  assert.equal(validate(fixture()).custody, 'NOT_ESTABLISHED');
  refused(f => f.e.custody.secret = 'not-accepted');
});
test('collector/revision schema confusion refuses in both pure protocol directions', () => {
  const f = fixture();
  assert.throws(() => api.validateCollectorDescriptor({ registryVersion: 'host-operator-offline-v1', operationId: 'status.revision' }));
  assert.throws(() => revisionDescriptor({ operationId: f.d.operation }, {}));
  const r = validate(f);
  assert.throws(() => revisionReceipt(r, {}, 100));
  assert.throws(() => collector.parseReport(JSON.stringify({ version: 1, type: 'host-operator.revision-completion' }) + '\n'));
  refused(v => v.e.schema = 'host-operator.revision-completion');
});
test('caller getters, proxies, custom prototypes and non-data values are refused without invocation', () => {
  const f = fixture(); let calls = 0;
  const accessor = { ...f.d }; Object.defineProperty(accessor, 'scope', { enumerable: true, get() { calls++; return 'COLLECTOR_ONLY'; } });
  for (const d of [accessor, new Proxy(f.d, { ownKeys() { calls++; return []; } }), Object.create(f.d), { ...f.d, toJSON() { calls++; } }]) {
    assert.throws(() => api.validateCollectorDescriptor(d));
  }
  assert.equal(calls, 0);
  const returned = api.validateCollectorDescriptor(f.d); f.d.references.hostRef = 'changed:label';
  assert.equal(returned.references.hostRef, refs.hostRef);
});

test('record provenance, whole-report ceiling and inherited request cap remain bound', () => {
  const f = fixture();
  const record = { requestedPath: '/proc/1/status', resolvedPath: null, classification: 'FRESH_OBSERVATION',
    readStatus: 'NOT_ASSESSED', metadataBefore: null, metadataAfter: null, symlinkChain: [], sha256: null,
    bytesRead: '0', comparison: 'NOT_ASSESSED', provenanceRef: refs.upstreamPremiseRef, errorCode: 'NONE' };
  reportChange(f, r => r.records.push(record)); assert.equal(validate(f).evidence, 'INCOMPLETE');
  reportChange(f, r => r.records[0].provenanceRef = 'wrong:premise');
  assert.equal(validate(f).reportSyntax, 'VALID'); assert.equal(validate(f).reportBinding, 'MISMATCH');
  refused(v => v.e.stdout = v.stream('stdout', 'x'.repeat(262145)));
  const small = fixture(); small.d.bounds.stdinBytes = 1;
  small.g.descriptorDigest = digest(small.d); small.c.grantDigest = digest(small.g);
  assert.throws(() => api.deriveCollectorRequest(small.d, small.g, small.c));
});
