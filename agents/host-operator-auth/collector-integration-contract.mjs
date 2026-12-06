// Unregistered, inert data contracts. No authentication, reservation, launch or
// enforcement occurs here. Even matching caller records establish no authority.
import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { parseRequest } from './custodian-existing-evidence.mjs';

const operation = 'collect.existing-evidence';
const references = ['operatorRef', 'hostRef', 'sessionRef', 'custodyRef', 'upstreamPremiseRef'];
const closureKeys = ['collector', 'runtime', 'dependencies', 'loader', 'configuration',
  'environment', 'cwd', 'supervisor', 'receiver', 'transport', 'enforcer', 'custody'];
const phaseKeys = ['authorization', 'startup', 'stdin', 'observation', 'serialization',
  'drain', 'receiver', 'settlement'];
const scopeKeys = ['taskId', 'jobId', 'repository', 'baseSha'];
const fail = () => { throw Error('collector_contract_invalid'); };
const check = value => { if (!value) fail(); };
const hash = value => createHash('sha256').update(value).digest('hex');
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const ref = value => typeof value === 'string' && /^[A-Za-z0-9:/._#-]{1,128}$/.test(value);
const integer = value => Number.isSafeInteger(value) && value >= 0;
const exact = (value, names) => check(value && Object.keys(value).length === names.length
  && names.every(k => Object.hasOwn(value, k)));
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// Detach bounded data without invoking getters/toJSON/Proxy traps. Inputs need
// not already be frozen; all returned data is deeply frozen and has no aliases.
function snapshot(value) {
  const budget = { nodes: 0, bytes: 0 };
  function copy(v, depth) {
    check(++budget.nodes <= 512 && depth <= 10);
    if (typeof v === 'string') {
      budget.bytes += Buffer.byteLength(v); check(budget.bytes <= 1100000); return v;
    }
    if (v === null || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))) return v;
    check(v && typeof v === 'object' && !types.isProxy(v) && Object.getPrototypeOf(v) === Object.prototype);
    const props = Object.getOwnPropertyDescriptors(v), keys = Reflect.ownKeys(props);
    check(keys.length <= 32 && keys.every(k => typeof k === 'string' && props[k].enumerable
      && Object.hasOwn(props[k], 'value')));
    return Object.freeze(Object.fromEntries(keys.sort().map(k => [k, copy(props[k].value, depth + 1)])));
  }
  return copy(value, 0);
}
function domain(v, schema) {
  check(v.schema === schema && v.version === 1 && v.operation === operation);
}
function scope(v) {
  for (const k of ['taskId', 'jobId']) check(ref(v[k]));
  check(typeof v.repository === 'string' && /^[A-Za-z0-9_-]+\/[A-Za-z0-9_.-]+$/.test(v.repository)
    && v.repository.length <= 201 && !v.repository.includes('..'));
  check(typeof v.baseSha === 'string' && /^[a-f0-9]{40}$/.test(v.baseSha));
}
function refs(v) { exact(v, references); references.forEach(k => check(ref(v[k]))); }
function descriptor(input) {
  const d = snapshot(input);
  exact(d, ['schema', 'version', 'operation', ...scopeKeys, 'sourceDigest', 'references', 'collectorIdentity', 'closure', 'bounds', 'attempts', 'scope']);
  domain(d, 'age30-collector-descriptor-v1'); scope(d); check(hex(d.sourceDigest)); refs(d.references);
  exact(d.collectorIdentity, ['uid', 'gid']);
  for (const k of ['uid', 'gid']) check(typeof d.collectorIdentity[k] === 'string'
    && /^[1-9][0-9]{0,9}$/.test(d.collectorIdentity[k]) && Number(d.collectorIdentity[k]) < 4294967295);
  check(d.attempts === 1 && d.scope === 'COLLECTOR_ONLY');
  exact(d.closure, closureKeys); closureKeys.forEach(k => check(hex(d.closure[k])));
  const b = d.bounds;
  exact(b, ['wholeAttemptMs', 'phasesMs', 'deadlineMode', 'coverage', 'mechanismRef', 'cpuMs',
    'memoryBytes', 'processes', 'fds', 'stdinBytes', 'stdoutBytes', 'stderrBytes', 'bufferBytes',
    'controlBytes', 'controlFrames', 'receiverBytes', 'enforcerBytes']);
  check(b.deadlineMode === 'NONRESETTING' && b.coverage === 'WHOLE_CHAIN' && ref(b.mechanismRef));
  for (const k of ['wholeAttemptMs', 'cpuMs', 'memoryBytes', 'processes', 'fds', 'stdinBytes',
    'stdoutBytes', 'stderrBytes', 'bufferBytes', 'controlBytes', 'controlFrames', 'receiverBytes', 'enforcerBytes']) {
    check(integer(b[k]) && b[k] > 0);
  }
  exact(b.phasesMs, phaseKeys);
  let total = 0;
  for (const k of phaseKeys) { check(integer(b.phasesMs[k]) && b.phasesMs[k] > 0); total += b.phasesMs[k]; }
  check(Number.isSafeInteger(total) && total <= b.wholeAttemptMs && b.stdinBytes <= 4096 && b.stdoutBytes <= 262144);
  return d;
}
export function validateCollectorDescriptor(input) { return descriptor(input); }

function binding(descriptorInput, grantInput, contextInput) {
  const d = descriptor(descriptorInput), g = snapshot(grantInput), c = snapshot(contextInput);
  exact(g, ['schema', 'version', 'operation', 'descriptorDigest', ...scopeKeys, 'references', 'issuedAtMs', 'expiresAtMs', 'attempts']);
  domain(g, 'age30-collector-grant-v1'); scope(g); refs(g.references);
  check(g.descriptorDigest === hash(JSON.stringify(d)) && g.attempts === 1);
  check(scopeKeys.every(k => g[k] === d[k]) && same(g.references, d.references));
  check(integer(g.issuedAtMs) && integer(g.expiresAtMs) && g.expiresAtMs > g.issuedAtMs);
  // This is a comparison context supplied by a future trusted adapter. It is
  // deliberately not called an authenticated grant or authoritative assignment.
  exact(c, ['schema', 'grantId', 'grantDigest', 'nowMs', 'revoked', 'assignment', 'reservation']);
  check(c.schema === 'age30-collector-binding-context-v1' && hex(c.grantId)
    && c.grantDigest === hash(JSON.stringify(g)) && c.revoked === false && integer(c.nowMs)
    && c.nowMs >= g.issuedAtMs && c.nowMs < g.expiresAtMs);
  exact(c.assignment, scopeKeys); check(scopeKeys.every(k => c.assignment[k] === d[k]));
  exact(c.reservation, ['attemptId', 'state', 'priorAttempts']);
  check(ref(c.reservation.attemptId) && c.reservation.state === 'RESERVED' && c.reservation.priorAttempts === 0);
  return { d, g, c };
}
export function validateCollectorGrantBinding(d, g, c) {
  const v = binding(d, g, c);
  return Object.freeze({ schema: 'age30-collector-binding-comparison-v1',
    descriptorDigest: v.g.descriptorDigest, grantId: v.c.grantId,
    attemptId: v.c.reservation.attemptId, authority: 'NOT_ESTABLISHED', grant: null });
}
function request(v) {
  const r = { requestEvent: v.c.grantId, ...Object.fromEntries(references.map(k => [k, v.d.references[k]])) };
  const text = JSON.stringify(r) + '\n';
  parseRequest(text);
  check(Buffer.byteLength(text) <= v.d.bounds.stdinBytes);
  return Object.freeze({ request: Object.freeze(r), text, byteCount: Buffer.byteLength(text), sha256: hash(text) });
}
export function deriveCollectorRequest(d, g, c) { return request(binding(d, g, c)); }

export function validateCollectorAttemptEnvelope(descriptorInput, grantInput, contextInput, envelopeInput) {
  const v = binding(descriptorInput, grantInput, contextInput), e = snapshot(envelopeInput), r = request(v);
  exact(e, ['schema', 'version', 'operation', 'descriptorDigest', 'grantId', 'attemptId', 'closureDigest',
    'request', 'stdout', 'stderr', 'status', 'settlement', 'timing', 'custody']);
  domain(e, 'age30-collector-attempt-v1');
  check(e.descriptorDigest === v.g.descriptorDigest && e.grantId === v.c.grantId
    && e.attemptId === v.c.reservation.attemptId && e.closureDigest === hash(JSON.stringify(v.d.closure)));
  exact(e.request, ['text', 'byteCount', 'sha256', 'eof', 'endedAtMs']);
  check(e.request.text === r.text && e.request.byteCount === r.byteCount && e.request.sha256 === r.sha256
    && typeof e.request.eof === 'boolean' && integer(e.request.endedAtMs));
  const t = e.timing;
  exact(t, ['startedAtMs', 'finishedAtMs', 'clockRegressed']);
  check(integer(t.startedAtMs) && integer(t.finishedAtMs) && typeof t.clockRegressed === 'boolean');
  check(t.startedAtMs >= v.g.issuedAtMs && t.startedAtMs <= v.c.nowMs);
  const deadline = t.startedAtMs + v.d.bounds.wholeAttemptMs;
  check(Number.isSafeInteger(deadline));
  let channelsComplete = e.request.eof;
  for (const name of ['stdout', 'stderr']) {
    const s = e[name];
    exact(s, ['channel', 'dataHex', 'byteCount', 'sha256', 'eof', 'truncated', 'endedAtMs']);
    check(s.channel === name && typeof s.dataHex === 'string' && /^(?:[a-f0-9]{2})*$/.test(s.dataHex)
      && integer(s.byteCount) && s.byteCount <= v.d.bounds[name + 'Bytes']
      && s.dataHex.length === s.byteCount * 2 && hex(s.sha256)
      && s.sha256 === hash(Buffer.from(s.dataHex, 'hex')) && typeof s.eof === 'boolean'
      && typeof s.truncated === 'boolean' && integer(s.endedAtMs));
    channelsComplete &&= s.eof && !s.truncated;
  }
  exact(e.status, ['exitCode', 'signal', 'timedOut', 'controlLost']);
  check((e.status.exitCode === null || (integer(e.status.exitCode) && e.status.exitCode <= 255))
    && [null, 'SIGTERM', 'SIGKILL', 'OTHER'].includes(e.status.signal)
    && typeof e.status.timedOut === 'boolean' && typeof e.status.controlLost === 'boolean'
    && !(e.status.exitCode !== null && e.status.signal !== null));
  exact(e.settlement, ['scope', 'state', 'atMs']);
  check(e.settlement.scope === 'COLLECTOR_ONLY' && ['SETTLED', 'UNKNOWN'].includes(e.settlement.state)
    && integer(e.settlement.atMs));
  exact(e.custody, ['receiptRef']); check(e.custody.receiptRef === null || ref(e.custody.receiptRef));
  const times = [e.request.endedAtMs, e.stdout.endedAtMs, e.stderr.endedAtMs, e.settlement.atMs, t.finishedAtMs];
  const timely = t.finishedAtMs <= v.c.nowMs && !t.clockRegressed && times.every(n => n >= t.startedAtMs && n < deadline && n <= t.finishedAtMs)
    && t.finishedAtMs < v.g.expiresAtMs && e.request.endedAtMs <= e.stdout.endedAtMs
    && e.request.endedAtMs <= e.stderr.endedAtMs && e.stdout.endedAtMs <= e.settlement.atMs
    && e.stderr.endedAtMs <= e.settlement.atMs;
  const transportComplete = channelsComplete && timely && e.settlement.state === 'SETTLED'
    && (e.status.exitCode !== null || e.status.signal !== null) && !e.status.timedOut && !e.status.controlLost;
  return Object.freeze({ schema: 'age30-collector-attempt-comparison-v1', envelope: e, request: r.request, collectorIdentity: v.d.collectorIdentity,
    transport: transportComplete ? 'COMPLETE' : 'TRANSPORT_INCOMPLETE_UNKNOWN_BLOCKED',
    settlement: e.settlement.state, authority: 'NOT_ESTABLISHED', grant: null });
}
