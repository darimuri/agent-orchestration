// Public, disposable synthetic events only. No owner grant, provider or store.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';

let verifyCollectorOwnerGrant, schnorr, revisionVerify, revisionProtocol, collectorContract;
await test('cold verifier and dependency imports have no host identity, writes or output', async () => {
  const saved = [], original = {};
  const block = (o, k) => { const value = o[k]; saved.push([o, k, value]); o[k] = () => { throw Error('side_effect:' + k); }; };
  const localSources = ['collector-owner-grant.mjs', 'collector-integration-contract.mjs', 'custodian-existing-evidence.mjs']
    .map(name => new URL('../../host-operator-auth/' + name, import.meta.url).pathname);
  const packages = ['curves', 'hashes'].map(name => new URL('../../host-operator-auth/node_modules/@noble/' + name + '/', import.meta.url).pathname);
  for (const k of ['readFileSync', 'openSync', 'readSync', 'fstatSync']) original[k] = fs[k];
  try {
    for (const k of ['openSync', 'readSync', 'fstatSync', 'writeFileSync', 'writeSync', 'statSync', 'lstatSync', 'readlinkSync', 'opendirSync']) block(fs, k);
    saved.push([fs, 'readFileSync', original.readFileSync]);
    fs.readFileSync = (path, ...args) => {
      const p = path instanceof URL ? path.pathname : String(path);
      assert.ok(localSources.includes(p) || (p.endsWith('.js') && packages.some(root => p.startsWith(root))), 'source-only loader read');
      assert.match(new Error().stack, /node:internal\/modules\/esm\//);
      const blocked = {};
      for (const k of ['openSync', 'readSync', 'fstatSync']) { blocked[k] = fs[k]; fs[k] = original[k]; }
      try { return original.readFileSync(path, ...args); }
      finally { for (const k of Object.keys(blocked)) fs[k] = blocked[k]; }
    };
    for (const k of ['getuid', 'getgid']) block(process, k);
    block(process.stdout, 'write'); block(process.stderr, 'write');
    ({ verifyCollectorOwnerGrant } = await import('../../host-operator-auth/collector-owner-grant.mjs'));
  } finally { for (const [o, k, value] of saved.reverse()) o[k] = value; }
});
({ schnorr } = await import('../../host-operator-auth/node_modules/@noble/curves/secp256k1.js'));
({ verifyOwnerEvent: revisionVerify } = await import('../../host-operator-auth/owner-event.mjs'));
revisionProtocol = await import('../../scripts/host-operator-protocol.mjs');
collectorContract = await import('../../host-operator-auth/collector-integration-contract.mjs');

// Public BIP-340 vector-0 scalar. Never an operational signing identity.
const scalar = Buffer.from('0'.repeat(63) + '3', 'hex');
const ownerPubkey = 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9';
const nowMs = 1800000000000;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const canonical = v => v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map(k => [k, canonical(v[k])])) : v;
const digest = v => hash(JSON.stringify(canonical(v)));
const id = e => hash(JSON.stringify([0, e.pubkey, e.created_at, e.kind, e.tags, e.content]));
function sign(event, key = scalar) {
  const e = { ...event, pubkey: Buffer.from(schnorr.getPublicKey(key)).toString('hex') };
  e.id = id(e); e.sig = Buffer.from(schnorr.sign(Buffer.from(e.id, 'hex'), key, new Uint8Array(32))).toString('hex');
  return e;
}
function fixture() {
  const descriptor = { schema: 'age30-collector-descriptor-v1', version: 1, operation: 'collect.existing-evidence',
    taskId: 'fixture-task', jobId: 'fixture-job', repository: 'fixture/repository', baseSha: 'b'.repeat(40), sourceDigest: 'c'.repeat(64),
    references: { operatorRef: 'operator:fixture', hostRef: 'host:fixture', sessionRef: 'session:fixture', custodyRef: 'custody:fixture', upstreamPremiseRef: 'premise:fixture' },
    collectorIdentity: { uid: '1000', gid: '1000' }, attempts: 1, scope: 'COLLECTOR_ONLY',
    closure: Object.fromEntries(['collector', 'runtime', 'dependencies', 'loader', 'configuration', 'environment', 'cwd', 'supervisor', 'receiver', 'transport', 'enforcer', 'custody'].map(k => [k, hash(k)])),
    bounds: { wholeAttemptMs: 800, phasesMs: Object.fromEntries(['authorization', 'startup', 'stdin', 'observation', 'serialization', 'drain', 'receiver', 'settlement'].map(k => [k, 100])),
      deadlineMode: 'NONRESETTING', coverage: 'WHOLE_CHAIN', mechanismRef: 'mechanism:synthetic', cpuMs: 100, memoryBytes: 1048576, processes: 1, fds: 16,
      stdinBytes: 4096, stdoutBytes: 262144, stderrBytes: 4096, bufferBytes: 524288, controlBytes: 1024, controlFrames: 8, receiverBytes: 524288, enforcerBytes: 524288 } };
  const policy = { ownerPubkey, targetPubkey: 'e'.repeat(64), channelId: '00000000-0000-0000-0000-000000000001', threadId: 'd'.repeat(64),
    descriptor, nowMs, maxEventAgeMs: 600000, maxGrantTtlMs: 600000 };
  const grant = { schema: 'age30-collector-grant-v1', version: 1, operation: descriptor.operation, descriptorDigest: digest(descriptor),
    taskId: descriptor.taskId, jobId: descriptor.jobId, repository: descriptor.repository, baseSha: descriptor.baseSha, references: { ...descriptor.references },
    issuedAtMs: nowMs, expiresAtMs: nowMs + 600000, attempts: 1 };
  const envelope = { type: 'age30.collector-owner-grant', version: 1, grant };
  const base = { created_at: nowMs / 1000, kind: 9,
    tags: [['h', policy.channelId], ['p', policy.targetPubkey], ['e', policy.threadId, '', 'root']] };
  return { policy, grant, envelope, base,
    event: () => sign({ ...base, content: JSON.stringify(envelope) }),
    verify: () => verifyCollectorOwnerGrant(JSON.stringify(sign({ ...base, content: JSON.stringify(envelope) })), policy) };
}
function denied(fn) {
  assert.throws(fn, e => e.code === 'collector_owner_grant_denied' && e.message === e.code && e.stack === e.code);
}
const refuse = change => { const f = fixture(); change(f); denied(f.verify); };
function deepFrozen(v) { if (v && typeof v === 'object') { assert.ok(Object.isFrozen(v)); Object.values(v).forEach(deepFrozen); } }

test('valid string/Buffer attribution binds exact signed grant without effective authority', () => {
  const f = fixture(), event = f.event(), before = JSON.stringify(f), raw = JSON.stringify(event);
  const r = verifyCollectorOwnerGrant(raw, f.policy);
  assert.equal(r.eventId, event.id); assert.equal(r.signerPubkey, ownerPubkey);
  assert.equal(r.descriptorDigest, digest(f.policy.descriptor)); assert.equal(r.grantDigest, digest(f.grant));
  assert.deepEqual(r.verifiedGrant, canonical(f.grant)); assert.equal(r.signatureAttribution, 'VERIFIED'); assert.equal(r.binding, 'MATCH');
  for (const k of ['currentAssignment', 'revocation', 'reservation', 'admission']) assert.equal(r[k], 'NOT_ESTABLISHED');
  assert.equal(r.grant, null); assert.equal(r.execution, 'DISABLED'); deepFrozen(r);
  assert.deepEqual(verifyCollectorOwnerGrant(Buffer.from(raw), f.policy), r); assert.equal(JSON.stringify(f), before);
  f.grant.references.hostRef = 'changed:caller'; f.policy.descriptor.references.sessionRef = 'changed:caller';
  assert.equal(r.verifiedGrant.references.hostRef, 'host:fixture');
});
test('known public BIP-340 vector and signature mutation establish fixture cryptographic primitive', () => {
  const sig = Buffer.from('e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0', 'hex');
  assert.equal(schnorr.verify(sig, new Uint8Array(32), Buffer.from(ownerPubkey, 'hex')), true);
  sig[0] ^= 1; assert.equal(schnorr.verify(sig, new Uint8Array(32), Buffer.from(ownerPubkey, 'hex')), false);
});
test('all policy fields are mandatory data, with no clock/key/limit defaults', () => {
  for (const k of Object.keys(fixture().policy)) refuse(f => delete f.policy[k]);
  for (const [k, value] of [['extra', 1], ['ownerPubkey', 'A'.repeat(64)], ['targetPubkey', 'bad'], ['threadId', 'bad'], ['channelId', 'bad'], ['nowMs', Infinity]]) refuse(f => f.policy[k] = value);
  for (const k of ['maxEventAgeMs', 'maxGrantTtlMs']) for (const value of [0, -1, 1.5, 600001, Infinity, NaN, '1', null]) refuse(f => f.policy[k] = value);
  const f = fixture(); denied(() => verifyCollectorOwnerGrant(JSON.stringify(f.event())));
  denied(() => verifyCollectorOwnerGrant(JSON.stringify(f.event()), f.policy, true));
});
test('time equality, freshness and TTL endpoints; future issuance and expiry refuse', () => {
  const f = fixture(); assert.equal(f.verify().binding, 'MATCH');
  f.policy.nowMs += 599999; assert.equal(f.verify().binding, 'MATCH');
  f.policy.nowMs++; denied(f.verify); // exact expiry is closed
  const age = fixture(); age.grant.expiresAtMs = nowMs + 10001; age.policy.maxEventAgeMs = 10000;
  age.policy.nowMs = nowMs + 10000; assert.equal(age.verify().binding, 'MATCH');
  age.policy.nowMs++; denied(age.verify);
  const small = fixture(); small.grant.expiresAtMs = nowMs + 1; small.policy.maxGrantTtlMs = 1; small.policy.maxEventAgeMs = 1;
  assert.equal(small.verify().binding, 'MATCH');
  for (const change of [f => f.policy.nowMs--, f => f.grant.issuedAtMs++, f => f.grant.expiresAtMs = nowMs,
    f => f.grant.expiresAtMs = nowMs + 600001, f => f.base.created_at = Number.MAX_SAFE_INTEGER,
    f => f.base.created_at = -1, f => f.base.created_at += 0.1, f => f.grant.expiresAtMs = Number.MAX_SAFE_INTEGER + 1,
    f => f.policy.nowMs = Number.MAX_SAFE_INTEGER + 1]) refuse(change);
});
test('safe arithmetic near MAX_SAFE_INTEGER and issuance zero retain exact semantics', () => {
  for (const issued of [0, Math.floor(Number.MAX_SAFE_INTEGER / 1000) * 1000]) {
    const f = fixture(); f.base.created_at = issued / 1000; f.grant.issuedAtMs = issued;
    f.grant.expiresAtMs = issued + 1; f.policy.nowMs = issued;
    f.policy.maxGrantTtlMs = 1; f.policy.maxEventAgeMs = 1;
    assert.equal(f.verify().binding, 'MATCH');
  }
});
test('bad event ID/signature and field tampering refuse without leaking input', () => {
  const f = fixture(), e = f.event();
  for (const change of [v => v.id = '0'.repeat(64), v => v.sig = '0'.repeat(128), v => v.sig = 'f'.repeat(127),
    v => v.id = v.id.toUpperCase(), v => v.content += ' ', v => v.created_at++, v => v.extra = 'SECRET_CANARY',
    v => v.kind = 1, v => v.pubkey = '0'.repeat(64)]) {
    const v = structuredClone(e); change(v); denied(() => verifyCollectorOwnerGrant(JSON.stringify(v), f.policy));
  }
  const wrong = sign(e, Buffer.from('0'.repeat(63) + '4', 'hex'));
  denied(() => verifyCollectorOwnerGrant(JSON.stringify(wrong), f.policy));
});
test('exact ordered routing tags only; duplicates, extras and any competing routes refuse', () => {
  for (const change of [t => t.reverse(), t => t.push(['auth', 'fixture']), t => t.push(t[0]), t => t.pop(),
    t => t[0][1] = 'other:channel', t => t[1][1] = 'f'.repeat(64), t => t[2][3] = 'reply',
    t => t[2].push('extra'), t => t[0][1] = 'a'.repeat(256), t => t[0][1] = 'a'.repeat(257),
    t => t[0] = ['h', 1], t => t[0] = null]) refuse(f => change(f.base.tags));
});
test('closed collector grant/descriptor/scope/reference schemas reject substitution and circular fields', () => {
  for (const change of [f => f.envelope.type = 'host-operator.request', f => f.envelope.version = 2, f => f.envelope.extra = true,
    f => f.grant.schema = 'host-operator-offline-v1', f => f.grant.operation = 'status.revision', f => f.grant.version = 2,
    f => f.grant.attempts = 2, f => f.grant.descriptorDigest = 'f'.repeat(64), f => f.policy.descriptor.bounds.stderrBytes = 0,
    f => f.policy.descriptor.version = 2, f => f.policy.descriptor.operation = 'status.revision']) refuse(change);
  for (const k of ['taskId', 'jobId', 'repository', 'baseSha']) refuse(f => f.grant[k] = 'substituted');
  for (const k of Object.keys(fixture().grant.references)) refuse(f => f.grant.references[k] = 'substituted:ref');
  for (const k of Object.keys(fixture().grant)) refuse(f => delete f.grant[k]);
  for (const k of ['eventId', 'requestEvent', 'requestHash', 'grantId']) refuse(f => f.grant[k] = 'a'.repeat(64));
  refuse(f => f.grant.references.extra = true);
});
test('original Nostr content spelling differs from normalized grant digest; whitespace/order allowed only when signed', () => {
  const f = fixture(), original = f.event();
  const reversed = Object.fromEntries(Object.entries(f.grant).reverse());
  reversed.references = Object.fromEntries(Object.entries(f.grant.references).reverse());
  const content = JSON.stringify({ grant: reversed, version: 1, type: f.envelope.type }, null, 2);
  const event = sign({ ...original, content });
  const r = verifyCollectorOwnerGrant(JSON.stringify(event), f.policy);
  assert.equal(r.grantDigest, digest(f.grant)); assert.notEqual(r.eventId, original.id);
  assert.notEqual(r.grantDigest, hash(content)); assert.notEqual(r.grantDigest, r.eventId);
  denied(() => verifyCollectorOwnerGrant(JSON.stringify({ ...original, content }), f.policy));
});
test('raw/content UTF8 byte ceilings include whitespace; boundary+1 refuses', () => {
  const f = fixture(), raw = JSON.stringify(f.event());
  assert.equal(verifyCollectorOwnerGrant(raw + ' '.repeat(16384 - Buffer.byteLength(raw)), f.policy).binding, 'MATCH');
  denied(() => verifyCollectorOwnerGrant(raw + ' '.repeat(16385 - Buffer.byteLength(raw)), f.policy));
  const content = JSON.stringify(f.envelope), padded = content + ' '.repeat(8192 - Buffer.byteLength(content));
  assert.equal(verifyCollectorOwnerGrant(JSON.stringify(sign({ ...f.base, content: padded })), f.policy).binding, 'MATCH');
  denied(() => verifyCollectorOwnerGrant(JSON.stringify(sign({ ...f.base, content: padded + ' ' })), f.policy));
  const unicode = JSON.stringify(sign({ ...f.base, content: content + 'é'.repeat(4000) }));
  denied(() => verifyCollectorOwnerGrant(unicode, f.policy));
});
test('duplicate decoded keys at every relevant depth, including escaped spellings, refuse', () => {
  const f = fixture(), e = f.event(), raw = JSON.stringify(e);
  for (const rawText of [raw.replace('"id":', '"id":"' + e.id + '","id":'),
    raw.replace('"kind":9', '"kind":9,"k\\u0069nd":9')]) denied(() => verifyCollectorOwnerGrant(rawText, f.policy));
  const content = JSON.stringify(f.envelope);
  for (const s of [content.replace('"version":1', '"version":1,"version":1'),
    content.replace('"issuedAtMs":', '"issuedAtMs":0,"issuedAtMs":'),
    content.replace('"hostRef":', '"ho\\u0073tRef":"x","hostRef":')]) {
    denied(() => verifyCollectorOwnerGrant(JSON.stringify(sign({ ...f.base, content: s })), f.policy));
  }
});
test('malformed/BOM/unpaired-surrogate/invalid UTF8/trailing documents refuse', () => {
  const f = fixture(), raw = JSON.stringify(f.event());
  for (const s of ['', '{', '[1,]', raw + '{}', '\ufeff' + raw, raw.replace('"kind":9', '"kind":1e999'),
    raw.replace('"kind":9', '"kind":NaN'), raw.replace('"kind":9', '"kind":"\\ud800"'), '\ud800']) denied(() => verifyCollectorOwnerGrant(s, f.policy));
  for (const bytes of [Buffer.from([255]), Buffer.concat([Buffer.from([239,187,191]), Buffer.from(raw)]), Buffer.from([0xc0,0xaf])]) denied(() => verifyCollectorOwnerGrant(bytes, f.policy));
  for (const content of ['\ufeff' + JSON.stringify(f.envelope), JSON.stringify(f.envelope) + '{}', '{"type":"\\ud800"}']) {
    denied(() => verifyCollectorOwnerGrant(JSON.stringify(sign({ ...f.base, content })), f.policy));
  }
});
test('bounded scanners refuse deep/node/key overflow in either decoded document', () => {
  const f = fixture();
  const keyObject = n => '{' + Array.from({ length: n }, (_, i) => '"k' + i + '":0').join(',') + '}';
  const documents = [keyObject(32), keyObject(33), '['.repeat(10) + '0' + ']'.repeat(10), '['.repeat(11) + '0' + ']'.repeat(11),
    '[' + Array(511).fill('0').join(',') + ']', '[' + Array(512).fill('0').join(',') + ']'];
  // Closed event/grant schemas cannot have these shapes even at the parser cap.
  for (const text of documents) {
    denied(() => verifyCollectorOwnerGrant(text, f.policy));
    denied(() => verifyCollectorOwnerGrant(JSON.stringify(sign({ ...f.base, content: text })), f.policy));
  }
});
test('policy/raw proxies, getters, custom prototypes, shared buffers and caller methods are never invoked', () => {
  const f = fixture(), raw = JSON.stringify(f.event()); let calls = 0;
  const accessor = { ...f.policy }; Object.defineProperty(accessor, 'nowMs', { enumerable: true, get() { calls++; return nowMs; } });
  for (const p of [accessor, new Proxy(f.policy, { ownKeys() { calls++; return []; } }), Object.create(f.policy),
    { ...f.policy, nowMs: () => { calls++; } }, { ...f.policy, descriptor: new Proxy(f.policy.descriptor, {}) }]) denied(() => verifyCollectorOwnerGrant(raw, p));
  const buffer = Buffer.from(raw); buffer.toString = () => { calls++; return raw; };
  const subclass = Buffer.from(raw); Object.setPrototypeOf(subclass, Object.create(Buffer.prototype));
  for (const v of [buffer, subclass, new Proxy(Buffer.from(raw), { get() { calls++; } }),
    Buffer.from(new SharedArrayBuffer(8)), new Uint8Array(Buffer.from(raw)), { toString() { calls++; return raw; } }]) denied(() => verifyCollectorOwnerGrant(v, f.policy));
  assert.equal(calls, 0);
});
test('bidirectional revision/collector signature-domain refusal preserves old admission', () => {
  const f = fixture(), source = { repository: 'fixture/repository', baseRef: 'main', baseSha: 'b'.repeat(40), workspaceId: 'fixture', sourceDigest: 'c'.repeat(64) };
  const request = { version: 1, requestId: 'r', taskId: 't', jobId: 'j', repository: source.repository, baseRef: source.baseRef,
    baseSha: source.baseSha, operationId: 'status.revision', channelId: f.policy.channelId, threadId: f.policy.threadId };
  const envelope = { type: 'host-operator.request', version: 1, request, descriptorDigest: revisionProtocol.digest(revisionProtocol.descriptor(request, source)), expiresAt: nowMs + 600000 };
  const e = sign({ ...f.base, content: JSON.stringify(envelope) }), config = { ...f.policy, source, now: nowMs };
  assert.equal(revisionVerify(JSON.stringify(e), config).request.operationId, 'status.revision');
  denied(() => verifyCollectorOwnerGrant(JSON.stringify(e), f.policy));
  assert.throws(() => revisionVerify(JSON.stringify(f.event()), config), e => e.code === 'authorization_denied');
});
test('repeated valid event remains attribution only; missing/unknown current context still refuses', () => {
  const f = fixture(), r = f.verify(); assert.deepEqual(f.verify(), r);
  assert.equal(r.reservation, 'NOT_ESTABLISHED'); assert.equal(r.grant, null);
  assert.throws(() => collectorContract.validateCollectorGrantBinding(f.policy.descriptor, r.verifiedGrant, r));
  const context = { schema: 'age30-collector-binding-context-v1', grantId: r.eventId, grantDigest: r.grantDigest,
    nowMs, revoked: false, assignment: { taskId: f.grant.taskId, jobId: f.grant.jobId, repository: f.grant.repository, baseSha: f.grant.baseSha },
    reservation: { attemptId: 'fixture-attempt', state: 'RESERVED', priorAttempts: 0 } };
  assert.equal(collectorContract.validateCollectorGrantBinding(f.policy.descriptor, r.verifiedGrant, context).authority, 'NOT_ESTABLISHED');
  for (const change of [v => delete v.assignment, v => v.assignment.jobId = 'wrong', v => v.revoked = true,
    v => v.revoked = 'UNKNOWN', v => v.reservation.state = 'UNKNOWN', v => v.reservation.state = 'CONSUMED', v => v.reservation.priorAttempts = 1]) {
    const c = structuredClone(context); change(c); assert.throws(() => collectorContract.validateCollectorGrantBinding(f.policy.descriptor, r.verifiedGrant, c));
  }
});

test('verification uses supplied policy only and performs no filesystem, clock, identity or output actions', () => {
  const f = fixture(), raw = JSON.stringify(f.event()), saved = [];
  const block = (object, key) => { saved.push([object, key, object[key]]); object[key] = () => { throw Error('unexpected_effect:' + key); }; };
  let proof;
  try {
    for (const k of ['readFileSync', 'openSync', 'readSync', 'writeFileSync', 'statSync', 'lstatSync', 'readlinkSync']) block(fs, k);
    for (const k of ['getuid', 'getgid']) block(process, k);
    block(Date, 'now'); block(process.stdout, 'write'); block(process.stderr, 'write');
    proof = verifyCollectorOwnerGrant(raw, f.policy);
  } finally { for (const [object, key, value] of saved.reverse()) object[key] = value; }
  assert.equal(proof.eventId, f.event().id); assert.equal(proof.execution, 'DISABLED');
});
