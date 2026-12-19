import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { FIXED, OWNER_SELECTION_SCHEMA, parsePreflightJSON, validateInventoryPreflight } from './authority-inventory-preflight.mjs';
const text = v => JSON.stringify(v);
const canonical = v => JSON.stringify(v && typeof v === 'object' ? Array.isArray(v) ? v.map(x => JSON.parse(canonical(x))) : Object.fromEntries(Object.keys(v).sort().map(k => [k, JSON.parse(canonical(v[k]))])) : v);
const hash = v => createHash('sha256').update(canonical(v)).digest('hex');
const pin = c => c.repeat(64);
function populated(spec) {
 if (spec === 'digest') return pin('a'); if (spec === 'integer') return 1;
 if (Object.hasOwn(spec, 'const')) return structuredClone(spec.const);
 if (spec.tuple) return spec.tuple.map(populated);
 return Object.fromEntries(Object.entries(spec).map(([k, s]) => [k, populated(s)]));
}
function fixture() {
 const b = populated(OWNER_SELECTION_SCHEMA), s = b.selection;
 s.host.uid = 12345; s.host.gid = 12346;
 s.timing = { issuedAtMonotonicMs: 100, deadlineMonotonicMs: 60100, expiresAtMonotonicMs: 60100 };
 s.sink.retentionUntilEpochMs = 999999; s.sink.independentReaderDigest = pin('b');
 const binding = hash({ fixed: b.fixed, selection: s });
 for (const p of Object.values(b.proofs)) { p.bindingDigest = binding; p.expiresAtMonotonicMs = 60100; }
 b.proofs.independent_review.verifierDigest = pin('c');
 b.receipt = { sessionDigest: s.host.sessionDigest, nonce: s.host.nonce, profileDigest: s.artifacts.profileDigest, bindingDigest: binding, sinkDigest: s.sink.sinkDigest, retentionUntilEpochMs: s.sink.retentionUntilEpochMs, verifierDigest: s.sink.receiptVerifierDigest, evidenceDigest: pin('d') };
 const a = { version: 1, sourceBase: FIXED.sourceBase, sourceTree: FIXED.sourceTree, originalSelectionDigest: hash(b), bindingDigest: binding, sessionDigest: s.host.sessionDigest, nonce: s.host.nonce, hostDigest: s.host.hostDigest, bootDigest: s.host.bootDigest, issuedAtMonotonicMs: 100, originalDeadlineMonotonicMs: 60100, attemptsUsed: 0, receiptDigest: hash(b.receipt) };
 return { b, a, clock: { monotonicMs: 101, epochMs: 10000, bootDigest: s.host.bootDigest } };
}
function validate(f) { return validateInventoryPreflight(text(f.b), text(f.a), text(f.clock)); }
function blocked(f) { const r = validate(f); assert.equal(r.selectionReadiness, 'BLOCKED'); assert.equal(r.executionAuthorized, false); assert(r.errors.length > 0); return r; }
test('fixed eight argv/ceilings and source pins match immutable read-only repository inputs', () => {
 const m = JSON.parse(fs.readFileSync(new URL('../tests/host-operator/authority-readiness-manifest.json', import.meta.url)));
 assert.deepEqual(FIXED.commands.map(c => c.argv), m.host_qualification_plan.commands.map(c => c.argv));
 assert.deepEqual(FIXED.limits, m.host_qualification_plan.ceilings);
 assert.equal(FIXED.maxAttempts, 1); assert.equal(FIXED.retry, false); assert(Object.isFrozen(FIXED.commands[0].argv));
 for (const [p, blob] of Object.entries(FIXED.sourceBlobs)) { const bytes = fs.readFileSync(new URL('../../' + p, import.meta.url)); const h = createHash('sha1').update(Buffer.from('blob ' + bytes.length + '\0')).update(bytes).digest('hex'); assert.equal(h, blob); }
});
test('complete synthetic selection is unverified and NEVER B1 execution readiness', () => {
 const r = validate(fixture()); assert.deepEqual(r.errors, []); assert.equal(r.selectionReadiness, 'COMPLETE_UNVERIFIED'); assert.equal(r.b1ExecutionReadiness, 'BLOCKED'); assert.equal(r.executionAuthorized, false); assert(Object.isFrozen(r.errors));
});
test('inert owner template reports all required UNKNOWN evidence in one response without filling values', () => {
 const b = fs.readFileSync(new URL('../tests/host-operator/authority-inventory-owner-selection.json', import.meta.url), 'utf8');
 const f = fixture(), before = b; const r = validateInventoryPreflight(b, text(f.a), text(f.clock));
 for (const path of ['host.uid', 'host.gid', 'launcher.watchdogIdentityDigest', 'closure.nssProviderDigest', 'sink.uploaderCustodyDigest']) assert(r.errors.some(e => e.path.endsWith(path)));
 for (const role of Object.keys(OWNER_SELECTION_SCHEMA.proofs)) assert(r.errors.some(e => e.path.startsWith('bundle.proofs.' + role)));
 assert(r.errors.length > 80); assert.equal(b, before); assert.equal(r.executionAuthorized, false);
});
test('raw parser rejects duplicate decoded keys at every depth, syntax and bounded input; never invokes object getters', () => {
 for (const raw of ['{"x":1,"x":2}', '{"x":1,"\\u0078":2}', '{"x":{"k":1,"k":2}}', '{"x":1,}', '[1,]', 'null true', '1e999', '"\\ud800"', '['.repeat(14) + ']'.repeat(14), ' '.repeat(65537)]) assert.throws(() => parsePreflightJSON(raw));
 let invoked = false; assert.throws(() => parsePreflightJSON({ get x() { invoked = true; return 1; } })); assert.equal(invoked, false);
 assert.equal(parsePreflightJSON('{"__proto__":7}').__proto__, 7);
 const f = fixture(); assert.equal(validateInventoryPreflight('{"version":1,"version":1}',text(f.a),text(f.clock)).selectionReadiness,'BLOCKED');
});
test('unknown/extra/missing/null/type-invalid fields and unsafe numbers fail closed without echoing values', () => {
 for (const mutate of [b => b.secret = 'NEVER_ECHO', b => delete b.selection.closure, b => b.proofs = {}, b => b.selection.host.uid = -1, b => b.selection.host.gid = 4294967295, b => b.selection.host.uid = 1.2, b => b.selection.host.uid = Number.MAX_SAFE_INTEGER + 1, b => b.selection.host.nonce = '0'.repeat(64), b => b.executionAuthorized = true]) {
  const f = fixture(); mutate(f.b); const r = blocked(f); assert(!text(r).includes('NEVER_ECHO'));
 }
});
test('fixed command/path/order/extra command/limits/CPU-total additions and source mismatches rejected', () => {
 for (const mutate of [b => b.fixed.commands[0].argv[0] = '/bin/sh', b => b.fixed.commands.reverse(), b => b.fixed.commands.push(b.fixed.commands[0]), b => b.fixed.limits.cpu_seconds_total = 2, b => b.fixed.limits.memory_bytes++, b => b.fixed.sourceTree = 'f'.repeat(40), b => b.selection.artifacts.collectorDigest = pin('e')]) { const f = fixture(); mutate(f.b); blocked(f); }
});
test('original deadline/issued time cannot be renewed even with freshly internally consistent selection', () => {
 const f = fixture(); f.b.selection.timing.deadlineMonotonicMs++; f.b.selection.timing.issuedAtMonotonicMs++; blocked(f);
 const g = fixture(); g.a.originalDeadlineMonotonicMs++; const r = blocked(g); assert(r.errors.some(e => e.code === 'ORIGINAL_DEADLINE_RENEWED'));
});
test('expiry equality, clock regression/boot mismatch and retention expiry rejected', () => {
 for (const mutate of [f => f.clock.monotonicMs = 60100, f => f.clock.monotonicMs = 99, f => f.clock.bootDigest = pin('f'), f => f.clock.epochMs = 999999]) { const f = fixture(); mutate(f); blocked(f); }
});
test('retry/resume/used attempt and original identity/session mismatches rejected', () => {
 for (const mutate of [f => f.b.selection.execution.retry = true, f => f.b.selection.execution.resume = true, f => f.b.selection.execution.attempt = 2, f => f.a.attemptsUsed = 1, f => f.a.nonce = pin('e'), f => f.a.sourceBase = 'f'.repeat(40)]) { const f = fixture(); mutate(f); blocked(f); }
});
test('every proof role requires verified classification, binding, finite validity and evidence digest', () => {
 for (const role of Object.keys(OWNER_SELECTION_SCHEMA.proofs)) {
  for (const mutate of [p => p.classification = 'synthetic', p => p.bindingDigest = pin('f'), p => p.expiresAtMonotonicMs = 101, p => p.expiresAtMonotonicMs = 60101, p => p.evidenceDigest = null]) { const f = fixture(); mutate(f.b.proofs[role]); const r = blocked(f); assert(r.errors.some(e => e.path.startsWith('bundle.proofs.' + role))); }
 }
});
test('receipt bindings, anchor receipt and independent review/reader identities cannot be substituted', () => {
 for (const mutate of [f => f.b.receipt.profileDigest = pin('f'), f => f.b.receipt.retentionUntilEpochMs++, f => f.a.receiptDigest = pin('f'), f => f.b.proofs.independent_review.verifierDigest = f.b.proofs.owner_approval.verifierDigest, f => f.b.selection.sink.independentReaderDigest = f.b.selection.sink.uploaderIdentityDigest]) { const f = fixture(); mutate(f); blocked(f); }
});
test('module is pure library with no IO/process/network/environment discovery or runtime entrypoint', () => {
 const src = fs.readFileSync(new URL('./authority-inventory-preflight.mjs', import.meta.url), 'utf8');
 assert(!/from ['"]node:(fs|child_process|net|http|https|os)['"]|process\.|fetch\(|console\./.test(src));
 const f = fixture(), before = text(f); assert.deepEqual(validate(f), validate(f)); assert.equal(text(f), before);
});
