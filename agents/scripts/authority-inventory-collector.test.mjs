import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { buildAuthorityInventoryCollector, inventoryFlags, createInventoryEvidence } from './build-authority-inventory-collector.mjs';
const fixture = fileURLToPath(new URL('../tests/host-operator/authority-inventory-collector.test.c', import.meta.url));
const plan = JSON.parse(fs.readFileSync(new URL('../tests/host-operator/authority-readiness-manifest.json', import.meta.url)));
const env = { LANG: 'C', LC_ALL: 'C', TZ: 'UTC' };
const digest = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex');
function temp(t) { const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'authority-inventory-B0-')); fs.chmodSync(dir, 0o700); t.after(() => fs.rmSync(dir, { recursive: true, force: true })); return dir; }
function run(file, argv, dir, timeout = 15000) { return spawnSync(file, argv, { cwd: dir, env: { ...env, TMPDIR: dir }, encoding: 'utf8', timeout, maxBuffer: 131072 }); }
test('mandatory native fixture enforces stream bounds, child restrictions and bounded teardown; no host commands', t => {
  const dir = temp(t), out = path.join(dir, 'fixture');
  const cc = run('/usr/bin/cc', [...inventoryFlags, fixture, '-o', out], dir); assert.ifError(cc.error); assert.equal(cc.status, 0, cc.stderr);
  const r = run(out, [], dir); assert.ifError(r.error); assert.equal(r.status, 0, r.stderr); assert.match(r.stdout, /SYNTHETIC PASS/);
  const rows = r.stdout.split('\n').filter(x => x.startsWith('ARGV ')); assert.equal(rows.length, 8);
  for (const [i, line] of rows.entries()) { const [, id, ...hex] = line.split(' '); assert.equal(id, plan.host_qualification_plan.commands[i].id); assert.deepEqual(hex.map(v => Buffer.from(v, 'hex').toString()), plan.host_qualification_plan.commands[i].argv); }
});
test('production build stays BLOCKED with or without explicit synthetic pins and rejects all runtime options', t => {
  for (const pinned of [false, true]) {
    const dir = temp(t), pins = pinned ? plan.host_qualification_plan.commands.map(c => ({ id: c.id, sha256: 'a'.repeat(64) })) : null;
    const b = buildAuthorityInventoryCollector(dir, pins), m = JSON.parse(fs.readFileSync(b.report));
    assert.equal(digest(b.binary), b.sha256); assert.equal(m.legacyProtocolBase, 'd71e6f18731846e7028d4a1ff14306a1d1e6d9f9');
    assert.equal(m.sourceBase, '577b630ca513dcc3a085faa7792b02cf505fc353');
    assert.equal(m.sourceBaseTree, 'ee1ad156c1d5ed45fe1c75850fd897bff0dfbe36');
    assert.equal(m.sourceRevision, 'UNATTESTED_USE_EXTERNAL_COMMIT_TREE_RECEIPT');
    assert.equal(Object.hasOwn(m, 'base'), false);
    assert.equal(m.verdict, 'BLOCKED'); assert.equal(m.execution, 'DISABLED'); assert.equal(m.argv[0], '-B/usr/bin/');
    assert.equal(m.manifestSha256, digest(fileURLToPath(new URL('../tests/host-operator/authority-readiness-manifest.json', import.meta.url))));
    const r = run(b.binary, [], dir); assert.ifError(r.error); assert.equal(r.status, 78); const value = JSON.parse(r.stdout); assert.equal(value.status, 'BLOCKED'); assert.equal(value.execution, 'DISABLED'); assert.equal(value.blockers.length, 4);
    for (const args of [['--fixture'], ['--output', dir], ['/usr/bin/getent'], ['--profile', '/dev/null']]) { const q = run(b.binary, args, dir); assert.equal(q.status, 64); assert.equal(JSON.parse(q.stdout).execution, 'DISABLED'); }
    assert.throws(() => buildAuthorityInventoryCollector(dir, pins)); // no clobber
    assert(fs.existsSync(b.binary)); assert.equal(digest(b.binary), b.sha256);
  }
});
test('build pin input is exactly eight ordered ids/digests, no arbitrary argv or build flags', t => {
  const dir = temp(t), pins = plan.host_qualification_plan.commands.map(c => ({ id: c.id, sha256: 'a'.repeat(64) }));
  for (const p of [[], pins.slice(1), [...pins].reverse(), pins.map((v, i) => i ? v : { ...v, argv: ['sh'] }), pins.map((v, i) => i ? v : { ...v, sha256: 'A'.repeat(64) })]) assert.throws(() => buildAuthorityInventoryCollector(dir, p));
  assert.deepEqual(fs.readdirSync(dir), []);
});

test('pin accessors and proxies are refused without invoking getters', t => {
 const dir = temp(t); let calls = 0;
 const pins = plan.host_qualification_plan.commands.map(c => ({ id: c.id, sha256: 'a'.repeat(64) }));
 Object.defineProperty(pins[0], 'sha256', { enumerable: true, get() { calls++; return 'a'.repeat(64); } });
 assert.throws(() => buildAuthorityInventoryCollector(dir, pins));
 assert.throws(() => buildAuthorityInventoryCollector(dir, new Proxy([], {})));
 assert.equal(calls, 0); assert.deepEqual(fs.readdirSync(dir), []);
});

test('guardian canonical envelope, attributed-domain interface, pidfd/timerfd and bounded socket synthetic fixtures', t => {
 const dir = temp(t), out = path.join(dir, 'guardian-fixture');
 const source = fileURLToPath(new URL('../tests/host-operator/authority-inventory-guardian.test.c', import.meta.url));
 const cc = run('/usr/bin/cc', [...inventoryFlags, source, '-o', out], dir); assert.equal(cc.status, 0, cc.stderr);
 const r = run(out, [], dir); assert.ifError(r.error); assert.equal(r.status, 0, r.stderr); assert.match(r.stdout, /SYNTHETIC guardian PASS/);
 const production = path.join(dir, 'guardian');
 assert.equal(run('/usr/bin/cc', [...inventoryFlags, fileURLToPath(new URL('./native/authority-inventory-guardian.c', import.meta.url)), '-o', production], dir).status, 0);
 for (const args of [[], ['--enable'], ['/usr/bin/getent']]) { const q = run(production, args, dir); assert.equal(q.status, 78); assert.equal(JSON.parse(q.stdout).execution, 'DISABLED'); }
});
test('evidence canonical sequence/hash chain and signed receipts fail closed; synthetic keys do not establish sink trust', () => {
 const { publicKey, privateKey } = generateKeyPairSync('ed25519');
 const context = { session: 'a'.repeat(64), nonce: 'b'.repeat(64), profile: 'c'.repeat(64), sink: 'd'.repeat(64), retentionUntil: 1000 };
 const make = () => createInventoryEvidence(context, publicKey);
 const producer = make(), consumer = make(); const frames = [];
 for (let i = 0; i < 8; i++) { const f = producer.frame(Buffer.from([i])); frames.push(f); assert(consumer.accept(f)); }
 const last = JSON.parse(frames[7]);
 const receipt = { version: 2, ...context, objectVersion: 'synthetic-version', sequence: 8, bytes: 8, digest: last.digest };
 const signature = value => sign(null, Buffer.from(JSON.stringify(value)), privateKey);
 assert.equal(consumer.receipt(receipt, signature(receipt), 999).status, 'AUTHENTICATED_RECEIPT_ONLY');
 assert.throws(() => consumer.receipt(receipt, signature(receipt), 999));
 for (const mutate of [r => ({ ...r, retentionUntil: 1001 }), r => ({ ...r, nonce: 'e'.repeat(64) }), r => ({ ...r, extra: 1 }), r => ({ ...r, sequence: 7 }), r => ({ ...r, digest: 'f'.repeat(64) })]) {
  const x = make(); frames.forEach(f => x.accept(f)); const bad = mutate(receipt); assert.throws(() => x.receipt(bad, signature(bad), 1)); assert.throws(() => x.frame(Buffer.alloc(0)));
 }
 for (const [frame, index] of [[frames[1], 0], [frames[0], 1], [Buffer.from(frames[0].toString().replace('digest', 'unknown')), 0]]) {
  const x = make(); if (index) x.accept(frames[0]); assert.throws(() => x.accept(frame)); assert.throws(() => x.accept(frames[0]));
 }
 const badSignature = make(); frames.forEach(f => badSignature.accept(f)); assert.throws(() => badSignature.receipt(receipt, Buffer.alloc(64), 1));
 const expired = make(); frames.forEach(f => expired.accept(f)); assert.throws(() => expired.receipt(receipt, signature(receipt), 1000));
 assert.throws(() => make().frame(Buffer.alloc(16385))); assert.throws(() => producer.frame(Buffer.alloc(0)));
 assert.throws(() => createInventoryEvidence({ ...context, extra: true }, publicKey));
 const x = make(); x.abort(); assert.throws(() => x.accept(frames[0]));
});
