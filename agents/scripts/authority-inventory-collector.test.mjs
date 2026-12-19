import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { buildAuthorityInventoryCollector, inventoryFlags } from './build-authority-inventory-collector.mjs';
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
    assert.equal(digest(b.binary), b.sha256); assert.equal(m.verdict, 'BLOCKED'); assert.equal(m.execution, 'DISABLED'); assert.equal(m.argv[0], '-B/usr/bin/');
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
