import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { capture, parseArguments, parseProfile, validateProfile, validateBundle, matchTerminalReceipt, overallStatus } from './bounded-command-capture.mjs';
const script = fileURLToPath(new URL('./bounded-command-capture.mjs', import.meta.url));
const hash = b => createHash('sha256').update(b).digest('hex');
const executableSha256 = hash(fs.readFileSync(process.execPath));
function fixture(t, code = '', changes = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bounded-capture-'));
  fs.chmodSync(dir, 0o700); t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const command = { id: 'fixture', executable: process.execPath, executableSha256, argv: ['-e', code], environment: [], cwd: dir,
    timeoutMs: 2000, stdoutLimitBytes: 128, processModel: 'trusted-no-detached-descendants/v1', ...changes };
  const profile = { schema: 'bounded-command-capture-profile/v1', profileId: 'synthetic-only', commands: [command] };
  const file = path.join(dir, 'profile.json'), out = path.join(dir, 'bundle');
  fs.writeFileSync(file, JSON.stringify(profile), { mode: 0o600 });
  return { dir, command, profile, file, out, run: () => capture(file, 'fixture', out) };
}
for (const n of [0, 128, 129, 1000000]) test(`bounded stdout ${n}`, async t => {
  const f = fixture(t, `process.stdout.write(Buffer.alloc(${n},255))`), r = await f.run();
  assert.equal(r.status, n > 128 ? 'STDOUT_LIMIT' : 'SUCCESS');
  assert.equal(r.flags.overflow, n > 128); assert.ok(r.stdout.byteCount <= 128);
  assert.equal(validateBundle(f.out).valid, n <= 128);
  if (n <= 128) { assert.equal(fs.readFileSync(path.join(f.out, 'stdout.bin')).length, n); assert.equal(r.child.closeObserved, true); }
  else assert.equal(fs.existsSync(path.join(f.out, 'stdout.bin')), false);
});
test('zero cap accepts empty and detects first byte', async t => {
  const a = fixture(t, '', { stdoutLimitBytes: 0 }), b = fixture(t, 'process.stdout.write("x")', { stdoutLimitBytes: 0 });
  assert.equal((await a.run()).status, 'SUCCESS'); assert.equal((await b.run()).status, 'STDOUT_LIMIT');
});
test('stderr canary discarded; minimal environment does not inherit synthetic secret', async t => {
  const canary = 'SYNTHETIC_PRIVATE_CANARY';
  const f = fixture(t, `process.stderr.write('${canary}');process.stdout.write(process.env.SYNTHETIC_SECRET??'absent')`);
  const r = spawnSync(process.execPath, [script, '--profile', f.file, '--command', 'fixture', '--output', f.out], {
    env: { SYNTHETIC_SECRET: canary }, encoding: 'utf8', timeout: 5000 });
  assert.equal(r.status, 0, r.stdout); assert.equal(r.stderr, ''); assert.ok(!r.stdout.includes(canary));
  for (const name of fs.readdirSync(f.out)) assert.ok(!fs.readFileSync(path.join(f.out, name)).includes(Buffer.from(canary)));
  assert.equal(fs.readFileSync(path.join(f.out, 'stdout.bin'), 'utf8'), 'absent');
});
for (const [name, code, expected] of [
  ['nonzero', 'process.exit(7)', 'CHILD_FAILED'], ['signal', 'process.kill(process.pid,"SIGTERM")', 'CHILD_FAILED'],
  ['timeout', 'setInterval(()=>{},1000)', 'TIMEOUT'],
  ['held descendant pipe', 'require("node:child_process").spawn(process.execPath,["-e","setInterval(()=>{},1000)"],{stdio:["ignore",1,"ignore"]});', 'TIMEOUT'],
]) test(name, async t => {
  const f = fixture(t, code, { timeoutMs: name.includes('timeout') || name.includes('pipe') ? 180 : 2000 });
  const r = await f.run(); assert.equal(r.status, expected); assert.equal(validateBundle(f.out).valid, false);
  assert.equal(fs.existsSync(path.join(f.out, 'COMPLETE')), false);
});
test('spawn failure is distinct from child exit and leaves no completion', async t => {
  const f = fixture(t); const fake = path.join(f.dir, 'not-an-executable');
  fs.writeFileSync(fake, 'not an executable\0', { mode: 0o700 });
  f.command.executable = fake; f.command.executableSha256 = hash(fs.readFileSync(fake));
  // A missing interpreter produces an asynchronous spawn ENOENT, without a shell fallback.
  fs.writeFileSync(fake, '#!/missing-synthetic-interpreter\n', { mode: 0o700 });
  f.command.executableSha256 = hash(fs.readFileSync(fake)); fs.writeFileSync(f.file, JSON.stringify(f.profile));
  const r = await f.run(); assert.equal(r.status, 'SPAWN_FAILED'); assert.equal(r.child.spawnFailed, true);
});
test('deterministic precedence retains independent facts', () => {
  const m = { child: { spawnFailed: false, closeObserved: true, exitCode: 7, signalCategory: 'NONE' }, flags: { timeout: true, overflow: true }, sink: 'FAILED', finalization: 'NOT_STARTED' };
  assert.equal(overallStatus(m), 'TIMEOUT'); assert.equal(m.flags.overflow, true);
  m.flags.timeout = false; assert.equal(overallStatus(m), 'STDOUT_LIMIT');
  m.child.spawnFailed = true; assert.equal(overallStatus(m), 'SPAWN_FAILED');
});
test('closed parser rejects malformed, oversized, BOM, duplicate, extra, hostile values', t => {
  const f = fixture(t), raw = JSON.stringify(f.profile);
  for (const s of [raw + 'x', '\ufeff' + raw, raw.replace('"profileId":', '"profileId":"duplicate","profileId":'),
    raw.replace('"profileId":', '"profileId":"duplicate","profile\\u0049d":'), ' '.repeat(16385), '{"x":1,}', '[1,]', '"\\ud800"'])
    assert.throws(() => parseProfile(Buffer.from(s)));
  for (const modify of [p => p.extra = 1, p => p.commands.push(p.commands[0]), p => p.commands[0].timeoutMs = 0,
    p => p.commands[0].stdoutLimitBytes = 65537, p => p.commands[0].executable = '/tmp/../bin/node',
    p => p.commands[0].argv = ['\0'], p => p.commands[0].environment = [{ name: 'NODE_OPTIONS', value: 'bad' }],
    p => p.commands[0].environment = [{ name: 'LD_PRELOAD', value: 'bad' }], p => p.commands[0].environment = [{ name: 'DYLD_TEST', value: 'bad' }],
    p => p.commands[0].argv = ['a'.repeat(2049)], p => p.commands[0].environment = [{ name: 'A', value: 'x' }, { name: 'A', value: 'y' }]]) {
    const p = JSON.parse(raw); modify(p); assert.throws(() => validateProfile(p));
  }
  const hostile = JSON.parse(raw); Object.defineProperty(hostile.commands[0], 'argv', { enumerable: true, get() { assert.fail('accessor executed'); } });
  assert.throws(() => validateProfile(hostile));
});
test('CLI is exact flag-only, no overrides or duplicate flags', () => {
  for (const a of [[], ['--profile','/p','--profile','/q','--output','/o'], ['--profile','/p','--command','x','--evil','/o'],
    ['--profile','relative','--command','x','--output','/o'], ['--profile','/p','--command','x','--output','/o','extra']]) assert.throws(() => parseArguments(a));
  assert.deepEqual(parseArguments(['--output','/o','--profile','/p','--command','x']), { '--output':'/o','--profile':'/p','--command':'x' });
});
test('no overwrite, no retry, symlink/traversal/untrusted ancestry and bad executable identity', async t => {
  const first = fixture(t); fs.mkdirSync(first.out); assert.equal((await first.run()).status, 'PRECONDITION_REJECTED');
  const link = fixture(t); fs.symlinkSync(link.dir, link.out); assert.equal((await link.run()).status, 'PRECONDITION_REJECTED');
  const traversal = fixture(t); assert.equal((await capture(traversal.file, 'fixture', traversal.out + '/../other')).status, 'PRECONDITION_REJECTED');
  const bad = fixture(t, '', { executableSha256: '0'.repeat(64) }); assert.equal((await bad.run()).status, 'PRECONDITION_REJECTED');
  const unsafe = fixture(t); fs.chmodSync(unsafe.dir, 0o777); assert.equal((await unsafe.run()).status, 'PROFILE_REJECTED');
  const profileLink = fixture(t); fs.symlinkSync(profileLink.file, path.join(profileLink.dir, 'link')); assert.equal((await capture(path.join(profileLink.dir, 'link'), 'fixture', profileLink.out)).status, 'PROFILE_REJECTED');
});
test('concurrent reservation admits one attempt only', async t => {
  const f = fixture(t); const r = await Promise.all([f.run(), f.run()]);
  assert.deepEqual(r.map(x => x.status).sort(), ['PRECONDITION_REJECTED', 'SUCCESS']); assert.equal(validateBundle(f.out).valid, true);
});
for (const stage of ['stdout', 'manifest', 'checksums', 'pending', 'link', 'sync', 'close', 'short-write']) test(`fault ${stage} never durable success`, async t => {
  const f = fixture(t, 'process.stdout.write("ok")'); let linked = false;
  const originals = Object.fromEntries(['openSync','writeSync','fsyncSync','closeSync','linkSync'].map(k => [k, fs[k]]));
  let fired = false; const selected = stage === 'stdout' ? 'stdout.bin' : stage === 'manifest' ? 'manifest.json' : stage === 'checksums' ? 'checksums.sha256' : '.complete.pending';
  fs.openSync = function(file, ...args) {
    if (['stdout','manifest','checksums','pending'].includes(stage) && String(file).endsWith(selected)) { fired = true; throw new Error('synthetic sink failure'); }
    return originals.openSync(file, ...args);
  };
  fs.linkSync = function(...args) { if (stage === 'link') { fired = true; throw new Error('synthetic link failure'); } const r = originals.linkSync(...args); linked = true; return r; };
  fs.fsyncSync = function(fd) { if (stage === 'sync' && linked) { fired = true; throw new Error('synthetic sync failure'); } return originals.fsyncSync(fd); };
  fs.writeSync = function(...args) { if (stage === 'short-write' && !fired) { fired = true; return 0; } return originals.writeSync(...args); };
  fs.closeSync = function(fd) { const r = originals.closeSync(fd); if (stage === 'close' && !fired) { fired = true; throw new Error('synthetic close failure'); } return r; };
  let r; try { r = await f.run(); } finally { Object.assign(fs, originals); }
  assert.equal(fired, true); assert.notEqual(r.status, 'SUCCESS');
  if (stage === 'sync') { assert.equal(r.status, 'UNKNOWN_OUTCOME'); assert.equal(validateBundle(f.out).durability, 'UNPROVED'); }
  else assert.equal(validateBundle(f.out).valid, false);
});
test('validator rejects missing/extra/aliased/tampered files and marker pair mismatch', async t => {
  for (const change of ['extra','missing','tamper','symlink','alias','marker']) {
    const f = fixture(t, 'process.stdout.write("ok")'); assert.equal((await f.run()).status, 'SUCCESS');
    if (change === 'extra') fs.writeFileSync(path.join(f.out, 'extra'), 'x');
    if (change === 'missing') fs.unlinkSync(path.join(f.out, 'COMPLETE'));
    if (change === 'tamper') fs.writeFileSync(path.join(f.out, 'stdout.bin'), 'no');
    if (change === 'symlink') { fs.unlinkSync(path.join(f.out, 'stdout.bin')); fs.symlinkSync(f.file, path.join(f.out, 'stdout.bin')); }
    if (change === 'alias') fs.linkSync(path.join(f.out, 'stdout.bin'), path.join(f.dir, 'alias'));
    if (change === 'marker') fs.writeFileSync(path.join(f.out, 'COMPLETE'), 'bad');
    assert.equal(validateBundle(f.out).valid, false);
  }
});
test('all files private and marker is last publication after synced prepared data', async t => {
  const f = fixture(t), order = [], original = fs.linkSync;
  fs.linkSync = (...args) => { assert.equal(fs.existsSync(path.join(f.out, 'manifest.json')), true); assert.equal(fs.existsSync(path.join(f.out, 'checksums.sha256')), true); assert.equal(fs.existsSync(path.join(f.out, 'COMPLETE')), false); order.push('link'); return original(...args); };
  try { assert.equal((await f.run()).status, 'SUCCESS'); } finally { fs.linkSync = original; }
  assert.deepEqual(order, ['link']); assert.equal(fs.statSync(f.out).mode & 0o777, 0o700);
  for (const file of fs.readdirSync(f.out)) assert.equal(fs.statSync(path.join(f.out, file)).mode & 0o777, 0o600);
});

const receiptBytes = r => Buffer.from(JSON.stringify(r.terminalReceipt));
test('positive receipt matches exact graph but never authenticates provenance or accepts alone', async t => {
  const f = fixture(t, 'process.stdout.write("ok")'), r = await f.run();
  assert.equal(r.status, 'SUCCESS'); assert.ok(receiptBytes(r).length <= 2048);
  const observed = validateBundle(f.out);
  assert.equal(observed.valid, true); assert.equal(observed.accepted, false);
  assert.equal(observed.terminalOutcome, 'UNKNOWN'); assert.equal(observed.durability, 'UNPROVED');
  assert.equal(r.terminalReceipt.syncsCompleted, true); assert.equal(r.terminalReceipt.finalDeadlineCheck, 'STRICTLY_BEFORE');
  assert.deepEqual(matchTerminalReceipt(f.out, receiptBytes(r)), {
    matches: true, accepted: false, provenance: 'UNVERIFIED', authority: 'NOT_ESTABLISHED', grant: null, execution: 'DISABLED' });
  assert.equal(fs.readdirSync(f.out).length, 5);
  assert.ok(fs.readdirSync(f.out).reduce((n, name) => n + fs.statSync(path.join(f.out, name)).size, 0) <= 75264);
  // Forging a well-shaped invocation ID cannot prove freshness: even a match is unaccepted.
  const copied = { ...r.terminalReceipt, invocationId: '0'.repeat(64) };
  assert.equal(matchTerminalReceipt(f.out, Buffer.from(JSON.stringify(copied))).accepted, false);
});
test('missing, malformed, negative, duplicate, oversized and mismatched receipts never match', async t => {
  const f = fixture(t), r = await f.run();
  for (const bytes of [Buffer.from('null'), Buffer.from('{}'), Buffer.from('{'), Buffer.alloc(2049, 32),
    Buffer.from(JSON.stringify(r.terminalReceipt).replace('"status":', '"status":"TIMEOUT","status":'))])
    assert.equal(matchTerminalReceipt(f.out, bytes).matches, false);
  for (const [key, value] of [['status', 'TIMEOUT'], ['syncsCompleted', false], ['finalDeadlineCheck', 'UNKNOWN'],
    ['manifestDigest', '0'.repeat(64)], ['checksumsDigest', '0'.repeat(64)], ['completeDigest', '0'.repeat(64)],
    ['profileDigest', '0'.repeat(64)], ['commandId', 'other'], ['outputAssociation', '0'.repeat(64)],
    ['invocationId', 'bad'], ['authority', 'ESTABLISHED'], ['grant', 'fake'], ['extra', true]]) {
    assert.equal(matchTerminalReceipt(f.out, Buffer.from(JSON.stringify({ ...r.terminalReceipt, [key]: value }))).matches, false, key);
  }
  const other = fixture(t); const second = await other.run();
  assert.notEqual(second.terminalReceipt.invocationId, r.terminalReceipt.invocationId);
  assert.equal(matchTerminalReceipt(other.out, receiptBytes(r)).matches, false);
  const moved = path.join(f.dir, 'moved'); fs.renameSync(f.out, moved);
  assert.equal(validateBundle(moved).valid, true);
  assert.equal(matchTerminalReceipt(moved, receiptBytes(r)).matches, false);
});
for (const delta of [-1n, 0n, 1n]) test('strict final deadline boundary ' + delta, async t => {
  const f = fixture(t), originalClock = process.hrtime.bigint, originalLink = fs.linkSync;
  const start = originalClock(), deadline = start + BigInt(f.command.timeoutMs) * 1000000n;
  let current = start;
  process.hrtime.bigint = () => current;
  fs.linkSync = (...args) => { const result = originalLink(...args); current = deadline + delta; return result; };
  let r;
  try { r = await f.run(); } finally { process.hrtime.bigint = originalClock; fs.linkSync = originalLink; }
  assert.equal(r.status, delta < 0n ? 'SUCCESS' : 'TIMEOUT');
  assert.equal(r.flags.timeout, delta >= 0n);
  assert.equal(r.terminalReceipt !== null, delta < 0n);
  const observed = validateBundle(f.out);
  assert.equal(observed.valid, true); assert.equal(observed.accepted, false);
  assert.equal(matchTerminalReceipt(f.out, receiptBytes(r)).matches, delta < 0n);
  assert.equal(fs.readdirSync(f.out).length, 5);
  assert.equal((await f.run()).status, 'PRECONDITION_REJECTED');
});
for (const fault of ['sync', 'close']) test('post-link ' + fault + ' failure withholds terminal receipt', async t => {
  const f = fixture(t), originalLink = fs.linkSync, originalSync = fs.fsyncSync, originalClose = fs.closeSync;
  let linked = false, fired = false;
  fs.linkSync = (...args) => { const result = originalLink(...args); linked = true; return result; };
  fs.fsyncSync = fd => { if (linked && fault === 'sync') { fired = true; throw Error('synthetic'); } return originalSync(fd); };
  fs.closeSync = fd => { const result = originalClose(fd); if (linked && fault === 'close') { fired = true; throw Error('synthetic'); } return result; };
  let r;
  try { r = await f.run(); } finally { fs.linkSync = originalLink; fs.fsyncSync = originalSync; fs.closeSync = originalClose; }
  assert.equal(fired, true); assert.equal(r.status, 'UNKNOWN_OUTCOME'); assert.equal(r.terminalReceipt, null);
  assert.equal(validateBundle(f.out).valid, true); assert.equal(validateBundle(f.out).accepted, false);
  assert.equal(matchTerminalReceipt(f.out, receiptBytes(r)).matches, false);
});
test('interruption after marker before terminal receipt is structurally visible but never accepted', t => {
  const f = fixture(t), source = 'import fs from "node:fs"; import {capture} from ' + JSON.stringify(new URL('./bounded-command-capture.mjs', import.meta.url).href) +
    ';const link=fs.linkSync;fs.linkSync=(...args)=>{link(...args);process.kill(process.pid,"SIGKILL")};const r=await capture(' +
    JSON.stringify(f.file) + ',"fixture",' + JSON.stringify(f.out) + ');process.stdout.write(JSON.stringify(r));';
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', source], { env: {}, encoding: 'utf8', timeout: 5000 });
  assert.equal(result.signal, 'SIGKILL'); assert.equal(result.stdout, ''); assert.equal(result.stderr, '');
  assert.equal(validateBundle(f.out).valid, true); assert.equal(validateBundle(f.out).accepted, false);
  assert.equal(matchTerminalReceipt(f.out, Buffer.from('null')).matches, false);
  assert.equal(fs.readdirSync(f.out).length, 5);
});
test('CLI positive result is bounded and requires successful unambiguous external termination', t => {
  const f = fixture(t), result = spawnSync(process.execPath, [script, '--profile', f.file, '--command', 'fixture', '--output', f.out], {
    env: {}, encoding: 'utf8', timeout: 5000, maxBuffer: 8192 });
  assert.equal(result.error, undefined); assert.equal(result.status, 0); assert.equal(result.signal, null); assert.equal(result.stderr, '');
  assert.ok(Buffer.byteLength(result.stdout) <= 8192);
  const r = JSON.parse(result.stdout); assert.equal(r.status, 'SUCCESS');
  assert.equal(matchTerminalReceipt(f.out, receiptBytes(r)).matches, true);
  assert.equal(matchTerminalReceipt(f.out, receiptBytes(r)).accepted, false);
});

test('in-memory array/accessor/proxy tricks and trailing-newline identities reject without coercion', t => {
  const f = fixture(t), raw = JSON.stringify(f.profile);
  for (const modify of [p => p.profileId += '\n', p => p.commands[0].id += '\n',
    p => p.commands[0].executableSha256 += '\n', p => p.commands[0].environment = [{name:'A\n',value:'x'}],
    p => p.commands = new Proxy(p.commands, {}), p => p.commands[0].argv = new Array(1),
    p => p.commands[0].environment.extra = 1, p => Object.defineProperty(p.commands[0].argv, '0', {get(){assert.fail('getter');}})]) {
    const p = JSON.parse(raw); modify(p); assert.throws(() => validateProfile(p));
  }
  assert.throws(() => validateProfile(new Proxy(f.profile, {})));
});
