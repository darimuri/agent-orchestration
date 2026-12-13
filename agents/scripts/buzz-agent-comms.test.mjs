import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('./buzz-agent-comms.sh', import.meta.url));
assert.equal(fs.statSync(script).mode & 0o777, 0o644);
const channel = 'e04d48c5-f100-4e75-9362-aaac11094227';
const thread = 'a'.repeat(64);
const syntheticKey = 'b'.repeat(64);
const targets = {
  'dispatcher-planner': '3af4f4d13c5b63f2aa8e3ef6ac5372220ef20bb935581893494c0c01fcc3ad0e',
  'developer-a': '9c2c61064c234cd3bf2af94ba98d6e222e0b44bac46fd79c47c7193d3cf7bccf',
  'reviewer-a': '2984493bb58a7c10e7c23ac058f79feaee799a73aed3e5c9a5ba3f0c19e7c739',
  'host-operator': 'd7b77df95ee4c3b068a67f01136ed689aad039afd33fc7aed5045708648b68a2',
};

function fixture(t, installed = false) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'owner-comms-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const bin = path.join(dir, '.local/libexec/darimuri-agent-orchestration/buzz');
  fs.mkdirSync(path.dirname(bin), { recursive: true });
  // Synthetic child only: never invokes a relay, reads real credentials or prints a key.
  fs.writeFileSync(bin, `#!${process.execPath}
const fs = require('node:fs');
const argv = process.argv.slice(2);
if (process.env.SYNTHETIC_CHILD_ERROR) {
  process.stderr.write('synthetic_child_failed\\n');
  process.exit(Number(process.env.SYNTHETIC_CHILD_ERROR));
}
const i = argv.indexOf('--content');
const content = i < 0 ? null : argv[i + 1] === '-' ? fs.readFileSync(0, 'utf8') : argv[i + 1];
process.stdout.write(JSON.stringify({ argv, content, relay: process.env.BUZZ_RELAY_URL,
  authenticated: process.env.BUZZ_PRIVATE_KEY === '${syntheticKey}',
  receipt: { accepted: true, event_id: '${thread}', mention_pubkeys: argv.includes('--mention') ? [argv[argv.indexOf('--mention') + 1]] : [] } }) + '\\n');
`, { mode: 0o700 });
  const key = path.join(dir, 'synthetic-key');
  fs.writeFileSync(key, syntheticKey + '\r\n', { mode: 0o600 });
  const env = { PATH: process.env.PATH, HOME: dir, BUZZ_OWNER_KEY_FILE: key };
  const installedScript = path.join(dir, 'buzz-agent-comms');
  if (installed) {
    fs.copyFileSync(script, installedScript, fs.constants.COPYFILE_EXCL);
    fs.chmodSync(installedScript, 0o700);
    assert.equal(fs.statSync(installedScript).mode & 0o777, 0o700);
    assert.deepEqual(fs.readFileSync(installedScript), fs.readFileSync(script));
  }
  const run = (args, input = '', extra = {}) => spawnSync(installed ? installedScript : 'bash', installed ? args : [script, ...args], {
    env: { ...env, ...extra }, input, encoding: 'utf8', timeout: 5000, maxBuffer: 65536,
  });
  return { dir, bin, key, run };
}

function success(result) {
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, '');
  assert.ok(!result.stdout.includes(syntheticKey));
  const value = JSON.parse(result.stdout);
  assert.equal(value.authenticated, true);
  assert.equal(value.relay, 'wss://buzz.darimuri.me');
  assert.equal(value.receipt.accepted, true);
  return value;
}

for (const installed of [false, true]) {
for (const [name, key] of Object.entries(targets)) test(`golden send/reply and receipt: ${name}`, t => {
  const f = fixture(t, installed);
  const send = success(f.run(['send', name, 'hello']));
  assert.deepEqual(send.argv, ['messages', 'send', '--channel', channel, '--mention', key, '--content', 'hello']);
  assert.deepEqual(send.receipt.mention_pubkeys, [key]);
  const reply = success(f.run(['reply', name, thread, 'reply']));
  assert.deepEqual(reply.argv, ['messages', 'send', '--channel', channel, '--reply-to', thread, '--mention', key, '--content', 'reply']);
  assert.deepEqual(reply.receipt.mention_pubkeys, [key]);
});

test('only four exact target names; no key/name/option aliases', t => {
  const f = fixture(t, installed);
  for (const name of ['host', 'Host Operator', 'HOST-OPERATOR', 'host-operator\n', '', targets['host-operator'], '--channel', '$(false)']) {
    const r = f.run(['send', name, 'x']);
    assert.equal(r.status, 2);
    assert.equal(r.stdout, '');
    assert.match(r.stderr, /unknown agent/);
    assert.ok(!r.stderr.includes(syntheticKey));
  }
});

test('read commands preserve original golden vectors/defaults', t => {
  const f = fixture(t, installed);
  for (const [args, expected] of [
    [['get'], ['messages', 'get', '--channel', channel, '--limit', '30']],
    [['get', '7'], ['messages', 'get', '--channel', channel, '--limit', '7']],
    [['thread', thread], ['messages', 'thread', '--channel', channel, '--event', thread, '--limit', '50']],
    [['thread', thread, '8'], ['messages', 'thread', '--channel', channel, '--event', thread, '--limit', '8']],
    [['search', 'two words'], ['messages', 'search', '--query', 'two words', '--limit', '30']],
    [['search', 'x', '9'], ['messages', 'search', '--query', 'x', '--limit', '9']],
  ]) assert.deepEqual(success(f.run(args)).argv, expected);
});

test('stdin and literal messages preserve empty/newline/special bytes', t => {
  const f = fixture(t, installed);
  const special = 'first\n\nsecond\n\"quotes\" \'single\' $HOME $(false) `false` \\n';
  for (const text of ['', '\n', 'first\n\nsecond\n', special]) {
    for (const command of [['send', 'host-operator'], ['reply', 'developer-a', thread]]) {
      assert.equal(success(f.run([...command, '-'], text)).content, text);
      assert.equal(success(f.run([...command, text])).content, text);
    }
  }
});

test('fixed routing and arity reject alternate channel/relay/key/shell/path CLI options', t => {
  const f = fixture(t, installed);
  for (const args of [
    ['send', 'developer-a', 'x', '--channel', 'other'], ['reply', 'host-operator', 'invalid', 'x'],
    ['thread', thread.toUpperCase()], ['thread', thread, '1', 'extra'], ['get', '1', 'extra'],
    ['send'], ['reply'], ['search'], ['search', 'x', '1', 'extra'],
    ['--relay', 'other'], ['--private-key', 'x'], ['--shell', 'x'], ['/bin/true'], ['publish'],
  ]) {
    const r = f.run(args);
    assert.equal(r.status, 2, JSON.stringify(args));
    assert.equal(r.stdout, '');
    assert.ok(!r.stderr.includes(syntheticKey));
  }
});

test('trusted environment configuration remains compatible with installed helper', t => {
  const f = fixture(t, installed);
  const r = f.run(['get'], '', { BUZZ_RELAY_URL: 'wss://synthetic.invalid', BUZZ_AGENT_CHANNEL_ID: 'synthetic-channel' });
  assert.equal(r.status, 0);
  const value = JSON.parse(r.stdout);
  assert.equal(value.relay, 'wss://synthetic.invalid');
  assert.deepEqual(value.argv, ['messages', 'get', '--channel', 'synthetic-channel', '--limit', '30']);
});

test('missing CLI/credential, invalid key and unsafe mode fail without key disclosure', t => {
  for (const kind of ['cli', 'missing', 'mode', 'invalid']) {
    const f = fixture(t, installed);
    if (kind === 'cli') fs.unlinkSync(f.bin);
    if (kind === 'missing') fs.unlinkSync(f.key);
    if (kind === 'mode') fs.chmodSync(f.key, 0o644);
    if (kind === 'invalid') fs.writeFileSync(f.key, 'SYNTHETIC_INVALID_KEY_CANARY');
    const r = f.run(['get']);
    assert.equal(r.status, 2);
    assert.equal(r.stdout, '');
    assert.match(r.stderr, /missing|unreadable|0600|invalid/);
    assert.ok(!r.stderr.includes(syntheticKey));
    assert.ok(!r.stderr.includes('SYNTHETIC_INVALID_KEY_CANARY'));
  }
});

test('child failure status/diagnostics are forwarded without retry or receipt fabrication', t => {
  const f = fixture(t, installed);
  const r = f.run(['get'], '', { SYNTHETIC_CHILD_ERROR: '7' });
  assert.equal(r.status, 7);
  assert.equal(r.stdout, '');
  assert.equal(r.stderr, 'synthetic_child_failed\n');
  assert.ok(!r.stderr.includes(syntheticKey));
});

test('help lists exact targets and remains authenticated like installed helper', t => {
  const f = fixture(t, installed);
  for (const args of [[], ['help'], ['--help'], ['-h']]) {
    const r = f.run(args);
    assert.equal(r.status, 0);
    assert.match(r.stdout, /dispatcher-planner\|developer-a\|reviewer-a\|host-operator/);
    assert.ok(!r.stdout.includes(syntheticKey));
  }
});

}
