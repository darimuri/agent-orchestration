import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { types } from 'node:util';

const C = fs.constants;
const hex = /^[a-f0-9]{64}(?![\s\S])/;
const identifier = /^[A-Za-z0-9._:-]{1,128}(?![\s\S])/;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const invariant = { authority: 'NOT_ESTABLISHED', grant: null, execution: 'DISABLED' };
const requireValue = value => { if (!value) throw new Error('rejected'); };
const exact = (v, keys) => {
  requireValue(!types.isProxy(v) && v && Object.getPrototypeOf(v) === Object.prototype && !Object.getOwnPropertySymbols(v).length);
  const descriptors = Object.getOwnPropertyDescriptors(v);
  requireValue(Object.keys(descriptors).length === keys.length && keys.every(k => Object.hasOwn(descriptors, k)));
  requireValue(Object.values(descriptors).every(d => d.enumerable && Object.hasOwn(d, 'value')));
};
const array = value => {
  requireValue(!types.isProxy(value) && Array.isArray(value) && Object.getPrototypeOf(value) === Array.prototype);
  requireValue(!Object.getOwnPropertySymbols(value).length);
  const descriptors = Object.getOwnPropertyDescriptors(value);
  requireValue(Object.keys(descriptors).length === value.length + 1);
  for (let i = 0; i < value.length; i++) requireValue(descriptors[i]?.enumerable && Object.hasOwn(descriptors[i], 'value'));
};
const integer = (n, min, max) => Number.isSafeInteger(n) && !Object.is(n, -0) && n >= min && n <= max;
const string = (s, max) => typeof s === 'string' && s.isWellFormed() && !s.includes('\0') && Buffer.byteLength(s) <= max;
function absolute(p) {
  requireValue(string(p, 1024) && path.isAbsolute(p) && path.normalize(p) === p && !p.split('/').includes('..'));
}

// Bounded recursive JSON parser preserves duplicate-key evidence before JSON.parse.
function parseDocument(bytes, max = 16384) {
  requireValue(Buffer.isBuffer(bytes) && bytes.length <= max);
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  requireValue(!text.startsWith('\ufeff')); let at = 0;
  const space = () => { while (/[ \r\n\t]/.test(text[at] ?? '') && at < text.length) at++; };
  function quoted() {
    const start = at++; let closed = false;
    while (at < text.length) {
      const ch = text[at++];
      if (ch === '\\') at++;
      else if (ch === '"') { closed = true; break; }
    }
    requireValue(closed); const value = JSON.parse(text.slice(start, at)); requireValue(value.isWellFormed()); return value;
  }
  function value(depth) {
    requireValue(depth <= 6); space(); const ch = text[at];
    if (ch === '"') return quoted();
    if (ch === '{' || ch === '[') {
      at++; const end = ch === '{' ? '}' : ']', keys = new Set(); space();
      if (text[at] === end) { at++; return; }
      for (;;) {
        if (ch === '{') { requireValue(text[at] === '"'); const key = quoted(); requireValue(!keys.has(key)); keys.add(key); space(); requireValue(text[at++] === ':'); }
        value(depth + 1); space(); if (text[at] === end) { at++; return; }
        requireValue(text[at++] === ','); space();
      }
    }
    const m = /^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(text.slice(at));
    requireValue(m); at += m[0].length;
  }
  value(1); space(); requireValue(at === text.length);
  return JSON.parse(text);
}
export function parseProfile(bytes) {
  return validateProfile(parseDocument(bytes));
}
export function validateProfile(p) {
  exact(p, ['schema', 'profileId', 'commands']);
  requireValue(p.schema === 'bounded-command-capture-profile/v1' && typeof p.profileId === 'string' && identifier.test(p.profileId));
  array(p.commands);
  requireValue(Array.isArray(p.commands) && p.commands.length >= 1 && p.commands.length <= 16);
  const ids = new Set();
  for (const cmd of p.commands) {
    exact(cmd, ['id', 'executable', 'executableSha256', 'argv', 'environment', 'cwd', 'timeoutMs', 'stdoutLimitBytes', 'processModel']);
    requireValue(typeof cmd.id === 'string' && identifier.test(cmd.id) && !ids.has(cmd.id)); ids.add(cmd.id);
    absolute(cmd.executable); absolute(cmd.cwd); requireValue(typeof cmd.executableSha256 === 'string' && hex.test(cmd.executableSha256));
    array(cmd.argv);
    requireValue(Array.isArray(cmd.argv) && cmd.argv.length <= 32 && cmd.argv.every(s => string(s, 2048)));
    requireValue(cmd.argv.reduce((n, s) => n + Buffer.byteLength(s), 0) <= 8192);
    array(cmd.environment);
    requireValue(Array.isArray(cmd.environment) && cmd.environment.length <= 16); let total = 0; const names = new Set();
    for (const entry of cmd.environment) {
      exact(entry, ['name', 'value']);
      requireValue(typeof entry.name === 'string' && /^[A-Z_][A-Z0-9_]{0,63}(?![\s\S])/.test(entry.name) && !names.has(entry.name));
      requireValue(!/^(?:LD_|DYLD_)/.test(entry.name) && !['NODE_OPTIONS', 'NODE_PATH'].includes(entry.name));
      requireValue(string(entry.value, 1024)); names.add(entry.name); total += Buffer.byteLength(entry.name) + Buffer.byteLength(entry.value);
    }
    requireValue(total <= 4096 && integer(cmd.timeoutMs, 1, 10000) && integer(cmd.stdoutLimitBytes, 0, 65536));
    requireValue(cmd.processModel === 'trusted-no-detached-descendants/v1');
  }
  return p;
}
function trusted(p, directory) {
  absolute(p); let current = '/';
  for (const part of p.split('/').filter(Boolean)) {
    current = path.join(current, part); const st = fs.lstatSync(current);
    requireValue(!st.isSymbolicLink() && [0, process.getuid()].includes(st.uid));
    const stickyTmp = current === '/tmp' && [0, process.getuid()].includes(st.uid) && (st.mode & 0o1000);
    requireValue(!(st.mode & 0o022) || stickyTmp);
    if (current !== p || directory) requireValue(st.isDirectory());
  }
}
function readBounded(file, limit, executable = false) {
  trusted(file, false);
  const fd = fs.openSync(file, C.O_RDONLY | C.O_NOFOLLOW | C.O_NONBLOCK);
  try {
    const st = fs.fstatSync(fd);
    requireValue(st.isFile() && st.nlink === 1 && st.size <= limit && (!executable || (st.mode & 0o111)));
    const digest = createHash('sha256'), chunks = []; let length = 0; const buffer = Buffer.alloc(65536);
    for (;;) {
      const n = fs.readSync(fd, buffer, 0, Math.min(buffer.length, limit + 1 - length), null); if (!n) break;
      length += n; requireValue(length <= limit); digest.update(buffer.subarray(0, n)); if (!executable) chunks.push(Buffer.from(buffer.subarray(0, n)));
    }
    const after = fs.fstatSync(fd);
    requireValue(after.size === st.size && after.mtimeMs === st.mtimeMs && after.ctimeMs === st.ctimeMs && length === st.size);
    return executable ? digest.digest('hex') : Buffer.concat(chunks, length);
  } finally { fs.closeSync(fd); }
}
function writeExclusive(file, bytes) {
  const fd = fs.openSync(file, C.O_WRONLY | C.O_CREAT | C.O_EXCL | C.O_NOFOLLOW, 0o600);
  try {
    let at = 0;
    while (at < bytes.length) { const n = fs.writeSync(fd, bytes, at, bytes.length - at); requireValue(n > 0); at += n; }
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
}
function syncDirectory(dir) {
  const fd = fs.openSync(dir, C.O_RDONLY | C.O_DIRECTORY | C.O_NOFOLLOW);
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}
const statuses = ['PROFILE_REJECTED', 'PRECONDITION_REJECTED', 'SPAWN_FAILED', 'TIMEOUT', 'STDOUT_LIMIT', 'CHILD_FAILED', 'SINK_FAILED', 'FINALIZATION_FAILED', 'UNKNOWN_OUTCOME', 'SUCCESS'];
export function overallStatus(m) {
  if (m.child.spawnFailed) return 'SPAWN_FAILED';
  if (m.flags.timeout) return 'TIMEOUT';
  if (m.flags.overflow) return 'STDOUT_LIMIT';
  if ((m.child.exitCode !== null && m.child.exitCode !== 0) || ['TERMINATED', 'OTHER'].includes(m.child.signalCategory)) return 'CHILD_FAILED';
  if (m.sink === 'FAILED') return 'SINK_FAILED';
  if (m.finalization === 'FAILED') return 'FINALIZATION_FAILED';
  if (!m.child.closeObserved || m.child.exitCode !== 0 || m.child.signalCategory !== 'NONE' || m.sink !== 'COMPLETE' || m.finalization !== 'PREPARED') return 'UNKNOWN_OUTCOME';
  return 'SUCCESS';
}
export async function capture(profileFile, commandId, output) {
  let bytes, cmd, invocationId, outputAssociation;
  try {
    bytes = readBounded(profileFile, 16384); const profile = parseProfile(bytes);
    cmd = profile.commands.find(c => c.id === commandId); requireValue(cmd);
  } catch { return { status: 'PROFILE_REJECTED', terminalReceipt: null, ...invariant }; }
  try {
    requireValue(process.platform === 'linux' && typeof process.getuid === 'function' && process.getuid() !== 0);
    absolute(output); trusted(path.dirname(output), true); trusted(cmd.cwd, true);
    requireValue(readBounded(cmd.executable, 128 * 1024 * 1024, true) === cmd.executableSha256);
    invocationId = randomBytes(32).toString('hex');
    fs.mkdirSync(output, { mode: 0o700 });
    outputAssociation = association(output);
  } catch { return { status: 'PRECONDITION_REJECTED', terminalReceipt: null, ...invariant }; }
  const m = { schema: 'bounded-command-capture-result/v1', profileDigest: hash(bytes), commandId,
    status: 'UNKNOWN_OUTCOME', child: { exitCode: null, signalCategory: null, spawnFailed: false, closeObserved: false },
    sink: 'NOT_STARTED', finalization: 'NOT_STARTED', flags: { timeout: false, overflow: false },
    stdout: { byteCount: 0, digest: null, retained: false }, ...invariant };
  const start = process.hrtime.bigint(), deadline = start + BigInt(cmd.timeoutMs) * 1000000n;
  const late = () => { if (process.hrtime.bigint() >= deadline) m.flags.timeout = true; return m.flags.timeout; };
  const retained = Buffer.alloc(cmd.stdoutLimitBytes + 1); let count = 0, child;
  await new Promise(resolve => {
    let done = false, pipeComplete = false;
    const stopGroup = () => { if (child?.pid) { try { process.kill(-child.pid, 'SIGKILL'); } catch { /* may already have closed */ } } };
    const finish = () => { if (!done) { done = true; clearTimeout(timer); resolve(); } };
    const timer = setTimeout(() => {
      m.flags.timeout = true; stopGroup(); child?.stdout?.destroy(); finish();
    }, Math.max(1, cmd.timeoutMs));
    try {
      child = spawn(cmd.executable, cmd.argv, { shell: false, detached: true, cwd: cmd.cwd,
        env: Object.fromEntries(cmd.environment.map(e => [e.name, e.value])), stdio: ['ignore', 'pipe', 'ignore'] });
      child.on('error', () => { m.child.spawnFailed = true; finish(); });
      child.stdout.on('data', chunk => {
        if (done) return;
        const n = Math.min(chunk.length, retained.length - count); chunk.copy(retained, count, 0, n); count += n;
        if (count > cmd.stdoutLimitBytes) { m.flags.overflow = true; stopGroup(); child.stdout.destroy(); }
      });
      child.stdout.on('end', () => { pipeComplete = true; });
      child.stdout.on('error', () => { m.sink = 'FAILED'; stopGroup(); });
      child.on('close', (code, signal) => {
        if (done) return;
        m.child.closeObserved = true; if (!pipeComplete && !m.flags.overflow && m.sink !== 'FAILED') m.sink = 'UNKNOWN'; m.child.exitCode = integer(code, 0, 255) ? code : null;
        m.child.signalCategory = signal ? (['SIGKILL', 'SIGTERM'].includes(signal) ? 'TERMINATED' : 'OTHER') : 'NONE';
        late(); stopGroup(); finish();
      });
    } catch { m.child.spawnFailed = true; finish(); }
  });
  m.stdout.byteCount = Math.min(count, cmd.stdoutLimitBytes);
  late();
  const sourceOK = m.child.closeObserved && m.child.exitCode === 0 && m.child.signalCategory === 'NONE' && !m.child.spawnFailed && !m.flags.timeout && !m.flags.overflow;
  if (sourceOK && m.sink === 'NOT_STARTED') {
    try {
      const data = retained.subarray(0, count); writeExclusive(path.join(output, 'stdout.bin'), data);
      m.stdout = { byteCount: count, digest: hash(data), retained: true }; m.sink = 'COMPLETE';
    } catch { m.sink = 'FAILED'; }
  }
  late();
  let markerAttempted = false, terminalReceipt = null;
  try {
    m.finalization = 'PREPARED'; m.status = overallStatus(m);
    const manifest = Buffer.from(JSON.stringify(m) + '\n'); requireValue(manifest.length <= 8192);
    writeExclusive(path.join(output, 'manifest.json'), manifest);
    if (m.status === 'SUCCESS' && !late()) {
      const checksums = Buffer.from(`${m.stdout.digest}  stdout.bin\n${hash(manifest)}  manifest.json\n`);
      requireValue(checksums.length <= 1024); writeExclusive(path.join(output, 'checksums.sha256'), checksums);
      syncDirectory(output);
      const marker = Buffer.from(`bounded-command-capture-complete/v1\n${hash(checksums)}\n`);
      requireValue(marker.length <= 256); writeExclusive(path.join(output, '.complete.pending'), marker);
      syncDirectory(output);
      if (late()) return { ...m, status: overallStatus(m), terminalReceipt: null };
      markerAttempted = true; fs.linkSync(path.join(output, '.complete.pending'), path.join(output, 'COMPLETE'));
      syncDirectory(output); syncDirectory(path.dirname(output));
      // Delivery/CLI exit are future events verified independently by the supervisor.
      // All filesystem syncs/closes have returned before this strict final check.
      if (late()) return { ...m, status: overallStatus(m), terminalReceipt: null };
      terminalReceipt = { schema: 'bounded-command-capture-terminal/v1', invocationId, outputAssociation,
        profileDigest: m.profileDigest, commandId, manifestDigest: hash(manifest),
        checksumsDigest: hash(checksums), completeDigest: hash(marker), status: 'SUCCESS',
        syncsCompleted: true, finalDeadlineCheck: 'STRICTLY_BEFORE', ...invariant };
      requireValue(Buffer.byteLength(JSON.stringify(terminalReceipt)) <= 2048);
    }
  } catch {
    // A linked marker is observational only if its final directory sync is uncertain.
    late();
    const sourceStatus = overallStatus(m);
    return { ...m, status: statuses.indexOf(sourceStatus) < statuses.indexOf('FINALIZATION_FAILED')
      ? sourceStatus : markerAttempted ? 'UNKNOWN_OUTCOME' : 'FINALIZATION_FAILED', terminalReceipt: null };
  }
  m.status = overallStatus(m); return { ...m, terminalReceipt };
}

function association(dir) {
  absolute(dir); const st = fs.lstatSync(dir, { bigint: true });
  requireValue(st.isDirectory() && !st.isSymbolicLink());
  return hash(JSON.stringify([dir, st.dev.toString(), st.ino.toString()]));
}

export function validateBundle(dir) {
  // Read-only observational validation, never a certificate of fsync/durable outcome.
  try {
    trusted(dir, true); requireValue((fs.lstatSync(dir).mode & 0o077) === 0);
    const names = ['.complete.pending', 'COMPLETE', 'checksums.sha256', 'manifest.json', 'stdout.bin'];
    requireValue(JSON.stringify(fs.readdirSync(dir).sort()) === JSON.stringify(names));
    const data = {};
    for (const [name, max] of [['stdout.bin', 65536], ['manifest.json', 8192], ['checksums.sha256', 1024], ['COMPLETE', 256], ['.complete.pending', 256]]) {
      const st = fs.lstatSync(path.join(dir, name)); requireValue(st.isFile() && !st.isSymbolicLink() && st.uid === process.getuid() && (st.mode & 0o077) === 0);
      requireValue(st.nlink === (name.includes('complete') || name === 'COMPLETE' ? 2 : 1));
      const fd = fs.openSync(path.join(dir, name), C.O_RDONLY | C.O_NOFOLLOW | C.O_NONBLOCK);
      try { const current = fs.fstatSync(fd); requireValue(current.ino === st.ino && current.dev === st.dev && current.size <= max);
        const buf = Buffer.alloc(max + 1), n = fs.readSync(fd, buf, 0, max + 1, 0); requireValue(n <= max && n === current.size); data[name] = buf.subarray(0, n);
      } finally { fs.closeSync(fd); }
    }
    const p = fs.lstatSync(path.join(dir, '.complete.pending')), c = fs.lstatSync(path.join(dir, 'COMPLETE'));
    requireValue(p.dev === c.dev && p.ino === c.ino && data.COMPLETE.equals(data['.complete.pending']));
    requireValue(data.COMPLETE.toString() === `bounded-command-capture-complete/v1\n${hash(data['checksums.sha256'])}\n`);
    const m = parseDocument(data['manifest.json'], 8192);
    exact(m, ['schema', 'profileDigest', 'commandId', 'status', 'child', 'sink', 'finalization', 'flags', 'stdout', 'authority', 'grant', 'execution']);
    exact(m.child, ['exitCode', 'signalCategory', 'spawnFailed', 'closeObserved']); exact(m.flags, ['timeout', 'overflow']); exact(m.stdout, ['byteCount', 'digest', 'retained']);
    requireValue(m.schema === 'bounded-command-capture-result/v1' && typeof m.profileDigest === 'string' && hex.test(m.profileDigest) && typeof m.commandId === 'string' && identifier.test(m.commandId));
    requireValue(m.status === 'SUCCESS' && overallStatus(m) === 'SUCCESS' && m.child.spawnFailed === false && m.child.closeObserved === true && m.flags.timeout === false && m.flags.overflow === false);
    requireValue(m.authority === invariant.authority && m.grant === null && m.execution === invariant.execution);
    requireValue(m.stdout.retained === true && integer(m.stdout.byteCount, 0, 65536) && m.stdout.byteCount === data['stdout.bin'].length && m.stdout.digest === hash(data['stdout.bin']));
    requireValue(data['checksums.sha256'].toString() === `${m.stdout.digest}  stdout.bin\n${hash(data['manifest.json'])}  manifest.json\n`);
    return { valid: true, accepted: false, commitment: 'OBSERVED_ONLY', durability: 'UNPROVED', terminalOutcome: 'UNKNOWN',
      outputAssociation: association(dir), profileDigest: m.profileDigest, commandId: m.commandId,
      manifestDigest: hash(data['manifest.json']), checksumsDigest: hash(data['checksums.sha256']), completeDigest: hash(data.COMPLETE), ...invariant };
  } catch { return { valid: false, accepted: false, terminalOutcome: 'UNKNOWN', ...invariant }; }
}
// Structural matching cannot authenticate who emitted a receipt or its invocation.
// A supervisor must independently establish provenance, freshness and normal exit.
export function matchTerminalReceipt(dir, bytes) {
  try {
    const receipt = parseDocument(bytes, 2048);
    exact(receipt, ['schema', 'invocationId', 'outputAssociation', 'profileDigest', 'commandId', 'manifestDigest',
      'checksumsDigest', 'completeDigest', 'status', 'syncsCompleted', 'finalDeadlineCheck', 'authority', 'grant', 'execution']);
    for (const key of ['invocationId', 'outputAssociation', 'profileDigest', 'manifestDigest', 'checksumsDigest', 'completeDigest'])
      requireValue(typeof receipt[key] === 'string' && hex.test(receipt[key]));
    requireValue(receipt.schema === 'bounded-command-capture-terminal/v1' && typeof receipt.commandId === 'string' && identifier.test(receipt.commandId));
    requireValue(receipt.status === 'SUCCESS' && receipt.syncsCompleted === true && receipt.finalDeadlineCheck === 'STRICTLY_BEFORE');
    requireValue(receipt.authority === invariant.authority && receipt.grant === null && receipt.execution === invariant.execution);
    const observed = validateBundle(dir); requireValue(observed.valid);
    for (const key of ['outputAssociation', 'profileDigest', 'commandId', 'manifestDigest', 'checksumsDigest', 'completeDigest'])
      requireValue(receipt[key] === observed[key]);
    return { matches: true, accepted: false, provenance: 'UNVERIFIED', ...invariant };
  } catch { return { matches: false, accepted: false, provenance: 'UNVERIFIED', ...invariant }; }
}

export function parseArguments(args) {
  requireValue(args.length === 6); const values = {};
  for (let i = 0; i < args.length; i += 2) { const k = args[i]; requireValue(['--profile', '--command', '--output'].includes(k) && !Object.hasOwn(values, k)); values[k] = args[i + 1]; }
  absolute(values['--profile']); absolute(values['--output']); requireValue(identifier.test(values['--command'])); return values;
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const args = parseArguments(process.argv.slice(2)); const result = await capture(args['--profile'], args['--command'], args['--output']);
    process.stdout.write(JSON.stringify(result) + '\n'); process.exitCode = result.status === 'SUCCESS' ? 0 : 1;
  } catch { process.stdout.write(JSON.stringify({ status: 'PROFILE_REJECTED', ...invariant }) + '\n'); process.exitCode = 1; }
}
