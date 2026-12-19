// Offline B0 build only. This does not select a host or authorize inventory.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, KeyObject, verify as verifySignature } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { types } from 'node:util';
export const inventoryFlags = Object.freeze(['-B/usr/bin/', '-std=c17', '-D_GNU_SOURCE', '-O2', '-Wall', '-Wextra', '-Werror', '-Wformat=2', '-Wconversion', '-Wshadow', '-fstack-protector-strong', '-D_FORTIFY_SOURCE=2', '-fPIE', '-pie', '-Wl,-z,relro,-z,now,-z,noexecstack']);
// Legacy AIC1 profile protocol anchor, NOT the current source revision.
const legacyProtocolBase = 'd71e6f18731846e7028d4a1ff14306a1d1e6d9f9';
const sourceBase = '577b630ca513dcc3a085faa7792b02cf505fc353';
const sourceBaseTree = 'ee1ad156c1d5ed45fe1c75850fd897bff0dfbe36';
const source = fileURLToPath(new URL('./native/authority-inventory-collector.c', import.meta.url));
const manifestFile = fileURLToPath(new URL('../tests/host-operator/authority-readiness-manifest.json', import.meta.url));
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const environment = Object.freeze({ LANG: 'C', LC_ALL: 'C', TZ: 'UTC', SOURCE_DATE_EPOCH: '0' });
const deny = () => { throw Error('authority_inventory_build_denied'); };
function data(file, limit = 16777216) { const name = fs.realpathSync(file), s = fs.lstatSync(name); if (!s.isFile() || s.nlink !== 1 || (s.mode & 0o022) || s.size > limit) deny(); return { path: name, sha256: hash(fs.readFileSync(name)) }; }
function command(args, cwd) { const r = spawnSync('/usr/bin/cc', args, { cwd, env: { ...environment, TMPDIR: cwd }, encoding: 'utf8', timeout: 60000, maxBuffer: 1048576 }); if (r.error || r.status !== 0) deny(); return r.stdout.trim(); }
// Explicit pins are ordered evidence, not discovered host values. Never hash or
// execute the eight target commands during a development build. No fixture flags.
export function buildAuthorityInventoryCollector(outputDirectory, pins = null) {
  if (process.platform !== 'linux' || typeof outputDirectory !== 'string' || fs.realpathSync(outputDirectory) !== outputDirectory) deny();
  const s = fs.lstatSync(outputDirectory); if (!s.isDirectory() || s.uid !== process.getuid() || (s.mode & 0o7777) !== 0o700) deny();
  const bytes = fs.readFileSync(manifestFile), plan = JSON.parse(bytes), commands = plan.host_qualification_plan.commands;
  if (plan.base !== '98a643a1a5ed19d90f70c9a82edb3a38e52181b8' || commands.length !== 8 || plan.execution_authorized !== false || plan.host_qualification_plan.authorized !== false) deny();
  if (pins !== null) {
    if (types.isProxy(pins) || !Array.isArray(pins) || Object.getPrototypeOf(pins) !== Array.prototype || pins.length !== 8 || Reflect.ownKeys(pins).length !== 9) deny();
    const entries = Object.getOwnPropertyDescriptors(pins);
    for (let i = 0; i < 8; i++) {
      if (!entries[i] || !Object.hasOwn(entries[i], 'value')) deny();
      const p = entries[i].value;
      if (!p || types.isProxy(p) || Object.getPrototypeOf(p) !== Object.prototype || Reflect.ownKeys(p).sort().join(',') !== 'id,sha256') deny();
      const d = Object.getOwnPropertyDescriptors(p);
      if (!Object.hasOwn(d.id, 'value') || !Object.hasOwn(d.sha256, 'value') || d.id.value !== commands[i].id || typeof d.sha256.value !== 'string' || !/^[a-f0-9]{64}$/.test(d.sha256.value)) deny();
    }
  }
  const text = pins === null ? '' : pins.map(p => p.sha256 + '\n').join('');
  const compiler = data('/usr/bin/cc'), input = data(source), runtime = { version: process.version, ...data(process.execPath, 268435456) };
  const stage = fs.mkdtempSync(path.join(outputDirectory, '.aic-build-')); fs.chmodSync(stage, 0o700);
  const guardianSource = data(fileURLToPath(new URL('./native/authority-inventory-guardian.c', import.meta.url)));
  const guardian = path.join(stage, 'authority-inventory-guardian');
  const binary = path.join(stage, 'authority-inventory-collector');
  const argv = [...inventoryFlags, '-DAIC_PIN_TEXT=' + JSON.stringify(text), '-ffile-prefix-map=' + path.dirname(source) + '=native', input.path, '-o', binary];
  const version = command(['--version'], stage), target = command(['-dumpmachine'], stage);
  command(argv, stage);
  command([...inventoryFlags, guardianSource.path, '-o', guardian], stage);
  if (data(guardianSource.path).sha256 !== guardianSource.sha256) deny();
  if (data(source).sha256 !== input.sha256 || data('/usr/bin/cc').sha256 !== compiler.sha256 || hash(fs.readFileSync(manifestFile)) !== hash(bytes)) deny();
  const receipt = { version: 1, kind: 'authority-inventory-B0-build', legacyProtocolBase, sourceBase, sourceBaseTree, sourceRevision: 'UNATTESTED_USE_EXTERNAL_COMMIT_TREE_RECEIPT', manifestSha256: hash(bytes), source: input, compiler, compilerVersion: version, target, runtime, argv: argv.map(v => v === binary ? 'authority-inventory-collector' : v), binary: data(binary), pins, execution: 'DISABLED', verdict: 'BLOCKED', blockers: ['trusted executable/loader/library/NSS provenance', 'OS external watchdog', 'aggregate CPU/memory/process accounting', 'remote immutable sink'], limitsEvidence: 'child rlimits/seccomp and synthetic tests only; no host or aggregate qualification' };
  // Source commit/resulting tree are external evidence: embedding the resulting
  // Git tree in its own tracked build script would be self-referential.
  receipt.guardianSource = guardianSource;
  receipt.guardian = { ...data(guardian), path: 'authority-inventory-guardian' };
  receipt.binary.path = 'authority-inventory-collector';
  const report = path.join(stage, 'authority-inventory-collector.build.json'); fs.writeFileSync(report, JSON.stringify(receipt, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
  // Exclusive hardlinks avoid overwriting another build. Partial publication is
  // retained on any sync/close failure, never claimed complete or auto-cleaned.
  for (const file of [binary, guardian, report]) { const fd = fs.openSync(file, 'r'); try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); } }
  const out = path.join(outputDirectory, 'authority-inventory-collector'), outReport = out + '.build.json';
  fs.linkSync(guardian, path.join(outputDirectory, 'authority-inventory-guardian'));
  fs.linkSync(binary, out); fs.linkSync(report, outReport);
  fs.unlinkSync(guardian); fs.unlinkSync(binary); fs.unlinkSync(report); fs.rmdirSync(stage);
  const fd = fs.openSync(outputDirectory, fs.constants.O_DIRECTORY | fs.constants.O_RDONLY); try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  if (data(path.join(outputDirectory, 'authority-inventory-guardian')).sha256 !== receipt.guardian.sha256 || data(out).sha256 !== receipt.binary.sha256 || JSON.parse(fs.readFileSync(outReport)).verdict !== 'BLOCKED') deny();
  return Object.freeze({ binary: out, report: outReport, sha256: receipt.binary.sha256, verdict: 'BLOCKED' });
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { if (process.argv.length !== 3) deny(); console.log(JSON.stringify(buildAuthorityInventoryCollector(process.argv[2]))); }
  catch { console.error('authority_inventory_build_denied'); process.exitCode = 1; }
}

// B0-R2 evidence codec only. No uploader, credentials, spool, retry or host IO.
// A future authenticated launcher must pin the verifier key and session context.
// A valid signature proves key possession, NOT WORM retention or host identity.
export function createInventoryEvidence(context, verifierKey) {
  const plain = (v, keys) => {
    if (!v || types.isProxy(v) || Object.getPrototypeOf(v) !== Object.prototype) deny();
    const d = Object.getOwnPropertyDescriptors(v);
    if (Reflect.ownKeys(d).some(k => typeof k !== 'string') || Object.keys(d).sort().join(',') !== [...keys].sort().join(',')) deny();
    for (const k of keys) if (!Object.hasOwn(d[k], 'value')) deny();
    return Object.fromEntries(keys.map(k => [k, d[k].value]));
  };
  const c = plain(context, ['session', 'nonce', 'profile', 'sink', 'retentionUntil']);
  for (const k of ['session', 'nonce', 'profile', 'sink']) if (typeof c[k] !== 'string' || !/^[a-f0-9]{64}$/.test(c[k]) || /^0+$/.test(c[k])) deny();
  if (!Number.isSafeInteger(c.retentionUntil) || c.retentionUntil <= 0 || !(verifierKey instanceof KeyObject) || verifierKey.type !== 'public' || verifierKey.asymmetricKeyType !== 'ed25519') deny();
  let seq = 0, total = 0, chain = hash(Buffer.from(JSON.stringify(c))), poisoned = false, sealed = false;
  const refuse = () => { poisoned = true; deny(); };
  const api = Object.freeze({
    frame(bytes) {
      if (poisoned || sealed || !Buffer.isBuffer(bytes) || bytes.length > 16384 || seq >= 8 || total + bytes.length > 131072) return refuse();
      const payload = Buffer.from(bytes), prior = chain;
      // Domain-separated, canonical fixed-order envelope; digest covers payload.
      const header = Buffer.from(JSON.stringify({ version: 2, session: c.session, nonce: c.nonce, profile: c.profile, seq, prior, length: payload.length }));
      chain = hash(Buffer.concat([Buffer.from('AIC2-frame\0'), header, Buffer.from([0]), payload]));
      const frame = Buffer.from(JSON.stringify({ header: header.toString(), payload: payload.toString('base64'), digest: chain }) + '\n');
      total += payload.length; seq++; return frame;
    },
    accept(frame) {
      if (poisoned || sealed || !Buffer.isBuffer(frame) || frame.length > 32768) return refuse();
      try {
        const v = plain(JSON.parse(frame.toString('utf8')), ['header', 'payload', 'digest']);
        if (typeof v.payload !== 'string' || v.payload.length > 21848) return refuse();
        const bytes = Buffer.from(v.payload, 'base64');
        if (bytes.toString('base64') !== v.payload || !api.frame(bytes).equals(frame)) return refuse();
        return true;
      } catch { return refuse(); }
    },
    receipt(value, signature, now) {
      if (poisoned || sealed) return refuse();
      try {
        const r = plain(value, ['version', 'session', 'nonce', 'profile', 'sink', 'retentionUntil', 'objectVersion', 'sequence', 'bytes', 'digest']);
        if (r.version !== 2 || r.session !== c.session || r.nonce !== c.nonce || r.profile !== c.profile || r.sink !== c.sink || r.retentionUntil !== c.retentionUntil || !Number.isSafeInteger(now) || now < 0 || now >= r.retentionUntil || typeof r.objectVersion !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(r.objectVersion) || r.sequence !== seq || seq !== 8 || r.bytes !== total || r.digest !== chain || !Buffer.isBuffer(signature) || signature.length !== 64 || !verifySignature(null, Buffer.from(JSON.stringify(r)), verifierKey, signature)) return refuse();
        sealed = true; return Object.freeze({ status: 'AUTHENTICATED_RECEIPT_ONLY', verdict: 'BLOCKED', digest: chain });
      } catch { return refuse(); }
    },
    abort() { poisoned = true; }
  });
  return api;
}
