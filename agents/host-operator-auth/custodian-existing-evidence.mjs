// Source-only collector. Import is inert; live collection needs separate owner
// authorization and an independently trusted host session/runtime, never the
// candidate qualification runtime. No commands, subprocesses or service calls.
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const SCHEMA = 'age30-custodian-existing-evidence-v1';
export const LIMITS = Object.freeze({ milliseconds: 30000, records: 96, symlinkHops: 8,
  sourceMembers: 16, procBytes: 131072, artifactBytes: 2097152,
  executableBytes: 16777216, inputBytes: 33554432, outputBytes: 262144 });
const SOURCE = '/usr/local/libexec/darimuri/age30-python-metadata-source';
export const ARTIFACTS = Object.freeze([
  ['/usr/local/libexec/darimuri/age30-host-python-metadata-qualify.mjs', '123002', '365', '3dd789ecc7e206ddc1475c520da057ca044bfc3d5cae157da8f9dc974bf63690'],
  ['/etc/darimuri-agent-orchestration/age30-host-python-metadata-qualify-trust.json', '2761', '292', '296d4bd9cae5cdb386210e82fbc43ac40c7059edfc688aaf46683e11f15d4075'],
  [SOURCE+'/agents/tests/offline-git-worker/host-python-metadata-controller.c', '217736', '292', 'e2b8441453a0eb9ca1987a2bd297fb583ff6357e51391595f212f06b7a9cb858'],
  [SOURCE+'/agents/tests/offline-git-worker/host-python-metadata-controller.test.c', '261924', '292', '248c04c5f4c31379b5d8afd9a86c43f80d975d1c4f7da95ceafa6fdf4da43f42'],
  [SOURCE+'/agents/scripts/host-python-metadata-controller.test.mjs', '26141', '292', '886cef967c0e4297dfe44f653499fce5a4d8abc554a7d20cba3fe542e436bcc7'],
  [SOURCE+'/agents/HOST_PYTHON_METADATA_CONTROLLER_SOURCE.md', '213438', '292', 'fa51780a31ca4f6da0c1dc9cd991636cd7a336fb7b6d6311f6fdbcb488d2da2d']
].map(row => Object.freeze(row)));
const PROC_TEXT = Object.freeze(['/proc/sys/kernel/random/boot_id', '/proc/sys/kernel/ostype',
  '/proc/sys/kernel/osrelease', '/proc/sys/kernel/version', '/proc/1/status',
  '/proc/1/stat', '/proc/1/comm', '/proc/1/mountinfo', '/proc/self/mountinfo']);
const PROC_LINKS = Object.freeze(['/proc/1/exe', '/proc/1/root', '/proc/1/ns/mnt',
  '/proc/1/ns/pid', '/proc/1/ns/user', '/proc/self/ns/mnt', '/proc/self/ns/pid',
  '/proc/self/ns/user', '/proc/self/root']);
const DIRECTORIES = new Set(['/', '/usr', '/usr/local', '/usr/local/libexec',
  '/usr/local/libexec/darimuri', '/etc', '/etc/darimuri-agent-orchestration']);
for (const [p] of ARTIFACTS) {
  let parent = p.slice(0, p.lastIndexOf('/'));
  while (parent) { DIRECTORIES.add(parent); parent = parent.slice(0, parent.lastIndexOf('/')); }
}
const SOURCE_MEMBERS = new Set([...DIRECTORIES, ...ARTIFACTS.map(r => r[0])]
  .filter(p => p === SOURCE || p.startsWith(SOURCE+'/')));
const PROPOSED = Object.freeze({ unit: 'OWNER_REPORTED_NOT_CREATED',
  nativeGate: 'OWNER_REPORTED_NOT_CREATED', exactName: 'UNSPECIFIED', exactAbsence: 'NOT_ASSESSED' });
const UNRESOLVED = Object.freeze(['UPSTREAM_OWNER_OS_SESSION_PREMISE', 'HOST_IDENTITY_NOT_SELF_AUTHENTICATED',
  'FULL_PID1_CLOSURE_MISSING', 'UNIT_GATE_NOT_CREATED', 'SUBJECT_LIFETIME_STABILITY_MISSING',
  'OUTSIDE_ENFORCEMENT_MISSING', 'CUSTODY_NOT_ESTABLISHED', 'EXECUTION_DISABLED', 'R5_SEPARATE']);
const statusCodes = new Set(['READ', 'ABSENT', 'DENIED', 'UNSUPPORTED', 'CONFLICT', 'LIMIT', 'NOT_ASSESSED']);
const errors = new Set(['NONE', 'ENOENT', 'EACCES', 'EPERM', 'UNSUPPORTED', 'CONFLICT', 'LIMIT', 'IO', 'INVALID_REQUEST', 'ALREADY_ATTEMPTED', 'ROOT_FORBIDDEN', 'ELOOP']);
const hash = b => createHash('sha256').update(b).digest('hex');
const fail = code => { const e = Error(code); e.code = errors.has(code) ? code : 'IO'; throw e; };
const keys = (v, expected) => v && typeof v === 'object' && !Array.isArray(v)
  && Object.keys(v).length === expected.length && expected.every(k=>Object.hasOwn(v,k));
const decimal = s => typeof s === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(s)
  && BigInt(s) <= 18446744073709551615n;
const ref = s => typeof s === 'string' && /^[A-Za-z0-9:/._#-]{1,128}$/.test(s);
const requestedKeys = ['requestEvent', 'operatorRef', 'hostRef', 'sessionRef', 'custodyRef', 'upstreamPremiseRef'];
export function parseRequest(text) {
  if (typeof text !== 'string' || Buffer.byteLength(text) > 4096) fail('INVALID_REQUEST');
  let v; try { v = JSON.parse(text); } catch { fail('INVALID_REQUEST'); }
  if (!keys(v, requestedKeys) || !/^[0-9a-f]{64}$/.test(v.requestEvent)
      || requestedKeys.slice(1).some(k => !ref(v[k]))) fail('INVALID_REQUEST');
  // One canonical order/encoding: duplicates, unknowns and alternate encodings
  // cannot survive parse/re-serialization equality. Exactly one final LF.
  const canonical = Object.fromEntries(requestedKeys.map(k => [k, v[k]]));
  if (JSON.stringify(canonical)+'\n' !== text) fail('INVALID_REQUEST');
  return Object.freeze(canonical);
}
function metadata(s) {
  return { type: s.isFile() ? 'FILE' : s.isDirectory() ? 'DIRECTORY' : s.isSymbolicLink() ? 'SYMLINK' : 'OTHER',
    dev: String(s.dev), inode: String(s.ino), uid: String(s.uid), gid: String(s.gid),
    mode: String(s.mode & 4095n), nlink: String(s.nlink), size: String(s.size),
    mtimeNs: String(s.mtimeNs), ctimeNs: String(s.ctimeNs) };
}
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const identity = m => `${m.dev}:${m.inode}`;

// Linux procfs descriptor-relative access is an explicit OS premise, not an
// arbitrary path surface. All ordinary path components are opened O_NOFOLLOW;
// root FD and every directory FD stay held until one attempt finishes.
export function createReader(io = fs) {
  const held = new Map(); let root, spent = false;
  const C = io.constants;
  const stat = p => metadata(io.lstatSync(p, { bigint: true }));
  const permitted = (p, paths) => { if (!paths.has(p)) fail('INVALID_REQUEST'); };
  function noLink(target) {
    const before = stat(target);
    if (before.type === 'SYMLINK') {
      const value = io.readlinkSync(target, {encoding:'utf8'});
      if (Buffer.byteLength(value) > 4096 || /[\x00-\x1f\x7f]/.test(value)) fail('CONFLICT');
      const e = Error('ELOOP'); e.code = 'ELOOP'; e.before = before;
      e.chain = [value]; throw e; // trace first hop and stop; never adopt a new path
    }
    return before;
  }
  function start() {
    if (spent) fail('ALREADY_ATTEMPTED'); spent = true;
    root = io.openSync('/', C.O_RDONLY | C.O_DIRECTORY | C.O_NOFOLLOW);
    held.set('/', root);
  }
  function locate(p) {
    if (!p.startsWith('/') || p.includes('//') || p.split('/').some(x => x === '.' || x === '..')) fail('CONFLICT');
    const parts = p.split('/').filter(Boolean); let prefix = '', fd = root;
    for (let i = 0; i + 1 < parts.length; i++) {
      prefix += '/'+parts[i];
      if (!held.has(prefix)) {
        const target = `/proc/self/fd/${fd}/${parts[i]}`;
        const before = noLink(target);
        const next = io.openSync(target, C.O_RDONLY | C.O_DIRECTORY | C.O_NOFOLLOW);
        held.set(prefix, next);
        if (!same(before, metadata(io.fstatSync(next, {bigint:true})))) fail('CONFLICT');
      }
      fd = held.get(prefix);
    }
    return p === '/' ? `/proc/self/fd/${root}/.` : `/proc/self/fd/${fd}/${parts.at(-1)}`;
  }
  function named(p) {
    permitted(p, new Set([...DIRECTORIES, ...ARTIFACTS.map(r=>r[0])]));
    return p === '/' ? metadata(io.fstatSync(root, { bigint: true })) : noLink(locate(p));
  }
  function ordinary(p, cap, account) {
    permitted(p, new Set(ARTIFACTS.map(r=>r[0])));
    const target = locate(p), before = named(p);
    if (before.type !== 'FILE') fail('CONFLICT');
    const fd = io.openSync(target, C.O_RDONLY | C.O_NOFOLLOW | C.O_NONBLOCK);
    try {
      if (!same(before, metadata(io.fstatSync(fd, { bigint: true })))) fail('CONFLICT');
      const data = read(fd, cap, account);
      const after = metadata(io.fstatSync(fd, { bigint: true }));
      if (!same(before, after) || !same(after, named(p))) fail('CONFLICT');
      return { data, before, after, resolvedPath: p, chain: [] };
    } finally { io.closeSync(fd); }
  }
  function read(fd, cap, account) {
    const chunks = []; let total = 0;
    while (true) {
      account(0);
      const buffer = Buffer.alloc(Math.min(65536, cap - total + 1));
      const n = io.readSync(fd, buffer, 0, buffer.length, null);
      account(n); total += n;
      if (total > cap) fail('LIMIT');
      if (!n) break;
      chunks.push(buffer.subarray(0, n));
    }
    return Buffer.concat(chunks, total);
  }
  function link(p, account) {
    permitted(p, new Set(PROC_LINKS));
    // These are the only deliberately followed proc magic links. Their
    // identities are kernel observations relative to the trusted proc premise.
    const before = metadata(io.lstatSync(p, { bigint: true }));
    const value = io.readlinkSync(p, { encoding: 'utf8' });
    account(Buffer.byteLength(value));
    if (Buffer.byteLength(value) > 4096 || /[\x00-\x1f\x7f]/.test(value)) fail('CONFLICT');
    const object = metadata(io.statSync(p, { bigint: true }));
    const after = metadata(io.lstatSync(p, { bigint: true }));
    if (before.type !== 'SYMLINK' || !same(before, after)) fail('CONFLICT');
    return { value, before, after, object };
  }
  function executable(account) {
    const p = '/proc/1/exe', l = link(p, account);
    if (!l.value.startsWith('/') || l.value.endsWith(' (deleted)') || l.object.type !== 'FILE') fail('CONFLICT');
    // Display-path metadata is compared, but its bytes are never opened by
    // that pathname. Hash only the held /proc/1/exe descriptor.
    const namedBefore = metadata(io.statSync(l.value, { bigint: true }));
    if (!same(namedBefore, l.object)) fail('CONFLICT');
    const fd = io.openSync(p, C.O_RDONLY | C.O_NONBLOCK);
    try {
      const before = metadata(io.fstatSync(fd, { bigint: true }));
      if (!same(before, namedBefore)) fail('CONFLICT');
      const data = read(fd, LIMITS.executableBytes, account);
      const after = metadata(io.fstatSync(fd, { bigint: true }));
      if (!same(before, after) || !same(after, metadata(io.statSync(l.value, { bigint: true })))
          || io.readlinkSync(p) !== l.value || !same(after, metadata(io.statSync(p, { bigint: true })))) fail('CONFLICT');
      return { data, before, after, resolvedPath: l.value, chain: [l.value] };
    } finally { io.closeSync(fd); }
  }
  return { start, named, ordinary, link, executable,
    proc(p, cap, account) {
      // /proc/self is an intentional kernel alias; no user-controlled proc
      // process selection or configurable proc root is accepted.
      permitted(p, new Set(PROC_TEXT));
      const before = metadata(io.statSync(p, { bigint: true }));
      if (before.type !== 'FILE') fail('CONFLICT');
      const fd = io.openSync(p, C.O_RDONLY | C.O_NONBLOCK | C.O_NOFOLLOW);
      try {
        if (!same(before, metadata(io.fstatSync(fd, { bigint: true })))) fail('CONFLICT');
        const data = read(fd, cap, account), after = metadata(io.fstatSync(fd, { bigint: true }));
        if (!same(before, after) || !same(after, metadata(io.statSync(p, { bigint: true })))) fail('CONFLICT');
        return { data, before, after, resolvedPath: p, chain: [] };
      } finally { io.closeSync(fd); }
    },
    members(p, account, remaining = LIMITS.sourceMembers) {
      permitted(p, new Set([...SOURCE_MEMBERS].filter(p=>DIRECTORIES.has(p))));
      if (!Number.isInteger(remaining) || remaining < 0 || remaining > LIMITS.sourceMembers) fail('LIMIT');
      const target = locate(p), before = noLink(target);
      const fd = io.openSync(target, C.O_RDONLY | C.O_DIRECTORY | C.O_NOFOLLOW);
      let dir;
      try {
        if (!same(before, metadata(io.fstatSync(fd, {bigint:true})))) fail('CONFLICT');
        dir = io.opendirSync('/proc/self/fd/'+fd, {encoding:'utf8', bufferSize:1});
        const names = [];
        for (;;) {
          account(0); const entry = dir.readSync(); if (!entry) break;
          account(Buffer.byteLength(entry.name));
          if (names.length >= remaining) fail('LIMIT');
          names.push(entry.name);
        }
        if (!same(before, metadata(io.fstatSync(fd, {bigint:true}))) || !same(before,noLink(target))) fail('CONFLICT');
        return names;
      } finally { try { dir?.closeSync(); } finally { io.closeSync(fd); } }
    },
    // Node's standard fs API has no named fgetxattr operation. Do not invoke
    // getfacl/getcap, guess an absence, or add a native dependency silently.
    security() { return { acl: 'UNSUPPORTED', capability: 'UNSUPPORTED' }; },
    finish() { let error = false; for (const fd of [...held.values()].reverse()) {
      try { io.closeSync(fd); } catch { error = true; }
    } held.clear(); if (error) fail('IO'); }
  };
}

const blankContext = () => ({ bootBefore: null, bootAfter: null, kernel: { ostype: null, release: null, version: null },
  pid1: { name: null, pid: null, ppid: null, uid: null, gid: null, capEff: null, noNewPrivs: null, startBefore: null, startAfter: null },
  links: [], mounts: [], rootCorrelation: 'NOT_ASSESSED', namespaceCorrelation: 'NOT_ASSESSED',
  securityMetadata: 'UNSUPPORTED', upstreamAuthentication: 'NOT_ESTABLISHED' });
function reportBase(request, uid, gid, start, wall) {
  return { schema: SCHEMA, requestEvent: request?.requestEvent ?? null,
    collector: { operatorRef: request?.operatorRef ?? null, hostRef: request?.hostRef ?? null,
      sessionRef: request?.sessionRef ?? null, custodyRef: request?.custodyRef ?? null,
      upstreamPremiseRef: request?.upstreamPremiseRef ?? null, uid: String(uid), gid: String(gid),
      provenance: 'MODEL_ONLY_NOT_AUTHENTICATED', startPermitted: 0, missing: '31' },
    context: blankContext(), observationWindow: { startedMonoNs: String(start), endedMonoNs: String(start),
      startedUTC: wall, endedUTC: wall, inputBytes: '0', completeness: 'INCOMPLETE' },
    records: [], proposedComponents: { ...PROPOSED }, limits: { ...LIMITS }, result: 'INCOMPLETE', unresolved: [...UNRESOLVED] };
}
function record(path, classification, provenanceRef) {
  return { requestedPath: path, resolvedPath: null, classification, readStatus: 'NOT_ASSESSED',
    metadataBefore: null, metadataAfter: null, symlinkChain: [], sha256: null,
    bytesRead: '0', comparison: 'NOT_ASSESSED', provenanceRef, errorCode: 'NONE' };
}
function safeText(b) {
  const s = b.toString('utf8');
  if (!Buffer.from(s).equals(b) || /[^\x09\x0a\x20-\x7e]/.test(s)) fail('CONFLICT');
  return s;
}
function startIdentity(s) {
  const m = /^1 \(.*\) (.+)\n?$/.exec(s);
  const value = m?.[1].trim().split(/\s+/)[19];
  if (!decimal(value)) fail('CONFLICT');
  return value;
}
function mountRows(text) {
  const rows = [];
  const flags = v => v.split(',').filter(x=>['ro','rw','nosuid','nodev','noexec','relatime','strictatime','noatime','lazytime','seclabel','sync','async','dirsync'].includes(x)).join(',');
  for (const line of text.trimEnd().split('\n')) {
    const split = line.split(' - '), a = split[0]?.split(' '), b = split[1]?.split(' ');
    if (split.length !== 2 || a.length < 6 || b.length < 3 || !/^\d+$/.test(a[0]) || !/^\d+$/.test(a[1]) || !/^\d+:\d+$/.test(a[2])) fail('CONFLICT');
    // Suppress unrelated names, mount sources and optional fields entirely.
    if (![...DIRECTORIES].some(p => a[4] === '/' || p === a[4] || p.startsWith(a[4]+'/'))) continue;
    if (rows.length >= 32 || [a[3], a[4], a[5], b[0], b[2]].some(v => v.length > 4096 || /[^\x20-\x7e]/.test(v))) fail('LIMIT');
    rows.push({ id: a[0], parent: a[1], device: a[2], root: a[3], mountpoint: a[4], options: flags(a[5]), filesystem: b[0], superOptions: flags(b[2]) });
  }
  if (!rows.some(r => r.mountpoint === '/')) fail('CONFLICT');
  return rows;
}

// Injection is only a test seam, never externally authenticated fact authority.
// Production CLI fixes reader/clock/UID; no fixture root or backend flag exists.
const attemptedReaders = new WeakSet();
export function collect(request, reader, runtime) {
  const start = runtime.now(); let total = 0, last = start;
  const report = reportBase(request, runtime.uid, runtime.gid, start, runtime.wall());
  const account = n => {
    const current = runtime.now(), elapsed = current - start;
    if (current < last || elapsed < 0n || elapsed > 30000000000n || total + n > LIMITS.inputBytes) fail('LIMIT');
    last = current; total += n;
  };
  const observation = (path, classification, operation, compare = () => 'OBSERVED') => {
    account(0); if (report.records.length >= LIMITS.records) fail('LIMIT');
    const r = record(path, classification, request?.upstreamPremiseRef ?? null); report.records.push(r);
    try {
      const v = operation(); account(0);
      r.resolvedPath = v.resolvedPath ?? path; r.metadataBefore = v.before; r.metadataAfter = v.after;
      r.symlinkChain = v.chain ?? []; if (r.symlinkChain.length > LIMITS.symlinkHops) fail('LIMIT');
      r.bytesRead = String(v.data?.length ?? 0); r.sha256 = v.data ? hash(v.data) : null;
      r.comparison = compare(v); if (r.comparison === 'MISMATCH') fail('CONFLICT');
      r.readStatus = 'READ'; return v;
    } catch (e) {
      const code = errors.has(e.code) ? e.code : 'IO';
      if (e.before) { r.metadataBefore = e.before; r.symlinkChain = e.chain ?? []; }
      r.errorCode = code; r.readStatus = code === 'ENOENT' ? 'ABSENT'
        : code === 'EACCES' || code === 'EPERM' ? 'DENIED'
        : code === 'UNSUPPORTED' ? 'UNSUPPORTED' : code === 'LIMIT' ? 'LIMIT' : 'CONFLICT';
      r.sha256 = null; r.comparison = 'NOT_ASSESSED'; throw e;
    }
  };
  try {
    // Direct API calls must satisfy the same closed request contract as CLI.
    request = parseRequest(JSON.stringify(request)+'\n');
    if (attemptedReaders.has(reader)) fail('ALREADY_ATTEMPTED');
    attemptedReaders.add(reader);
    if (runtime.uid === 0 || runtime.gid === 0) fail('ROOT_FORBIDDEN');
    reader.start();
    const text = p => safeText(observation(p, 'FRESH_OBSERVATION', () => reader.proc(p, LIMITS.procBytes, account)).data);
    const boot = text('/proc/sys/kernel/random/boot_id').trim();
    if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(boot)) fail('CONFLICT');
    report.context.bootBefore = boot;
    for (const [key, path] of [['ostype','ostype'],['release','osrelease'],['version','version']]) {
      const value = text('/proc/sys/kernel/'+path).trim();
      if (!value || value.length > 512 || /[\r\n]/.test(value)) fail('CONFLICT');
      report.context.kernel[key] = value;
    }
    if (report.context.kernel.ostype !== 'Linux') fail('UNSUPPORTED');
    const status = text('/proc/1/status');
    for (const [field,key] of [['Name','name'],['Pid','pid'],['PPid','ppid'],['Uid','uid'],['Gid','gid'],['CapEff','capEff'],['NoNewPrivs','noNewPrivs']]) {
      const matches = status.split('\n').filter(line => line.startsWith(field+':'));
      if (matches.length !== 1) fail('CONFLICT');
      const value = matches[0].slice(field.length+1).trim().replace(/\s+/g, ' ');
      if (!/^[A-Za-z0-9 ]{1,128}$/.test(value)) fail('CONFLICT');
      report.context.pid1[key] = value;
    }
    if (report.context.pid1.name !== 'systemd' || report.context.pid1.pid !== '1'
        || report.context.pid1.ppid !== '0' || report.context.pid1.uid !== '0 0 0 0'
        || report.context.pid1.gid !== '0 0 0 0') fail('CONFLICT');
    report.context.pid1.startBefore = startIdentity(text('/proc/1/stat'));
    if (text('/proc/1/comm') !== 'systemd\n') fail('CONFLICT');
    for (const p of PROC_LINKS) {
      const v = observation(p, 'FRESH_OBSERVATION', () => {
        const l = reader.link(p, account); return { ...l, resolvedPath: l.value, chain: [l.value] };
      });
      report.context.links.push({ path: p, target: v.value, object: v.object });
    }
    const links = new Map(report.context.links.map(v => [v.path,v]));
    for (const ns of ['mnt','pid','user']) {
      if (identity(links.get('/proc/1/ns/'+ns).object) !== identity(links.get('/proc/self/ns/'+ns).object)) fail('CONFLICT');
    }
    report.context.namespaceCorrelation = 'SNAPSHOT_MATCH_ONLY';
    for (const p of DIRECTORIES) {
      observation(p, 'FRESH_OBSERVATION', () => {
        const before = reader.named(p), after = reader.named(p);
        if (!same(before,after)) fail('CONFLICT');
        return {before,after};
      }, v => v.before.type === 'DIRECTORY' && v.before.uid === '0' && v.before.gid === '0'
        && !(BigInt(v.before.mode) & 18n) ? 'METADATA_MATCH_ONLY' : 'MISMATCH');
    }
    const root = report.records.find(r => r.requestedPath === '/').metadataBefore;
    if (identity(root) !== identity(links.get('/proc/1/root').object)
        || identity(root) !== identity(links.get('/proc/self/root').object)) fail('CONFLICT');
    report.context.rootCorrelation = 'SNAPSHOT_MATCH_ONLY';
    for (const p of ['/proc/1/mountinfo','/proc/self/mountinfo']) report.context.mounts.push({ path:p, rows:mountRows(text(p)) });
    let members = 0;
    for (const p of SOURCE_MEMBERS) if (DIRECTORIES.has(p)) {
      account(0); const names = reader.members(p, account, LIMITS.sourceMembers-members);
      if (names.length > LIMITS.sourceMembers) fail('LIMIT');
      for (const name of names) {
        if (++members > LIMITS.sourceMembers) fail('LIMIT');
        if (!/^[A-Za-z0-9_.-]{1,255}$/.test(name) || !SOURCE_MEMBERS.has(p+'/'+name)) fail('CONFLICT');
      }
      const expected = [...SOURCE_MEMBERS].filter(x => x.slice(0,x.lastIndexOf('/')) === p).map(x => x.slice(p.length+1)).sort();
      if (!same([...names].sort(),expected)) fail('CONFLICT');
    }
    observation('/proc/1/exe', 'FRESH_OBSERVATION', () => reader.executable(account));
    // Named security metadata is explicitly unsupported by this fixed method.
    // That missing evidence keeps the whole assessment INCOMPLETE, even when
    // all readable identity observations matched. Never infer no ACL/caps.
    const security = reader.security();
    if (!same(security, {acl:'UNSUPPORTED',capability:'UNSUPPORTED'})) fail('CONFLICT');
    report.unresolved.push('SECURITY_METADATA_UNSUPPORTED');
    const recheck = () => {
    report.context.pid1.startAfter = startIdentity(text('/proc/1/stat'));
    report.context.bootAfter = text('/proc/sys/kernel/random/boot_id').trim();
    if (report.context.bootAfter !== boot || report.context.pid1.startAfter !== report.context.pid1.startBefore) fail('CONFLICT');
    for (const p of PROC_LINKS) {
      const after = reader.link(p, account), before = links.get(p);
      if (after.value !== before.target || !same(after.object,before.object)) fail('CONFLICT');
    }
    for (const p of DIRECTORIES) {
      const initial = report.records.find(r=>r.requestedPath === p && r.comparison === 'METADATA_MATCH_ONLY');
      if (!initial || !same(initial.metadataBefore,reader.named(p))) fail('CONFLICT');
    }
    };
    recheck();
    for (const [p,size,mode,pin] of ARTIFACTS) {
      observation(p, 'HISTORICAL', () => reader.ordinary(p, LIMITS.artifactBytes, account), v =>
        v.before.type === 'FILE' && v.before.uid === '0' && v.before.gid === '0'
        && v.before.mode === mode && v.before.size === size && v.before.nlink === '1'
        && String(v.data.length) === size && hash(v.data) === pin ? 'HISTORICAL_PIN_MATCH_ONLY' : 'MISMATCH');
    }
    recheck();
    // No real security-attribute backend exists in this dependency-free slice;
    // OBSERVATIONS_COMPLETE is reserved for a separately reviewed method that
    // can cover those facts. This version never claims it from missing data.
  } catch (e) {
    report.unresolved.push(errors.has(e.code) ? e.code : 'IO');
  } finally {
    try { reader.finish(); } catch { report.unresolved.push('IO'); }
    const end = runtime.now(); report.observationWindow.endedMonoNs = String(end);
    report.observationWindow.endedUTC = runtime.wall(); report.observationWindow.inputBytes = String(total);
    if (end < last || end < start || end - start > 30000000000n) report.unresolved.push('LIMIT');
  }
  // Deliberate fail-closed result; no unsupported fact becomes a complete read.
  report.result = 'INCOMPLETE'; report.observationWindow.completeness = 'INCOMPLETE';
  return report;
}

// Closed canonical JSON receiver contract. Never trust a caller-created report
// or a transported JSON object merely because it has the schema label.
export function validateReport(r) {
  const check = ok => { if (!ok) fail('CONFLICT'); };
  const exact = (v, names) => check(keys(v, names.split(' ')));
  const str = (v, max = 4096) => typeof v === 'string' && v.length <= max && /^[\x20-\x7e]*$/.test(v);
  const path = v => str(v) && v.startsWith('/');
  const nullable = (v, predicate) => v === null || predicate(v);
  const stamp = v => typeof v === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(v) && !Number.isNaN(Date.parse(v));
  const metadataCheck = m => {
    if (m === null) return;
    exact(m, 'type dev inode uid gid mode nlink size mtimeNs ctimeNs');
    check(['FILE','DIRECTORY','SYMLINK','OTHER'].includes(m.type));
    for (const k of ['dev','inode','uid','gid','mode','nlink','size','mtimeNs','ctimeNs']) check(decimal(m[k]));
    check(BigInt(m.mode) <= 4095n);
  };
  exact(r, 'schema requestEvent collector context observationWindow records proposedComponents limits result unresolved');
  check(r.schema === SCHEMA && nullable(r.requestEvent, v=>typeof v === 'string' && /^[0-9a-f]{64}$/.test(v)));
  exact(r.collector, 'operatorRef hostRef sessionRef custodyRef upstreamPremiseRef uid gid provenance startPermitted missing');
  for (const k of requestedKeys.slice(1)) check(nullable(r.collector[k],ref));
  check(decimal(r.collector.uid) && decimal(r.collector.gid));
  check(r.collector.provenance === 'MODEL_ONLY_NOT_AUTHENTICATED' && r.collector.startPermitted === 0 && r.collector.missing === '31');
  exact(r.context, 'bootBefore bootAfter kernel pid1 links mounts rootCorrelation namespaceCorrelation securityMetadata upstreamAuthentication');
  const c = r.context;
  for (const k of ['bootBefore','bootAfter']) check(nullable(c[k],v=>typeof v === 'string' && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(v)));
  exact(c.kernel,'ostype release version');
  Object.values(c.kernel).forEach(v=>check(nullable(v,v=>str(v,512))));
  exact(c.pid1,'name pid ppid uid gid capEff noNewPrivs startBefore startAfter');
  for (const k of ['name','pid','ppid','uid','gid','capEff','noNewPrivs']) check(nullable(c.pid1[k],v=>str(v,128) && /^[A-Za-z0-9 ]+$/.test(v)));
  for (const k of ['startBefore','startAfter']) check(nullable(c.pid1[k],decimal));
  check(Array.isArray(c.links) && c.links.length <= PROC_LINKS.length);
  for (const l of c.links) {
    exact(l,'path target object'); check(PROC_LINKS.includes(l.path) && str(l.target)); metadataCheck(l.object); check(l.object !== null);
  }
  check(new Set(c.links.map(v=>v.path)).size === c.links.length);
  check(Array.isArray(c.mounts) && c.mounts.length <= 2);
  for (const m of c.mounts) {
    exact(m,'path rows'); check(['/proc/1/mountinfo','/proc/self/mountinfo'].includes(m.path) && Array.isArray(m.rows) && m.rows.length <= 32);
    for (const row of m.rows) {
      exact(row,'id parent device root mountpoint options filesystem superOptions');
      check(decimal(row.id) && decimal(row.parent) && /^\d{1,20}:\d{1,20}$/.test(row.device));
      check(path(row.root) && path(row.mountpoint) && str(row.filesystem,64) && /^[a-zA-Z0-9_.-]+$/.test(row.filesystem));
      for (const k of ['options','superOptions']) check(str(row[k]) && row[k].split(',').every(v=>['','ro','rw','nosuid','nodev','noexec','relatime','strictatime','noatime','lazytime','seclabel','sync','async','dirsync'].includes(v)));
    }
  }
  for (const k of ['rootCorrelation','namespaceCorrelation']) check(['NOT_ASSESSED','SNAPSHOT_MATCH_ONLY'].includes(c[k]));
  check(c.securityMetadata === 'UNSUPPORTED' && c.upstreamAuthentication === 'NOT_ESTABLISHED');
  exact(r.observationWindow, 'startedMonoNs endedMonoNs startedUTC endedUTC inputBytes completeness');
  const w=r.observationWindow;
  for (const k of ['startedMonoNs','endedMonoNs','inputBytes']) check(decimal(w[k]));
  check(stamp(w.startedUTC) && stamp(w.endedUTC) && BigInt(w.inputBytes) <= BigInt(LIMITS.inputBytes));
  check(w.completeness === 'INCOMPLETE' && r.result === 'INCOMPLETE');
  // OBSERVATIONS_COMPLETE is reserved in v1; this backend cannot produce it
  // while named ACL/capability observations remain unsupported.
  check(Array.isArray(r.records) && r.records.length <= LIMITS.records);
  const allowedPaths = new Set([...PROC_TEXT,...PROC_LINKS,...DIRECTORIES,...ARTIFACTS.map(v=>v[0])]);
  for (const record of r.records) {
    exact(record,'requestedPath resolvedPath classification readStatus metadataBefore metadataAfter symlinkChain sha256 bytesRead comparison provenanceRef errorCode');
    check(allowedPaths.has(record.requestedPath) && nullable(record.resolvedPath,v=>path(v) || (PROC_LINKS.includes(record.requestedPath) && str(v))));
    check(['OWNER_REPORTED','HISTORICAL','FRESH_OBSERVATION','NOT_YET_EXISTING_REPORTED'].includes(record.classification) && statusCodes.has(record.readStatus));
    metadataCheck(record.metadataBefore); metadataCheck(record.metadataAfter);
    check(Array.isArray(record.symlinkChain) && record.symlinkChain.length <= LIMITS.symlinkHops && record.symlinkChain.every(v=>str(v)));
    check(nullable(record.sha256,v=>typeof v === 'string' && /^[0-9a-f]{64}$/.test(v)) && decimal(record.bytesRead));
    check(['NOT_ASSESSED','OBSERVED','MISMATCH','METADATA_MATCH_ONLY','HISTORICAL_PIN_MATCH_ONLY'].includes(record.comparison));
    check(nullable(record.provenanceRef,ref) && errors.has(record.errorCode));
    if (record.readStatus !== 'READ') check(record.sha256 === null && record.comparison === 'NOT_ASSESSED');
    else check(record.errorCode === 'NONE' && record.metadataBefore !== null && record.metadataAfter !== null);
  }
  check(same(r.proposedComponents,PROPOSED) && same(r.limits,LIMITS));
  check(Array.isArray(r.unresolved) && r.unresolved.length <= 32 && r.unresolved.every(v=>[...UNRESOLVED,...errors,'SECURITY_METADATA_UNSUPPORTED'].includes(v)));
  check(UNRESOLVED.every(v=>r.unresolved.includes(v)));
  return r;
}
export function parseReport(text) {
  if (typeof text !== 'string' || Buffer.byteLength(text) > LIMITS.outputBytes) fail('LIMIT');
  let r; try { r=JSON.parse(text); } catch { fail('CONFLICT'); }
  if (JSON.stringify(r)+'\n' !== text) fail('CONFLICT'); // rejects duplicates, BOM, trailing payload
  return validateReport(r);
}

export function serializeReport(report) {
  validateReport(report);
  const output = JSON.stringify(report)+'\n';
  if (Buffer.byteLength(output) > LIMITS.outputBytes) fail('LIMIT');
  return output;
}

// No action by default. Explicit future owner invocation is the sole live
// entry; arbitrary arguments, roots, commands or caller limits are not accepted.
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 3 || process.argv[2] !== '--collect-existing-evidence') {
    process.stderr.write('SEPARATE_OWNER_CAPTURE_AUTHORIZATION_REQUIRED\n'); process.exitCode = 2;
  } else {
    try {
      let requestBytes = Buffer.alloc(0);
      for await (const chunk of process.stdin) {
        if (requestBytes.length + chunk.length > 4096) fail('INVALID_REQUEST');
        requestBytes = Buffer.concat([requestBytes,chunk]);
      }
      const request = parseRequest(requestBytes.toString('utf8'));
      const report = collect(request,createReader(),{now:()=>process.hrtime.bigint(),wall:()=>new Date().toISOString(),uid:process.getuid(),gid:process.getgid()});
      await new Promise((resolve,reject) => process.stdout.write(serializeReport(report),e=>e?reject(e):resolve()));
      process.exitCode = report.result === 'OBSERVATIONS_COMPLETE' ? 0 : 1;
    } catch { process.stderr.write('INCOMPLETE\n'); process.exitCode = 1; }
  }
}
