/**
 * AGE30 OPTION C: SOURCE DESIGN ONLY. No execution grant is installed.
 * Import/default invocation is inert; --self-test exercises pure helpers only.
 * This file supplies no product wiring, host probe, containment or admission.
 *
 * FIXED TRUST: supplement 11c150b3... + correction e1e42e0d...; owner
 * clarification 41d271353a56169f7659f8649babb1a760338b78193bf4cbc9bb0a37216c5bd7
 * supersedes command proposal 854d71ba... wherever conflicting. No first-seen
 * enrollment, runtime-selected profile, source, command, environment or path.
 *
 * COMPLETE SOURCE EFFECT AUDIT (frozen implementation/test hashes below):
 * PM_TEST=1 at test:4 includes paired controller.c at :5, then stdarg.h.
 * Production main controller:3706-3717 is excluded. Test main:4207-4307
 * invokes all89 groups, original single-process order below; no reset/filter.
 * 1-11: result/counter/read/hash/endpoint/sink callbacks (test:40-91), memory.
 * 12-20: ELF elf_read (:330-368), constructed bytes; no external readelf.
 * 21-26: fs_ops (:818-884), synthetic FD/stat/link table; no filesystem IO.
 * 27-31: graph_lookup/bind (:1163/:1203), immutable candidate-key models.
 * 32-38: launch_ops (:1414-1505), fake clock/cancel/spawn/control/cleanup,
 * fake PID1234 and signal values; no fork, kill, wait, seccomp or sockets.
 * 39-45: capture_ops (:1853-1915), memory hash/frame/sync/close/publish model.
 * 46-57: readelf decoder/join, crafted strings/raw ELF; no observer execution.
 * 58-62: native_fresh (:2843-2851), native_stat/flags/pread (:2802-2841)
 * return synthetic statx/flags/bytes, not operating-system syscall results.
 * 63-67: acquire_* (:3033-3155), model descriptors/stat/link/close.
 * 68-74: injected xattr getter (:3295-3329); no fgetxattr syscall.
 * 75-79: generation wrappers (:3495-3530), same callbacks and lifetime model.
 * 80-83 plus88: c0_model_open/c0_fresh (:3798-3814), shared accounting model.
 * 84-87: c1_fresh (:3961-3985); c1_pass (:4023-4028) installs
 * pm_c1_test_sys=&c1_outcomes and context through pm_c1_hash_pass, then clears.
 * Controller:3688-3701 binds Linux wrappers internally, but :2710/:2721/:2732
 * intercept stat/flags/pread using that live hook before any real syscall.
 * Inspected reentry mutations do not clear the hook during the call.
 * 89: generation exhaustion is process-global terminal state; must remain last.
 * Direct test-library effects: memory/string/format/errno, CHECK fprintf(stderr)
 * + exit(1), six puts and final PYMETA_RESULT + return0. No per-group progress
 * claim is possible on failure; exit1 is ASSERTION_FAILURE even inside helpers.
 * Real adapters present but NOT reached by these entrypoints: clock_gettime,
 * set/getrlimit, prlimit, getresuid/gid, opendir/readdir/closedir, prctl/seccomp,
 * sendmsg/recvmsg, openat/readlinkat/close/fcntl, fgetxattr, Linux statx/pread.
 * Includes cover libc/POSIX, Linux audit/filter/seccomp and sys headers; only
 * local include is paired controller.c. Compile exactly the one test TU.
 * Loader/libc/GCC/sanitizers have real initialization, file and process effects;
 * this audit is NOT a zero-syscall proof or an operating-system security boundary.
 *
 * Future effects, only after separate exact authorization/launcher review:
 * read fixed RO inputs and every accepted static-region entry; mkdir/write/fsync/
 * exclusive-link evidence under fresh /output; two fixed compiler invocations,
 * each followed by one fresh binary process; bounded stdout/stderr; timeout kills
 * only the created process group. No shell, downloads, network/Docker/sudo,
 * precompiled substitution, source edits, retries, cleanup or unrelated paths.
 * No compiler/native/sanitizer execution has occurred in this SOURCE task.
 *
 * EXTERNAL PREMISES: trusted launcher BEFORE Node authenticates exact image
 * sha256:b7c07db297956ada31f5ce07c92902cd0a3033dedd4f5910ef8c26de3ff888be,
 * linux/amd64, root nonsymlink UID0/GID0/0755, read-only static namespace,
 * absent /app and /etc/ld.so.preload, no network, exact RO /input, private fresh
 * /output and /tmp; holds root/static/input identity stable through completion.
 * Root has NO captured inventory row. JS booleans/files/env cannot prove these
 * pre-Node premises. EXECUTION_GRANT remains null; there is intentionally NO
 * CLI/env/file way to open it. A separately reviewed exact activation revision
 * must bind this runner's reviewed hash and authenticated launcher evidence;
 * merely supplying a string, image ID or unsigned JSON must never open the gate.
 * Fixed packet mount for that future revision: /input/.age30-native-synthetic/.
 * No runnable/launcher-integration readiness is claimed by this source file.
 *
 * Historical limits retained: original export had no overall streaming deadline;
 * raw export and historical cleanup outputs not retained; parser/publication
 * guarantees not certified; later cleanup observation is not reconstruction.
 * No demonstrated GCC selection, build, native correctness, R5 cleanup or host
 * containment/lifetime/storage/seal/admission. R3/R4/R5 UNKNOWNs stay unchanged.
 */
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const POLICY = {
  "commonEnvironmentFromEmpty": {
    "HOME": "/output/home",
    "LANG": "C",
    "LC_ALL": "C",
    "PATH": "/usr/bin:/bin",
    "SOURCE_DATE_EPOCH": "0",
    "TMPDIR": "/output/tmp",
    "TZ": "UTC"
  },
  "compileTimeoutMs": 60000,
  "cwd": "/output",
  "forbiddenCallerInputs": [
    "argv",
    "environment",
    "compiler path",
    "source path",
    "output path",
    "cwd",
    "limits",
    "profile path",
    "outcome"
  ],
  "forbiddenEnvironmentOrOptions": [
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "NODE_OPTIONS",
    "NODE_PATH",
    "GCC_EXEC_PREFIX",
    "COMPILER_PATH",
    "LIBRARY_PATH",
    "CPATH",
    "C_INCLUDE_PATH",
    "-B caller override",
    "--sysroot",
    "-specs",
    "@response-file",
    "-fplugin",
    "-wrapper"
  ],
  "maxCapturedOutputBytesPerProcess": 1048576,
  "normalCompileArgv": [
    "/usr/bin/cc",
    "-B/usr/bin/",
    "-std=c17",
    "-D_GNU_SOURCE",
    "-O2",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-Wformat=2",
    "-Wconversion",
    "-Wshadow",
    "-Wno-misleading-indentation",
    "-fstack-protector-strong",
    "-D_FORTIFY_SOURCE=2",
    "-fPIE",
    "-pie",
    "-Wl,-z,relro,-z,now,-z,noexecstack",
    "-ffile-prefix-map=/input/agents/tests/offline-git-worker=source",
    "/input/agents/tests/offline-git-worker/host-python-metadata-controller.test.c",
    "-o",
    "/output/native-normal"
  ],
  "normalRunArgv": [
    "/output/native-normal"
  ],
  "runTimeoutMs": 120000,
  "runnerHash": "pending separate one-file source review; cannot be self-enrolled",
  "sanitizedCompileArgv": [
    "/usr/bin/cc",
    "-B/usr/bin/",
    "-std=c17",
    "-D_GNU_SOURCE",
    "-O2",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-Wformat=2",
    "-Wconversion",
    "-Wshadow",
    "-Wno-misleading-indentation",
    "-fstack-protector-strong",
    "-D_FORTIFY_SOURCE=2",
    "-fPIE",
    "-pie",
    "-Wl,-z,relro,-z,now,-z,noexecstack",
    "-ffile-prefix-map=/input/agents/tests/offline-git-worker=source",
    "-fsanitize=address,undefined",
    "-fno-omit-frame-pointer",
    "/input/agents/tests/offline-git-worker/host-python-metadata-controller.test.c",
    "-o",
    "/output/native-asan-ubsan"
  ],
  "sanitizedRunArgv": [
    "/output/native-asan-ubsan"
  ],
  "sanitizedRunEnvironmentDelta": {
    "ASAN_OPTIONS": "abort_on_error=1:detect_leaks=1:halt_on_error=1",
    "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1"
  }
};
const SOURCES = [
  {
    "path": "/input/agents/tests/offline-git-worker/host-python-metadata-controller.c",
    "sha256": "e2b8441453a0eb9ca1987a2bd297fb583ff6357e51391595f212f06b7a9cb858",
    "size": 217736
  },
  {
    "path": "/input/agents/tests/offline-git-worker/host-python-metadata-controller.test.c",
    "sha256": "248c04c5f4c31379b5d8afd9a86c43f80d975d1c4f7da95ceafa6fdf4da43f42",
    "size": 261924
  }
];
const GROUPS = [
  "test_result_states",
  "test_arithmetic_counters",
  "test_registration",
  "test_pass_boundaries",
  "test_reservation_isolation",
  "test_independent_files",
  "test_read_faults",
  "test_hash_faults",
  "test_endpoint_faults",
  "test_interfaces_and_states",
  "test_invalid_ledger_and_requests",
  "test_elf_valid_and_interfaces",
  "test_elf_header_faults",
  "test_elf_program_faults",
  "test_elf_competing_load_mappings",
  "test_elf_dynamic_string_faults",
  "test_elf_dynamic_tables",
  "test_elf_requested_read_faults",
  "test_elf_rendered_disagreements",
  "test_elf_helper_boundaries",
  "test_fs_safe_and_namespace",
  "test_fs_policy_and_substitution",
  "test_fs_read_handle_replacement",
  "test_fs_aliases",
  "test_fs_syscall_faults",
  "test_fs_bounds",
  "test_graph_shapes_and_order",
  "test_graph_identity_and_missing",
  "test_graph_faults_and_models",
  "test_graph_depth_and_sharing",
  "test_graph_counter_boundaries",
  "test_launch_valid_plan",
  "test_launch_malformed_plans",
  "test_launch_adapter_faults",
  "test_launch_protocol_and_permission",
  "test_launch_wait_time_cancel",
  "test_launch_post_cleanup_guard",
  "test_launch_bounds_and_cleanup",
  "test_capture_sha256",
  "test_capture_transaction_and_faults",
  "test_capture_frames_and_bounds",
  "test_capture_time_cancel_retention",
  "test_capture_multiple_children",
  "test_capture_cleanup_terminal",
  "test_capture_clock_cancel_reentry",
  "test_readelf_decoder_valid",
  "test_readelf_decoder_bytes_and_lines",
  "test_readelf_decoder_header_program_rejections",
  "test_readelf_decoder_dynamic_and_mapping_rejections",
  "test_readelf_decoder_bounds",
  "test_readelf_decoder_state_and_digest",
  "test_join_valid_families",
  "test_join_identity_plan_matrix",
  "test_join_capture_terminal_matrix",
  "test_join_raw_decoder_matrix",
  "test_join_bounds_state_identity",
  "test_join_order_and_exact_bounds",
  "test_native_hash_vectors_and_sizes",
  "test_native_statx_conversion",
  "test_native_transport_faults",
  "test_native_interfaces_and_ranges",
  "test_native_ledger_and_parser_continuity",
  "test_acquire_valid_models",
  "test_acquire_policy_and_bounds",
  "test_acquire_fault_positions",
  "test_acquire_identity_and_link_changes",
  "test_acquire_close_and_aliases",
  "test_xattr_regular_directory_observations",
  "test_xattr_present_and_errno_matrix",
  "test_xattr_transport_and_reentry_positions",
  "test_xattr_identity_and_flags",
  "test_xattr_custody_bounds_and_close",
  "test_xattr_unproven_and_interfaces",
  "test_xattr_mixed_cached_link_no_transport",
  "test_acquire_generation_lifetime_reuse",
  "test_acquire_generation_row_paths",
  "test_acquire_generation_authentication",
  "test_acquire_generation_release_invalidation",
  "test_acquire_generation_callback_guards",
  "test_c0_handoff_and_custody",
  "test_c0_alias_and_descriptor_reuse",
  "test_c0_failed_short_and_snapshots",
  "test_c0_reentry_and_cleanup",
  "test_c1_hash_vectors",
  "test_c1_shared_passes",
  "test_c1_authority_refusals",
  "test_c1_faults_and_guards",
  "test_c0_shared_limit_and_overflow",
  "test_acquire_generation_exhaustion"
];
const EXPECTED_STDOUT = "SLICE1_SYNTHETIC_ASSERTIONS_ONLY; RUNTIME_UNVERIFIED until separately authorized execution; v4 incomplete\nSLICE2_SYNTHETIC_ASSERTIONS_ONLY; RUNTIME_UNVERIFIED; rendered semantic records only; v4 incomplete\nSLICE3_SYNTHETIC_ASSERTIONS_ONLY; RUNTIME_UNVERIFIED; trusted filesystem adapter only; v4 incomplete\nSLICE4_SYNTHETIC_ASSERTIONS_ONLY; RUNTIME_UNVERIFIED; immutable semantic graph only; v4 incomplete\nSLICE5_SYNTHETIC_ASSERTIONS_ONLY; RUNTIME_UNVERIFIED; synthetic spawn/control adapters only; v4 incomplete\nSLICE6_SYNTHETIC_ASSERTIONS_ONLY; RUNTIME_UNVERIFIED; capture/evidence model only; v4 incomplete\nPYMETA_RESULT {\"claim\":\"PYTHON_IDENTITY_AND_STATIC_ELF_CANDIDATE_ONLY\",\"status\":\"UNKNOWN\",\"admission\":false,\"qualified\":false,\"assumptionsVerified\":false,\"productionExecuted\":false,\"observationComplete\":false,\"syntheticAssertionsFinished\":true,\"runtimeVerified\":false}\n";
const EXECUTION_GRANT = null;
const PACKET_ROOT = '/input/.age30-native-synthetic';
const INPUTS = Object.freeze([
  ['acceptance-supplement.json', 17595, '11c150b3ce7561e86fe78c34e66e8bf94c361491e50b923acbda97b11dd0820f'],
  ['root-premise-correction.json', 9225, 'e1e42e0d186b3794b336f8133455d8297618a9b887d8244a31c6f19aa80815c7'],
  ['static-contract-manifest.jsonl', 3394059, '59a6895495e2de203378d63b25d847a1654112bcbbde47334b96c9f20bc0a4b6'],
]);
const REGIONS = ['/usr', '/etc', '/opt'];
const ALIASES = ['/bin', '/sbin', '/lib', '/lib64'];
const ORDER_HASH = 'c7e98bb8ed2d411db22248277ea18e1610f4dc51841fb01ea366dfd42db0f509';
const STATIC_HASH = '83191fcc8ff1ae5a2ec1d62689355381a5a46d7395a973e06505637a27a0ba29';
const NO_CLAIM = Object.freeze({ admission: false, qualified: false,
  hostQualification: 'NOT_ESTABLISHED', priorHostProbes: 'UNKNOWN',
  strongHostQualification: 'DEFERRED', r5Cleanup: 'SEPARATE_OPEN_OBLIGATION' });
const MAX_SCAN_BYTES = 2 * 1024 ** 3;
const MAX_BINARY_BYTES = 64 * 1024 ** 2;
const MAX_SCAN_MS = 300000;

function hash(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value !== null && typeof value === 'object') return `{${Object.keys(value)
    .sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  return JSON.stringify(value);
}
function requireThat(ok, why) { if (!ok) throw new Error(why); }
function selected(p) {
  return ALIASES.includes(p) || REGIONS.some(r => p === r || p.startsWith(`${r}/`));
}
function parseRows(bytes) {
  const text = bytes.toString('utf8');
  requireThat(text.endsWith('\n') && !text.includes('\r') &&
    Buffer.from(text).equals(bytes), 'manifest encoding');
  const lines = text.slice(0, -1).split('\n');
  requireThat(lines.length === 17736, 'manifest count');
  const rows = new Map();
  const framed = createHash('sha256'); let previous = Buffer.alloc(0); let framedBytes = 0;
  for (const line of lines) {
    const row = JSON.parse(line); const name = Buffer.from(row.path ?? '');
    requireThat(canonical(row) === line && name.length > 1 && name.length <= 4096 &&
      path.posix.normalize(row.path) === row.path && selected(row.path) &&
      Buffer.compare(previous, name) < 0, 'manifest canonical path/order');
    requireThat(['regular', 'directory', 'symlink', 'hardlink'].includes(row.type) &&
      Number.isSafeInteger(row.uid) && row.uid >= 0 && Number.isSafeInteger(row.gid) &&
      row.gid >= 0 && Number.isInteger(row.mode) && row.mode >= 0 && row.mode <= 0o7777,
    'manifest metadata');
    const keys = ['path', 'type', 'uid', 'gid', 'mode'];
    if (row.type === 'regular') {
      keys.push('size', 'sha256');
      requireThat(Number.isSafeInteger(row.size) && row.size >= 0 &&
        /^[0-9a-f]{64}$/.test(row.sha256), 'manifest regular');
    } else if (row.type !== 'directory') {
      keys.push('linkname');
      requireThat(typeof row.linkname === 'string' && row.linkname.length > 0 &&
        row.linkname.length <= 4096 && !row.linkname.includes('\0'), 'manifest link');
    }
    requireThat(canonical(Object.keys(row).sort()) === canonical(keys.sort()), 'manifest keys');
    const b = Buffer.from(`${line}\n`); const n = Buffer.alloc(8); n.writeBigUInt64BE(BigInt(b.length));
    framed.update(n).update(b); framedBytes += 8 + b.length;
    rows.set(row.path, row); previous = name;
  }
  requireThat(framedBytes === 3535947 && framed.digest('hex') === STATIC_HASH, 'framed identity');
  return rows;
}

// Restart at root after EVERY substitution, including relative targets containing
// '..'. Do not normalize away non-directory ancestors before traversing them.
function resolveRoute(rows, logicalPath) {
  requireThat(logicalPath.startsWith('/') && logicalPath.length <= 4096, 'route path');
  let pending = logicalPath.split('/').slice(1); let resolved = []; let links = 0; let steps = 0;
  while (pending.length) {
    requireThat(++steps <= 16384, 'route work limit');
    const piece = pending.shift();
    if (!piece || piece === '.') continue;
    if (piece === '..') { resolved.pop(); continue; }
    const p = `/${[...resolved, piece].join('/')}`;
    const row = rows.get(p); requireThat(row, `missing route component ${p}`);
    if (row.type === 'symlink') {
      requireThat(++links <= 40, 'symlink limit');
      const prefix = row.linkname.startsWith('/') ? [] : resolved;
      pending = [...prefix, ...row.linkname.split('/'), ...pending];
      resolved = []; continue;
    }
    requireThat(pending.length === 0 || row.type === 'directory', `non-directory intermediate ${p}`);
    resolved.push(piece);
  }
  const terminal = `/${resolved.join('/')}`;
  requireThat(rows.get(terminal)?.type === 'regular', 'route terminal not regular');
  return terminal;
}

function classify(result, build) {
  if (result.fault === 'TIMEOUT') return 'TIMEOUT';
  if (result.fault) return 'FIXTURE_FAILURE';
  if (result.signal) return 'SIGNAL_FAILURE';
  if (result.code !== 0) {
    if (build) return 'BUILD_FAILURE';
    return result.code === 1 && /^CHECK /.test(result.stderr.toString('utf8'))
      ? 'ASSERTION_FAILURE' : 'NATIVE_FAILURE';
  }
  if (build) return 'BUILD_OBSERVED';
  return result.stderr.length === 0 && result.stdout.equals(Buffer.from(EXPECTED_STDOUT))
    ? 'COMPLETE_SYNTHETIC_OBSERVATION' : 'FIXTURE_FAILURE';
}

// These tests have no filesystem/child_process imports and no effectful callback
// parameter. They cannot reach the future execution implementation below.
function selfTest() {
  assert.equal(EXECUTION_GRANT, null);
  assert.equal(GROUPS.length, 89);
  assert.equal(hash(`${GROUPS.join('\n')}\n`), ORDER_HASH);
  assert.equal(GROUPS[88], 'test_acquire_generation_exhaustion');
  assert.deepEqual(POLICY.commonEnvironmentFromEmpty, {
    HOME: '/output/home', LANG: 'C', LC_ALL: 'C', PATH: '/usr/bin:/bin',
    SOURCE_DATE_EPOCH: '0', TMPDIR: '/output/tmp', TZ: 'UTC',
  });
  assert.equal(POLICY.normalCompileArgv[0], '/usr/bin/cc');
  assert.equal(POLICY.normalCompileArgv[1], '-B/usr/bin/');
  assert.equal(POLICY.sanitizedCompileArgv.filter(x => x === '-O2').length, 1);
  assert.equal(canonical({ z: 1, a: [3, { b: 2, a: 1 }] }), '{"a":[3,{"a":1,"b":2}],"z":1}');
  const rows = new Map([
    ['/usr', { type: 'directory' }], ['/usr/bin', { type: 'directory' }],
    ['/usr/bin/cc', { type: 'symlink', linkname: '/etc/alternatives/cc' }],
    ['/etc', { type: 'directory' }], ['/etc/alternatives', { type: 'directory' }],
    ['/etc/alternatives/cc', { type: 'symlink', linkname: '../../usr/bin/gcc' }],
    ['/usr/bin/gcc', { type: 'regular' }],
  ]);
  assert.equal(resolveRoute(rows, '/usr/bin/cc'), '/usr/bin/gcc');
  rows.set('/etc/alternatives', { type: 'regular' });
  assert.throws(() => resolveRoute(rows, '/usr/bin/cc'), /non-directory/);
  rows.set('/usr/bin/cc', { type: 'symlink', linkname: 'cc' });
  assert.throws(() => resolveRoute(rows, '/usr/bin/cc'), /symlink limit/);
  assert.throws(() => resolveRoute(rows, '/usr/bin/gcc/../gcc'), /non-directory/);
  assert.equal(classify({ fault: 'TIMEOUT' }, false), 'TIMEOUT');
  assert.equal(classify({ signal: 'SIGABRT' }, false), 'SIGNAL_FAILURE');
  assert.equal(classify({ code: 1 }, true), 'BUILD_FAILURE');
  assert.equal(classify({ code: 1, stderr: Buffer.from('CHECK failed') }, false), 'ASSERTION_FAILURE');
  assert.equal(classify({ code: 1, stderr: Buffer.alloc(0) }, false), 'NATIVE_FAILURE');
  assert.equal(classify({ code: 0, stdout: Buffer.from(EXPECTED_STDOUT), stderr: Buffer.alloc(0) }, false),
    'COMPLETE_SYNTHETIC_OBSERVATION');
  assert.equal(classify({ code: 0, stdout: Buffer.from('PASS'), stderr: Buffer.alloc(0) }, false), 'FIXTURE_FAILURE');
  assert.equal(selected('/usr-extra'), false); assert.equal(selected('/usr/bin/cc'), true);
  assert.throws(() => parseRows(Buffer.from('{}\n')), /manifest count/);
  return { status: 'PURE_JS_SELF_TESTS_COMPLETE', nativeExecuted: false, ...NO_CLAIM };
}

async function futureAttempt() {
  // This source revision cannot reach any dynamic effect imports. Do not replace
  // this with a caller-controlled switch or unsigned launcher assertion.
  requireThat(EXECUTION_GRANT !== null, 'NO_SEPARATE_EXECUTION_GRANT_OR_AUTHENTICATED_LAUNCHER');
  throw new Error('ACTIVATION_REQUIRES_SEPARATE_EXACT_SOURCE_AND_LAUNCHER_REVIEW');
}

// Complete bounded attempt implementation retained as SOURCE DESIGN. A future
// activation review must wire it ONLY after externally authenticated pre-Node
// premises and this exact file hash, with no user-controlled arguments.
async function authenticatedAttemptDesign() {
  const fs = await import('node:fs/promises');
  const { constants } = await import('node:fs');
  const { spawn } = await import('node:child_process');
  let refusalClass = 'PREFLIGHT_FAILURE';
  let evidencePublisher = null;
  try {
  const start = performance.now(); let scanned = 0;
  // Cooperative scan/time bounds are not a kernel hard deadline. A future
  // launcher must bound the entire attempt and its descendants externally.
  const checkBudget = () => requireThat(performance.now() - start <= MAX_SCAN_MS &&
    scanned <= MAX_SCAN_BYTES, 'preflight scan bound');
  const same = (a, b) => ['dev', 'ino', 'size', 'mode', 'uid', 'gid', 'mtimeNs', 'ctimeNs']
    .every(k => a[k] === b[k]);
  const lstat = p => fs.lstat(p, { bigint: true });
  const mode = s => Number(s.mode & 0o7777n);
  async function readBound(p, limit, expected) {
    checkBudget();
    const before = await lstat(p);
    requireThat(before.isFile() && before.size <= BigInt(limit), 'regular bounded input');
    const fd = await fs.open(p, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      requireThat(same(before, await fd.stat({ bigint: true })), 'input opened identity');
      const parts = []; const digest = createHash('sha256'); let size = 0;
      const block = Buffer.alloc(65536);
      for (;;) {
        checkBudget(); const { bytesRead } = await fd.read(block, 0, block.length, null);
        if (!bytesRead) break;
        size += bytesRead; scanned += bytesRead; requireThat(size <= limit, 'input grew');
        digest.update(block.subarray(0, bytesRead));
        if (!expected) parts.push(Buffer.from(block.subarray(0, bytesRead)));
      }
      const sha256 = digest.digest('hex');
      requireThat(same(before, await fd.stat({ bigint: true })) && same(before, await lstat(p)) &&
        BigInt(size) === before.size, 'input changed');
      if (expected) requireThat(size === expected.size && sha256 === expected.sha256, 'input hash/size');
      return { bytes: expected ? null : Buffer.concat(parts), size, sha256, stat: before };
    } finally { await fd.close(); }
  }
  async function ancestors(p) {
    let q = '/';
    for (const part of p.split('/').filter(Boolean).slice(0, -1)) {
      q = path.posix.join(q, part); requireThat((await lstat(q)).isDirectory(), 'symlink/non-directory ancestor');
    }
  }
  async function absent(p) {
    try { await lstat(p); } catch (e) { if (e.code === 'ENOENT') return; throw e; }
    throw new Error(`expected absent ${p}`);
  }
  async function directory(p, empty = false) {
    await ancestors(p); const s = await lstat(p);
    requireThat(s.isDirectory() && s.uid === BigInt(process.getuid()) &&
      s.gid === BigInt(process.getgid()) && mode(s) === 0o700, 'private directory');
    if (empty) requireThat((await fs.readdir(p)).length === 0, 'directory not fresh empty');
    return s;
  }
  requireThat(process.platform === 'linux' && process.arch === 'x64' &&
    process.getuid() !== 0 && process.geteuid() === process.getuid() &&
    process.getegid() === process.getgid() && process.execPath === '/usr/local/bin/node' &&
    process.execArgv.length === 0 && process.umask() === 0o022, 'unsupported runtime/identity/umask');
  requireThat(canonical(process.env) === canonical(POLICY.commonEnvironmentFromEmpty), 'inherited environment');
  requireThat(process.cwd() === '/output', 'fixed cwd');
  const root = await lstat('/');
  requireThat(root.isDirectory() && root.uid === 0n && root.gid === 0n && mode(root) === 0o755,
    'uncaptured root policy mismatch');
  await absent('/app'); await absent('/etc/ld.so.preload');
  await directory('/output', true); await directory('/tmp', true);
  await ancestors(`${PACKET_ROOT}/acceptance-supplement.json`);
  const packet = [];
  for (const [name, size, sha256] of INPUTS) {
    const data = await readBound(`${PACKET_ROOT}/${name}`, size);
    requireThat(data.size === size && data.sha256 === sha256, 'fixed packet identity');
    packet.push(data.bytes);
  }
  const supplement = JSON.parse(packet[0]); const correction = JSON.parse(packet[1]);
  requireThat(canonical(supplement.fixedCommandPolicy) === canonical(POLICY) &&
    canonical(supplement.fixedSourceInputs) === canonical(SOURCES) &&
    canonical(correction.unchangedContracts.fixedCommandPolicy) === canonical(POLICY) &&
    canonical(correction.unchangedContracts.fixedSourceInputs) === canonical(SOURCES), 'fixed policy conflict');
  const rows = parseRows(packet[2]); const seen = new Set(); const observed = new Map();
  async function visit(p) {
    checkBudget(); const row = rows.get(p); requireThat(row && !seen.has(p), 'extra/duplicate static path');
    seen.add(p); const s = await lstat(p); observed.set(p, s);
    requireThat(Number(s.uid) === row.uid && Number(s.gid) === row.gid && mode(s) === row.mode,
      `static metadata ${p}`);
    if (row.type === 'directory') {
      requireThat(s.isDirectory(), 'static directory type');
      const d = await fs.opendir(p);
      for await (const item of d) {
        requireThat(!item.name.includes('/') && !item.name.includes('\0'), 'directory name');
        await visit(`${p}/${item.name}`);
      }
    } else if (row.type === 'symlink') {
      requireThat(s.isSymbolicLink() && await fs.readlink(p) === row.linkname, 'literal symlink');
    } else {
      requireThat(s.isFile(), 'static regular/hardlink type');
      if (row.type === 'regular') await readBound(p, row.size, row);
    }
    requireThat(same(s, await lstat(p)), 'static entry changed');
  }
  for (const p of [...REGIONS, ...ALIASES]) await visit(p);
  requireThat(seen.size === rows.size, 'missing static path');
  for (const row of rows.values()) if (row.type === 'hardlink') {
    const target = path.posix.resolve('/', row.linkname);
    requireThat(rows.get(target)?.type === 'regular', 'hardlink target identity');
    const a = observed.get(row.path); const b = observed.get(target);
    requireThat(a.dev === b.dev && a.ino === b.ino && a.nlink >= 2n, 'hardlink custody');
  }
  const routes = supplement.liveStaticNamespaceContract.componentAwareRoutes;
  requireThat(routes.length === 18, 'route count');
  for (const route of routes) requireThat(resolveRoute(rows, route.logicalPath) === route.terminal &&
    canonical(rows.get(route.terminal)) === canonical(route.terminalEntry), 'route identity');
  requireThat(rows.get(process.execPath)?.sha256 ===
    'fde6a4bf8d0562f7751d1a2d6cb9b417c4cfe107bbcb0aa3e9a24e125e348f48', 'Node identity');
  refusalClass = 'SOURCE_IDENTITY_FAILURE';
  const sourceEvidence = [];
  for (const source of SOURCES) {
    await ancestors(source.path); const r = await readBound(source.path, source.size);
    requireThat(r.sha256 === source.sha256 && r.size === source.size, 'SOURCE_IDENTITY_FAILURE');
    sourceEvidence.push({ ...source, dev: String(r.stat.dev), ino: String(r.stat.ino) });
    if (source.path.endsWith('.test.c')) {
      const main = r.bytes.toString('utf8').split('int main(void)')[1];
      requireThat(main, 'main entrypoint');
      const calls = [...main.matchAll(/^    (test_\w+)\(\);$/gm)].map(x => x[1]);
      requireThat(canonical(calls) === canonical(GROUPS) &&
        hash(`${calls.join('\n')}\n`) === ORDER_HASH, 'native group order');
    }
  }
  refusalClass = 'PREFLIGHT_FAILURE';
  requireThat(same(root, await lstat('/')), 'root changed during scan');
  await absent('/app'); await absent('/etc/ld.so.preload');
  // Namespace immutability remains an EXTERNAL prerequisite, not a scan result.
  await fs.mkdir('/output/home', { mode: 0o700 });
  await fs.mkdir('/output/tmp', { mode: 0o700 });
  await fs.mkdir('/output/evidence', { mode: 0o700 });
  let publication = 0;
  async function publish(label, object) {
    requireThat(/^[a-z0-9-]+$/.test(label) && ++publication <= 16, 'evidence bound');
    const bytes = Buffer.from(`${canonical({ ...object, ...NO_CLAIM })}\n`);
    requireThat(bytes.length <= 4 * 1024 ** 2, 'evidence size');
    const base = `/output/evidence/${String(publication).padStart(2, '0')}-${label}`;
    const fd = await fs.open(`${base}.pending`, constants.O_WRONLY | constants.O_CREAT |
      constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try { await fd.writeFile(bytes); await fd.sync(); } finally { await fd.close(); }
    // Exclusive hardlink publishes complete durable bytes without replacement.
    // Keep pending link too; no unlink/cleanup and no overwrite on rerun.
    await fs.link(`${base}.pending`, `${base}.json`);
    const dir = await fs.open('/output/evidence', constants.O_RDONLY | constants.O_DIRECTORY);
    try { await dir.sync(); } finally { await dir.close(); }
  }
  evidencePublisher = publish;
  refusalClass = 'FIXTURE_FAILURE';
  const identity = { schema: 'age30-native-synthetic-source-design/v1',
    sourceEvidence, staticRegionFramedSha256: STATIC_HASH, staticEntries: rows.size,
    toolAndRuntimeRoutes: routes.map(r => ({ path: r.logicalPath, terminal: r.terminal,
      sha256: r.terminalEntry.sha256 })), fixedPacket: INPUTS, orderSha256: ORDER_HASH,
    groups: 89, policySha256: hash(canonical(POLICY)), status: 'PREFLIGHT_OBSERVED' };
  await publish('preflight', identity);
  async function processPhase(argv, env, timeout) {
    let child; let fault = null; let signal = null; let code = null; let count = 0;
    const out = []; const err = [];
    const begun = performance.now();
    const stop = why => {
      if (fault) return; fault = why;
      // Only this spawned session/process group, never a supplied PID or unit.
      if (child?.pid) { try { process.kill(-child.pid, 'SIGKILL'); } catch { /* retained as fault */ } }
    };
    let terminationUnknown = false;
    await new Promise(resolve => {
      let finished = false; let reapTimer;
      const finish = () => {
        if (finished) return; finished = true;
        clearTimeout(timer); clearTimeout(reapTimer); resolve();
      };
      let timer;
      try {
        child = spawn(argv[0], argv.slice(1), { cwd: POLICY.cwd, env,
          shell: false, detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
      } catch { fault = 'SPAWN_FAILURE'; resolve(); return; }
      timer = setTimeout(() => {
        stop('TIMEOUT');
        // A closed pipe is not proof of process-tree termination. Bound our
        // wait and retain uncertainty; external launcher hard deadline remains
        // mandatory even when a kernel filesystem/termination call stalls.
        reapTimer = setTimeout(() => {
          terminationUnknown = true;
          child.stdout.destroy(); child.stderr.destroy(); child.unref(); finish();
        }, 1000);
      }, timeout);
      const collect = dest => chunk => {
        if (finished) return;
        count += chunk.length;
        if (count > POLICY.maxCapturedOutputBytesPerProcess) { stop('OUTPUT_BOUND'); return; }
        dest.push(Buffer.from(chunk));
      };
      child.stdout.on('data', collect(out)); child.stderr.on('data', collect(err));
      child.stdout.on('error', () => stop('PIPE_FAILURE'));
      child.stderr.on('error', () => stop('PIPE_FAILURE'));
      child.once('error', () => { fault ??= 'SPAWN_FAILURE'; });
      child.once('close', (c, s) => {
        code = c; signal = s; finish();
      });
    });
    return { stdout: Buffer.concat(out), stderr: Buffer.concat(err), fault, code, signal, terminationUnknown,
      elapsedMs: Math.ceil(performance.now() - begun), capturedBytes: Math.min(count,
        POLICY.maxCapturedOutputBytesPerProcess) };
  }
  for (const variant of ['normal', 'sanitized']) {
    const buildArgv = POLICY[`${variant}CompileArgv`]; const runArgv = POLICY[`${variant}RunArgv`];
    let builtIdentity = null;
    const env = { ...POLICY.commonEnvironmentFromEmpty };
    await absent(runArgv[0]);
    for (const build of [true, false]) {
      const argv = build ? buildArgv : runArgv;
      const actualEnv = !build && variant === 'sanitized'
        ? { ...env, ...POLICY.sanitizedRunEnvironmentDelta } : env;
      const phase = `${variant}-${build ? 'build' : 'run'}`;
      // Durable intent precedes each compiler/runtime effect; no automatic retry.
      await publish(`${phase}-intent`, { phase, argv, argvSha256: hash(canonical(argv)),
        environment: actualEnv, environmentSha256: hash(canonical(actualEnv)), cwd: POLICY.cwd });
      if (!build) {
        const current = await readBound(runArgv[0], MAX_BINARY_BYTES, builtIdentity);
        requireThat(same(current.stat, builtIdentity.stat), 'built binary changed before execution');
      }
      const result = await processPhase(argv, actualEnv,
        build ? POLICY.compileTimeoutMs : POLICY.runTimeoutMs);
      const classification = classify(result, build);
      await publish(`${phase}-result`, { phase, classification, ...result,
        stdout: result.stdout.toString('base64'), stderr: result.stderr.toString('base64'),
        stdoutSha256: hash(result.stdout), stderrSha256: hash(result.stderr) });
      if (classification !== (build ? 'BUILD_OBSERVED' : 'COMPLETE_SYNTHETIC_OBSERVATION')) {
        process.exitCode = 2; return;
      }
      if (build) {
        // It did not exist before this compile. Hold/hash identity, then recheck
        // before run; fresh private /output is externally unavailable to writers.
        const binary = await readBound(runArgv[0], MAX_BINARY_BYTES);
        requireThat(binary.stat.uid === BigInt(process.getuid()) && mode(binary.stat) === 0o755 &&
          binary.bytes.subarray(0, 4).equals(Buffer.from([127, 69, 76, 70])), 'built binary fixture');
        builtIdentity = binary;
        await publish(`${variant}-binary`, { size: binary.size, sha256: binary.sha256,
          dev: String(binary.stat.dev), ino: String(binary.stat.ino) });
      }
    }
  }
  await publish('complete', { classification: 'COMPLETE_SYNTHETIC_OBSERVATION',
    normalGroups: 89, sanitizedGroups: 89, originalNativeStatus: 'UNKNOWN',
    scope: 'exact compiler and synthetic assertions only' });
  } catch (error) {
    const terminal = { classification: refusalClass, ...NO_CLAIM,
      detail: String(error.message).slice(0, 512) };
    if (evidencePublisher) {
      try { await evidencePublisher('refusal', terminal); }
      catch { terminal.evidencePublicationFailed = true; }
    } else {
      terminal.durableEvidenceUnavailable = true;
    }
    // A preflight refusal may occur before any /output effect is authorized.
    // Report that limitation rather than fabricate durable evidence.
    console.error(canonical(terminal));
    process.exitCode = 2;
  }
}

const direct = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (direct) {
  if (process.argv.length === 3 && process.argv[2] === '--self-test') {
    console.log(canonical(selfTest()));
  } else if (process.argv.length === 2) {
    console.log(canonical({ classification: 'SOURCE_ONLY_EXECUTION_NOT_AUTHORIZED',
      nativeExecuted: false, ...NO_CLAIM }));
  } else {
    // No arbitrary execution flag or caller options are accepted in this revision.
    console.error('REFUSED: only inert default or --self-test is supported');
    process.exitCode = 2;
  }
}
