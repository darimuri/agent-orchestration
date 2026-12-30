import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { closeSync, constants, fstatSync, openSync, readFileSync, readSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, test } from 'node:test';

const directory = dirname(fileURLToPath(import.meta.url));
const root = resolve(directory, '../..');
const fixture = resolve(directory, '../scripts/native/age75-g2-cases-v3.json');
const first = process.env.AGE77_G3_BUILD_DIR;
const second = process.env.AGE77_G3_SECOND_BUILD_DIR;
const results = process.env.AGE77_G3_RESULTS_DIR;
const nativeEvidence = process.env.AGE77_G3_NATIVE_EVIDENCE_DIR;
if (!first || !second || !results || !nativeEvidence) throw new Error('explicit build, results and native evidence directories are required');
const buildA = realpathSync(first), buildB = realpathSync(second), resultDir = realpathSync(results);
const evidenceDir = realpathSync(nativeEvidence);
const cap = 2 * 1024 * 1024;
const checks = [];
let resultsBytes = null;
let nativeArtifacts = null;
let nativeEvidenceSnapshot = null;
function invoke(executable, args, cwd = directory) {
  const child = spawnSync(executable, args, { cwd, encoding: 'utf8', maxBuffer: cap });
  if (child.error) throw child.error;
  assert.equal(child.signal, null, 'process terminated by signal');
  assert.equal(child.status, 0, `process failed: ${child.stderr}`);
  assert.ok(Buffer.byteLength(child.stdout) <= cap, 'output cap');
  return child.stdout;
}
function check(name, fn) {
  test(name, () => {
    try { fn(); checks.push({ name, ok: true }); }
    catch (error) { checks.push({ name, ok: false }); throw error; }
  });
}
function digest(path) { return createHash('sha256').update(readFileSync(path)).digest('hex'); }
function digestBytes(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
function evidenceFile(name) {
  const path = join(evidenceDir, name);
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const info = fstatSync(fd);
    assert.ok(info.isFile(), `${name}: regular file required`);
    assert.ok(info.size <= cap, `${name}: input cap`);
    const bytes = Buffer.alloc(info.size);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, null);
      assert.ok(count > 0, `${name}: incomplete read`);
      offset += count;
    }
    const extra = Buffer.alloc(1);
    assert.equal(readSync(fd, extra, 0, 1, null), 0, `${name}: input grew`);
    assert.equal(fstatSync(fd).size, info.size, `${name}: input changed size`);
    return bytes;
  } finally { closeSync(fd); }
}
function validateNativeReceiptContent(label, binaryName, head, tree, files) {
  const text = files[0].bytes.toString('utf8');
  assert.deepEqual(Buffer.from(text, 'utf8'), files[0].bytes, `${label}: valid UTF-8 receipt`);
  const receipt = JSON.parse(text);
  assert.equal(JSON.stringify(receipt) + '\n', text, `${label}: canonical unambiguous receipt`);
  assert.deepEqual(Object.keys(receipt), ['version', 'head', 'tree', 'fixture_sha256', 'binary_sha256',
    'argv', 'exit_code', 'signal', 'stdout_sha256', 'stderr_sha256', 'supervisor_sha256']);
  assert.equal(receipt.version, 1);
  assert.equal(receipt.head, head);
  assert.equal(receipt.tree, tree);
  assert.equal(receipt.fixture_sha256, digest(fixture));
  assert.equal(receipt.binary_sha256, digest(join(buildA, binaryName)));
  assert.deepEqual(receipt.argv, [binaryName, 'agents/scripts/native/age75-g2-cases-v3.json']);
  assert.equal(receipt.exit_code, 0);
  assert.equal(receipt.signal, null);
  assert.equal(receipt.stdout_sha256, digestBytes(files[1].bytes));
  assert.equal(receipt.stderr_sha256, digestBytes(files[2].bytes));
  assert.equal(receipt.supervisor_sha256, digestBytes(files[3].bytes));
  assert.ok(files[3].bytes.length > 0, `${label}: retained supervisor evidence required`);
  assert.equal(files[2].bytes.length, 0, `${label}: unexpected standard error`);
  return files;
}
function validateNativeReceipt(label, binaryName, head, tree) {
  const names = [`${label}.receipt.json`, `${label}.stdout`, `${label}.stderr`, `${label}.supervisor`];
  return validateNativeReceiptContent(label, binaryName, head, tree,
    names.map(name => ({ name, bytes: evidenceFile(name) })));
}
function exclusive(name, data) {
  const bytes = Buffer.from(data);
  if (bytes.length > cap) throw new Error(`${name} exceeds output cap`);
  writeFileSync(join(resultDir, name), bytes, {
    flag: constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, mode: 0o600,
  });
  return bytes.length;
}

let checkedHead = null;
check('source is clean at the sealed commit', () => {
  checkedHead = invoke('/usr/bin/git', ['rev-parse', 'HEAD'], root).trim();
  assert.equal(invoke('/usr/bin/git', ['status', '--porcelain=v1', '--untracked-files=normal'], root), '');
});

check('normative inputs match the frozen digests', () => {
  const pinned = [
    ['age75-g2-contract.md', '65ba3c2bf3103926fdc267cd5981ddef8e9a4461898d33eee354d65990cfa7ab'],
    ['age75-g2-evidence.schema.json', '45980b33896069b36867c89c5c1201417cd58cd7499c0a4b746152298c79582b'],
    ['age75-g2-cases.json', 'e77ecadd559cf1d4d746680ca7ae2c0be3dfec74865435b53db2b2250858aafd'],
    ['age75-g2-amendment-v2.md', 'f58f5d93c1eed6490ccefcdefa21d06e4933a572c89c0bb4d971061036dcd4cc'],
    ['age75-g2-evidence-v2.schema.json', '0f0d61e8a07ab365e0fc0102648973329ba79b0e4fc7990f24f0800885a078ff'],
    ['age75-g2-cases-v2.json', 'e50faa8919c2cd54f0f1c9282d7650220e1b973f78bbde993b963eec2af8ddd3'],
    ['age75-g2-erratum-v3.md', '4026b409ec37865a3d03b4913255d34ae1dd17320813d8d4912912a8846a7891'],
    ['age75-g2-evidence-v3.schema.json', 'ef94926b226f806ed6902b6b17276874c6d887cb0d0f729c68b7c1075d271608'],
    ['age75-g2-cases-v3.json', '02dd3ca81a4621688362b9e09d39dfe5ff67d074f559ddff11dd274128e3f194'],
  ];
  for (const [name, expected] of pinned)
    assert.equal(digest(resolve(directory, '../scripts/native', name)), expected);
});

check('independently built binaries are byte-identical', () => {
  const expectedTree = invoke('/usr/bin/git', ['rev-parse', 'HEAD^{tree}'], root).trim();
  for (const path of [buildA, buildB]) {
    const receipt = JSON.parse(readFileSync(join(path, 'BUILD.json'), 'utf8'));
    assert.equal(receipt.head, checkedHead);
    assert.equal(receipt.tree, expectedTree);
    for (const artifact of receipt.artifacts) assert.equal(digest(join(path, artifact.name)), artifact.sha256);
  }
  for (const name of ['observer-case-runner', 'observer-unit-tests'])
    assert.deepEqual(readFileSync(join(buildA, name)), readFileSync(join(buildB, name)));
});

check('controller native receipts and all fixture outcomes', () => {
  const tree = invoke('/usr/bin/git', ['rev-parse', 'HEAD^{tree}'], root).trim();
  const unit = validateNativeReceipt('UNIT', 'observer-unit-tests', checkedHead, tree);
  const cases = validateNativeReceipt('CASES', 'observer-case-runner', checkedHead, tree);
  assert.notEqual(digestBytes(unit[3].bytes), digestBytes(cases[3].bytes), 'distinct invocation evidence required');
  assert.equal(unit[1].bytes.length, 0, 'native unit output must be empty');
  const output = cases[1].bytes.toString('utf8');
  assert.deepEqual(Buffer.from(output, 'utf8'), cases[1].bytes, 'valid UTF-8 case output');
  assert.ok(output.endsWith('\n'), 'complete JSONL required');
  const lines = output.slice(0, -1).split('\n');
  assert.equal(lines.length, 53);
  const fixtures = JSON.parse(readFileSync(fixture, 'utf8'));
  const byId = new Map(fixtures.cases.map(item => [item.case_id, item]));
  assert.equal(byId.size, 53);
  for (let i = 0; i < lines.length; i++) {
    const result = JSON.parse(lines[i]);
    assert.equal(JSON.stringify(result), lines[i], 'canonical unambiguous case result');
    assert.deepEqual(Object.keys(result), ['case_id', 'classification', 'reason', 'first_unknown_ordinal', 'actions', 'oracle_match']);
    assert.equal(result.case_id, `C${String(i + 1).padStart(2, '0')}`);
    assert.equal(result.oracle_match, true);
    assert.ok(Array.isArray(result.actions));
    const input = byId.get(result.case_id);
    assert.ok(input);
    assert.equal(result.classification, input.expected.classification);
    assert.equal(result.reason, input.expected.reason_code);
    assert.equal(result.first_unknown_ordinal, input.expected.first_unknown_ordinal);
    assert.equal(result.actions.length, input.observations.length);
    for (let j = 0; j < result.actions.length; j++) {
      assert.deepEqual(Object.keys(result.actions[j]), ['action', 'next_stop', 'synthetic_target_mask']);
      assert.ok(Number.isInteger(result.actions[j].synthetic_target_mask) &&
        result.actions[j].synthetic_target_mask >= 0 && result.actions[j].synthetic_target_mask <= 65535);
      assert.equal(result.actions[j].action, input.observations[j].proposed_action);
      assert.equal(result.actions[j].next_stop, input.observations[j].required_next_stop);
    }
  }
  resultsBytes = cases[1].bytes;
  nativeEvidenceSnapshot = { unit, tree };
  nativeArtifacts = [...unit, ...cases].map(item => ({ name: item.name, sha256: digestBytes(item.bytes), bytes: item.bytes.length }));
});

check('rejects missing, stale and ambiguous native evidence', () => {
  assert.ok(nativeEvidenceSnapshot);
  const { unit, tree } = nativeEvidenceSnapshot;
  const verify = files => validateNativeReceiptContent('UNIT', 'observer-unit-tests', checkedHead, tree, files);
  assert.throws(() => verify(unit.slice(0, 1)), 'missing native evidence');
  const original = JSON.parse(unit[0].bytes.toString('utf8'));
  function changed(receipt) {
    return [{ ...unit[0], bytes: Buffer.from(JSON.stringify(receipt) + '\n') }, ...unit.slice(1)];
  }
  assert.throws(() => verify(changed({ ...original, head: '0'.repeat(40) })), 'stale commit');
  assert.throws(() => verify(changed({ ...original, tree: '0'.repeat(40) })), 'stale tree');
  assert.throws(() => verify(changed({ ...original, fixture_sha256: '0'.repeat(64) })), 'wrong fixture');
  assert.throws(() => verify(changed({ ...original, binary_sha256: '0'.repeat(64) })), 'wrong binary');
  assert.throws(() => verify(changed({ ...original, exit_code: 1 })), 'nonzero exit');
  assert.throws(() => verify(changed({ ...original, signal: 'SIGKILL' })), 'signal termination');
  assert.throws(() => verify([unit[0], { ...unit[1], bytes: Buffer.from('changed') }, ...unit.slice(2)]), 'changed output');
  assert.throws(() => verify([...unit.slice(0, 3), { ...unit[3], bytes: Buffer.from('changed') }]), 'changed supervisor evidence');
  const ambiguous = unit[0].bytes.toString('utf8').replace('{', '{"version":1,');
  assert.throws(() => verify([{ ...unit[0], bytes: Buffer.from(ambiguous) }, ...unit.slice(1)]), 'duplicate key');
});

after(() => {
  const sameHead = checkedHead !== null && invoke('/usr/bin/git', ['rev-parse', 'HEAD'], root).trim() === checkedHead;
  const clean = invoke('/usr/bin/git', ['status', '--porcelain=v1', '--untracked-files=normal'], root) === '';
  const allPassed = checks.length === 5 && checks.every(item => item.ok) && resultsBytes !== null && nativeArtifacts !== null && sameHead && clean;
  let retained = statSync(join(buildA, 'BUILD.json')).size + statSync(join(buildB, 'BUILD.json')).size +
    (nativeArtifacts?.reduce((sum, item) => sum + item.bytes, 0) ?? 0);
  if (retained > 8 * 1024 * 1024) throw new Error('total receipt cap');
  if (statSync(join(buildA, 'BUILD.json')).size > cap || statSync(join(buildB, 'BUILD.json')).size > cap) throw new Error('BUILD receipt exceeds cap');
  if (resultsBytes !== null) retained += exclusive('RESULTS.jsonl', resultsBytes);
  const tap = `TAP version 13\n1..${checks.length}\n` + checks.map((item, i) => `${item.ok ? 'ok' : 'not ok'} ${i + 1} - ${item.name}\n`).join('');
  retained += exclusive('TEST.tap', tap);
  const files = [
    'package.json', 'README.md', 'build.mjs', 'native/observer.h', 'native/observer.c',
    'native/decode.c', 'native/case-runner.c', 'native/observer.test.c', 'observer.test.mjs',
  ].map(path => ({ path, sha256: digest(join(directory, path)) }));
  const inputs = [
    '../scripts/native/age75-g2-contract.md', '../scripts/native/age75-g2-evidence.schema.json',
    '../scripts/native/age75-g2-cases.json', '../scripts/native/age75-g2-amendment-v2.md',
    '../scripts/native/age75-g2-evidence-v2.schema.json', '../scripts/native/age75-g2-cases-v2.json',
    '../scripts/native/age75-g2-erratum-v3.md', '../scripts/native/age75-g2-evidence-v3.schema.json',
    '../scripts/native/age75-g2-cases-v3.json',
  ].map(path => ({ path, sha256: digest(resolve(directory, path)) }));
  const binaries = [buildA, buildB].flatMap((path, index) =>
    ['observer-case-runner', 'observer-unit-tests', 'BUILD.json'].map(name => ({ build: index + 1, name, sha256: digest(join(path, name)) })));
  const outputs = [{ name: 'TEST.tap', sha256: digest(join(resultDir, 'TEST.tap')) }];
  if (resultsBytes !== null) outputs.push({ name: 'RESULTS.jsonl', sha256: digest(join(resultDir, 'RESULTS.jsonl')) });
  const manifest = JSON.stringify({
    version: 1, run_id: randomUUID(), complete: allPassed, failures: checks.filter(item => !item.ok).length,
    missing_checks: Math.max(0, 5 - checks.length), source_unchanged: sameHead && clean,
    head: invoke('/usr/bin/git', ['rev-parse', 'HEAD'], root).trim(),
    tree: invoke('/usr/bin/git', ['rev-parse', 'HEAD^{tree}'], root).trim(),
    toolchain: ['/usr/bin/cc', '/usr/bin/ld', '/usr/bin/readelf', process.execPath].map(path => ({ path, sha256: digest(path) })),
    versions: { node: process.version, npm_user_agent: process.env.npm_config_user_agent ?? null,
      compiler: invoke('/usr/bin/cc', ['--version']).split('\n')[0],
      target: invoke('/usr/bin/cc', ['-dumpmachine']).trim(),
      sysroot: invoke('/usr/bin/cc', ['--print-sysroot']).trim(),
      static_libc: (() => { const path = invoke('/usr/bin/cc', ['-print-file-name=libc.a']).trim(); return { path, sha256: digest(path) }; })(),
    },
    command: 'npm test --prefix agents/observer-offline',
    policy_limits: { memory_bytes: 67108864, active_ms: 10000, reap_ms: 11000, tasks: 16, records: 4096, trace_bytes: 262144, path_bytes: 4096 },
    enforcement: 'EXTERNAL_SUPERVISOR_NOT_VERIFIED_BY_PACKAGE',
    native_receipts: 'CONTROLLER_ARTIFACT_CONSISTENCY_ONLY', nativeArtifacts, files, inputs, binaries, outputs,
  }, null, 2) + '\n';
  retained += Buffer.byteLength(manifest);
  if (retained > 8 * 1024 * 1024) throw new Error('total receipt cap');
  exclusive('MANIFEST.json', manifest);
  assert.ok(allPassed, 'incomplete verification cannot produce a success manifest');
});
