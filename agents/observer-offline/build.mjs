import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { constants, existsSync, lstatSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const source = dirname(fileURLToPath(import.meta.url));
const target = process.argv[2];
if (process.argv.length !== 3 || !target) throw new Error('usage: node build.mjs <empty-output-directory>');
const output = realpathSync(resolve(target));
if (!lstatSync(output).isDirectory()) throw new Error('output must be a directory');
const binaries = ['observer-case-runner', 'observer-unit-tests'];
for (const name of [...binaries, 'BUILD.json']) {
  if (existsSync(join(output, name))) throw new Error(`output already exists: ${name}`);
}
const env = { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C', TZ: 'UTC', SOURCE_DATE_EPOCH: '0' };
const flags = [
  '-B/usr/bin/', '-std=c17', '-D_GNU_SOURCE', '-O2', '-Wall', '-Wextra',
  '-Werror', '-Wformat=2', '-Wconversion', '-Wshadow', '-fstack-protector-strong',
  '-D_FORTIFY_SOURCE=2', '-static', '-Wl,-z,relro,-z,now,-z,noexecstack',
  `-ffile-prefix-map=${source}=/src/observer-offline`,
];
function run(command, args) {
  const result = spawnSync(command, args, { cwd: source, env, encoding: 'utf8', maxBuffer: 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error(`${command} failed: ${result.error?.message ?? result.stderr}`);
  return result.stdout;
}
function sha(path) { return createHash('sha256').update(readFileSync(path)).digest('hex'); }
const sourceHead = run('/usr/bin/git', ['rev-parse', 'HEAD']).trim();
const sourceTree = run('/usr/bin/git', ['rev-parse', 'HEAD^{tree}']).trim();
if (run('/usr/bin/git', ['status', '--porcelain=v1', '--untracked-files=normal']) !== '')
  throw new Error('source checkout must be clean before build');
const inputs = [
  ['observer-case-runner', ['native/observer.c', 'native/decode.c', 'native/case-runner.c']],
  ['observer-unit-tests', ['native/observer.c', 'native/decode.c', 'native/observer.test.c']],
];
const artifacts = [];
for (const [name, files] of inputs) {
  const binary = join(output, name);
  run('/usr/bin/cc', [...flags, ...files, '-o', binary]);
  const headers = run('/usr/bin/readelf', ['-l', binary]);
  const dynamic = run('/usr/bin/readelf', ['-d', binary]);
  if (/\bINTERP\b/.test(headers) || /\(NEEDED\)/.test(dynamic)) throw new Error(`non-static binary: ${name}`);
  artifacts.push({ name, sha256: sha(binary) });
}
if (run('/usr/bin/git', ['rev-parse', 'HEAD']).trim() !== sourceHead ||
    run('/usr/bin/git', ['rev-parse', 'HEAD^{tree}']).trim() !== sourceTree ||
    run('/usr/bin/git', ['status', '--porcelain=v1', '--untracked-files=normal']) !== '')
  throw new Error('source checkout changed during build');
const receipt = JSON.stringify({ version: 1, head: sourceHead, tree: sourceTree, compiler: '/usr/bin/cc', flags, artifacts }, null, 2) + '\n';
if (Buffer.byteLength(receipt) > 2 * 1024 * 1024) throw new Error('BUILD receipt exceeds cap');
writeFileSync(join(output, 'BUILD.json'), receipt, { flag: constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, mode: 0o600 });
