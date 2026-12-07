import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { spawnSync, execFileSync } from 'node:child_process';
import { render } from '../docker/git-identity.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const read = p => fs.readFileSync(path.join(root, p), 'utf8');
const corpus = JSON.parse(read('tests/communication-corpus.json'));
const hash = s => createHash('sha256').update(s).digest('hex');
const size = s => ({ characters: s.length, bytes: Buffer.byteLength(s) });
const roles = { 'dispatcher-planner': 'DISPATCHER_PLANNER.md', developer: 'DEVELOPER.md', reviewer: 'REVIEWER.md', 'host-operator': 'HOST_OPERATOR.md' };
const compose = (common, role, text) => `<common-instructions>\n${common}\n</common-instructions>\n\n<role-instructions role="${role}">\n${text}\n</role-instructions>\n`;
const copiesLongBody = (body, text) => Array.from({ length: Math.max(0, body.length - 199) }, (_, i) => body.slice(i, i + 200)).some(chunk => text.includes(chunk));
const base = p => execFileSync('git', ['show', corpus.sourceBase + ':agents/' + p], { cwd: root, encoding: 'utf8' });

test('fixed corpus is hashed, provenance-labelled and covers four roles by four states', () => {
  const { sha256, ...data } = corpus;
  assert.equal(hash(JSON.stringify(data)), sha256);
  assert.equal(corpus.cases.length, 17);
  for (const role of Object.keys(roles)) for (const scenario of ['completion', 'blocked', 'correction', 'restart']) {
    const matches = corpus.cases.filter(c => c.role === role && c.scenario === scenario);
    assert.equal(matches.length, 1); assert.equal(matches[0].kind, 'synthetic-hand-authored');
  }
  assert.match(corpus.measurementUnit, /not tokens/);
});

test('examples preserve mandatory Buzz facts, independent claims and recovery without body copies or unchanged reposts', () => {
  for (const c of corpus.cases.filter(c => c.kind === 'synthetic-hand-authored')) {
    for (const fact of c.requiredFacts) assert.ok(c.after.buzz.includes(fact), `${c.id}: missing ${fact}`);
    assert.ok(c.after.taskBody.includes(c.input.taskId));
    assert.ok(c.after.comment.includes(c.input.evidence));
    assert.ok(c.baseline.comment.includes(c.baseline.taskBody)); // negative control
    assert.ok(c.baseline.taskBody.length > 200);
    assert.ok(copiesLongBody(c.baseline.taskBody, c.baseline.comment));
    assert.ok(!copiesLongBody(c.after.taskBody, c.after.comment), c.id + ' long body/comment copy');
    assert.ok(!copiesLongBody(c.after.taskBody, c.after.buzz), c.id + ' long body/Buzz copy');
    assert.equal(c.after.buzz.split('\n').length, 3);
    assert.deepEqual(c.unchangedAfter, { comment: null, buzz: null });
    assert.equal(c.measurement.kind, 'modeled-transcript-not-executed');
  }
});

test('historical GAAG1 sample independently reproduces AGE32 character counts; no fabricated after', () => {
  const c = corpus.cases.find(c => c.id === 'gaag-1');
  assert.equal(c.kind, 'historical-observation'); assert.equal(c.after, null);
  assert.equal(c.baseline.taskBody.length, 14244);
  assert.equal(c.baseline.comments.length, 16);
  assert.equal(c.baseline.comments.reduce((n, x) => n + x.content.length, 0), 18847);
  const copied = c.baseline.comments.filter(x => c.baseline.taskBody.includes(x.content));
  assert.equal(copied.length, 7); assert.equal(copied.reduce((n, x) => n + x.content.length, 0), 9124);
  assert.deepEqual(c.source.sourceCommentIds, c.baseline.comments.map(x => x.id));
  assert.ok(Number.isFinite(Date.parse(c.source.retrievedAt)));
  assert.deepEqual(c.proposal.comments.map(x => x.sourceId), c.source.sourceCommentIds);
  for (const x of c.proposal.comments) { assert.ok(x.content.includes(x.sourceId)); assert.ok(!x.content.includes(c.baseline.taskBody)); }
  assert.ok(c.proposal.taskBody.includes('owner-reported'));
  assert.ok(c.proposal.taskBody.includes('independent Reviewer'));
  assert.ok(c.source.retrievalReturned.bytes >= c.source.retrievalReturned.characters);
});

test('paired accounting separates output, retrieval, per-role overhead and modeled turns; no token claim', t => {
  const prompts = {};
  for (const [role, file] of Object.entries(roles)) {
    const before = compose(base('prompts/COMMON.md'), role, base('prompts/' + file));
    assert.deepEqual(corpus.promptBaseline[role], { ...size(before), sha256: hash(before) });
    const after = compose(read('prompts/COMMON.md'), role, read('prompts/' + file));
    prompts[role] = { before: size(before), after: size(after), delta: { characters: after.length - before.length, bytes: Buffer.byteLength(after) - Buffer.byteLength(before) } };
  }
  let totalNetCharacters = 0;
  const paired = corpus.cases.filter(c => c.kind === 'synthetic-hand-authored').map(c => {
    const output = Object.fromEntries(['baseline', 'after'].map(k => [k, Object.fromEntries(Object.entries(c[k]).map(([surface, text]) => [surface, size(text)]))]));
    const total = k => Object.values(output[k]).reduce((n, x) => n + x.characters, 0);
    const promptOverhead = prompts[c.role].delta.characters * c.measurement.turns;
    const outputDelta = total('after') - total('baseline');
    const inputDelta = c.measurement.after.returnedCharacters - c.measurement.baseline.returnedCharacters;
    const netCharacters = promptOverhead + outputDelta + inputDelta; totalNetCharacters += netCharacters;
    return { id: c.id, output, retrieval: c.measurement, promptOverhead, outputDelta, inputDelta, netCharacters };
  });
  t.diagnostic(JSON.stringify({ kind: 'hand-authored-fixture-accounting-not-model-savings', corpusSha256: corpus.sha256, prompts, paired, totalNetCharacters, actualModelReplay: null, actualUsageTokens: null, actualProductionTurns: null }));
  const h = corpus.cases.find(c => c.id === 'gaag-1');
  t.diagnostic(JSON.stringify({ kind: h.proposal.kind, historicalBaseline: { body: size(h.baseline.taskBody), comments: size(h.baseline.comments.map(c => c.content).join('')) }, proposedReferenceOnly: { body: size(h.proposal.taskBody), comments: size(h.proposal.comments.map(c => c.content).join('')), buzz: size(h.proposal.buzz) }, actualRetrieval: h.source.retrievalReturned, actualRetrievalCalls: h.source.retrievalCalls, actualAfter: null, actualHistoricalBuzzBaseline: null, netBehavioralSavings: null }));
});

test('static configuration trace and safety exception stay aligned; static checks are not loading proof', () => {
  const common = read('prompts/COMMON.md'), planner = read('prompts/DISPATCHER_PLANNER.md');
  assert.equal(common.split('## Compact recording').length - 1, 1);
  assert.ok(common.includes('mandatory exceptions')); assert.ok(common.includes('restart recovery'));
  assert.equal(planner.split('## Trusted assignment execution')[1], base('prompts/DISPATCHER_PLANNER.md').split('## Trusted assignment execution')[1]);
  const composeText = read('compose.yaml'), loader = read('docker/agent-entrypoint.sh');
  for (const file of Object.values(roles)) assert.ok(composeText.includes('AGENT_ROLE_PROMPT: /run/agent/prompts/' + file));
  assert.equal((composeText.match(/source: \.\/prompts\n\s+target: \/run\/agent\/prompts\n\s+read_only: true/g) || []).length, 1);
  assert.equal((composeText.match(/- \.\/prompts:\/run\/agent\/prompts:ro/g) || []).length, 3);
  assert.ok(loader.includes('cat "${common_prompt}"')); assert.ok(loader.includes('cat "${role_prompt}"'));
  assert.ok(loader.includes('export BUZZ_ACP_SYSTEM_PROMPT_FILE='));
  for (const file of ['scripts/dispatcher-handoff.mjs', 'docker/agent-entrypoint.sh', 'compose.yaml', 'prompts/REVIEWER.md', 'prompts/HOST_OPERATOR.md']) assert.equal(read(file), base(file), file + ' must remain unchanged');
});

for (const [role, file] of Object.entries(roles).filter(([role]) => role !== 'host-operator')) {
  test('actual generic loader composes real COMMON exactly once for ' + role, t => {
    if (process.getuid() !== 10001 || process.getgid() !== 10001) { t.skip('requires UID/GID10001 loader fixture; host smoke remains required'); return; }
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'communication-loader-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const home = path.join(dir, 'home'), credentials = path.join(dir, 'credentials');
    fs.mkdirSync(home, { mode: 0o700 }); fs.mkdirSync(credentials, { mode: 0o700 });
    const persona = ({ developer: 'developer-a', reviewer: 'reviewer-a' })[role] || role;
    fs.writeFileSync(path.join(credentials, 'gitconfig'), render({ agentId: persona, name: 'Fixture ' + role, email: persona + '@example.test' }), { mode: 0o600 });
    fs.writeFileSync(path.join(credentials, 'buzz-private-key'), 'dummy-not-a-key', { mode: 0o600 });
    fs.writeFileSync(path.join(credentials, 'codex-auth.json'), '{}', { mode: 0o600 });
    const marker = path.join(dir, 'effective.md');
    const child = spawnSync('bash', [path.join(root, 'docker/agent-entrypoint.sh'), process.execPath, '-e', 'require("fs").copyFileSync(process.env.BUZZ_ACP_SYSTEM_PROMPT_FILE,process.argv[1])', marker], {
      env: { PATH: process.env.PATH, HOME: home, CODEX_HOME: home + '/.codex', XDG_CONFIG_HOME: home + '/.config', XDG_CACHE_HOME: home + '/.cache', AGENT_CREDENTIALS_DIR: credentials, AGENT_COMMON_PROMPT: path.join(root, 'prompts/COMMON.md'), AGENT_ROLE_PROMPT: path.join(root, 'prompts', file), AGENT_ROLE: role, AGENT_PROVIDER: 'codex', ENABLE_NATIVE_MCP: 'false', ENABLE_KANEO_MCP: 'false', BUZZ_RELAY_URL: 'wss://example.test', BUZZ_ACP_AGENT_OWNER: 'a'.repeat(64) }, encoding: 'utf8', timeout: 15000,
    });
    assert.equal(child.status, 0, child.stderr);
    const actual = fs.readFileSync(marker, 'utf8');
    assert.equal(actual, compose(read('prompts/COMMON.md'), role, read('prompts/' + file)));
    assert.equal(actual.split('## Compact recording').length - 1, 1);
    t.diagnostic(JSON.stringify({ role, effectivePromptSha256: hash(actual), ...size(actual), scope: 'generic-loader-only; no ACP/provider/network started' }));
  });
}
