import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => readFileSync(resolve(root, p), 'utf8');
const base = 'node:26.15.1-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214';

test('both Dockerfiles share the exact pinned runtime without changing package pins', () => {
  for (const [name, pins] of [
    ['codex', ['ARG CODEX_VERSION=0.163.0', 'ARG CODEX_ACP_VERSION=2.2.2']],
    ['claude', ['ARG CLAUDE_CODE_VERSION=2.1.278', 'ARG CLAUDE_ACP_VERSION=0.79.0']],
  ]) {
    const source = read(`docker/Dockerfile.${name}`);
    assert.ok(source.includes(`ARG NODE_BASE_IMAGE=${base}\n`));
    assert.match(source, /FROM \$\{NODE_BASE_IMAGE\} AS runtime\nARG NODE_BASE_IMAGE\nLABEL org\.buzz-agent\.node-base-image="\$\{NODE_BASE_IMAGE\}"/);
    assert.match(source, /ARG BUZZ_SPRIG_IMAGE=ghcr\.io\/block\/buzz-sprig:sha-6530b58@sha256:17facfc7608d8ddb33bc056c9aaba1098f4ef6abe5655702fbfd7584d1f74d76/);
    for (const pin of [...pins, 'ARG KANEO_MCP_VERSION=0.1.11', 'USER agent', 'ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/bounded-agent-entrypoint"]']) assert.ok(source.includes(pin), `${name}: ${pin}`);
    assert.doesNotMatch(source, /FROM node:22-bookworm-slim/);
  }
});

test('all four Compose build maps pass the same default and override', () => {
  const compose = read('compose.yaml');
  for (const role of ['dispatcher-planner', 'developer-a', 'reviewer-a', 'host-operator']) {
    const match = compose.match(new RegExp(`^  ${role}:\\n([\\s\\S]*?)(?=^  [a-z][a-z0-9-]*:\\n|^volumes:|$(?![\\s\\S]))`, 'm'));
    assert.ok(match, `missing ${role}`);
    assert.ok(match[1].includes(`NODE_BASE_IMAGE: \${AGENT_NODE_BASE_IMAGE:-${base}}`), role);
    assert.match(match[1], /build:\n\s+context: \./);
  }
  assert.equal((compose.match(/NODE_BASE_IMAGE: \$\{AGENT_NODE_BASE_IMAGE:-/g) || []).length, 4);
});

test('direct builds, environment example and future smoke use the same selection', () => {
  const script = read('scripts/build-and-smoke.sh');
  assert.ok(script.includes(`AGENT_NODE_BASE_IMAGE:=${base}`));
  const builds = script.split('\ndocker build \\\n').slice(1);
  assert.equal(builds.length, 2);
  for (const build of builds) assert.ok(build.split('\n\ndocker ')[0].includes('--build-arg "NODE_BASE_IMAGE=${AGENT_NODE_BASE_IMAGE}"'));
  assert.ok(read('.env.example').includes(`AGENT_NODE_BASE_IMAGE=${base}\n`));
  const smoke = read('scripts/smoke.sh');
  assert.ok(smoke.includes('for image in "${claude_image}" "${codex_image}"'));
  assert.ok(smoke.includes('process.versions.node !== process.argv[1]'));
  assert.ok(smoke.includes('AGENT_NODE_EXPECTED_ABI:-147'));
  assert.ok(smoke.includes('process.versions.modules !== process.argv[2]'));
  assert.ok(smoke.includes('process.getuid() !== 10001'));
  assert.ok(smoke.includes('org.buzz-agent.node-base-image'));
});
