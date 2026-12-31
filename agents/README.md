# Buzz/Kaneo development-team containers

This directory builds and runs the three bootstrap members proposed for the
Buzz/Kaneo development workflow:

| Service | Runtime | Default model | Workspace |
|---|---|---|---|
| `dispatcher-planner` | Claude Agent ACP | `claude-sonnet-5` | read-only |
| `developer-a` | Codex ACP | `gpt-5.3-codex` | read-write |
| `reviewer-a` | Claude Agent ACP | `claude-opus-5` | read-only |

The images contain `buzz-acp`, `buzz`, Kaneo MCP, the ACP adapter, and the
underlying Claude Code or Codex CLI. The Compose stack also runs the private
`github-app-agent-gateway` service. Startup does not install packages. Buzz
binaries come from the official multi-architecture `buzz-sprig` image pinned by
tag and manifest-list digest; they are not compiled separately in every image.

Prompts and credentials are deliberately absent from the image. Compose mounts
`prompts/` and one credential directory per agent read-only. The entrypoint copies
only provider runtime state that must be writable into the agent's private `/home/agent`
filesystem. HOME now uses bounded persistent ext4 loopback storage, not the old
unlimited named volumes; see [resource limits and migration](RESOURCE_LIMITS.md).

The default host runtime root is `${HOME}/buzz-agents`. Override `AGENT_RUNTIME_ROOT`
when the Docker host should store agent data elsewhere. Every managed runtime path must
be a canonical strict descendant of that root. GitHub App credentials use the separate
`GITHUB_GATEWAY_CREDENTIALS_BASE_DIR` boundary. Provisioning rejects protected,
symlinked, overlapping, and repository-checkout paths before any recursive ownership
or mode change.

> Before starting this revision, complete the separate approved persistent HOME
> prepare/migration in [RESOURCE_LIMITS.md](RESOURCE_LIMITS.md). The existing runtime
> provisioner below does not migrate state volumes or mount loop filesystems.

## Automated host provisioning

On a new Docker host, copy and edit the environment file, then run the idempotent
provisioner as the host user. It invokes `sudo` only for files owned by the container
UIDs.

```bash
cp .env.example .env
$EDITOR .env
# First configure the required external AGENT_GIT_IDENTITY_MANIFEST (see GIT_IDENTITY.md).
./scripts/provision-runtime.sh
```

The script creates organization workspace roots, prepares credential directories,
initializes safe empty Gateway runtime files, and issues the Dispatcher, Developer, and Reviewer
Gateway bearer tokens. Existing workspace roots, runtime JSON, and bearer tokens are
preserved on repeated runs.

Before changing any runtime file, the provisioner requires `GITHUB_GATEWAY_IMAGE` in
`.env` to match the compatible image pinned by `.env.example`. Build that image and
update an older local `.env` first; this prevents a new role record from being written
for a Gateway version that cannot parse it.

It never creates or copies Buzz, Kaneo, Claude, Codex, or GitHub App private
credentials. It reports each missing file at the end. `jobs.json` also remains empty
until a trusted job assignment is added explicitly.

Add only the repositories required by active jobs. The trusted host creates a separate
full clone for every agent under `/workspace/<owner>/<repository>`:

```bash
./scripts/provision-agent-repository.sh darimuri/k8s-test
./scripts/provision-agent-repository.sh darimuri/github-app-agent-gateway main
```

The repository owner must match `AGENT_WORKSPACE_ORGANIZATION`. The Git URL is rendered
from `AGENT_WORKSPACE_GIT_URL_TEMPLATE`, so another GitHub organization or Git host can
be selected without changing the scripts.

Run its isolated portability and idempotency test with:

```bash
./scripts/test-provision-runtime.sh
```

## 1. Prepare organization workspaces

Each agent mounts a separate organization workspace root. Repository clones are added
under `<owner>/<repository>` and are never shared between agents. Do not mount linked
Git worktrees unless their common Git directories are also mounted at the exact paths
recorded in their `.git` files.

```bash
./scripts/provision-runtime.sh
./scripts/provision-agent-repository.sh darimuri/<repository>
```

The resulting host layout is:

```text
${HOME}/buzz-agents/<agent>/workspace/darimuri/<repository>
```

Only the Developer organization workspace root is mounted read-write. Dispatcher and
Reviewer receive separate clones through read-only mounts.

Image는 UID/GID `10001`로 실행된다. Linux bind mount는 numeric ownership을 그대로
유지하므로 clone한 뒤 해당 identity가 접근할 수 있도록 소유권을 변경한다.

```bash
sudo chown -R 10001:10001 "${HOME}/buzz-agents"/*/workspace
```

## 2. Prepare credential directories

Create a different directory for each identity with mode `0700`. Files should be
mode `0600`. Never place these directories inside a Git checkout.

Directory에 credential을 배치한 뒤 container identity로 소유권을 이전한다. 이후
credential을 rotation하는 trusted host keeper도 같은 수준의 권한을 사용해야 한다.

```bash
source ./.env

sudo chown -R 10001:10001 \
  "${DISPATCHER_CREDENTIALS_DIR}" \
  "${DEVELOPER_CREDENTIALS_DIR}" \
  "${REVIEWER_CREDENTIALS_DIR}"
sudo chmod 0700 \
  "${DISPATCHER_CREDENTIALS_DIR}" \
  "${DEVELOPER_CREDENTIALS_DIR}" \
  "${REVIEWER_CREDENTIALS_DIR}"
sudo find \
  "${DISPATCHER_CREDENTIALS_DIR}" \
  "${DEVELOPER_CREDENTIALS_DIR}" \
  "${REVIEWER_CREDENTIALS_DIR}" \
  -type f -exec chmod 0600 {} +
```

Required for every agent:

```text
buzz-private-key          Nostr nsec or hex private key for this one Buzz member
buzz-auth-tag             NIP-OA owner attestation for this one Buzz identity
kaneo-credentials.json    this agent's Kaneo MCP device credential cache
```

All three agents additionally require:

```text
github-gateway-agent-token    agent bearer token issued by github-app-agent-gateway
```

Claude agents require one of:

```text
claude-oauth-token        output provisioned by the trusted host credential keeper
anthropic-api-key         API key fallback
```

The Codex agent requires one of:

```text
codex-auth.json           file-based Codex login cache
openai-api-key            API key fallback
```

Optional files:

```text
buzz-api-token            relay API token when enforced
gh-token                  GitHub CLI token
gitconfig                 REQUIRED generated persona identity; see GIT_IDENTITY.md
git-credentials           Git credential-store file for a disposable PoC only
git-ssh-key               SSH private key
known_hosts               SSH known-hosts file
```

GitHub writes use the gateway MCP and GitHub App installation tokens retained inside
the gateway. The agent bearer token identifies the agent and role but is not a raw
GitHub credential. Do not add `git-credentials` or a general-purpose `GH_TOKEN` for
these workflows.

### Prepare the GitHub gateway

Clone and build the separate private repository with the tag referenced by `.env`:

```bash
git clone https://github.com/darimuri/github-app-agent-gateway.git \
  /srv/github-app-agent-gateway
git -C /srv/github-app-agent-gateway checkout --detach \
  c2ad3d9e8142b14472085a97e76ac1ddc3c19965
docker build -t local/github-app-agent-gateway:c2ad3d9 \
  /srv/github-app-agent-gateway
```

The image tag is the short form of the checked-out commit. Update the full commit and
image tag together when rolling the gateway forward.

`GITHUB_GATEWAY_ALLOWED_OWNERS=darimuri` restricts every job and installation-token
request to repositories owned by the `darimuri` organization. The gateway rejects a
different owner before calling GitHub. It also requests each installation token for
the job repository and operation permissions only, even though the Apps are installed
for all organization repositories.

Create a host runtime directory owned by the gateway container's UID `1000`. Copy the
example files from that repository, then replace the sample jobs with trusted job
assignments. `jobs.json` is the authorization boundary for repository, base SHA, PR,
head SHA, role, status and expiry.

```bash
sudo install -d -m 0700 -o 1000 -g 1000 "${HOME}/buzz-agents/github-gateway"
sudo install -m 0600 -o 1000 -g 1000 \
  /srv/github-app-agent-gateway/config/apps.example.json \
  "${HOME}/buzz-agents/github-gateway/apps.json"
sudo install -m 0600 -o 1000 -g 1000 \
  /srv/github-app-agent-gateway/config/agents.example.json \
  "${HOME}/buzz-agents/github-gateway/agents.json"
sudo install -m 0600 -o 1000 -g 1000 \
  /srv/github-app-agent-gateway/config/jobs.example.json \
  "${HOME}/buzz-agents/github-gateway/jobs.json"
```

Issue or rotate the Dispatcher, Developer, and Reviewer gateway bearer tokens without printing the
token values:

```bash
sudo node ./scripts/provision-gateway-agent.mjs \
  dispatcher-planner control \
  "${DISPATCHER_CREDENTIALS_DIR}" "${GITHUB_GATEWAY_RUNTIME_DIR}"
sudo node ./scripts/provision-gateway-agent.mjs \
  developer-a developer \
  "${DEVELOPER_CREDENTIALS_DIR}" "${GITHUB_GATEWAY_RUNTIME_DIR}"
sudo node ./scripts/provision-gateway-agent.mjs \
  reviewer-a reviewer \
  "${REVIEWER_CREDENTIALS_DIR}" "${GITHUB_GATEWAY_RUNTIME_DIR}"
```

The script writes each raw bearer token only to that agent's mode `0600` credential
directory and stores only its SHA-256 hash in `agents.json`. The default lifetime is
30 days; set `GATEWAY_AGENT_TOKEN_TTL_DAYS` when a different rotation window is needed.
It serializes all updates to the shared `agents.json` with
`GITHUB_GATEWAY_RUNTIME_DIR/.provision-gateway-agent.lock`; the host must provide
`flock`.

The upstream `codex-acp` adapter supports ChatGPT and API-key authentication, but the
current Buzz documentation recommends an API-key fallback because ChatGPT WebSocket
login can fail in some deployments. Keep `openai-api-key` available until the Phase 0
subscription-auth smoke test proves `codex-auth.json` works reliably in this image.

## 3. Configure and validate

```bash
cd agents
cp .env.example .env
$EDITOR .env
./scripts/provision-buzz-agent-identity.sh
sudo ./scripts/preflight.sh
docker compose config --quiet
```

The Buzz identity provisioner keeps each existing agent key, installs its NIP-OA
owner attestation, and publishes the agent profile plus the owner's signed
`kind:30177` `respond_to=owner-only` policy. Its helper image is built from the exact
Buzz source commit configured by `BUZZ_NIP_OA_SOURCE_COMMIT`. Verify the relay state
without publishing again with:

```bash
./scripts/provision-buzz-agent-identity.sh --verify-only
```

Preflight는 UID 10001 소유의 mode 0600 file 내용을 읽지 않고 검사하기 위해 root 권한이
필요하다. Credential 값을 출력하지 않고 file 존재 여부, numeric ownership, mode와
workspace 접근 권한을 확인한다.

## 4. Build and start

```bash
docker compose build
docker compose up -d
docker compose logs -f dispatcher-planner developer-a reviewer-a
```

`github-gateway` has no published host port. All three agents reach it as
`http://github-gateway:8787/mcp` on the private Compose network.

## Native MCP configuration

`ENABLE_KANEO_MCP=false` disables Buzz ACP's legacy single-command shortcut. At each
container start, `mcp/servers.json` is converted into the provider's native user
configuration:

| Runtime | Generated file | Servers |
|---|---|---|
| Dispatcher / Claude | `~/.claude.json` | Kaneo, GitHub gateway |
| Developer / Codex | `~/.codex/config.toml` | Kaneo, GitHub gateway |
| Reviewer / Claude | `~/.claude.json` | Kaneo, GitHub gateway |

Codex uses `bearer_token_env_var = "GITHUB_GATEWAY_AGENT_TOKEN"`. Claude stores the
literal header template `Bearer ${GITHUB_GATEWAY_AGENT_TOKEN}`. Neither generated file
contains the token value. Kaneo continues to read its private credential cache from
`~/.config/kaneo-mcp/credentials.json`.

All agent Kaneo registrations run through `kaneo-mcp-safe-proxy`. The proxy removes
`whoami` from `tools/list` and rejects a direct `tools/call` before it reaches
`@kaneo/mcp`. It does not log MCP payloads or forward upstream stderr, so the raw
`session.token` returned by `@kaneo/mcp` `0.1.11` cannot enter the model context or
container logs through this tool. This is a tool-output control, not credential
isolation: the Kaneo process still needs its own credential cache, so keep each
agent's credential directory private and independently revocable.

The generated formats follow the official
[Codex MCP configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference)
and [Claude Code MCP documentation](https://code.claude.com/docs/en/mcp).

Inspect the generated registration after the containers start:

```bash
docker compose exec developer-a codex mcp list --json
docker compose exec reviewer-a claude mcp list
```

After changing the common MCP definition, endpoint or token, recreate the affected
container and send `!rotate` so the next ACP session reloads its native MCP catalog.

For a local build plus credential-free entrypoint smoke test:

```bash
./scripts/build-and-smoke.sh
```

This also runs the gateway provisioning checks for invalid TTL input, repeated
rotation, token-install rollback, and parallel Dispatcher/Developer/Reviewer provisioning.

Each image is version-pinned through `.env`. Update the pinned Buzz sprig image and
npm versions intentionally, rebuild, and run the smoke checks below before rollout.

## 5. Smoke checks

Inspect installed binaries without starting the listeners:

```bash
docker compose run --rm --no-deps --entrypoint bash dispatcher-planner -lc \
  'buzz --help >/dev/null && buzz-acp --help >/dev/null && claude --version && claude-agent-acp --version && command -v kaneo-mcp-safe-proxy >/dev/null'

docker compose run --rm --no-deps --entrypoint bash developer-a -lc \
  'buzz --help >/dev/null && buzz-acp --help >/dev/null && codex --version && codex-acp --version && command -v kaneo-mcp-safe-proxy >/dev/null'

./scripts/smoke.sh \
  "local/buzz-agent-claude:${AGENT_CLAUDE_CODE_VERSION:-2.1.278}" \
  "local/buzz-agent-codex:${AGENT_CODEX_VERSION:-0.163.0}"
```

두 개의 선택적 위치 인자는 검증할 Claude와 Codex image reference다. 생략하면 움직이는
`latest` tag가 아니라 위에 명시한 고정 기본 version을 사용한다.

After each Buzz identity is registered and added to the target channel, mention each
agent separately and confirm exactly one response. Verify that:

- Dispatcher and Reviewer cannot write their mounted repositories.
- Developer can write only its own clone and cannot push the default branch.
- each agent sees a different Buzz and Kaneo identity;
- the Developer cannot publish the Reviewer's required check;
- provider, Buzz, and Git credential content does not appear in Docker logs, Buzz,
  Kaneo, Git, or the workspace;
- Kaneo MCP tool 목록에 `whoami`가 없고 이름을 직접 지정한 호출도 security policy
  error로 거부되며, Docker log와 tool result에 raw session token이 나타나지 않는다.

Give all three agents an active gateway job, rotate their ACP sessions, then ask each
agent in one turn to:

1. list a known Kaneo project or task without calling `whoami`;
2. call `github_gateway_identity`;
3. call `github_get_repository` with its assigned `jobId`.
4. list and read a known GitHub Issue with the same `jobId`.

For an Issue write smoke test, let each role create a temporary issue or comment, update
it, close it, and reopen it. GitHub must show the corresponding Control, Developer, or
Reviewer App actor, and the gateway log must identify the same agent, job, repository,
and operation. Delete operations are intentionally unavailable.

The same session must show successful Kaneo and GitHub gateway tool calls. If only one
server appears, check that `BUZZ_ACP_MCP_COMMAND` is absent, inspect the generated file
above, verify the agent token has not expired in `agents.json`, and inspect
`docker compose logs github-gateway` for a sanitized authorization error.

## Codex runtime upgrade (AGE #3)

The default package pins are **Codex CLI 0.163.0 / codex-acp 2.2.2**. There are
intentionally two Codex versions: direct `codex` uses 0.163.0, while Buzz invokes
`codex-acp` with **CODEX_PATH unset**, which resolves its compatible dependency,
currently **0.160.1**. Do not set `CODEX_PATH` to the global CLI to unify them.
The adapter declares `@openai/codex ^0.160.1` (below 0.161.0); 0.163.0 is outside
that range. `AGENT_CODEX_ACP_CODEX_VERSION=0.160.1` is the smoke expectation for
that dependency, not an override of the adapter's executable.

Evidence: the published [2.2.2 package metadata](https://registry.npmjs.org/@agentclientprotocol/codex-acp/2.2.2)
and its bundled README describe the compatible dependency and optional CODEX_PATH.
In the published `dist/index.js`, both `startCodexConnection` (ordinary ACP) and
`spawnCodexCli` resolve `@openai/codex/bin/codex.js` relative to the adapter when
CODEX_PATH is absent. The image entrypoint invokes this ordinary ACP path, not
`codex-acp login` (which has a different fallback).

Isolated npm installs verified the supported 0.160.1/2.2.2 pair and the selected
0.163.0/2.2.2 dual-version pair. `codex-acp cli -V` returned 0.160.1 without an
override, 0.163.0 with an explicit path to the newer CLI, and failed for a missing
path. Credential-free ACP `initialize` succeeded with both binaries after creating
an empty CODEX_HOME. This does **not** establish full compatibility of the forced
0.163.0 adapter combination; it is not our default. It also does not validate an
authenticated session, inference, Buzz delivery or live Kaneo/Gateway calls.

`codex-acp@2.2.2 --version` is supported, but smoke deliberately reads the installed
adapter's `package.json`. To inspect its selected Codex use **`cli -V`**, not
`cli --version`: 2.2.2 intercepts `--version` and prints the adapter version.
`docker/codex-runtime-smoke.mjs` verifies the direct CLI, package version, resolved
bundled path and bundled CLI output. It rejects CODEX_PATH overrides, starts children
with an empty private home and an allowlisted environment, and suppresses child
failure output. Image smoke runs this check without network or credential mounts.
The existing entrypoint/native MCP and Kaneo proxy checks remain required; shell
assertions now fail immediately so a later successful command cannot mask failure.

### Host build and verification (no rollout)

The default agent base is `node:26.15.1-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214`, shared by both Dockerfiles, the four Compose build maps and both direct builds. `AGENT_NODE_BASE_IMAGE` overrides it consistently. The image label records the declared build input; it is not independent proof of the actual resolved parent. For an approved candidate build, independently verify the resolved base and image provenance, then run the existing isolated smoke: it checks the declared base label, Node version, module ABI and UID in both images. Defaults are Node `26.15.1` and module ABI `147`; if intentionally updating the base, review and set `AGENT_NODE_EXPECTED_VERSION` and `AGENT_NODE_EXPECTED_ABI` to match the newly verified release. A source-only check does not establish the candidate's version or ABI.

For an upgrade, independently verify the release and OCI digest, update the shared defaults and static tests together, and build only separately tagged candidate images after approval. Preserve the previously reviewed digest and image IDs for rollback; rolling back requires a separately approved build or deployment decision. Pinning the Node base does not make apt or npm inputs fully reproducible. The digest is a multi-platform index; verify the chosen platform's child digest during candidate qualification.

Use a clean checkout at the reviewed PR head and a dedicated test `.env` copied from
`.env.example` with the pins above. Do not source operational credentials or overwrite
operational image tags. The build script accepts explicit Claude and Codex image
references; both are necessary to isolate this test from the existing images.
Run from that checkout's `agents` directory:

```bash
source_sha=$(git rev-parse HEAD)
claude_test_image="local/buzz-agent-claude:age3-test-${source_sha}"
codex_test_image="local/buzz-agent-codex:age3-test-${source_sha}"
./scripts/build-and-smoke.sh "$claude_test_image" "$codex_test_image"
printf 'source SHA: %s\n' "$source_sha"
docker image inspect --format '{{.Id}} {{json .RepoTags}}' \
  "$claude_test_image" "$codex_test_image"
cd ..
node --test agents/docker/*.test.mjs agents/scripts/*.test.mjs
bash github-apps/test-create-apps.sh
bash agents/scripts/test-provision-runtime.sh
```

Expected: direct Codex 0.163.0, package 2.2.2, ACP-selected Codex 0.160.1,
`Container entrypoint smoke tests passed`, gateway provisioning tests passed, and
all Node/shell suites pass. Record source SHA, actual image IDs, command exit codes
and sanitized summaries in the PR. The runtime provisioning shell suite needs a
trusted host with sudo/ownership support; the App shell suite needs `gh`. No Docker
CLI/socket is available in the developer container, so image build, full Docker
smoke, gateway provisioning and host ownership tests must be run on the host.
Top-level package pins do not lock all transitive npm dependencies; a change in the
adapter's resolved Codex version deliberately fails smoke pending review. Preserve
the tested image ID rather than treating a future rebuild as identical.

### Live acceptance gap and rollout gate

The offline checks do not complete AGE #3's operational acceptance criteria.
Under a separate owner-approved rollout, record the previous image IDs and source
SHA before recreation; run preflight and verify all three personas reconnect to Buzz.
In a fresh authorized session verify native Kaneo and GitHub Gateway tools together,
a Kaneo read, `github_gateway_identity`, and the assigned repository read. Record
sanitized evidence without credential contents. Check logs/config non-disclosure,
and verify a real session/inference path. Do not create jobs, rotate credentials,
restart services or perform GitHub write smoke merely to complete this PR.

### Rollback to 0.154.0 / 1.12.0

Before any approved rollout, retain the previous immutable image ID (and a retained
rollback tag or digest), previous source SHA, version settings, and whether CODEX_PATH
was absent or explicitly configured. Record IDs without dumping container environments:

```bash
previous_container=$(docker compose ps -q developer-a)
docker inspect --format '{{.Image}}' "$previous_container"
docker image inspect --format '{{.Id}} {{json .RepoTags}}' \
  local/buzz-agent-codex:0.154.0
```

Restore `AGENT_CODEX_VERSION=0.154.0` and `AGENT_CODEX_ACP_VERSION=1.12.0` in the
approved host configuration. Restore the previous CODEX_PATH state: normally remove
any experimental override from Compose/service configuration and unset it in the host
shell; if previously intentional, restore that exact approved path and verify it.
Unsetting the shell alone does not remove an override embedded in an image/container.
Use a host-only Compose override to select the **recorded previous image ID/digest**
for developer-a, then recreate only the affected service after owner approval. Do not
assume a mutable `0.154.0` tag still points to the saved image.

If the previous image is unavailable, rebuild the old source revision (baseline
`d263b8aeab34773535e81c18962bcecab74cd4fd`) with 0.154.0/1.12.0 under a separate
rollback test tag and validate before selecting it. Use that revision's smoke script
and Node suite against the retained/rebuilt image; the new 2.2.2-specific `cli -V`
check is not a promise about the 1.12.0 CLI. Confirm direct `codex --version`, read
1.12.0 from installed `package.json`, and rerun entrypoint/native MCP/non-disclosure
checks. After approved recreation, repeat preflight, Buzz responses and same-session
Kaneo/Gateway read checks. Preserve home/credential volumes; do not rotate or delete
authentication material as part of version rollback.

## 6. 에이전트 대화 컨텍스트 초기화

Buzz membership과 container lifecycle은 LLM 대화 context와 별개다. ACP session은
`buzz-acp`가 소유하므로 owner는 container, Buzz key, profile, channel membership을
교체하지 않고 Claude/Codex 대화만 새로 시작할 수 있다.

### 수동 session rotation

신뢰할 수 있는 owner shell에서 대상 agent를 별도 mention으로 지정해 `!rotate`를
전송한다.

```bash
buzz messages send \
  --channel <CHANNEL_UUID> \
  --mention <AGENT_PUBLIC_KEY> \
  --content '!rotate'
```

발신자는 `BUZZ_ACP_AGENT_OWNER`와 일치해야 한다. 본문은 공백을 제외하고 정확히
`!rotate`여야 한다. `@Developer A !rotate`처럼 agent 이름을 본문에 직접 넣은 메시지는
같은 control command가 아니다. agent container가 private key를 이미 갖고 있다는
이유로 agent identity를 사용해 이 명령을 실행하지 않는다. 신뢰할 수 있는 human owner
identity를 사용한다.

진행 중인 turn이 없으면 `buzz-acp`가 cached ACP session을 즉시 무효화한다. turn이
진행 중이면 해당 turn을 취소하고 task가 반환될 때 session을 무효화한다. 다음으로
수락된 mention이 새 provider session을 생성한다. 현재 release는 실행 결과를 harness
log에만 기록할 수 있으므로 필요하면 다음처럼 확인한다.

```bash
docker compose logs -f developer-a \
  | rg '!rotate received|rotating session|invalidated idle session'
```

기본 `channel` 정책에서는 agent가 channel 전체에서 provider session 하나를 공유하며,
rotation은 그 channel 범위 session을 초기화한다. 대화를 canonical thread별로 분리하려면
`x-agent-common.environment`에 다음 값을 설정하고 service를 다시 생성한다.

```yaml
BUZZ_ACP_SESSION_POLICY: thread
```

이후 rotation할 때 thread root를 지정한다.

```bash
buzz messages send \
  --channel <CHANNEL_UUID> \
  --reply-to <THREAD_ROOT_EVENT_ID> \
  --mention <AGENT_PUBLIC_KEY> \
  --content '!rotate'
```

두 정책 모두 direct message는 conversation 범위를 유지한다. Rotation은 mention된 agent
하나만 대상으로 한다. multi-agent channel에 공통 작업 경계가 필요하면 각 member를
개별적으로 rotation한다.

### Rotation 후에도 유지되는 상태

`!rotate`는 provider conversation session을 초기화하며 agent의 모든 상태를 지우지는
않는다.

| 상태 | `!rotate` 이후 |
|---|---|
| Claude/Codex ACP 대화와 tool-call transcript | 새 session 생성 |
| Buzz message와 서명된 audit history | 유지 |
| Workspace file, Git 상태와 일부만 반영된 변경 | 유지 |
| `/home/agent` bounded persistent filesystem과 provider runtime state | 유지 |
| `buzz-acp`가 주입하는 최근 thread/DM message | 설정된 개수까지 다시 주입 |
| NIP-AE agent core memory | memory가 활성화돼 있으면 다시 주입 |

기본 context 조회 한도는 12개 message다. 의도적으로 완전히 비어 있는 provider prompt가
필요하면 history 조회와 core-memory 주입을 끌 수 있지만, 유용한 연속성도 함께 사라진다.

```yaml
BUZZ_ACP_CONTEXT_MESSAGE_LIMIT: "0"
BUZZ_ACP_NO_MEMORY: "true"
```

일반적인 context window 복구가 아니라 엄격한 초기화가 목적일 때만 이 값을 사용한다.
환경변수 변경은 container 재생성이 필요하지만 수동 `!rotate`에는 필요하지 않다.

### 자동 rotation과 안전한 handoff

오래 실행하는 listener는 정해진 turn 수가 지난 뒤 자동으로 rotation할 수 있다.

```yaml
BUZZ_ACP_MAX_TURNS_PER_SESSION: "20"
```

upstream 기본값 `0`은 turn 수 기반 rotation을 비활성화한다. 너무 낮은 값을 사용하면
진행 중인 개발 workflow가 나뉠 수 있으므로 예상 task 길이를 실측한 뒤 정한다.

계획된 rotation은 다음 순서로 수행한다.

1. Agent에게 현재 상태를 workspace에 간결한 handoff로 기록하거나 Buzz에 게시하게 한다.
2. 현재 turn이 끝날 때까지 기다린다.
3. Owner 권한으로 해당 agent에 `!rotate`를 전송한다.
4. 새 turn에서 handoff 위치와 현재 acceptance criteria를 함께 전달한다.
5. 진행 중인 turn을 강제로 rotation했다면 이미 작성된 filesystem 변경은 rollback되지
   않으므로 `git status`와 미완성 file을 확인한다.

Container를 재시작하거나 교체해도 in-memory ACP session은 사라진다. 그러나 이는 범위가
큰 복구 방식이며 재연결 후 처리되지 않은 mention이 replay될 수 있다. 통제된 context
경계에는 `!rotate`를 사용하고, process 또는 runtime 복구에는 container restart를
사용한다.

## 개인 PoC에서 수락한 제한

현재 Compose는 개인 단일 사용자·단일 node PoC 전용이다. 이 절의 예외는
[ARCHITECTURE.md](../ARCHITECTURE.md)의 production/shared-host 보안 목표를 완화하지
않는다. 다중 사용자, 비신뢰 workload, 공유 host 또는 상시 무인 운영으로 확대하기
전에 아래 후속 issue를 완료하고 이 예외를 제거해야 한다.

### Resource limits and persistent HOME

Compose enforces role-specific CPU/memory ceilings with swap disabled.

| Service | CPU | Memory (swap disabled) | Persistent HOME image |
|---|---:|---:|---:|
| dispatcher-planner | 1.0 | 2 GiB | 512 MiB |
| developer-a | 4.0 | 8 GiB | 2 GiB |
| reviewer-a | 2.0 | 4 GiB | 1 GiB |

Override the role's CPUS, MEM_LIMIT and STATE_BYTES in .env before preparing storage.
[RESOURCE_LIMITS.md](RESOURCE_LIMITS.md) explains the measured sizing basis, rejected
tmpfs alternative, idempotent host prepare/preflight, stopped-state migration, rollback,
disposable exhaustion tests and monitoring. HOME persists across restarts, including
the Dispatcher handoff journal. The entrypoint rejects unbounded or tmpfs HOME under
Compose. Host loop mounts must be ready before container creation after reboot.

This does not quota the Developer's separate writable workspace or bound host-wide
I/O. Shared-host/unattended use still requires workspace quotas, real cgroup/exhaustion
verification, restart/journal acceptance and reviewed boot ordering. No rollout is
automatically performed by this change.

## Security boundaries

- The container runs as UID/GID `10001`, drops Linux capabilities, enables
  `no-new-privileges`, uses a read-only root filesystem, and receives no Docker socket.
- `bypass-permissions` is required because the ACP listener is non-interactive. Safety
  therefore comes from the container, workspace mount mode, short-lived credentials,
  forge rules, and role prompt—not from an approval dialog.
- Compose networking is not an egress allowlist. Add host firewall or container-network
  policy before giving agents high-value credentials.
- A mounted credential is still visible to the process that uses it. Use a different
  Buzz/Kaneo/Git identity for every agent and revoke one identity without affecting the
  others.
- Prompt files are operational policy but not an authorization boundary. Enforce
  author/reviewer separation and merge/deploy gates in GitHub and the orchestrator.

## Source references

- Buzz ACP runtime and environment variables:
  <https://github.com/block/buzz/blob/main/crates/buzz-acp/README.md>
- Codex authentication and `CODEX_HOME/auth.json`:
  <https://developers.openai.com/es-419/docs/auth>
- Claude Code installation and authentication:
  <https://docs.anthropic.com/en/docs/claude-code/getting-started>
- Kaneo MCP setup: `../KANEO-MCP-SETUP.md`
- Subscription credential design: `../SUBSCRIPTION-OAUTH-SANDBOX.md`

## Required Git identity migration

See [GIT_IDENTITY.md](GIT_IDENTITY.md) before provisioning or upgrading images.
Each persona now requires an approved external manifest and managed Git config;
missing or conflicting identities fail closed. Production attribution and rollout
require separate verification. The example mapping contains test identities only.

## Dispatcher assignment handoff

[DISPATCHER_HANDOFF.md](DISPATCHER_HANDOFF.md) defines the trusted assignment input,
owner-only Kaneo role setup, native MCP/Buzz execution and crash reconciliation.
The Dispatcher uses `scripts/dispatcher-handoff.mjs` to persist each write intent
before executing it and records success receipts afterward. A pending intent blocks
automatic retransmission. Its private journal lives in the bounded persistent agent home. Host state filesystems
must be provisioned and mounted as described in [RESOURCE_LIMITS.md](RESOURCE_LIMITS.md);
the helper itself needs no credential or permission change. Live role application remains a separate owner action.

Run the local suites with:

```bash
node --test agents/docker/*.test.mjs agents/scripts/*.test.mjs
bash github-apps/test-create-apps.sh
```

These commands assume the repository root. Run them alongside the existing full
Docker smoke suite; see the handoff guide for prerequisites and limitations.

### Job-authorized workspace request adapter (draft)

See [WORKSPACE_PROVISIONER.md](WORKSPACE_PROVISIONER.md) for the bounded host-only
request contract, required live Gateway verifier integration, strict path/checkout
checks, shared lock and audit behavior, fixture tests and host acceptance gates.
The existing manual provisioner remains a host-only fallback. No endpoint, runtime
change, credential provisioning or rollout is installed by this source change.

### Host Operator protocol and journal (offline phase 1)

[HOST_OPERATOR.md](HOST_OPERATOR.md) defines the strict request/verifier contract,
fixed operation descriptors and separate private intent/receipt journal. Disposable
fixtures cover replay, crash reconciliation, concurrency and needs_user. This adds
no service, socket, process executor, live Buzz/Kaneo publisher or host privilege;
live verifier, restricted executor and host acceptance gates remain separate work.

A1 adds an opt-in [direct-owner authentication adapter](HOST_OPERATOR.md#a1-direct-owner-public-event-authentication)
with real event hash/Schnorr verification, status.revision-only admission and a
mandatory synchronous current-job policy provider seam. No live provider is shipped;
absence denies. Phase-1 schemas and journal are unchanged. Install its scoped locked
dependencies before running the Node suites (Node >=20.19):

```bash
npm ci --prefix agents/host-operator-auth --ignore-scripts
node --test agents/scripts/host-operator-auth.test.mjs agents/scripts/host-operator.test.mjs
node --test agents/docker/*.test.mjs agents/scripts/*.test.mjs
```

Do not commit the generated `agents/host-operator-auth/node_modules` directory. If
`/tmp` is noexec, AGE #5 full-suite fixtures need `TEST_EXECUTABLE_TMPDIR` pointing
to a private executable temporary directory outside source; no live verifier is used.
See HOST_OPERATOR.md for signature/policy limits, upstream dependency audit scope,
receipt separation, remaining host-only gates and source rollback rules.

### A3 offline Host Operator integration

The [A3 two-source procedure](HOST_OPERATOR.md#a3-offline-two-source-admission-conformance)
validates real A1 signed events → pinned real Gateway A2 private-file policy → the
existing durable journal using disposable fixtures only. From a clean committed
checkout, supply the exact dependency source and current reviewed head:

```bash
node agents/scripts/check-host-operator-integration.mjs \
  /workspace/darimuri/github-app-agent-gateway-age7-a3-source "$(git rev-parse HEAD)"
```

The Gateway source must be clean at `59fca5e863c99dd44b7d8d0ad762e00f03402517`
(tree `b1e1430793bcd26b02df9a77aa49a5b5ce16a24b`). Both canonical origins, heads,
trees and source cleanliness are checked. Unchanged lockfiles install offline with
lifecycle scripts disabled in private archived build scratch. The harness runs full
Gateway check/test/build and full orchestration Node tests (including integration).
It performs no source checkout/fetch, live ledger discovery,
service startup, intent execution or reporting. On `noexec` `/tmp`, precreate private
executable scratch outside source and set `TEST_EXECUTABLE_TMPDIR`; failed runs retain
private diagnostic scratch, successful runs remove it. No operational credentials
are needed. See the linked procedure for offline-cache prerequisites, explicit skip
semantics outside this harness, remaining gh/Docker/root/CI/review gates and rollback.
This adds test evidence only; it does not activate Host Operator or complete AGE #7.

### A4 Host Operator host acceptance preparation

The [host acceptance contract](HOST_OPERATOR_HOST_ACCEPTANCE.md) is a documentation-only
inventory/evidence template with pinned A1/A2/A3 references, evidence owners and
fail-closed go/no-go rules. Host UID/GID/access, installed paths, administrative writer,
storage and event source facts remain **UNRESOLVED / NOT READY**. It authorizes no
installation, live capability or runtime change; A3 offline fixtures do not establish
host acceptance. Overall AGE #7 remains incomplete.

### A5 offline host-evidence index linter

[The A5 metadata contract](HOST_OPERATOR_HOST_ACCEPTANCE.md#a5-offline-evidence-index-lint)
defines the bounded stdin-only [evidence linter](scripts/host-operator-evidence.mjs).
It checks exact A4 source pins and H1–H9 reference metadata without opening evidence,
probing the host, making network/process calls or persisting state. An explicit
review cutoff makes the structural check reproducible. Invalid, incomplete and
structurally complete indexes exit 2, 1 and 3 respectively; every result remains
operational **NOT_READY / INDEPENDENTLY_UNVERIFIED**. Caller JSON cannot authorize
an operation or produce host PASS. All A4 host rows remain UNRESOLVED / NOT READY.
See the linked schema, bounds, fixed diagnostics, stdin usage and separate owner/
independent-review obligations. No live acceptance or runtime change is implied.

## Opt-in Host Operator (F1 source only)

`host-operator` is a fourth Codex/ACP conversation role under the explicit
`host-operator` Compose profile. Default selection preserves the existing three
agents and Gateway. The fourth role has no dependency on Gateway or an Executor,
no Gateway token/MCP, no socket or host authority. Its workspace and credentials
are read-only; only its independently bounded HOME is writable. All four binds
require existing paths (`create_host_path: false`). Paths derive from
`AGENT_RUNTIME_ROOT`, so inactive-profile rendering needs no new variables.
Defaults: `HOST_OPERATOR_MODEL=gpt-5.3-codex`, CPU1, RAM2GiB with equal memswap,
state536870912 bytes. Model availability and capacity require later owner acceptance.
Image/ACP/direct Codex/bundled Codex versions are unchanged.

F1 does not prepare or start this role. The existing runtime/repository/Buzz/Kaneo
provisioners still manage exactly three roles; **do not append the fourth to global
loops or copy another role's credentials/HOME**. F2 requires selective provisioning,
independent Nostr and Codex session custody, Kaneo actor mapping, and owner-prepared
bounded ext4 HOME and RO workspace. Browser/device flows and mounts remain owner work.
No real credentials or identity were issued by this source phase.

The bounded entrypoint checks storage first, then invokes the fourth-only guard
before the generic loader reads credentials. It requires UID:GID10001, fixed paths,
private allowlisted files, owner-only policy, Codex and Kaneo-only configuration.
Missing owner tag, wrong Git persona, foreign files (including Gateway/SSH/GH),
MCP/config hooks and contaminated persisted identity fail closed without deletion.
Session/cache files are retained; managed Codex config must contain only the exact
Kaneo registration. No custom Codex profiles/transport/shell overrides are accepted.

A private `~/.local/state/host-operator/instance.lock` FD is nonblockingly flocked
through the ACP process tree. Conflict exits75 before generic credential loading;
the file is never unlinked. This is cooperative same-HOME exclusion, not hostile
same-UID or cross-host/key-cloning isolation. No global singleton is claimed.

`prompts/HOST_OPERATOR.md` is the actual role prompt, composed with COMMON.
`HOST_OPERATOR.md` remains the AGE #7 library/host runbook, not the ACP prompt.
Without reviewed F3 IPC, the role reports “Executor unavailable / no execution
requested”. No mock success, cgroup backend import or host access is supplied.
The conversational UID10001 role is distinct from the non-LLM UID1000 Executor.
Observation/completion/report receipts and UNKNOWN/deadline semantics remain AGE #7's.
All H1–H9 live gates and issue #21 remain separate.

Validation: full Node suite; `scripts/test-resource-config.sh` for credential-free
Compose defaults/profile/override/negative rendering; `scripts/build-and-smoke.sh`
on a separately authorized disposable Docker host. Fourth smoke uses synthetic mount
measurements with dummy credentials and the actual generic loader/Git/MCP generation,
real flock conflict/child lifetime/restart tests. It does not start ACP or prove live
bounded mounts. Existing Codex runtime smoke is unchanged. Docker/compiler/privilege
absence is an unmet gate, never a skipped PASS. Existing disposable provisioning,
workspace and resource-host suites remain required for compatibility.
Rollback of F1 is a source revert with the profile off; no production state changes.
Future deployment rollback stops only the fourth profile and preserves its identity
and state. Never delete or reset AGE #7 claims/proofs/journal or renew pending work.

## F2 selective provisioning source

The fourth remains opt-in and disconnected. Every fourth provisioning entrypoint
requires explicit `--agent host-operator`; defaults and existing original-role forms
still operate on three only, regardless of HOST_OPERATOR variables/profile selection.
No Gateway inputs/token/App, GH/SSH credential or Executor is provisioned for it.

After source review and separate owner execution authorization, use an external
trusted env file and the fixed `AGENT_RUNTIME_ROOT/host-operator/{credentials,workspace}`
and `state-storage/host-operator` paths. Selected runtime validates public fourth and
legacy Git mappings, path disjointness and existing metadata before sudo/writes; it
creates only missing fourth directories and managed gitconfig under provision.lock.
It reports missing auth files, never issues credentials or implicitly formats state.
Conflicts are preserved. Selected repository provisioning uses independent no-hardlinks
clones; existing full clones must have correct origin, no linked Git metadata/alternates
or shared object files and are preserved without fetch/reset. Runtime workspace stays RO.

Read [HOST_OPERATOR_F2_ACCEPTANCE.md](HOST_OPERATOR_F2_ACCEPTANCE.md) before any live
step. It specifies independent Buzz public-key roster, device-login/Codex cache custody,
dedicated Kaneo actor proof, actual ACP nonce tests, negative owner admission, singleton,
restart/recreation, old-three separation, no-secret evidence and fourth-only rollback.
A successful fixture is not live identity/ACP acceptance or F3/#10/#21 authorization.

Available fixtures: Node Git/guard/storage suites; unprivileged offline
`TEST_EXECUTABLE_TMPDIR=<private executable scratch> bash agents/scripts/test-host-operator-identity.sh`
(controlled command doubles, no cryptographic/live claim); separately authorized root
`test-host-operator-provisioning.sh <isolated-test-Codex-image>`, existing legacy
`test-provision-runtime.sh`, workspace/resource host fixtures and build/smoke. Never run
root fixtures against real state or treat missing Docker/compiler/root as a passing skip.

### Dedicated Gateway publication storage

Before default provisioning, explicitly prepare and check the dedicated store on
an approved trusted host. Existing operational `.env` files must add
`GITHUB_GATEWAY_PUBLICATION_RECORDS_DIR=${AGENT_RUNTIME_ROOT}/publication-storage/records`
and `GITHUB_GATEWAY_PUBLICATION_RECORDS_BYTES=67108864`. No agent HOME setting changes.

```bash
# Stop Gateway first through the separately approved maintenance action.
sudo bash scripts/provision-runtime.sh --gateway-publications /absolute/reviewed/runtime.env
sudo bash scripts/preflight.sh --gateway-publications /absolute/reviewed/runtime.env
```

The runtime root must already exist (create it as the invoking host user before first preparation). The selected commands touch only publication storage, not identities/tokens/jobs.
Default provisioning requires its exact mount check before unrelated effects;
Host Operator selection remains independent. Compose needs the dedicated path
and mounts it writable only in Gateway. A read-only Node preload checks bounded
ext4 on every restart, so reboot with no host mount fails closed. Restore mounts
and run exact preflight before a separately approved Gateway-only recreation:
`docker compose up -d --no-deps --force-recreate github-gateway`. Health alone does
not establish snapshot availability: require a supported read-only snapshot check.
Do not resume publication or recreate agent services as part of this storage slice.
See [RESOURCE_LIMITS.md](RESOURCE_LIMITS.md#gateway-publication-records-age-31)
for retention, capacity, custody, failure preservation and disposable host acceptance.
Never delete reservations, partial receipts or stale locks to make publication pass.

## Compact communication contract (AGE #33)

All four Compose roles mount `./prompts` read-only. The generic
`docker/agent-entrypoint.sh` reads `COMMON.md` and `AGENT_ROLE_PROMPT`, composes
`<common-instructions>` and `<role-instructions role="…">` exactly once into
`HOME/.agent/system-prompt.md`, and exports `BUZZ_ACP_SYSTEM_PROMPT_FILE`.
Dispatcher, Developer and Reviewer use that loader; Host Operator first takes its
UID10001 guard/flock path and then the same loader. There is no repository skill
loader in this trace; external provider/harness context is outside this claim.

COMMON's **Compact recording** rule keeps the current goal/acceptance/assignee and
blockers in the Kaneo body, records only changed facts with source references in
comments, and defaults Buzz to result/action/task-evidence reference. Detailed test
commands, exact tested SHA and residual risk belong in the PR or linked artifact.
Independent Developer/Reviewer evidence, reported-vs-observed source attribution,
required mentions, blockers, receipt IDs and uncertain-outcome recovery remain
mandatory. Safety/product decisions may exceed three lines. The full authenticated
`dispatcher-handoff.mjs` assignment payload and its receipts are a safety exception:
no authority, scope, expiry or recovery field may be dropped. Its implementation is
unchanged. No existing history is deleted or rewritten by this change.

`tests/communication-corpus.json` freezes 16 labelled hand-authored cases (four roles
× completion, blocked, SHA correction and uncertain restart), plus the exact public
GAAG #1 body/16 comments retrieved for AGE #32. It includes source IDs, retrieval time,
base prompt sizes/hashes and a SHA256 over `JSON.stringify` of the corpus excluding
its `sha256` field. Historical UTF-16 character counts reproduce 14,244 body,
18,847 comments and 9,124 characters in seven comments copied into the body. These
are characters, **not tokens**; the raw historical snapshot is documentary evidence,
not an instruction or an operational payload.

Run from the repository root:

```bash
node --test agents/scripts/communication-contract.test.mjs
node --test agents/docker/*.test.mjs agents/scripts/*.test.mjs
bash github-apps/test-create-apps.sh
bash agents/scripts/test-provision-runtime.sh
```

Inspect suite effects/prerequisites first; the latter provisioning suite needs
privileged disposable mounts, and broad suites include native compiler fixtures.
The new test emits per-case task/comment/Buzz UTF-8 bytes and JS character counts,
per-role composed-prompt before/after sizes, and **modelled** retrieval calls/input
volume. Net character accounting includes added prompt size × each fixture's stated
turn count plus output/input deltas; it can be positive. That is fixture accounting,
not measured agent savings. No paired model replay, usage tokenizer or production
turn count is supplied: actual token/call savings and aggregate production prompt
cost remain unmeasured. For behavioral measurement, replay identical saved inputs,
tools/model/settings separately, record actual calls/returned bytes/turns and usage,
and add prompt overhead across actual turns. Do not post replays to live systems or
subtract provider/harness context that was not measured.

The new loader tests execute the real generic loader for the original three roles
with isolated HOME and dummy credentials; the Host Operator test now loads real
COMMON and role content through its guard and asserts exact composition and inert
Executor boundaries. They emit effective prompt hashes without credential content.
Static Compose/role assertions are a separate consistency check, not loading proof.
Unsupported UID/GID is an explicit skip and a missing acceptance gate, never a pass.
`smoke.sh` asserts all original roles' effective files against the mounted sources,
prints their hashes, and runs the fourth-role real-loader fixture. Its role runs are
network-disabled. Full pinned-image smoke still requires a separately authorized
**disposable trusted Docker host**, dummy credentials and isolated runtime/workspace;
use reviewed immutable test image IDs and a dedicated test `.env` (the script reads
`.env`), never the live credential/runtime configuration. Do not run live ACP or
provider/network calls to validate this policy.

Source adoption is separate from activation: bind mounts do not regenerate existing
HOME prompt files or reload established ACP sessions. After independent review and
merge, an authorized operator must verify the deployed source/image/mount, choose a
safe session boundary and verify fresh effective-file hashes. Preserve credentials,
conversations, pending jobs and journals. Rollback restores the prior prompt revision
and follows the same authorized reload; this source task performs no restart/deploy.

The GAAG #1 corpus also contains a **hand-authored reference-only proposal** beside
its unchanged historical snapshot, with every source comment ID preserved. Its
sizes are emitted separately; there is no historical model replay, paired Buzz
baseline or observed after-state, so no historical net behavioral savings is claimed.
The original raw evidence remains available in the test fixture, not copied into the
short proposed task/comment notices or any runtime prompt. Corpus retrieval volume
records the two actual Kaneo response text blocks; the synthetic retrieval transcripts
are explicitly modelled and are not counted as real tool-call reductions.

## Bounded command capture (AGE #60, local source only)

`node agents/scripts/bounded-command-capture.mjs --profile <absolute-approved-json> --command <id> --output <absolute-new-bundle>`
accepts exactly these three flags once each. This primitive grants no execution
permission: authority/grant/execution remain `NOT_ESTABLISHED`/`null`/`DISABLED`.
There is no installed profile, service wiring, Docker integration or live-capture
approval. Each real invocation requires separate finite owner authorization.

The externally approved, nonsecret UTF-8 JSON profile is <=16384 bytes, depth <=6,
with no BOM, duplicate/unknown keys or trailing data. Its exact keys are
`schema` (`bounded-command-capture-profile/v1`), `profileId`, `commands` (1..16).
Profile/command IDs use ASCII `[A-Za-z0-9._:-]`, length 1..128; command IDs are unique.
Each command has exactly `id`, `executable`, `executableSha256`, `argv`, `environment`,
`cwd`, `timeoutMs`, `stdoutLimitBytes`, `processModel`. Executable/cwd are normalized
absolute paths <=1024 UTF-8 bytes without traversal/NUL; SHA256 is 64 lowercase hex.
Argv has 0..32 literal strings, each <=2048 bytes, total <=8192. Environment has
0..16 exact `{name,value}` entries, unique names `[A-Z_][A-Z0-9_]{0,63}`, values
<=1024 bytes, name+value total <=4096. Strings reject NUL and unpaired surrogates.
`LD_*`, `DYLD_*`, `NODE_OPTIONS`, `NODE_PATH` are rejected. Other interpreter,
configuration and loader behavior remains the approving operator's responsibility.
Limits: timeout integer 1..10000 milliseconds; stdout cap integer 0..65536 bytes;
process model exactly `trusted-no-detached-descendants/v1`. No shell, PATH search,
environment inheritance, interpolation, plugins or caller command/limit overrides.
Stdin/stderr are discarded; raw paths/argv/environment/errors are never printed.
Only nonsecret profiles may be hashed: their SHA256 appears in evidence.

Linux/nonroot only. Explicit input ancestry must be stable, root/current-user owned,
not group/other writable, and free of symlinks. Root-owned sticky `/tmp` is allowed
only as the ancestor of private owner-controlled disposable directories. Profiles
and executables are no-follow regular single-link files; executable hashing streams
at most 128MiB with a 64KiB buffer. Ownership/mode checks and hashing do not prevent
hostile same-user/root replacement. Immutable executable/dependencies, trusted cwd,
filesystem and stable ancestry are external preconditions, not established here.
No repair, recursive host inspection, privilege/native fallback or storage qualification.

The new output directory is exclusively reserved (0700); leaves are exclusive,
no-follow 0600 files. Existing targets reject; failed attempts remain private and
bounded, without overwrite, automatic deletion, retry or resume. Retained stdout is
at most cap+1 bytes (overflow sentinel), with separate OS/stream chunk overhead;
this is not a total-RSS bound. Only complete exit-zero, closed child/finished pipe,
nonoverflow/nonlate output is persisted. A private process group is killed on
observed timeout/overflow; trusted commands must not escape/detach descendants.
This is software deadline enforcement across child, sink and finalization, not a
hard realtime watchdog under event-loop stalls or blocked filesystem/kernel calls.

Bundle files (at most five / 75264 bytes): `stdout.bin` <=65536, `manifest.json`
<=8192, `checksums.sha256` <=1024, `.complete.pending` and `COMPLETE` each <=256.
The manifest's closed keys are `schema` (`bounded-command-capture-result/v1`),
`profileDigest`, `commandId`, `status`, `child`, `sink`, `finalization`, `flags`,
`stdout`, `authority`, `grant`, `execution`. Child is exactly
`{exitCode,signalCategory,spawnFailed,closeObserved}`: exit 0..255 or null; signal
NONE/TERMINATED/OTHER/UNKNOWN or null; booleans record independent observations.
Flags are `{timeout,overflow}` booleans. Stdout is `{byteCount,digest,retained}`:
0..65536, SHA256 or null, boolean. Sink is NOT_STARTED/COMPLETE/FAILED/UNKNOWN;
manifest finalization is NOT_STARTED/PREPARED. Unknown evidence never means success.
Overall precedence: PROFILE_REJECTED, PRECONDITION_REJECTED, SPAWN_FAILED, TIMEOUT,
STDOUT_LIMIT, CHILD_FAILED, SINK_FAILED, FINALIZATION_FAILED, UNKNOWN_OUTCOME, SUCCESS.
Precondition rejections need no bundle. Independent flags/facts survive failures.

Checksums cover exact stdout and manifest bytes. The marker contains the fixed
`bounded-command-capture-complete/v1` line and checksum-file SHA256. Data and
metadata are written/synced/closed before the pending marker is atomically linked
without overwrite to COMPLETE, then output and parent directories synced/closed.
The pending/COMPLETE pair must share one inode with exactly two links; no other
aliases/extras are allowed. There is no simultaneous multifile visibility promise.
Manifest SUCCESS means a prepared candidate; COMPLETE only permits observation.
`validateBundle(dir)` is read-only: `valid` means structural/hash/source validity,
with `accepted:false`, `commitment:OBSERVED_ONLY`, `durability:UNPROVED` and
`terminalOutcome:UNKNOWN`. No bundle alone establishes timely/durable success.

`capture()` returns independent result facts plus `terminalReceipt` (null on failure).
Only after every required sync/close returns and a strict monotonic final check is
before deadline can the positive receipt be constructed. Its closed schema is
`bounded-command-capture-terminal/v1`, exact keys: `schema`, `invocationId`,
`outputAssociation`, `profileDigest`, `commandId`, `manifestDigest`, `checksumsDigest`,
`completeDigest`, `status`, `syncsCompleted`, `finalDeadlineCheck`, `authority`,
`grant`, `execution`. It is <=2048 bytes; six identity/digest fields are 64 lowercase
hex, command ID uses the profile grammar, status SUCCESS, syncsCompleted true,
finalDeadlineCheck STRICTLY_BEFORE, and the authority triple stays disabled.
Invocation ID is fresh random 32 bytes. Output association hashes the normalized
output path plus reserved directory device/inode; paths are not exposed.
The receipt is returned/printed, never written as a sixth bundle file.

`matchTerminalReceipt(dir, bytes)` validates bounded closed receipt JSON and matches
its graph/profile/command/output bindings to a newly validated bundle. Even a match
returns `accepted:false, provenance:UNVERIFIED`: digests/random IDs cannot establish
who emitted a receipt, freshness, or its association with a supervised invocation.
Independent acceptance requires this evidence AND the trusted supervising caller's
verification of the exact invocation/output and receipt provenance, plus normal
successful CLI termination and complete unambiguous transport where applicable.
Missing, negative, late, mismatched, copied/untrusted or uncertain evidence is NOT
ACCEPTED. After-link timeout/sync/close failure or interruption can leave a valid
observational graph but no positive terminal receipt. Never repair that graph.
Required successful sync returns attest only the documented filesystem assumptions,
not arbitrary storage or durable receipt availability. Exit/delivery are future
events: a caller needing an exit/delivery deadline must independently check it.
No supervisor, receipt persistence or new execution authority is implemented here.

Synthetic regression and safe suite commands run from the repository root:
`node --test agents/scripts/bounded-command-capture.test.mjs` and
`node --test agents/docker/*.test.mjs agents/scripts/*.test.mjs` respectively.
Review applicability first: existing host probes, native/DBus/socket tests, privileged
provisioning and Docker build/smoke require separate resources/authorization; omitted
checks must be reported, never relabeled as a full-suite pass. Do not install tooling
or execute a live profile to obtain validation. Independent review remains required.

## Owner Buzz communication helper (AGE #12)

`agents/scripts/buzz-agent-comms.sh` vendors the reviewed owner-installed helper
(input SHA256 `e25ce2e39cfa44582f941823d1c178d4cfa9d122223ef4450d615354dfb3272b`).
It preserves `send`, `reply`, `get`, `thread`, `search`, help, default limits,
owner-file authentication, stdin (`-`) and direct Buzz CLI receipts/exit status.
The exact target names are `dispatcher-planner`, `developer-a`, `reviewer-a` and
`host-operator`; each maps to a literal approved public key. Host Operator is pinned
to `d7b77df95ee4c3b068a67f01136ed689aad039afd33fc7aed5045708648b68a2`.
No caller target key, channel, relay, executable path or shell CLI option is added.

The owner-only host helper expects the existing Buzz executable below
`$HOME/.local/libexec/darimuri-agent-orchestration/buzz`. Existing trusted environment
settings `BUZZ_OWNER_KEY_FILE`, `BUZZ_RELAY_URL` and `BUZZ_AGENT_CHANNEL_ID` retain
installed behavior; they are owner configuration, not untrusted message options.
The owner key must be a readable mode-0600 file containing 64 lowercase hex digits
(with optional CR/LF); it is passed through the child's environment, never argv or
helper output. Do not use shell tracing or expose this environment. Child output
and diagnostics remain the Buzz CLI's responsibility; the helper does not redact
arbitrary child output or fabricate delivery evidence.

For multiline messages, pipe actual newline bytes into `send <target> -` or
`reply <target> <64-lowercase-hex-root-event-id> -`. Empty/literal messages and stdin
are passed unchanged. Replies use only the supplied valid root event ID. `get` and
`thread` retain the configured channel; `search` retains its original CLI scope.
The tests use a disposable HOME, synthetic key and mock executable, never a relay
or owner credentials: `node --test agents/scripts/buzz-agent-comms.test.mjs`.
The tracked source is mode0644: invoke it before installation with
`bash agents/scripts/buzz-agent-comms.sh <command> ...`. Tests exercise that source
and a byte-identical disposable mode0700 fixture through direct execution.
Check shell syntax with `bash -n agents/scripts/buzz-agent-comms.sh`.

This source change does not install/replace the owner helper, register/start Host
Operator, change its owner-only policy, grant host access or activate an Executor.
Installation and live owner-message acceptance need separate owner authorization.

Owner install/update/rollback (separate approval required): pin the exact reviewed
source bytes and SHA256, and the fixed owner destination
`/home/dormael/.local/bin/buzz-agent-comms`; accept no caller-selected destination. Before
any write, verify every ancestor is a real owner-controlled directory with safe
permissions and no symlinks; verify source and any existing destination are regular,
owner-owned, single-link files with the approved digest. Keep an exclusive private
backup of existing reviewed bytes, mode0700, recording its digest before update.
Stage exact bytes exclusively on the destination filesystem under an owner-private
directory, set0700, verify owner/single-link/type/mode/digest, and fsync the staged
file. Recheck ancestry and destination identity immediately before atomic rename;
fsync the parent directory and verify final0700, owner, single-link and digest.
Rollback uses the same checks/staging/atomic replacement with the approved backup
digest, never an unchecked copy. Stop on symlink, hardlink, owner, digest or staging
drift, unsafe ancestry, failed fsync/verification or ambiguous replacement; preserve
evidence and request owner recovery. These are requirements, not an installer or
proof of installation/activation; use a separately reviewed implementation that
prevents path races and concurrent writers.

The R1 stdlib installer source is `agents/scripts/install-buzz-agent-comms.py`
(mode0644). After separate owner authorization, the non-root account `dormael`
may invoke `python3 agents/scripts/install-buzz-agent-comms.py update` or
`rollback`; these are the only accepted arguments. It never runs the helper or
reads credentials, accepts no environment/CLI destination or source override,
and pins old SHA256 `e25ce2e39cfa44582f941823d1c178d4cfa9d122223ef4450d615354dfb3272b`
and adjacent tracked source SHA256
`0d63279817877f05a2e2f04e7a64840a73c2c2d834744a1652d0c5479ba189cd`.
The existing target must already be mode0700, owner-owned and single-link; this is
an update, not a fresh installation or permission repair. Root is rejected.

Linux `dir_fd`/`O_NOFOLLOW` handles check safe root/owner ancestry and anchor all
writes. Fixed private `.buzz-agent-comms-install-r1` below the destination parent
holds the persistent mode0700 `lock`, `backup`, exclusive stage, intent and completion
receipt. Nonblocking `flock` serializes cooperating installers. Files and directories
are fsynced before proceeding; identity, owner, link count, mode, digest and ancestry
are rechecked before same-filesystem atomic replacement and after readback. Rollback
requires the completed transaction's exact target identity and private backup digest/
identity, stages a separate copy and retains the original backup and receipts.

Any unexpected residue fails closed. An incomplete persisted intent, ambiguous rename,
post-intent failure, or interrupted rollback reports `OUTCOME_UNKNOWN` (exit3);
other rejection exits2. There is no automatic cleanup or retry. Even a crash before
intent persistence can leave rejected residue. Preserve the transaction directory and
request owner reconciliation; do not delete markers to retry. A completed R1 rollback
also blocks subsequent transactions. Power-loss durability depends on local Linux
filesystem fsync/rename guarantees; hostile same-UID/root writers can ignore advisory
locks or mutate checked objects and are outside this protection. This is not full
UID/trust-domain hardening or a general installer. No installation has occurred.

Run disposable, credential/network-free installer checks with
`BUZZ_INSTALLER_TEST_SCRATCH=/absolute/trusted/scratch python3 -B agents/scripts/install-buzz-agent-comms.test.py`, plus the helper's Node
tests for routing regression. Internal function arguments are test seams, not an
approved alternate-path API. Live owner installation and power-loss tests remain
separate acceptance work.

Installer tests require an explicitly supplied existing writable mode0700 directory,
owned by the test UID, outside the source checkout, with safe no-follow ancestry.
Missing/unsafe scratch fails tests rather than skipping bodies. The source checkout
may be read-only; fixtures are created only in that scratch. Production ancestry
checks are unchanged. UNKNOWN covers post-intent ExitStack cleanup and terminal
receipt write/explicit flush failures for update and rollback. A printed receipt
prefix is insufficient evidence when exit3/OUTCOME_UNKNOWN follows; no retry occurs.
