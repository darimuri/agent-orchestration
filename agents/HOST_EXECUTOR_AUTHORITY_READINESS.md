# Consolidated Host Executor authority readiness

Verdict: **BLOCKED**. Named blockers: identity, claim_custody, roots, pins,
inbound_admin, continuity, durability, model_adoption. Ready only for independent
review of this dossier; no host collection, code, provisioning or activation is
released by that statement.

AGE #13 #69 / Kaneo `qqp1aqflg3l24ujnqdh9e2p3`; job
`age13-agent-orch-dev-authority-readiness-r1`. Immutable repository base
`98a643a1a5ed19d90f70c9a82edb3a38e52181b8`, tree `a063f77f88bcaeb6076f1f0c1e287580fe5d9fdd`. This dossier and the adjacent
[manifest](tests/host-operator/authority-readiness-manifest.json) are the sole new
files. Existing contracts remain unchanged. Manifest version1 is inert plan/data,
not runtime config, a command runner or permission to execute. No tests/probes ran.

## Integration decision

Propose one dedicated-identity stack: owner administrative principal → authenticated
B-local mutation handler → B common cross-process serializer → issuer in the SAME
B process → exactly one existing reserveAttempt → native supervisor CHILD under
the SAME dedicated identity → worker → issuer validates settlement → existing
store publish(handle) → bounded terminal evidence/journal verification. Host
Operator/Buzz callers are outside this process and submit untrusted requests only.
Admin and request entry points are conceptual future authenticated interfaces;
no endpoint or listener is selected or created here.

The authority process alone constructs the issuer/store. It owns the live branded
publication handle; the child receives the existing bounded spec, never that handle.
No service outside that process can reconstruct it from runId/JSON. The existing
claim namespace is the sole reservation; B decision references its tuple/runId,
not another attempt allocation. Retain consumed claims through all faults/restart.
No parallel store, proxy reservation or receiver-pre-reserve plus unchanged issuer.

This is a proposed IMPLEMENTATION MODEL, requiring owner acceptance beyond prior
option-B policy adoption. Current [backend](https://github.com/darimuri/agent-orchestration/blob/98a643a1a5ed19d90f70c9a82edb3a38e52181b8/agents/host-operator-auth/cgroup-revision-supervisor.mjs#L16-L49) hard-pins1000 and
host-operator.service; [native identity](https://github.com/darimuri/agent-orchestration/blob/98a643a1a5ed19d90f70c9a82edb3a38e52181b8/agents/host-operator-auth/native/revision-supervisor-protocol.h#L1-L17) defaults RS_UID1000
and [native entry](https://github.com/darimuri/agent-orchestration/blob/98a643a1a5ed19d90f70c9a82edb3a38e52181b8/agents/host-operator-auth/native/revision-supervisor.c#L457-L465) checks real/effective UID/GID. These
constraints cannot coexist unchanged with the dedicated identity. Retarget the
entire execution identity in a later reviewed build/backend slice; do not run B as
1000 or introduce a privileged UID1000 intermediary. Numeric UID/GID and the future
service unit identity remain UNKNOWN, not caller parameters. Dedicated UID/GID may
require distinct explicit build pins: the existing native code couples both to
RS_UID, so no numeric equality is silently assumed. Identity binding changes are
not wire-schema expansion and must retain every existing peer/artifact/FD/cgroup
check. Owner-approved immutable build policy must reject missing identity pins;
request arguments cannot select them. [Build seam](https://github.com/darimuri/agent-orchestration/blob/98a643a1a5ed19d90f70c9a82edb3a38e52181b8/agents/scripts/build-host-operator-supervisor.mjs#L1-L30).

Rejected: broad/group agent access to state; sharing branded handles across a
broker; authority under1000 as compatibility shortcut; a second claim namespace;
floating runtime/artifact upgrades. A split UID1000 broker would need a different
reviewed protocol and proof and is not selected. Root-administered install custody
must also reconcile existing service-owned artifact checks: explicit immutable
root-owned code + service read/execute policy requires targeted verifier changes,
not writable installed code or recursive ownership relaxation.

## Evidence and ownership

VERIFIED is source behavior only. OWNER_ADOPTED is attributed policy in the merged
[adoption proof](https://github.com/darimuri/agent-orchestration/blob/98a643a1a5ed19d90f70c9a82edb3a38e52181b8/agents/HOST_EXECUTOR_AUTHORITY_ADOPTION_PROOF.md#L1-L110); UNKNOWN is missing deployment/integration
proof. Neither classification asserts an installed-host fact. All source IDs,
blobs and line ranges are pinned in manifest.sources.

| Object | Proposed trusted writer / readers | Agent/admin access and status |
| --- | --- | --- |
| Administrative grants/revokes | Authenticated dormael principal pinned by adopted public identity; B writer only | Admin submits validated mutations, no direct state edits. Agents/requesters no write. Provenance authenticator UNKNOWN. |
| Authority state/serializer | Dedicated B process, cross-process exclusive domain | Private state0700/records0600 policy; no agent/group/mount write. Enforcement UNKNOWN. |
| Existing claim/evidence store | Issuer within B; publication/readback through same protected API | No ownership sharing. Actual current root/owner and safe existing-state transition UNKNOWN. Existing consumed namespace cannot be rotated/reset to make B start. |
| Journal | Trusted in-process journal API with pending-intent validation | Private custody; no agent direct access. Actual mapping/compatible writer custody UNKNOWN. |
| Sender fence | Existing sender owner, separate namespace | B does not acquire, reset or reuse permanent sender barrier. Mapping UNKNOWN. |
| Installed code/runtime/helper | Root-administered immutable install; B reads/executes; child bounded FDs | Admin deployment separate authorization; B/agents cannot rewrite artifacts. Actual build/owner compatibility UNKNOWN. |
| Source workspace | Pinned protected read-only workload source | No caller-selected root or dispatched floating main. Actual source mapping UNKNOWN. |
| Terminal result | Existing verifier/store publish path | Caller receives bounded ref/digest, never raw proof authority or launch capability. |

Policy roots only: `/opt/buzz/host-executor-authority` and
`/var/lib/buzz/host-executor-authority`. Dedicated symbolic account/group
`buzz-host-authority` remains OWNER_ADOPTED; numeric identities unknown. Evidence,
journal, fence, source roots and endpoint remain null in the manifest. They cannot
be filled with invented paths. Existing [store checks](https://github.com/darimuri/agent-orchestration/blob/98a643a1a5ed19d90f70c9a82edb3a38e52181b8/agents/host-operator-auth/revision-evidence.mjs#L65-L109) require
current uid equality/private ownership and prevent casual cross-UID opening.
One-time custody transition, if needed for existing state, is a separate approved
provisioning action preserving all consumed claims; no migration is authorized now.

## Administrative, source and inbound provenance

B-local task/job/lease, membership, owner permission, enablement and revocation are
owned solely by B's adopted writer. Buzz membership/Gateway jobs/Kaneo columns are
references, not automatic grants/revokes. Admin mutations require exact adopted
principal authentication, bounded operation/scope, expected prior authoritative
revision, retained replay identity and strict expiry. Duplicate mutation readback
may describe the same durable outcome, never repeat an effect with a stale revision.
Historical owner signatures and [matching injected facts](https://github.com/darimuri/agent-orchestration/blob/98a643a1a5ed19d90f70c9a82edb3a38e52181b8/agents/host-operator-auth/authorization.mjs#L27-L61) alone
cannot establish current write authority. Authenticator/admin endpoint implementation
and installed caller pins remain UNKNOWN; no credentials are requested.

Read-only dispatch independently checks retained owner event and exact request,
descriptor, intent, source/workspace/artifacts, policy/peer/generation and original
deadline from the merged contract. Runtime executable, compiler/build output,
issuer/worker/helper/manager closure and clockId must have owner-approved immutable
pins from installation custody; existing source constants are not deployed values.
No hash/UID/clock identifier is invented in this package. Runtime update is not
bundled into identity retargeting. If existing pinned runtime is unsuitable, stop
for explicit model/pin revision rather than weakening checks.

Inbound Host Operator kernel peer identity and protected endpoint/install binding
are mandatory and separate from owner administrative authentication. Existing
[transport](https://github.com/darimuri/agent-orchestration/blob/98a643a1a5ed19d90f70c9a82edb3a38e52181b8/agents/host-operator-auth/executor-ipc-transport.mjs#L18-L48) and [native peer check](https://github.com/darimuri/agent-orchestration/blob/98a643a1a5ed19d90f70c9a82edb3a38e52181b8/agents/host-operator-auth/native/executor-ipc-transport.c#L54-L57)
verify the sender's remote peer; they do not authenticate a new inbound B caller.
Caller numeric identity, endpoint and authenticator must be attributed before an
inbound implementation task can be scoped; current implementation allowlist does
not include receiver/listener/transport changes.

## Common order, single claim and failure states

Lock order: B serializer → journal inspection/release → existing evidence
reservation/release → B decision persistence/ack → release B → one live run
continuation. There is never a journal/evidence → B edge, recursive B acquisition
from currentJob, or lock held across supervisor execution. A transaction-scoped
read view supplies authoritative facts during inspection. All B grant/revoke/
enablement/membership/lease writes enter this same serializer; direct issuer calls
outside B cannot bypass it. [Journal](https://github.com/darimuri/agent-orchestration/blob/98a643a1a5ed19d90f70c9a82edb3a38e52181b8/agents/scripts/host-operator-journal.mjs#L151-L169) and
[issuer](https://github.com/darimuri/agent-orchestration/blob/98a643a1a5ed19d90f70c9a82edb3a38e52181b8/agents/host-operator-auth/supervised-revision.mjs#L33-L111) do not implement this common order today.

| State | Required retained state / outcome |
| --- | --- |
| S0 validate under B | Exact tuple, active grant, journal pending intent and original deadline; no claim yet. Proven pre-effect deny invokes nothing. |
| S1 claim persistence | Existing lock/temp/claim may exist. Any write/short-write/fsync/file-close/rename/directory-sync/close/readback/unlock failure: no launch, retain UNKNOWN/no resend. |
| S2 claim confirmed | One runId and live publication handle; no decision yet. Revoke/expiry/crash consumes claim without launch. |
| S3 decision persistence | Existing claim confirmed; exact bound B decision uncertain until full durable protocol succeeds. Failure quarantines common domain; never overtake an uncertain revision. |
| S4 decision confirmed, ack/release pending | Only full persistence, readback, descriptor closes and release confirmation permit internal ack. Any uncertainty suppresses invocation even if readable commitment exists. |
| S5 internal one-shot consumed | Original issuer continuation checks remaining deadline/artifacts then invokes at most once; crash before/after call remains UNKNOWN. No restarted/readback continuation. |
| S6 terminal evidence | Existing handle publishes verified bounded evidence. Late/unsettled/faulted result remains UNKNOWN; terminal readback never frees claim/fence or authorizes resend. |

Linearization is confirmed file persistence/close, rename, parent sync and readback
under common B order as required by [design](https://github.com/darimuri/agent-orchestration/blob/98a643a1a5ed19d90f70c9a82edb3a38e52181b8/agents/HOST_EXECUTOR_AUTHORITY_DESIGN.md#L75-L163); pre-rename validation
alone is insufficient. Revoke-first denies commitment with zero invocation;
commit-first permits only original bounded attempt (possibly zero). No recovered
launch rights from readable decision/claim; missing/mismatched reference quarantines.
An authority decision is authorization history referencing the claim, never a
second reservation/store. Uncertain ack is never “not executed”.

## Continuity and bounds

Restart refusal must be enforced outside rollbackable B files: trusted owner
launcher/establishment custody must distinguish first launch from all restarts,
unknown boot and missing/rolled-back established state. No automatic restart,
root rotation, stale-lock cleanup or new namespace. A mere disk flag/bootId string
is not that proof. No independent anchor or launcher implementation is evidenced;
continuity is a hard blocker. Proposed model is single-start only; if owner cannot
supply independently protected establishment custody, no first-live activation
or reopening is permitted. A later anchor would need explicit state-coupling fault
proof and independent approval, not a new in-process timestamp.

now==deadline or monotonic budget exhaustion/regression denies launch. Time spent
on locks/sync/ack counts against the original5000ms; owner-event and grant must cover
that deadline. Restart never compares monotonic readings across boots to resume.
Supervisor settlement wait1..60000ms is separate, no extension. Preserve request
16384/response8192 bytes, four-byte framing/depth8/nodes256/string budget16384,
8197 read iterations; input8192, stdout/stderr4096 each, descriptor output4096;
128 claims/128 objects/256 files, object bytes4194304 excluding claim bytes;
claim8192/bundle32768/proof and boundary8192/result4096; journal128 entries/
1048576 bytes; facts4096 bytes/age60000ms/strict expiry; sender4096 memory IDs and
two permanent8192-byte namespace entries. Preserve proposed B state caps in the
merged design (128 retained grant/decision slots,32768-byte full snapshot, fixed
state plus one temp/lock). No eviction/reset/fairness promise. Source cap checks
are existing evidence, not a power-loss durability qualification.

## Two exact future allowlists

### Implementation paths and obligations — not permission

Manifest implementation_allowlist is normative, complete for the proposed offline
core/backend slice, and contains these exact paths:

- `agents/host-operator-auth/executor-authority.mjs` (new): B-local authenticated admin revisions, common serializer, exact-intent claim-before-decision coordination, strict startup refusal and readback without launch rights.
- `agents/host-operator-auth/supervised-revision.mjs` (modify): Issuer keeps existing store and branded handle, makes exactly one reserveAttempt under B, one-shot live run continuation; no bypass or reopened launch.
- `agents/host-operator-auth/cgroup-revision-supervisor.mjs` (modify): Dedicated identity/service/artifact custody pins instead of implicit1000; no caller-selected UID or runtime refresh; retain cgroup/settlement checks.
- `agents/host-operator-auth/native/revision-supervisor-protocol.h` (modify): Production identity pin must come from approved reproducible build input, no silent default1000; no wire expansion.
- `agents/host-operator-auth/native/revision-supervisor.c` (modify): Preserve real/effective UID/GID, artifact/FD/cgroup/clock/settlement enforcement under selected dedicated identity; no privilege transition.
- `agents/scripts/build-host-operator-supervisor.mjs` (modify): Require approved bounded identity build pin and emit attributable artifact provenance; no install, arbitrary compiler flags or runtime pin relaxation.
- `agents/scripts/host-operator-executor-authority.test.mjs` (new): Multiprocess common ordering, every S0-S6 persistence/close/ack fault, replay/substitution, continuity refusal and one-claim counts.
- `agents/scripts/host-operator-supervised-revision.test.mjs` (modify): Integrated sole reservation and one supervisor invocation, UNKNOWN/no-resend, deadlines and no bypass.
- `agents/scripts/host-operator-cgroup-supervisor.test.mjs` (modify): Wrong identity/service/build pins fail; dedicated policy path retains all closure/cgroup limits.
- `agents/scripts/host-operator-native-supervisor.test.mjs` (modify): Production build rejects missing/invalid identity pin; preserve native fault/settlement assertions.
- `agents/tests/host-operator/native-supervisor.test.c` (modify): Pinned identity substitutions, FD/cgroup/clock/crash boundary fixtures; synthetic classification retained.

No evidence store API, protocol wire fields, receiver/listener/transport, service
unit, deployment/runtime/credential configuration or source pin refresh is in this
list. If the model requires another path, stop for an amended bounded assignment.
Core implementation depends on identity/custody/pin/continuity/model decisions;
host qualification alone cannot supply code correctness. Before any implementation
handoff, run the repository-required full package checks at exact candidate SHA
under a separately authorized task, with native/JS tests and independent review.
Those checks were neither run nor claimed here.

### Intended-host qualification command/path allowlist — not permission

Manifest host_qualification_plan contains the exact eight argv entries (no shell,
placeholders, globs, path discovery substitution, command fallback or privilege
escalation). B1 may be proposed as one finite run only after owner selects host,
trusted collector/executable pins and immutable evidence sink. Absolute executable
names below are planned invocation paths, not claims they exist on the host.

- `identity_user`: `["/usr/bin/getent", "passwd", "buzz-host-authority"]`. Read-only identity evidence; no file contents.
- `identity_group`: `["/usr/bin/getent", "group", "buzz-host-authority"]`. Read-only identity evidence; no file contents.
- `install_metadata`: `["/usr/bin/stat", "--printf=%n|%F|%u|%g|%a|%d|%i\\n", "--", "/opt/buzz/host-executor-authority"]`. Read-only roots evidence; no file contents.
- `state_metadata`: `["/usr/bin/stat", "--printf=%n|%F|%u|%g|%a|%d|%i\\n", "--", "/var/lib/buzz/host-executor-authority"]`. Read-only roots evidence; no file contents.
- `install_ancestry`: `["/usr/bin/namei", "-l", "--", "/opt/buzz/host-executor-authority"]`. Read-only roots evidence; no file contents.
- `state_ancestry`: `["/usr/bin/namei", "-l", "--", "/var/lib/buzz/host-executor-authority"]`. Read-only roots evidence; no file contents.
- `install_mount`: `["/usr/bin/findmnt", "--json", "--target", "/opt/buzz/host-executor-authority", "--output", "TARGET,SOURCE,FSTYPE,OPTIONS"]`. Read-only durability evidence; no file contents.
- `state_mount`: `["/usr/bin/findmnt", "--json", "--target", "/var/lib/buzz/host-executor-authority", "--output", "TARGET,SOURCE,FSTYPE,OPTIONS"]`. Read-only durability evidence; no file contents.

NSS lookup may contact configured external services; owner must approve that effect
or reject those entries. stat/namei/findmnt inspect only already-adopted policy
roots; absent roots/accounts yield UNKNOWN and stop dependent phases, not creation.
Metadata collection cannot prove full agent isolation, installed artifact content,
admin/inbound enforcement or durability. Unknown existing evidence/journal/fence/
source/endpoint paths receive NO commands until attributed and specifically approved.

One invocation per entry; max5s wall/2s CPU/64MiB memory per command, at most8 live
processes including runner, total60s wall,16KiB output each/128KiB total, zero target
disk writes, no new listeners. A trusted runner must enforce ceilings and kill the
whole group on failure; none is implemented or assumed here. Missing executables,
unknown runner/executable provenance, attribution gap, nonzero exit, unexpected
symlink/mount/owner, timeout, truncation or ceiling breach stops dependent work and
preserves UNKNOWN. No retries broaden the allowlist.

Approved disposable paths: **empty set**. Approved disposable test commands:
**empty set**. B2 is therefore BLOCKED, not a template with placeholder commands.
An exact disposable host/device/path and reviewed bounded test program/resource
plan must first be attributed and explicitly approved in a later manifest revision.
This avoids inventing a root or presenting destructive work as approved. Host-root
isolation tests requiring privileges, writes, cgroups or power interruption cannot
be smuggled into B1. Implementation-dependent tests await reviewed implementation.

Evidence sink is UNKNOWN and no execution is ready until it is selected. Retain
exact argv/executable pins/base/host/collector/time, exit/signal and bounded sanitized
output plus digest in an owner-approved immutable sink; never write evidence into
live authority/store/journal/fence/source roots. No credentials, environment dumps,
private account databases or uncontrolled logs. Stop rather than silently truncate
or infer a missing record from a failed command. Retention and cleanup policy must
be approved with the sink; uncertain attempt/state artifacts are never deleted.

Durability qualification must eventually cover every short write, file/dir sync,
file/dir close, rename, readback, lock release and acknowledgment failure, concurrent
processes, both revoke orders, stale/copied tuple/handle, S0–S6 crash points, expiry
equality/regression, missing/partial state and single/both-store rollback. File
operations and synthetic fault/SIGKILL tests can prove code handling only. Actual
power-loss guarantees require attributable filesystem/mount/device/cache/flush
assumptions and a separately approved isolated host/device qualification program;
no power-loss experiment on the intended live host is authorized. Unqualified
storage failure model stays UNKNOWN and blocks activation.

## Dependency gates and next action

A independent review/owner model decision → separately authorized B1 metadata run
→ resolve identity/custody/source/inbound/continuity decisions → exact offline
implementation assignment and independent code verification → separately approved
B2 disposable qualification once its target/test program exists → provisioning
readiness evidence → separate provisioning and finite Buzz live-acceptance approval.
Independent evidence tasks may overlap, but none bypasses a dependency. B can stay
one task with sequential acceptance gates and stop before unapproved phases.

This dossier supersedes no contract and creates none of the eight suggested proof
files. Required unresolved decisions are enumerated by matching IDs in the manifest.
A validator must fail closed on unsupported version, wrong source blobs/base, invented
installed fields, unknown classifications, wildcard/placeholder commands, missing
dependencies, unauthorized tests, or a READY verdict while required UNKNOWNs remain.
No successful document review is host qualification or code/activation authorization.
Existing [fault/crash test source](https://github.com/darimuri/agent-orchestration/blob/98a643a1a5ed19d90f70c9a82edb3a38e52181b8/agents/scripts/host-operator-revision-evidence.test.mjs#L16-L24) was read as source only, never executed.

Final verdict: **BLOCKED** (identity, claim_custody, roots, pins, inbound_admin,
continuity, durability, model_adoption). Next safe action is independent review and
owner selection of the dedicated-stack model and finite evidence-collection scope.
