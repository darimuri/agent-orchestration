# Host Executor authority adoption prerequisite proof

Final verdict: **BLOCKED_MISSING_PREREQUISITES**

AGE #13 / Kaneo #68 (`r8voco5fipt4yzqnvh97ixr1`), job
`age13-agent-orch-dev-authority-adoption-proof-r1`.
Repository `darimuri/agent-orchestration`; exact base
`946c7bf48214449929f139a6b8d550974d876cf0`, tree `288d5b3f2de94fa162b1cbb2da952275c882a70a`.
All implementation citations refer exclusively to that immutable base. No current
host, installed runtime, account, directory, service or filesystem fact is asserted.
No probes, tests, account creation, host changes or live work were performed.

## Evidence classification and adopted package

VERIFIED means the cited immutable source establishes the stated source property,
not that it is installed or qualified. OWNER_ADOPTED means policy intent accepted
for this proof assignment; it is not implementation evidence. UNKNOWN means the
required attributable proof is absent from the inspected records and remains a
blocker. A policy and its unproven enforcement are therefore separate rows below.

Policy provenance: planner proposal Buzz event
`ecdb813222d96468b5ad92ea228ec18209719b700578a1bad381e297a61bc2b6`
in channel `e04d48c5-f100-4e75-9362-aaac11094227`; owner assignment
`1365dca120fa98d7c98421b3d899008285d16b29891a61f4d20a24c3725f162f`
and Kaneo #68 explicitly describe the package as adopted. These are attributed
policy records, NOT immutable repository proof of host enforcement. The immutable
[design](HOST_EXECUTOR_AUTHORITY_DESIGN.md) still describes a proposal and
requires adoption/proof before code; no input contract is rewritten here.

The adopted package, with values and unresolved items preserved:

| Field | OWNER_ADOPTED policy; unresolved values remain UNKNOWN |
| --- | --- |
| Design | Option B solely for status.revision/read_only/no user action, deny by default. Separate Host Executor entitlement domain, not a mirror of Gateway or Buzz rights. |
| Administrative principal | dormael, bound to authenticated owner Nostr public key `19c14c1a7d0ad6d4f273ee49a76f587c348afa9f666d72b83ae675666deefe6b`. Exact principal and expected prior revision required for administrative mutations; no agent administrator or historical-signature-only bypass. Administrative transport/authenticator implementation UNKNOWN. This public identity pin is not a credential. |
| Service identity | Dedicated nonlogin account/group `buzz-host-authority`, separate from every agent/LLM/requester identity. Numeric UID/GID UNKNOWN pending collision/custody proof. Existing UID/GID1000 backend compatibility UNPROVEN; do not run B as1000 merely to bypass it. |
| Protected roots | Root-administered immutable install root `/opt/buzz/host-executor-authority`; private state `/var/lib/buzz/host-executor-authority`, leaf0700 eventual service UID/GID, records0600. Existing producer evidence, journal and sender-fence roots stay separate/unchanged; their adopted absolute paths UNKNOWN. These are policy paths, not asserted existing directories. No provisioning authorized. |
| Source | Only `darimuri/agent-orchestration`, baseRef `main`, exact approved per-entitlement baseSha/workspaceId/sourceDigest and artifact/runtime/clock pins. No floating main resolution, caller paths, extra operations or automatic refresh. Installed source directory/build/runtime pins UNKNOWN. Design merge is proposal reference, not permanent workload SHA. |
| Peer | Only separately identified Host Operator caller; authenticated inbound kernel peer identity plus protected endpoint/install binding and B policy generation. Reject unspecified peers. Caller UID/GID, endpoint/custody UNKNOWN; a frame hash, Buzz identity or client-side peer check cannot supply them. |
| Entitlement domain | B sole writer of B-local job/lease scope, requester membership, owner permission, enablement and revocation. Kaneo status, Gateway jobs and Buzz membership are references only; they do not automatically grant/revoke B rights. Immediate external revocation would require all relevant writers integrated into a common protocol first. |
| Revocation | Authenticated owner → B revoke of exact entitlement/policy scope with expected prior revision → same serializer/durable publication as commitment → ack/readback. No polling, direct file edits or receiver revoke cache. Immediate means ordered at B acknowledged durable revoke; already committed bounded attempts retain merged contract semantics. |
| Continuity | No verified independent monotonic anchor known. Fail closed: no reopening an established installation after restart, unknown boot, missing state or unproved continuity; no root rotation/reset to regain authority. Any later anchor/coupling needs separate proof. Hash/time floor on same rollbackable storage is insufficient. |
| Host durability | UNKNOWN. Independent intended-host/filesystem/storage proof required for ownership/isolation, exclusive create/rename, file/directory sync/close/readback, quarantine, continuity and power-loss limits. Source fault tests do not qualify a host. |

Adoption authorizes policy intent and preparation of prerequisite proof only. It
does not authorize code, provisioning, grants/revokes, credential installation,
authority/receiver/socket activation, host tests, deployment or live acceptance.

## Prerequisite and missing-evidence matrix

Every UNKNOWN row includes its smallest next evidence slice. All proposed paths
below are future review allowlists, not modifications or execution authorized now.
Proof artifacts may contain sanitized attributed facts, never credentials.

| Prerequisite / status | Immutable evidence and conclusion | Exact missing evidence and smallest later allowlist |
| --- | --- | --- |
| Dedicated identity policy — OWNER_ADOPTED | Named nonlogin account/group above. Numeric IDs intentionally unspecified. | No numeric assignment or installed state inferred. |
| Existing backend identity constraint — VERIFIED | [host-operator-auth/cgroup-revision-supervisor.mjs:30–49](https://github.com/darimuri/agent-orchestration/blob/946c7bf48214449929f139a6b8d550974d876cf0/agents/host-operator-auth/cgroup-revision-supervisor.mjs#L30-L49) requires configured uid and real/effective UID/GID1000, fixed host-operator.service, exact runtime path/version/hash, protected roots and inventory. | This is a code requirement, not a report of current service identity/version. |
| Dedicated identity/backend compatibility — UNKNOWN | The existing constructor cannot directly run under a distinct numeric UID/GID. The issuer also requires configured uid==process.getuid(): [host-operator-auth/supervised-revision.mjs:33–46](https://github.com/darimuri/agent-orchestration/blob/946c7bf48214449929f139a6b8d550974d876cf0/agents/host-operator-auth/supervised-revision.mjs#L33-L46). A symbolic account name does not resolve this. | Need approved collision-free identity attribution, custody/access matrix and exact cross-identity execution model preserving pins and claims without UID1000 fallback. Smallest next slice: NEW agents/HOST_EXECUTOR_AUTHORITY_IDENTITY_COMPATIBILITY_PROOF.md only. Any backend/native/service code allowlist must be derived there; no broad “change UID” authorization. |
| Existing sole producer claim — VERIFIED | [host-operator-auth/revision-evidence.mjs:80–109](https://github.com/darimuri/agent-orchestration/blob/946c7bf48214449929f139a6b8d550974d876cf0/agents/host-operator-auth/revision-evidence.mjs#L80-L109): exclusive evidence.lock, persist/readback claim before branded handle, runId/intent/request/descriptor/deadline/issuer binding, immutable completion lookup. [host-operator-auth/supervised-revision.mjs:63–78](https://github.com/darimuri/agent-orchestration/blob/946c7bf48214449929f139a6b8d550974d876cf0/agents/host-operator-auth/supervised-revision.mjs#L63-L78) calls reserveAttempt once. | Producer dedup is implemented source behavior; it is not current authorization commitment or host durability evidence. |
| Claim access under dedicated identity — UNKNOWN | Store uid must equal current process and private roots must match it; [host-operator-auth/revision-evidence.mjs:65–77](https://github.com/darimuri/agent-orchestration/blob/946c7bf48214449929f139a6b8d550974d876cf0/agents/host-operator-auth/revision-evidence.mjs#L65-L77) checks private leaf ownership/mode0700 and ancestor custody, files0600. Existing store cannot simply be opened under another identity. | Need adopted actual evidence/journal/fence roots, writer/reader/agent ACL matrix and issuer ownership model; prove no agent write access, shared writable mount, group-readable relaxation or second claim namespace. Smallest next slice: NEW agents/HOST_EXECUTOR_AUTHORITY_CLAIM_CUSTODY_PROOF.md. Stop before chown/ACL/migration/code. |
| Common lock order design — OWNER_ADOPTED | [HOST_EXECUTOR_AUTHORITY_DESIGN.md:75–113](https://github.com/darimuri/agent-orchestration/blob/946c7bf48214449929f139a6b8d550974d876cf0/agents/HOST_EXECUTOR_AUTHORITY_DESIGN.md#L75-L113) proposes B → journal inspection(released) → evidence(released), transaction-scoped facts, claim-before-decision and original one-shot issuer continuation. | Design intent only; retain no second ledger/reservation. |
| Lock order/one-claim integration implementation — UNKNOWN | [scripts/host-operator-journal.mjs:151–169](https://github.com/darimuri/agent-orchestration/blob/946c7bf48214449929f139a6b8d550974d876cf0/agents/scripts/host-operator-journal.mjs#L151-L169) is non-consuming inspection. Existing issuer inspect/reserve/inspect/Promise run is not one authority transaction. No B serializer exists in these seams. | Need exact call graph showing non-reentrant currentJob read view, all mutation paths, no inverse lock edges/bypass, S0–S6 crash handling, and multiprocess proof. After custody/adoption gates, proposed source slice only: NEW agents/host-operator-auth/executor-authority.mjs; agents/host-operator-auth/supervised-revision.mjs; NEW agents/scripts/host-operator-executor-authority.test.mjs; agents/scripts/host-operator-supervised-revision.test.mjs. No store API edits unless separately reviewed; never reserve in receiver then unchanged issuer. |
| Protected roots policy — OWNER_ADOPTED | Exact install/state paths and modes above; existing evidence/journal/fence roots stay distinct. | Policy does not establish actual ancestry/ownership/mount custody. |
| Protected roots deployment — UNKNOWN | Source protectedDirectory validates caller-selected root/ancestors, not deployment selection; cgroup backend separately hard-pins1000. | Need immutable owner-attributed install/state/evidence/journal/fence mapping, ownership/permissions, ancestry and writable-mount threat matrix including agents, admin and service. Smallest next slice: NEW agents/HOST_EXECUTOR_AUTHORITY_ROOT_CUSTODY_PROOF.md; future finite evidence collection requires separate authorization. No directory/service/account creation. |
| Source policy — OWNER_ADOPTED | Exact repo/main/per-entitlement immutable pins above. No dispatch-time floating ref. | The approved design base is not an installed workload pin. |
| Source/runtime/artifact deployment pins — UNKNOWN | [host-operator-auth/cgroup-revision-supervisor.mjs:33–49](https://github.com/darimuri/agent-orchestration/blob/946c7bf48214449929f139a6b8d550974d876cf0/agents/host-operator-auth/cgroup-revision-supervisor.mjs#L33-L49) verifies runtime/worker/helper/manager, exact installed closure; [host-operator-auth/supervised-revision.mjs:28–45](https://github.com/darimuri/agent-orchestration/blob/946c7bf48214449929f139a6b8d550974d876cf0/agents/host-operator-auth/supervised-revision.mjs#L28-L45) validates issuer/worker artifacts and source binding. | Need attributable installed source absolute directory, workspaceId/sourceDigest/baseSha, full runtime/build and artifact manifest, clockId, install custody and compatibility with dedicated identity. Smallest slice: NEW agents/HOST_EXECUTOR_AUTHORITY_ARTIFACT_PROOF.md. No rebuild/refresh or relaxing existing pins. |
| Sender transport checks — VERIFIED | [host-operator-auth/executor-ipc-transport.mjs:18–48](https://github.com/darimuri/agent-orchestration/blob/946c7bf48214449929f139a6b8d550974d876cf0/agents/host-operator-auth/executor-ipc-transport.mjs#L18-L48) obtains trusted binary/digest/endpoint/peerUid/generation/expiry and checks socket owner/mode/identity; [host-operator-auth/native/executor-ipc-transport.c:54–57](https://github.com/darimuri/agent-orchestration/blob/946c7bf48214449929f139a6b8d550974d876cf0/agents/host-operator-auth/native/executor-ipc-transport.c#L54-L57) checks expected remote SO_PEERCRED. | Outbound client authentication does not establish inbound caller authentication. |
| Inbound caller/endpoint pins — UNKNOWN | No selected B inbound identity/endpoint is established by those sender checks; policy explicitly leaves values unknown. | Need owner-attributed caller identity, endpoint absolute path/custody, protected parent/socket/install/generation binding and inbound peer-verification implementation/threat proof. Smallest slice: NEW agents/HOST_EXECUTOR_AUTHORITY_INBOUND_PEER_PROOF.md. Receiver/listener/transport implementation excluded until a separately approved exact allowlist; no invented socket path or numeric identity. |
| Restart prohibition policy — OWNER_ADOPTED | Package above chooses no reopening established installation absent proved continuity; [HOST_EXECUTOR_AUTHORITY_DESIGN.md:137–163](https://github.com/darimuri/agent-orchestration/blob/946c7bf48214449929f139a6b8d550974d876cf0/agents/HOST_EXECUTOR_AUTHORITY_DESIGN.md#L137-L163) requires same roots and independent rollback anchor or blocked restart. | This is the adopted alternative to an unproven anchor, not a claim that restart can safely proceed. |
| Continuity/restart enforcement — UNKNOWN | Existing inode/hash/time checks live in process or rollbackable files; design explicitly says those cannot prove rollback resistance. | Need trusted identification of first/established installation and boot, enforcement that cannot forget establishment after rollback/missing state, denial on restart/partial state, no reset/root rotation. If choosing anchor later: identify independent monotonic anchor and atomic/fail-closed state coupling. Smallest slice: NEW agents/HOST_EXECUTOR_AUTHORITY_CONTINUITY_PROOF.md. No anchor/boot path invented; no automatic lock cleanup or restart permitted. |
| Persistence operations — VERIFIED | Evidence store lines90–91 file/dir sync, close, rename/readback; [scripts/host-operator-revision-evidence.test.mjs:19–24](https://github.com/darimuri/agent-orchestration/blob/946c7bf48214449929f139a6b8d550974d876cf0/agents/scripts/host-operator-revision-evidence.test.mjs#L19-L24) contains fault/crash fixtures. | Source/test presence only; none executed. SIGKILL is not power-loss proof; existing fixture list does not establish every close failure. |
| Intended-host durability/power-loss boundary — UNKNOWN | No intended-host/filesystem/storage qualification record supplied in the inspected inputs. Store operations express assumptions, not device guarantees. | Need immutable attributed host/storage/filesystem/mount/durability configuration and finite independent qualification covering write/short-write/sync/file-close/dir-close/rename/readback/ack loss/quarantine, cross-store and continuity ordering, power-loss assumptions and excluded failure model. Smallest slice: NEW agents/HOST_EXECUTOR_AUTHORITY_HOST_DURABILITY_PROOF.md. Actual probes/power-loss experiments need separate finite authorization; no code or host work now. |
| Administrative provenance enforcement — UNKNOWN | [host-operator-auth/authorization.mjs:40–61](https://github.com/darimuri/agent-orchestration/blob/946c7bf48214449929f139a6b8d550974d876cf0/agents/host-operator-auth/authorization.mjs#L40-L61) verifies owner event and injected exact facts; historical event is not current administrative write authentication. No implemented B administrative writer is identified by the capability input. | Need immutable authentication/expected-prior-revision replay policy and all grant/revoke mutation paths joining B serializer for B-local facts. Smallest slice: NEW agents/HOST_EXECUTOR_AUTHORITY_ADMIN_PROVENANCE_PROOF.md. External jobs/membership stay references; no new API/schema/authenticator implementation authorized here. |

## Safety implications and bounded follow-up

The matrix establishes source constraints and adopted policy; it does not prove a
runnable package. Dedicated identity, one-claim ownership and UID1000 supervisor
cannot be reconciled by broadening agent permissions, running B as1000, granting
group access, reconstructing a serialized handle or making a second store. The
compatibility/custody proofs must precede selecting any implementation mechanism.

The proposed proof-file allowlist above is a set of separate smallest evidence
slices, each requiring a new bounded assignment; it is not permission to create
all files at once. Read-only repository references may be used, but external or
host evidence must be explicitly attributed to immutable records before VERIFIED.
UNKNOWN is not filled by a successful synthetic fixture or a human policy choice.
No source code slice may begin immediately under this assessment.

Cross-store requirements remain those of the unchanged design: sole existing
producer claim before authority decision, durable common order with revocation,
no launch on uncertain write/sync/close/ack, original live one-shot only, orphan
claim consumes without launch, readback never reconstructs rights, restart never
relaunches. Independent multiprocess/revoke-first/commit-first/crash schedules are
still future proof obligations. There is no authority ledger implementation here.

Preserve the original 5000ms execution budget and every cap in the receiver contract;
settlement wait is not a renewed execution allowance. UNKNOWN/no-resend survives
lost replies, partial state, stale lock, clock equality/regression and rollback.
No cleanup/eviction/reset exception is approved. Intended-host durability and actual
supervisor settlement remain distinct gates from documentary adoption.

Required next action: independently review this exact document; owner then selects
the smallest missing-evidence task, beginning with identity/backend and claim-custody
compatibility. Preserve all UNKNOWNs until attributable evidence exists. A later
implementation assignment must enumerate its exact base and allowed paths after
these prerequisites are proven, without treating document approval as activation.

Final verdict: **BLOCKED_MISSING_PREREQUISITES**
