# Host Executor authorization authority design contract

Status: proposed design B; owner adoption and independent review required before code.
AGE #13 / Kaneo #67 (`ky5434iwfuywg77fl2n8s1tm`), job
`age13-agent-orch-dev-authority-design-r1`, repository `darimuri/agent-orchestration`.
Exact analysis base: `0d3cf5bdfeb2d4bca01660b969c46bcb52a61e92`, tree
`e131374fe333789459d56de5d6707e350c55da73`. All source links below use this base.
Inputs: [receiver commitment contract](HOST_EXECUTOR_RECEIVER_COMMIT_CONTRACT.md)
and [capability assessment](HOST_EXECUTOR_AUTHORITY_CAPABILITY.md), unchanged.
Normative future requirements below describe no currently implemented authority.
No code, tests, schema, transport, listener, runtime or deployment is authorized.

## Choice and adoption boundary

| Option | Evidence and cost | Decision |
| --- | --- | --- |
| A: extend existing control authority | Would require an immutable implementation identifying actual currentJob writers, all revocation paths, shared serializer and durable commit/readback integration. The capability assessment finds these UNKNOWN/UNSUPPORTED; [host-operator-auth/authorization.mjs:27–61](https://github.com/darimuri/agent-orchestration/blob/0d3cf5bdfeb2d4bca01660b969c46bcb52a61e92/agents/host-operator-auth/authorization.mjs#L27-L61) accepts a callback, not a ledger owner. | Not selected. No external service is assumed to supply this capability. Reconsider only with exact repository/ref and mutation/commit evidence. |
| B: narrow Host Executor authorization authority | A new, explicitly adopted owner-controlled authority solely for fixed status.revision entitlements. Requires authoritative writer custody and the common order specified here; it cannot claim to mirror another system's current rights through cached facts. | Proposed, not adopted or implemented. Existing BLOCKED_MISSING_AUTHORITY remains true. |

Owner adoption must explicitly name the administrative principal, isolated service
identity, protected install/state roots, source and peer policy, authoritative
entitlement domain, revocation route and rollback-detection anchor. No numeric UID,
credential, external service, filesystem durability qualification or existing
Gateway ownership is inferred here. Until these are approved and proven, stop.
A design approval alone is not an implementation assignment.

B grants a separate, narrow Host Executor entitlement only if the owner deliberately
makes B the sole writer for ALL facts used to permit that work. It must not silently
turn a snapshot of Gateway jobs or channel membership into current authorization.
If jobs/membership remain authoritative elsewhere, owner adoption must supply an
immutable integrated writer protocol joining every relevant mutation to the same
order. Without that protocol B is blocked too; offline imports, expiry and polling
cannot provide immediate revoke-first semantics for external changes.

## Trusted ownership and state

| State | Sole proposed writer / provenance | Readers and invariants |
| --- | --- | --- |
| Job and lease | Owner-authenticated administrative path into B, with exact task/job/repository/base/workspace/source scope, bounded original validity and trusted installation attribution. Not a requester DTO. | Issuer reads under B serializer. Missing, expired or unadopted provenance denies. Lease renewal never renews an existing intent's deadline. |
| Membership and owner permission | Same adopted administrative writer explicitly grants/removes requester membership and owner permission for B's domain. Retain authenticated origin and ordered revision. | No implicit membership from a signed historical event; removal/revocation enters same serializer as commit. |
| Enablement and allowed operation | Same writer; deny by default, only status.revision/read_only/userActionId=null. | No caller-supplied enabled=true or operation widening. |
| Revocations and policy versions | Same writer and serializer for every affecting scope; monotonically ordered durable mutations. | Acknowledged revocation is visible to every later commitment; stale versions cannot be replayed to restore grants. |
| Source/peer/install pins | Owner-selected protected bootstrap, verified artifacts, expected peer identity and protected namespace. | Request assertions cannot replace source custody or authenticated inbound peer checks. |
| Existing producer claim | Existing evidence store, called exactly once by the issuer while B serializer is held. Claim stays in existing claims namespace. | Sole per-intent reservation and runId; no parallel attempt table, second reservation or alternative retry namespace. |
| Authority decision | B's bounded authoritative state records the decision in its ordered authorization history, referencing the existing claim's exact digest/runId. | Decision receipt is NOT a second attempt reservation. It cannot independently allocate, resume or authorize a run. |
| Terminal evidence | Existing store publish/resolve path and journal verifier. | Publication capability remains distinct from dispatch authorization; retained UNKNOWN never becomes permission to resend. |

Authority mutation input must authenticate the adopted administrative principal,
validate exact scope and expected prior revision, and reject stale/replayed updates.
This is a future local trusted interface requirement, not a new wire/API schema.
Untrusted receiver/client code has no state write access. Same-UID malicious code,
root and storage rollback require separate custody protections; a path name, hash
or ordinary lock alone cannot establish those protections.

## Exact binding and source seam map

Commitment binds the full tuple from the unchanged receiver contract: complete
request and requestHash; identity/event/signer/owner/requester/mention/target and
channel/thread; task/job/repository/baseRef/baseSha; workspace/source and descriptor
with their hashes; full intent/intentId/digest/step=execution/sequence=0/createdAt/
original deadline; authoritative entitlement revision and adopted installation;
existing claim runId and issuer artifact; worker artifact/clockId; authenticated
Executor/peer/policy/endpoint binding. Detached validated values must match exactly.
No new transferable authority object or IPC field is defined here.

| Existing seam, pinned source | Future bounded integration |
| --- | --- |
| [host-operator-auth/authorization.mjs:40–61](https://github.com/darimuri/agent-orchestration/blob/0d3cf5bdfeb2d4bca01660b969c46bcb52a61e92/agents/host-operator-auth/authorization.mjs#L40-L61) | Keep signed-event and exact DTO checks; B provides facts from its authoritative state under common serializer, not echoed inputs. No claim that matching DTO proves provenance. |
| [scripts/host-operator-journal.mjs:151–169](https://github.com/darimuri/agent-orchestration/blob/0d3cf5bdfeb2d4bca01660b969c46bcb52a61e92/agents/scripts/host-operator-journal.mjs#L151-L169) | Keep non-consuming pending-intent inspection. Its private lock is not the authority serializer and must not recursively acquire B. Use a transaction-scoped read view for authorization checks. |
| [host-operator-auth/supervised-revision.mjs:33–78](https://github.com/darimuri/agent-orchestration/blob/0d3cf5bdfeb2d4bca01660b969c46bcb52a61e92/agents/host-operator-auth/supervised-revision.mjs#L33-L78) | Replace the issuer's separated inspect/reserve/inspect window with B-coordinated one-claim commitment; preserve owner event, artifacts, deadline and terminal validation. Never wrap unchanged issue() with another reserveAttempt. |
| [host-operator-auth/revision-evidence.mjs:80–109](https://github.com/darimuri/agent-orchestration/blob/0d3cf5bdfeb2d4bca01660b969c46bcb52a61e92/agents/host-operator-auth/revision-evidence.mjs#L80-L109) | Preserve reserveAttempt/publish/resolve semantics, exclusive claim and branded publication handle. B invokes the existing reservation once through issuer custody; no serialized handle adoption. |
| [host-operator-auth/supervised-revision.mjs:96–111](https://github.com/darimuri/agent-orchestration/blob/0d3cf5bdfeb2d4bca01660b969c46bcb52a61e92/agents/host-operator-auth/supervised-revision.mjs#L96-L111) | Retain postcondition checks, bounded terminal evidence and UNKNOWN. Later revocation may suppress success even when commitment preceded revoke. |
| [host-operator-auth/executor-dispatch-fence.mjs:82–108](https://github.com/darimuri/agent-orchestration/blob/0d3cf5bdfeb2d4bca01660b969c46bcb52a61e92/agents/host-operator-auth/executor-dispatch-fence.mjs#L82-L108) | Unchanged permanent sender barrier. B neither reuses nor resets this namespace. |

## One common order and linearization

Proposed B uses one protected cross-process exclusive serialization domain for ALL
authority mutations and dispatch commitments, including overlapping scopes and
different intents. Lock acquisition is nonblocking/fail-closed; no queue or fairness
guarantee. It is not the journal or evidence lock. Lock order is B, then journal
inspection (released), then existing evidence store (released); no inverse path is
permitted. Transaction-scoped currentJob reads must not reacquire B. Direct issuer
reservation/invocation outside this adopted integration is unavailable in B mode.
Legacy paths cannot bypass B to execute the same protected namespace.

A mutation linearizes only after its replacement authoritative state has been
written completely to an exclusive protected temporary file, file-synced, closed,
renamed to the fixed state location, parent-directory-synced, reopened/read back
and validated, including successful read descriptor close. It is not acknowledged
until all those steps and serialization release are confirmed. Every write path
uses the same protocol. A visible rename alone is not a durability acknowledgment.
A failure after any possible state effect quarantines the domain; later operations
cannot overtake an uncertain revision. This sacrifices availability deliberately.

Dispatch uses the same publication protocol and common order. Its decision can
linearize only AFTER the existing evidence claim was confirmed durable/read back
by reserveAttempt and B's final precommit validity/time check passed. The durable
decision references that claim and complete tuple; B never allocates another runId.
Only one live issuer continuation that created that claim can proceed after full
commit acknowledgment and final remaining-budget/artifact checks. Acknowledgment
is internal, not an execution right returned across IPC. Before scheduling run,
consume the in-memory one-shot continuation synchronously; no await/reentrancy gap
may allow a second invocation. No authority lock is held across supervisor work.

Time between validation and durable acknowledgment counts against the SAME
5000ms budget. If deadline equality or regression is observed during persistence,
no invocation follows even if a durable decision exists. Commit-first grants at
most that original bounded attempt, never an assurance that it launches. Once
commitment is ordered, a later revoke cannot create another commitment or retry;
revoke-first means the subsequent commitment fails with zero invocation.

## Cross-store transitions and crash windows

There is deliberately no distributed all-or-nothing claim/authority transaction.
Safety follows claim-before-commit, one serializer, and no recovery of launch rights.
The two stores retain their different purposes; no third journal or attempt ledger.
A decision reference in B cannot substitute for the one existing producer claim.

| State / transition | Durable state and live authority | Crash, failure or readback rule |
| --- | --- | --- |
| S0: validate under B | Current adopted grant, pending journal intent; no new claim. | Pre-effect rejection invokes nothing. Unknown storage/custody quarantines; no fallback grant. |
| S1: reserveAttempt begins | Existing evidence lock/temp/claim may be partial. No decision and no launch authority. | Any write/sync/close/rename/readback/unlock uncertainty retains artifacts and UNKNOWN/no resend. Never erase locks to recover capacity. |
| S2: claim confirmed | Exactly one existing durable claim and live branded publication handle. No authority decision yet. | Crash or revoke/time denial consumes attempt without launch. Orphan claim is not completed into a commitment after restart. |
| S3: authority decision persistence | Claim confirmed; B decision temp/rename/sync may be uncertain. Serializer retained. | No acknowledgment or invocation. Quarantine B on ambiguity; retain claim and partial authority state. Decision readback cannot recreate live launch rights. |
| S4: decision confirmed, release/ack pending | Matching durable decision and claim. Original live continuation still unconsumed. | Close/unlock/ack failure means UNKNOWN/no invocation from that continuation. No resend, even if decision is readable. |
| S5: internal ack and one-shot consumed | Only original issuer may call supervisor once after remaining-budget/custody checks. | Crash before or after call is indistinguishable to recovery: UNKNOWN/no resend. No persisted STARTED flag is needed or permitted to create another reservation. |
| S6: settled evidence | Existing publish(handle) may retain terminal proof; decision/claim are never freed. | Existing independent verifier may report terminal result. Lost reply is read-only reconciliation, never relaunch. Partial evidence stays UNKNOWN. |

Readable claim without decision means consumed/no launch entitlement. Readable
decision without matching claim is corruption/quarantine, never permission to
repair by issuing a fresh claim. Both readable after crash still confer no launch
right. Even S0 after an uncertain lost reply is not a retry entitlement: the caller
must preserve UNKNOWN. New calls with the same intent cannot mint a new attempt.
Readback returns bounded decision/evidence facts only; it cannot return or rebuild
a branded continuation. Terminal completion does not reopen any namespace.

## Persistence, restart and clock failures

State revisions, installation identity, last accepted time floor and decision/claim
references must survive together in B's adopted protected state. Startup opens the
same authority, evidence, journal and sender-fence roots and validates ownership,
ancestry, anchors, inventory, revision continuity and installation/peer/artifact
pins. Missing previously established state, stale locks, temporary files, partial
records, contradictory references or unverifiable continuity deny startup. No
automatic cleanup, migration, namespace rotation or grace interval is defined.
A crashed lock may remain permanently blocking until a separately reviewed recovery
procedure; this design grants no stale-lock removal authority.

Rollback detection cannot be derived from the rollbackable files themselves.
Owner adoption must identify an independently protected monotonic continuity
anchor and prove its coupling to state publication, or explicitly keep restart
blocked when rollback cannot be excluded. Anchor advancement and state publication
failures enter quarantine, regardless of which is ahead; neither side is rewound
or used to reconstruct a launch continuation. This unresolved deployment selection
is an implementation blocker, not a claim that an anchor exists.

Trusted wall and monotonic clocks are checked before validation, commitment ack,
invocation and settlement. now==deadline, expired grant/event, exhausted monotonic
budget, clock regression, unknown boot identity or unverifiable persisted time
floor denies launch; possible execution yields UNKNOWN. Monotonic readings across
boots are not comparable: restart never resumes an attempt. Lease/event validity
must cover original deadline. Renewed authority cannot extend it. A historical
signature, authority revision, or copied JSON cannot prove current entitlement.

## Bounds and capacity

All existing limits in the receiver contract remain unchanged: 5000ms original
execution budget; 4096-byte descriptor output; 16384 request and 8192 response
payload, four-byte framing and 8197 read iterations; supervisor input 8192,
stdout/stderr 4096 each, settlementWaitMs 1..60000 with no execution extension;
128 claims, 128 objects, 256 total files and 4194304 object bytes (not claim bytes);
claim 8192, bundle 32768, proof/boundary 8192 each, result 4096; journal 128 entries/
1048576 bytes; facts 4096 bytes, 60000ms maximum age and strictly future expiry;
sender 4096 in-memory intent IDs and two permanent namespace entries at most
8192 bytes each. See [host-operator-auth/revision-evidence.mjs:32–43](https://github.com/darimuri/agent-orchestration/blob/0d3cf5bdfeb2d4bca01660b969c46bcb52a61e92/agents/host-operator-auth/revision-evidence.mjs#L32-L43),
[host-operator-auth/revision-evidence.mjs:88–106](https://github.com/darimuri/agent-orchestration/blob/0d3cf5bdfeb2d4bca01660b969c46bcb52a61e92/agents/host-operator-auth/revision-evidence.mjs#L88-L106),
[host-operator-auth/executor-ipc-contract.mjs:17–38](https://github.com/darimuri/agent-orchestration/blob/0d3cf5bdfeb2d4bca01660b969c46bcb52a61e92/agents/host-operator-auth/executor-ipc-contract.mjs#L17-L38) and
[host-operator-auth/executor-ipc-exchange.mjs:17–84](https://github.com/darimuri/agent-orchestration/blob/0d3cf5bdfeb2d4bca01660b969c46bcb52a61e92/agents/host-operator-auth/executor-ipc-exchange.mjs#L17-L84).
B's new state must also be bounded: proposed maximum 128 retained grant/decision
slots total, 32768 bytes per complete state snapshot including all tuple bindings,
with one fixed state and at most one pending temp plus one lock. Oversized full
tuples reject before effects. No eviction/compaction/reset grants capacity; a
filled namespace denies new work. These are proposed authority bounds requiring
owner review, not enlarged existing evidence/wire limits. No wire schema changes.

## Adversarial schedule obligations

Future tests must instrument each persistence boundary and count actual supervisor
invocations, claims and decisions across independent processes; fixtures alone
cannot qualify intended-host durability or administrative custody.

| Schedule | Required observation |
| --- | --- |
| Revoke obtains B first, persists and acks; dispatch follows | Dispatch observes revoked state; no invocation. Insert revocation before either inspection, claim and every attempted commit boundary. |
| Dispatch obtains B first; claim and decision confirm; revoke follows | At most the original bounded call, possibly zero; revoke blocks later commits and may deny success. Release-before-invoke interleaving must not reclassify this as revoke-first. |
| Same-intent processes/reentrancy | One claim/runId maximum and one invocation maximum, losers denied; crash winner at S1–S5 and restart losers without reconstructing capabilities. |
| Different-intent processes plus overlapping policy revoke | One total order, preserved sender barrier/store caps; no parallel authority bypass, deadlock or capacity overflow. |
| Every authority/claim write, short write, file sync, file close, rename, directory open/sync/close, reopen/read/read-close, lock acquire/sync/close/unlink and acknowledgment | Inject failure before and after effect at EACH site, including success persisted but error returned. No unconfirmed launch; uncertainty retains state/quarantine and UNKNOWN/no resend. Repeat for continuity-anchor updates. |
| Lost mutation reply, commit ack, dispatch reply or terminal reply | Readback distinguishes known facts only; no duplicate mutation on stale revision, no recovered launch capability or second reservation. |
| Stale/copied/fabricated grant, decision, handle, peer or artifact binding | Exact tuple/provenance checks fail; JSON equality does not mint authority. Copy branded objects, replace roots and swap another intent/runId/source/deadline. |
| Deadline equality at validation/persist/ack/Promise callback; wall/mono reversal | No invocation at equality/exhaustion or regression; any possibly begun work remains UNKNOWN. Slow sync cannot renew deadline. |
| Restart each state, stale lock/temp, rollback one/both stores or anchor | Same roots and consumed claim; no launch reconstruction, cleanup or reset. Missing/contradictory continuity quarantines even when hashes are internally consistent. |
| Terminal evidence write/close/late settlement failure | Existing bounded evidence verifier only; retain claim and UNKNOWN, no SHA assertion or resend from a late continuation. |

## Future implementation and test allowlist (proposal only)

Only after owner adoption, a new exact-base task and independent review may use:

| Exact path | Bounded purpose |
| --- | --- |
| NEW agents/host-operator-auth/executor-authority.mjs | B ownership validation, common serializer, durable state/decision/readback and continuity gates; no listener or transport. |
| agents/host-operator-auth/supervised-revision.mjs | Issuer-owned single reservation coordinated with B and one-shot invocation. Preserve terminal checks. |
| NEW agents/scripts/host-operator-executor-authority.test.mjs | Multiprocess mutation/commit, persistence faults, binding, restart and rollback schedules above. |
| agents/scripts/host-operator-supervised-revision.test.mjs | Actual one-claim integration and invocation/UNKNOWN/deadline assertions. |
| agents/HOST_EXECUTOR_AUTHORITY_DESIGN.md | Update design evidence after implementation review. |

The evidence store API is intended to remain unchanged; if exact claim readback or
safe lock ordering cannot be achieved without changing it, stop and seek a revised
allowlist rather than creating a second store/reservation. Authority installation,
writer integration with an external control plane, continuity anchor implementation,
receiver/IPC/server and runtime wiring are deliberately outside this proposed slice.
Their absence keeps activation blocked. Existing synthetic tests are evidence of
partial behavior only: [scripts/host-operator-supervised-revision.test.mjs:89–110](https://github.com/darimuri/agent-orchestration/blob/0d3cf5bdfeb2d4bca01660b969c46bcb52a61e92/agents/scripts/host-operator-supervised-revision.test.mjs#L89-L110)
and [scripts/host-operator-revision-evidence.test.mjs:16–24](https://github.com/darimuri/agent-orchestration/blob/0d3cf5bdfeb2d4bca01660b969c46bcb52a61e92/agents/scripts/host-operator-revision-evidence.test.mjs#L16-L24).
No tests were executed for this document. Required next decisions are owner adoption
of authority provenance/custody/continuity and independent design review; neither
this proposal nor its acceptance grants permission to implement or run a receiver.
