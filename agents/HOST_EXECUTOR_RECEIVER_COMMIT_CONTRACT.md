# Host Executor receiver dispatch commitment prerequisite

Status: **design contract only; receiver implementation BLOCKED**.
AGE #13 / Kaneo #65 (`u4ei71xoi3vfv037ejh01grf`), Developer job
`age13-agent-orch-dev-receiver-commit-contract-r1`. Planner evidence:
`7d7e450ba3296b2ce4543490740ac2675e2dd9c65507f6d936c34a9dd7704199`.

All source citations below refer to merged base
`9c7ce0e28544ba367d3bdec2501771ae88f3218a`, tree
`ed76f60a3565301d4e089b4a8982b7814711bf89`. Relative links identify modules;
line numbers in the text are pinned to that base, not future edits.
This document adds no API, wire field, schema, provider, ledger, receiver,
listener, socket, runtime wiring or permission to execute host work.

## Existing boundaries and the missing authority

The authoritative current-authorization owner must be the existing trusted
control authority that owns current job/lease validity, requester membership,
owner permission, operation enablement and revocation. It must be identified by
trusted installation custody and backed by the actual authoritative state.
Neither this document nor the receiver may appoint itself that owner. A signed
owner event proves historical authorization, not an irrevocable current grant.

The merged [authorization adapter](host-operator-auth/authorization.mjs), lines
46–61, validates exact facts from injected `currentJob`, including active/enabled,
membership, scope, freshness and expiry. Lines 53–55 explicitly disallow an echoed
input/static assignment as a provider contract. This is a read of facts, not an operation
that conditionally commits execution against concurrent revocation.

The [journal inspector](scripts/host-operator-journal.mjs), lines 151–168,
rechecks authorization and pending intent under its journal lock. It is explicitly
non-consuming; the lock does not serialize the separate authority's revoke writes.
The [supervised issuer](host-operator-auth/supervised-revision.mjs), lines 63–78,
inspects, reserves an evidence claim, inspects again, then invokes the supervisor.
That sequence is not an authority transaction. Another authorization check before
`run(spec)` cannot close the interval between the check and invocation.

**Blocker:** no conditional dispatch-commit operation is exposed by those inspected
merged seams. The actual owner/provider identity, its shared serialization domain
with revocation, and its durable conditional commitment guarantee are not supplied
here. Receiver implementation remains blocked until independent evidence proves
that an existing authority provides them. If it cannot, stop and seek separately
reviewed authority design; do not invent a local provider, second reservation,
commitment ledger or an `approved=true` fallback in the receiver.

## Required serialization and binding

There must be one authoritative order for a revoke and dispatch commitment for
the same authorization scope. The serialization point must conditionally validate
current authorization and bind the one existing producer attempt while excluding
conflicting authority mutations. It must not return usable commitment authority
until the existing claim is durably established and its relationship to that
authorization decision is unambiguous. Holding an unrelated filesystem lock or
comparing a cached generation does not satisfy this requirement.

The existing claim is the only attempt reservation. The exact integration that
allows the authority and existing issuer/store to establish this order is a
proof obligation, not an API implemented or specified as executable code here.
Calling `reserveAttempt` in a receiver and then calling the unchanged issuer
would reserve twice and fail: the issuer itself owns that reservation. Do not
perform that composition or move the check into an untrusted callback.

The conditional decision must bind all of the following together, with detached,
validated data and exact equality; names below describe existing values and
required relationships, not proposed wire fields:

| Binding | Exact required values and source |
| --- | --- |
| Request | Full version-1 request: `requestId`, `taskId`, `jobId`, `repository`, `baseRef`, `baseSha`, `operationId`, `channelId`, `threadId`, `authorizationEventId`; canonical `digest(request)` as `requestHash`. |
| Identity and authorization | `requesterId`, owner role, `owner_event` kind, event ID, signer/owner/mention pubkeys, trusted target pubkey, membership, owner permission and current active/enabled operation authority; authoritative scope/version used to order revoke. |
| Source and descriptor | Exact trusted `{repository, baseRef, baseSha, workspaceId, sourceDigest}` and complete derived descriptor/digest; only `status.revision`, read-only, no user action. A workspace ID or digest supplied by the caller is not source custody. |
| Intent | Full existing version-1 execution intent, `intentId`, canonical intent digest, matching request/descriptor hashes, `step=execution`, `sequence=0`, `createdAt`, original `deadline`, exact descriptor payload. |
| Time | `deadline=createdAt+5000`, request frame `expiresAt=deadline`, owner-event and current authorization valid through that deadline, trusted clock identity and non-regressing wall/monotonic budget. No timeout renewal at receipt, commitment or restart. |
| Attempt and evidence | The one existing claim's `runId`, request/intent/descriptor digests, original deadline and issuer artifact digest, plus trusted `authorityId`, worker artifact digest and `clockId`; source/evidence namespace pinned by installation. |
| Peer and installation | Trusted Executor identity, policy generation, expected kernel peer UID, endpoint/socket identity and protected bootstrap/artifact custody. These must refer to the authenticated connection and same authority scope, not readable request assertions. |

Request/source/descriptor definitions are in
[protocol](scripts/host-operator-protocol.mjs), lines 23–82;
[authorization](host-operator-auth/authorization.mjs), lines 40–61, binds the
current facts. [IPC contract](host-operator-auth/executor-ipc-contract.mjs),
lines 32–60 and 65–77, binds frame/intent and authorization window. The sender
fence's peer tuple is in
[dispatch fence](host-operator-auth/executor-dispatch-fence.mjs), lines 82–86.
[Transport bootstrap](host-operator-auth/executor-ipc-transport.mjs), lines
18–48, pins policy, UID, socket metadata and executable; native
[peer check](host-operator-auth/native/executor-ipc-transport.c), lines 54–57,
uses `SO_PEERCRED`. This authenticates the transport's expected remote peer;
it does not implement a future receiver's independent inbound peer validation.

## Required outcomes and failure semantics

These are future acceptance requirements, not claims about implemented receiver
behavior. Commitment permits at most one bounded attempt; it never promises that
an attempt launches or completes.

| Ordered event or fault | Required outcome |
| --- | --- |
| Revoke serializes first | Conditional commitment fails; no producer/supervisor invocation. A preexisting claim may conservatively consume the attempt but cannot authorize execution. |
| Commitment serializes first | Only the exact committed bounded attempt may proceed, subject to remaining deadline/custody checks. Later revoke forbids further commitments; it grants no retry, widened operation, deadline extension or replacement run. Existing postcondition checks may still deny success. |
| Crash before/around commitment, lost response or uncertain invocation | Report UNKNOWN when the durable decision or effect cannot be established; never infer non-execution from absence of a reply and never resend. An affirmative precommit rejection can mean no invocation, but uncertainty cannot. |
| Claim creation/write/fsync/rename/readback/directory-sync/close failure | No unconfirmed handle may authorize invocation. Retain claims/locks/partial evidence; return denial or UNKNOWN according to what is knowable. A durable write followed by close failure is uncertainty, not permission to erase or retry. |
| Failure after commitment or possible invocation | UNKNOWN/no resend unless independently verified terminal evidence is available through the existing verifier/journal. Keep receipts already persisted even if a later check fails. Local cancellation or FD close proves no remote settlement. |
| `now == deadline`, budget exhausted, backwards wall or monotonic clock | Reject commitment/invocation; if work may have begun, UNKNOWN/no resend. No grace interval or new five-second window. |
| Copied, fabricated, unbranded or stale commitment/handle | Reject; serialized JSON, matching hashes, frozen objects or an old successful decision do not mint authority. Stale namespace/peer/policy/source/deadline bindings cannot authorize another attempt. No transferable commitment format is introduced here. |
| Concurrent same-intent callers/reentrancy | At most one existing claim and one bounded attempt; losers fail closed without invoking. Cross-instance and cross-process behavior must be proved, not inferred from an instance boolean. |
| Concurrent different intents | Preserve existing global sender barrier and evidence capacity/lock constraints; no new queue, fairness guarantee or parallelism is authorized. Both intents remain subject to authority/revoke serialization. |
| Restart with claim, tombstone, partial file or stale lock | Reopen the same protected journal/evidence/fence namespace and installation binding. Do not clear locks, adopt partial writes, rotate roots, change generation or create a fresh namespace to regain capacity. In-memory handles do not survive restart and cannot be reconstructed to relaunch. |

Existing [evidence custody](host-operator-auth/revision-evidence.mjs), lines
85–109, uses exclusive locking, durable claim creation, protected anchors,
readback, WeakMap-branded handles and resolver pins. It does not serialize
authorization revocation. Its handle is an evidence publication capability,
not the missing current-authorization commitment. Lines 90–91 show fsync/close
failure paths; lines 94–102 retain the claim and bind publication to that claim.
The [issuer](host-operator-auth/supervised-revision.mjs), lines 47–56,
68–85 and 96–111, provides clock/in-flight checks, bounded execution and UNKNOWN
behavior, without an authority commit. No journal or evidence lock is held across
the supervisor execution; see [existing design](HOST_OPERATOR.md), lines 1319–1325.

## Three distinct barriers and unchanged caps

| Mechanism | Existing guarantee and limit | Does not establish |
| --- | --- | --- |
| Sender exchange/fence | In-memory `sent` set capped at 4096 intent IDs; per-contract busy guard. Durable namespace `host-operator.executor-dispatch-v1` allows one immutable `writer.unsettled` plus one tuple record (two entries), each at most 8192 bytes. Barrier is never released, including successful exchange; lease `end()` only invalidates the in-memory lease. | Producer invocation or revocation/commit order. Resetting the process set does not free the durable namespace. |
| Producer evidence dedup | Exclusive claim by intent digest, random run ID, at most 128 claims and 128 evidence objects (256 total), evidence-object bytes at most 4194304. Claim at most 8192 bytes; bundle at most 32768; proof/boundary at most 8192 each; result at most 4096. A claim blocks reexecution after prelaunch failure/crash too. | Current-authorization conditional commitment, live supervisor truth or production durability qualification. |
| Missing authority commitment | Required common order with authoritative revocation, bound to the same existing attempt and full tuple. | Not implemented by either barrier, the journal inspection, a second check or an event signature. |

Cap sources: [exchange](host-operator-auth/executor-ipc-exchange.mjs), lines
17–46 and 62–84; [fence](host-operator-auth/executor-dispatch-fence.mjs),
lines 38–64 and 85–108; [evidence](host-operator-auth/revision-evidence.mjs),
lines 32–43 and 88–106. Do not reinterpret the evidence byte cap as including
claim bytes: the implementation accumulates object sizes separately.

Other applicable existing bounds remain unchanged:

- Only fixed `status.revision`: 5000 ms original execution deadline and 4096-byte
  descriptor output cap ([protocol](scripts/host-operator-protocol.mjs), lines
  48–72; [contract](host-operator-auth/executor-ipc-contract.mjs), lines 32–38).
- Raw signed event/request frame at most 16384 bytes; response payload at most
  8192 bytes; four-byte length prefix; exchange at most 8197 read iterations
  ([contract](host-operator-auth/executor-ipc-contract.mjs), lines 66 and 77–82;
  [exchange](host-operator-auth/executor-ipc-exchange.mjs), lines 39–48 and 62–73).
- Supervisor input at most 8192 bytes, stdout and stderr each at most 4096 bytes;
  settlement wait 1–60000 ms. That separate settlement wait never extends the
  operation deadline or authorizes a new attempt
  ([issuer](host-operator-auth/supervised-revision.mjs), lines 35–38, 71–87,
  96–101).
- Journal at most 128 entries and 1048576 serialized bytes; authorization facts
  at most 4096 bytes, at most 60000 ms old and strictly unexpired
  ([journal](scripts/host-operator-journal.mjs), lines 30–37, 138 and 189;
  [authorization](host-operator-auth/authorization.mjs), lines 55–61).

Capacity exhaustion, lock contention or malformed inventory fails closed. There
is no cleanup/eviction/recovery exemption for availability. Protected paths and
digests do not defeat root or malicious same-UID mutation, filesystem rollback,
dishonest trusted callbacks, or unqualified power loss. Independent intended-host
custody/durability and actual supervisor settlement evidence remain separate gates.

## Independent proof required before a receiver can be implemented

An independent reviewer must identify the existing authority owner and audit the
actual conditional commitment implementation and its revoke serialization point;
document-only agreement or synthetic callback assertions cannot discharge this.
Proof must cover both revoke/commit orders, same/different-intent concurrency
across processes, all bound-tuple substitutions, copied/stale capabilities,
original deadline equality/regression, and claim/write/fsync/close/crash/lost-reply
boundaries. It must show one reservation through the existing issuer/store,
no invocation on revoke-first, at most the committed bounded attempt on
commit-first, and UNKNOWN/no resend with the same namespace after restart.

Until that independent proof exists, future receiver implementation is blocked.
This document neither relaxes the sender fence nor adds recovery, production
authorization, host acceptance, deployment or live IPC permission. Independent
review and human approval/merge of this document are still required.
