# Host Executor authority capability evidence assessment

Verdict: **BLOCKED_MISSING_AUTHORITY**

AGE #13 / Kaneo #66 (`tm9oyyl00dl3l3zr9fruqwt3`); job
`age13-agent-orch-dev-authority-capability-r1`.
Repository: `darimuri/agent-orchestration`, base branch `main`.
All implementation and test-source statements refer exclusively to immutable base
`edfa9ed4f903ebfaf51265fd4d3c9567f31650c9`, tree `581d57b554ba105ac155a86ed378114ccd12a88a`.
This is source inspection, not executed test evidence or host qualification.
The existing receiver commitment contract is unchanged and remains a requirement,
not proof that an authority exists. No receiver integration allowlist is justified.

## Evidence boundary and call paths

The inspected tracked JavaScript paths were located with repository searches for
`currentJob`, `createAuthorizationAdapter`, `createSupervisedRevisionIssuer`,
`requesterMember` and `ownerAllowed`. Production callback consumers were traced in
`authorization.mjs`, `local-ingress.mjs`, `local-invocation.mjs`,
`revision-observation.mjs`, `executor-ipc-contract.mjs` and
`supervised-revision.mjs`; fixture providers were read separately. This scoped
search is not a claim about all external repositories or deployed services.
No immutable external implementation reference establishing the missing writer
and commitment integration was supplied. Its existence is UNKNOWN.

The concrete issuer path is construction with caller-selected `currentJob` →
authorization adapter → non-consuming journal inspection → evidence reservation
→ second inspection → clock/artifact checks → Promise continuation invoking
`run(spec)`. See [host-operator-auth/supervised-revision.mjs:33–78](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/host-operator-auth/supervised-revision.mjs#L33-L78) and [scripts/host-operator-journal.mjs:151–169](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/scripts/host-operator-journal.mjs#L151-L169).
The evidence lock is released before reservation returns. The journal inspection
lock is released before its caller proceeds. Neither inspected lock orders
an authoritative membership/enablement/revocation writer with invocation.

## Field and ownership matrix

| Field or capability | Attributable implementation / call path | Assessment |
| --- | --- | --- |
| Actual currentJob authority owner | [host-operator-auth/authorization.mjs:27–61](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/host-operator-auth/authorization.mjs#L27-L61); function supplied at construction, invoked synchronously with copied request/identity/descriptor. [host-operator-auth/supervised-revision.mjs:33–78](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/host-operator-auth/supervised-revision.mjs#L33-L78) passes the supplied callback through. | UNKNOWN owner; no identified authoritative writer is selected by these consumers. A function or matching DTO is not source custody. |
| Task/job/repository/source scope | authorization lines 46–50 compare taskId, jobId, repository, baseRef/baseSha, operation/channel/thread, workspaceId/sourceDigest and request/descriptor hashes. | Supported equality checks; UNKNOWN authoritative source and mutation ownership for these facts. |
| Requester membership and owner permission | authorization lines 48–59 require requesterMember=true, ownerAllowed=true and owner identity fields. | Supported DTO validation; UNSUPPORTED membership/permission write or revoke transaction in this adapter. |
| Enablement, active lease and operation policy | authorization lines 51–59 require enabled=true, status=active, allowedOperations=[status.revision]. | Supported read checks; UNKNOWN actual lease/enablement/revocation writer and its serialization mechanism. |
| Freshness and expiry | authorization lines 56–61 bound facts to 4096 bytes, verifiedAt no more than 60000ms old, strictly future expiresAt, and minimum event/facts expiry. | Supported freshness checks; not a conditional commitment or generation token. |
| Provider provenance | authorization lines 53–55 explicitly require facts derived from authoritative state and disallow echoed input/static assignment as a provider contract. | Trust requirement; runtime equality checks cannot distinguish a fabricated matching DTO from authoritative facts. |
| Common serialization domain | [scripts/host-operator-journal.mjs:151–169](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/scripts/host-operator-journal.mjs#L151-L169); [host-operator-auth/revision-evidence.mjs:80–109](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/host-operator-auth/revision-evidence.mjs#L80-L109). Journal lock covers inspection; evidence.lock covers inventory and claim/object work. | UNSUPPORTED shared authority-revocation/dispatch serialization in these interfaces. Different private locks cannot establish that order. |
| Crash-persistent authorization commit/readback API | evidence lines 90–108 implement claim persistence and completion readback; issuer lines 68–78 consume reservation then invoke. | UNSUPPORTED authorization commit/readback. resolveCompletion reads terminal evidence, not an entitlement decision. |
| Existing single producer claim ownership | issuer lines 53 and 68 construct store and call reserveAttempt once; evidence lines 93–98 exclusively persist claims/<intentDigest>.json then brand an in-process handle. | Supported producer deduplication. Claim binds runId, request/intent/descriptor digests, original deadline, issuer artifact; not a revocation generation. |
| Integration with authority | issuer lines 68–78 and evidence lines 93–98 expose no shared authority transaction. | UNSUPPORTED exact integration. A receiver reservation followed by unchanged issuer would reserve twice. No second claim/ledger or redesigned authority is proposed. |
| Nearby administrative mutation | [scripts/provision-gateway-agent.mjs:32–64](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/scripts/provision-gateway-agent.mjs#L32-L64) serializes provisioning with flock and reads agents.json. | Different administrative path; no currentJob provider or receiver commitment integration demonstrated by that code. It is not evidence of the required common domain. |

Other consumer paths retain the injected seam rather than identifying its owner:
[host-operator-auth/local-ingress.mjs:105–120](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/host-operator-auth/local-ingress.mjs#L105-L120),
[host-operator-auth/revision-observation.mjs:57–72](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/host-operator-auth/revision-observation.mjs#L57-L72),
[host-operator-auth/local-invocation.mjs:75–89](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/host-operator-auth/local-invocation.mjs#L75-L89) and
[host-operator-auth/executor-ipc-contract.mjs:43–57](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/host-operator-auth/executor-ipc-contract.mjs#L43-L57).
Fixture facts explicitly construct matching values from inputs:
[scripts/host-operator-supervised-revision.test.mjs:30–44](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/scripts/host-operator-supervised-revision.test.mjs#L30-L44).
Such synthetic callbacks demonstrate consumer behavior, not deployment authority.

## Claim-to-code and test-source matrix

All tests below were read, never executed for this assessment. A fixture assertion
is evidence of intended coverage only, not a reported passing run.

| Required claim | Code and inspected test source | Supported evidence and missing proof |
| --- | --- | --- |
| Revoke-first prevents invocation | issuer lines 63–69; [scripts/host-operator-supervised-revision.test.mjs:89–110](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/scripts/host-operator-supervised-revision.test.mjs#L89-L110), especially line 105 changing enabled before second inspection. | A visible policy denial consumes the existing claim without launching or retrying in that fixture. UNSUPPORTED atomic revoke-first guarantee for a change after inspection and before Promise invocation. |
| Commit-first permits only the bounded committed attempt | issuer lines 68–78; [host-operator-auth/supervised-revision.mjs:96–111](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/host-operator-auth/supervised-revision.mjs#L96-L111); supervised test lines 93–95. | Claim dedup and postcondition denial exist. UNSUPPORTED authoritative commit-first order; no authority commit object/API is present in these paths. |
| Concurrent processes and different intents | evidence lines 90–98; supervised test line 100; [scripts/host-operator-revision-evidence.test.mjs:16–24](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/scripts/host-operator-revision-evidence.test.mjs#L16-L24), especially child crash cases line 23. | Exclusive file lock, intent claim and per-instance inFlight guard exist. Line 100 covers competing issuer instances in one process; child crash tests are not simultaneous authority-writer races. UNSUPPORTED cross-process revoke/commit ordering and different-intent authority serialization. |
| Stale/copied/fabricated authority | authorization lines 53–59; evidence lines 92–101; evidence tests lines 16–18. | Fact expiry and copied-handle rejection are covered in source. WeakMap handle is publication capability, not authorization commitment. UNSUPPORTED stale/copied authority-commit behavior because no such capability is identified. |
| Deadline equality and regression | journal lines 160–167; issuer lines 47–48, 65–69, 98–101; supervised tests lines 93–95 and 102. | now>=deadline denies launch/success; wall/monotonic regression denies or returns UNKNOWN by stage. Tests inspect late finish and reversal; no authority-transaction equality proof is established. |
| Crash/lost reply and retained UNKNOWN | issuer lines 78–85, 108–111; supervised tests lines 89–91, 101, 103–105. | Unsettled/late response and crashed issuer retain no-resend claim semantics. UNSUPPORTED authoritative decision reconciliation/readback for a lost authority-commit reply. |
| Claim-write/fsync/close failures | evidence lines 90–91; evidence tests lines 19 and 23. | Fail-closed paths, retained lock/partial state and selected fault/crash fixtures exist. Test line 19 injects write/fsync/rename/readback/unlock faults; it is not a dedicated close-fault or power-loss qualification. UNSUPPORTED combined authority-commit durability proof. |
| Restart namespace | evidence lines 85–98, 105–108; evidence tests lines 16, 20, 23; supervised tests lines 100, 104–105. | Reopened same store retains claims; stale lock/partial inventory fails closed; handles are not reconstructed. UNKNOWN deployed namespace custody/rollback protection and UNSUPPORTED shared authoritative restart protocol. |

The sender fence remains separate:
[host-operator-auth/executor-dispatch-fence.mjs:82–108](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/host-operator-auth/executor-dispatch-fence.mjs#L82-L108) consumes its
writer namespace; [host-operator-auth/executor-ipc-exchange.mjs:39–57](https://github.com/darimuri/agent-orchestration/blob/edfa9ed4f903ebfaf51265fd4d3c9567f31650c9/agents/host-operator-auth/executor-ipc-exchange.mjs#L39-L57)
reserves before send and revalidates the sender. Neither cited path supplies
receiver authority consumption serialized with currentJob revocation. The
producer claim must not be described as missing merely because that authority
commit is missing.

## Disposition

The evidence establishes validation of injected facts, non-consuming inspection,
producer claim deduplication and conservative evidence settlement. It does not
identify the actual authoritative currentJob owner, its mutation/revocation paths,
a common serialization point, or a crash-persistent authorization commitment API
integrated with the one existing issuer-owned claim. An attributable immutable
implementation and independent proof of those properties are still required.
This document neither invents an external authority nor designs a replacement.
No code, tests, schema, transport, runtime, ledger or receiver changes are justified
by this assessment. Receiver implementation remains blocked. No tests were run.

Final verdict: **BLOCKED_MISSING_AUTHORITY**
