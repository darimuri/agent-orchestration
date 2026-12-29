# AGE #78: G2 synthetic evidence v2 amendment

Status: STATIC_CANDIDATE / NOT_RUN / INDEPENDENT_REVIEW_REQUIRED. This is a
closed synthetic representation and proposed oracle, not an observer, a run,
a runtime admission decision, or proof of custody or host behavior. The v1
contract, schema and cases remain byte-for-byte unchanged, including their
NOT_RUN history. Nothing in this amendment retroactively validates v1.

## Binding and precedence

The v2 collection explicitly binds repository `darimuri/agent-orchestration`,
retained commit `6f46c0b865b7da72718383f88c6055256bd373c8`, and tree
`365112949e20f26e22ff96522ffe7822c41f4869`, and the following v1 SHA-256 values:

- contract: `65ba3c2bf3103926fdc267cd5981ddef8e9a4461898d33eee354d65990cfa7ab`
- schema: `45980b33896069b36867c89c5c1201417cd58cd7499c0a4b746152298c79582b`
- cases: `e77ecadd559cf1d4d746680ca7ae2c0be3dfec74865435b53db2b2250858aafd`

These identify the preserved files; v1's own historical base and plan bindings
are retained in the v2 collection. V2 is selected explicitly, never by silently
patching v1. The v1 contract's transition, invariant, resource and fail-closed
rules continue to apply. This amendment specifies synthetic linkage assertions,
not a broader supported runtime envelope. Where a required binding is absent or
contradictory, UNKNOWN is mandatory; no oracle, action, scenario name or boolean
may supply an identity. Null identity is never a real task ID. No synthetic fact
proves a real host observation, authentication, custody or guardian capability.

## Representation and semantics

Every v2 observation has a closed `bindings` object. Each field contains a
`value` and `unavailable_reason`: non-null values require null reason; null
values require an explicit reason. Task values are fictional TASK_A/B/C and
pair values are bounded uppercase tokens. `NOT_APPLICABLE` is permitted only
when the corresponding linkage is not required. Case `initial_state` gives a
fictional initial registry and, when a pending relevant entry exists, its
caller and pair token. These are explicit assumptions for a fragment, not
invented preceding observations. The registry is not evidence of real TIDs.

The decoder must reject duplicate keys, fields, fact IDs, case IDs, unknown
fields, wrong types, invalid UTF-8, invalid escapes, out-of-envelope input and
incomplete input before inference. Structural validity does not establish
semantic validity. Check contiguous ordinals, unique and consistent facts,
transition/event correspondence, task membership, stop/resume ordering and
all required fields independently. Never use the expected classification,
reason, proposed action, required next stop or scenario as input to identity,
transition, or registry reconstruction. Independently derive the response and
next stop and compare them with the supplied action and next stop afterward.

For T05 the parent event-stop token and the independently named parent wait
identity must both be present, equal, and registered before the event. The
observed child token, event-message child and verified initial-stop child must
all be present and equal, distinct from existing members, and registered only
after the verified stop. Parent event-stop and all other registered tasks
stopped are explicit assertions, as are sharing and TGID completion. In the
second C02 event TASK_A is the fictional parent; it is not an inference about
v1. A missing or ambiguous parent, mismatched wait identity or unregistered
parent is UNKNOWN at that event. A missing, reused or mismatched child is also
UNKNOWN. No scheduling is permitted before the verified child stop.

For T07/T09, a prior sole registered leader exec entry and the event's named
entry token and former-TID event-message token must all match the same caller;
T09 requires the single ordered event and the executable/ELF/interpreter
binding assertions in the v1 contract. For T02/T03, require the pending entry
caller and pair, same exit caller and pair, stopped siblings, attributable
return, complete held path/dirfd/nofollow chain and external custody, and the
pre/post chain, fd metadata/hash and bounded record completion before a
schedule. C18 starts with its explicitly asserted pending caller, pair, stopped siblings,
held path/dirfd/nofollow chain, namespace and synthetic custody conditions;
its limit measurements are aggregate policy measurements; its 16-member
stopped registry is explicitly fictional. Other registry checks still apply. T04 and
T11/T12 use explicit equal pair tokens and the same registered caller, with
irreversible signal-zero EXIT drain and removal only after matched death.

Missing linkage yields `LINKAGE_UNAVAILABLE`; a contradictory pair, caller,
wait or event-message binding yields `LINKAGE_MISMATCH`; an unregistered
parent yields `LINKAGE_UNREGISTERED`. These are v2 synthetic oracle reasons,
not a priority override for unrelated earlier violations. The first offending
ordinal and reason are immutable. Following UNKNOWN, no normal resume or
repair is permitted; only the v1 terminal drain and exact-ID guardian policy
applies to proven identities. C42 explicitly retains the first UNKNOWN across
a subsequent terminal observation. Never manufacture a target for
NO_TASK_OBSERVED.

## Positive transition audit

All three v1 ACCOUNTED_FRAGMENT cases are preserved and augmented with new
fictional assertions. The added facts are v2 claims only, not observations that
were present in v1.

| Case | Rows and explicit linkage / completion |
| --- | --- |
| C01 | Initial TASK_A registry; T01 initial leader/options/root/cwd/namespace; T07 entry TASK_A and T09 former-TID TASK_A, one ordered EXEC and executable/interpreter binding; T02–T03 TASK_A pair `PAIR_OPEN_A`, held path/dirfd/nofollow and external custody, attributable exit, fd/hash and pre/post chain plus record reservation/commit; T04 TASK_A pair `PAIR_NONRELEVANT_A` and no pending capture; T11–T12 TASK_A pair `PAIR_DEATH_A`, signal-zero irreversible drain and matched death. |
| C02 | Initial TASK_A registry; each T05 has TASK_A parent event-stop and wait, matching event-message and stopped child B then C, stopped other members and sharing/TGID assertions; T11–T12 use TASK_C and `PAIR_DEATH_C`, explicit signal zero, termination and matched death. Registry counts remain 2, 3, 3, 2. |
| C18 | Initial stopped TASK_A–TASK_P registry, pending TASK_A / `PAIR_C18`; T03 exit matches both, with stopped siblings, attributable return, fd/hash/chain and record completion assertions. Measurements remain at inclusive quantity maxima and active elapsed 9999 ms from the common synthetic start. |

The original C01–C24 IDs and policy limits remain present. C07 and C21 have
explicit v2 fixture corrections detailed below; their v1 bytes and historical
oracles remain unchanged in the bound v1 collection. Added linkage and completion
assertions qualify only the v2 fixtures. C25–C47 are separately identified v2
negatives for missing, mismatched, ambiguous and unregistered parent/child,
exec and pending/exit linkage, plus sticky UNKNOWN. They are independent
synthetic scenarios, not new live support. Fixtures may be incomplete fragments;
ACCOUNTED_FRAGMENT is not whole-run PASS or proof of empty final registry.

## Bounds and future use

Fixture-collection bounds are separate from runtime limits: v2 accepts 1–64
unique cases C01–C64, each with 1–4096 observations, at most 64 facts per
observation and at most sixteen fictional registry tokens (TASK_A through TASK_P). Pair tokens are 1–32
uppercase ASCII characters; existing v1 scalar and array bounds remain. This
collection contains exactly 47 cases, each once. Runtime policy is unchanged:
67,108,864 aggregate bytes, active deadline strictly before 10 seconds and reap
strictly before 11 seconds from the same start, 16 live tasks, 4,096 records,
262,144 serialized trace bytes and 4,096 UTF-8 bytes per path. Inclusive
quantity maxima and deadline equality rules remain as in v1. Fixture limits
must never be substituted for runtime limits.

A future separately authorized G3 must verify the reviewed v2 schema, this
amendment, both base/tree and the three v1 digests, decode the collection
within bounds, independently derive transitions and outcomes, and only then
compare the oracles. Static authoring alone does not authorize G3, compilation,
execution, network, workload, publication or host activity. Independent review
of the exact sealed v2 bytes is required before any use.

## R2 negative-fragment audit

These are explicit fictional initial-state assertions, not real kernel facts.
`purported_exec_entry_task` and `purported_exec_event_pending` describe the
fragment's asserted pending exec. C07 no longer asserts a pending supported exec: TASK_A attempts exec while
registered same-thread-group sibling TASK_B is present. T08 rejects that
entry at ordinal 1, before any resume. The later sibling EXIT is terminal
observation only; it cannot establish a supported exec or replace UNKNOWN. In C06, C08 and C16
TASK_A is the explicitly named pending exec caller. C16 binds both exec-entry
and former-TID event-message tokens to TASK_A and explicitly asserts valid
ordering and sole registry; its absent mapped interpreter remains the fault.

C10, C12, C15 and C19–C21 now assert a TASK_A pending entry and pair, held
lookup/custody conditions and matching exit identity independently of their
oracles. C10's result/return remains missing, C12's return remains ambiguous,
and C15's pre/post custody chain remains unstable. C19–C20 supply binding facts but no reservation or record commit after
their independently visible memory or deadline violations. C21 instead has an explicit fictional 16-member stopped registry;
its new `limit_attempt` records a seventeenth candidate before reservation.
C45–C47 separately model record, trace-byte and path-byte attempts. These are
synthetic claims, not a real registry or a committed over-limit record. C22 ordinal 1 has a registered TASK_B, explicit signal zero,
termination-only and exit status, and `PAIR_C22_EXIT`; ordinal 2 has the same
pair and unavailable death/guardian evidence. `REGISTERED_EXIT_PENDING` here
means a registered task awaiting its EXIT observation, not a prior EXIT event.
C23's subsequent irreversible drain/death has its own pair and signal-zero
assertion; its first observer-loss UNKNOWN remains absorbing.

| Cases | First offending ordinal and independently supplied fault |
| --- | --- |
| C03 | 1: VFORK entry is unsupported. |
| C04–C05 | 1: registered sibling or nonleader exec entry is unsupported. |
| C06–C09 | 1: de-thread; exec entry with registered sibling; missing EXEC event; duplicate/reordered EXEC event, respectively. |
| C10–C12 | 1: missing exit facts, truncated entry, ambiguous exit, respectively. |
| C13–C14 | 1: unexpected/unregistered task; second resume/signal uncertainty. |
| C15–C17 | 1: unstable chain/custody; unproved mapped interpreter; namespace/object unsupported. |
| C19–C21 | 1: aggregate memory, active deadline, or attempted seventeenth task, respectively. |
| C45–C47 | 1: attempted over-limit record, trace bytes, or path bytes, respectively. |
| C22 | 2: after the explicitly paired signal-zero EXIT at 1, death and guardian receipt remain unavailable. |
| C23–C24 | 1: observer loss or unavailable admission provenance. |

This table is a static audit of fixture assertions, not executed model results.
At a first offending observation, a required binding may itself be unavailable
when that is the stated fault; later observations cannot change the first
reason. For supported transitions before that point all required bindings must
be present. Neither this table nor expected/action fields may serve as model
input. Independent review and future semantic validation remain required.

## R3 explicit fixture corrections

The v1 C07 oracle remains `SIBLING_EXIT_DURING_EXEC` at ordinal 1 in the
unchanged v1 file. V2 C07 instead observes T08 exec entry with a registered
sibling at ordinal 1 and expects `UNSUPPORTED_SIBLING_EXEC` there; its later
sibling EXIT remains terminal-only. T07, T08 and I04 prohibit claiming a
supported resumed exec with that sibling. No priority or runtime rule changes.

The v1 C21 retains its historical compound over-limit measurements. V2 C21
models a stopped TASK_A–TASK_P registry, then an attempted distinct TASK_Q
admission: observed count 16, requested count 17, guard before reservation,
no reservation or commit. C45–C47 separately preserve the record, aggregate
trace and UTF-8 path boundary negatives with in-envelope prior values and
attempted one-above values. The `limit_attempt` fields are input assertions;
models must verify consistency and guard ordering before comparing the oracle.
The path value is the entire proposed encoded path length; record and trace
values are projected aggregate totals. C21 no longer reports the attempted
values as already committed or as actual live registry membership.
