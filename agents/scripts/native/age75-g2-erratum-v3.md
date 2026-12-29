# AGE #79: G2 synthetic evidence v3 erratum

Status: STATIC_CANDIDATE / NOT_RUN / INDEPENDENT_REVIEW_REQUIRED. This is a
fictional input and proposed oracle, not a runtime admission decision, a host
observation, a custody proof, an executed validation, or a production syscall
allowlist. V1 and v2 files and their historical `NOT_RUN` records remain
byte-for-byte unchanged. The v1 contract's transitions, invariants, limits and
fail-closed rules continue to apply. V3 is selected explicitly; it does not
retroactively alter or validate any earlier fixture or oracle.

## Exact prior inputs

The v3 collection and closed schema retain the v1 binding and add a v2 binding
for `darimuri/agent-orchestration` commit
`6c33b80abd81e40586d899e9b05b818ccb19d5b1`, tree
`9beadfc12b2c0094cf7ee897e1e36e5c17c419aa`. All values below are SHA-256 of
the exact files at that commit:

| Prior file | SHA-256 |
| --- | --- |
| `age75-g2-contract.md` | `65ba3c2bf3103926fdc267cd5981ddef8e9a4461898d33eee354d65990cfa7ab` |
| `age75-g2-evidence.schema.json` | `45980b33896069b36867c89c5c1201417cd58cd7499c0a4b746152298c79582b` |
| `age75-g2-cases.json` | `e77ecadd559cf1d4d746680ca7ae2c0be3dfec74865435b53db2b2250858aafd` |
| `age75-g2-amendment-v2.md` | `f58f5d93c1eed6490ccefcdefa21d06e4933a572c89c0bb4d971061036dcd4cc` |
| `age75-g2-evidence-v2.schema.json` | `0f0d61e8a07ab365e0fc0102648973329ba79b0e4fc7990f24f0800885a078ff` |
| `age75-g2-cases-v2.json` | `e50faa8919c2cd54f0f1c9282d7650220e1b973f78bbde993b963eec2af8ddd3` |

The v1 binding still identifies its own retained commit/tree; the historical
`base_sha` and `plan_sha256` fields are unchanged. This erratum follows Planner
`86265d4fec5ed8fa0e5dc90a4427065530e0669833fd4c0883ccf255f1a47f8c` and
Developer evidence `npuzlwppjwbfbyde07xvuide`. Independent review of these v3
bytes remains required.

## C01 and the separate fictional positive

V2 C01 remains unchanged, including its historical `ACCOUNTED_FRAGMENT` oracle.
Its T04 entry at ordinal 6 supplies `pending_capture=false` and
`normal_running=1` but no independent nonrelevant classification or namespace
stability. Neither the event label, case name, proposed action, expected result
nor pairing token supplies those missing facts. V3 C01 retains the first five
observations and the same deficient T04 input, changes the ordinal 6 proposed
action to `NO_RESUME`, and expects `UNKNOWN` / `OBSERVATION_MISSING` first at 6.
Ordinal 7 is a terminal-only request retaining that first UNKNOWN; there is no
invented paired exit or death after the unresumed T04 entry. The former positive
flow is preserved separately as C48, not silently attributed to v2 C01.

C48 is a **fictional, synthetic-only** model input. Its entry independently
asserts `synthetic_operation_kind=FICTIONAL_OP_A`,
`synthetic_nonrelevant_classification=FICTIONAL_NONRELEVANT`, and
`namespace_stable=true`. These symbolic values have no mapping to an actual
syscall, number, flags, platform or runtime allowlist. For this one abstract
fixture, the explicit fictional classification describes the fictional
operation; a future synthetic consumer must check both named facts and the
namespace assertion before considering T04. This does not authorize learning or
inventing production classifications. The registered caller is explicitly
`TASK_A`: the entry's `pending_entry_task`, the exit's `pending_entry_task` and
`exit_task`, both observation callers and both pair tokens must match. The
remaining no-pending, one-running, paired stop, loss and later EXIT/death facts
are retained from the v2 positive. ACCOUNTED_FRAGMENT applies only to this
synthetic fragment and does not establish real-world authority.

C49 separately withholds classification while supplying namespace stability;
C50 withholds namespace stability while supplying the fictional classification.
Each first fails at ordinal 6 with `OBSERVATION_MISSING`. C51 and C52 separately
contradict the T04 exit pair and exit caller at ordinal 7 and expect
`LINKAGE_MISMATCH`; C53 asserts namespace instability at ordinal 6 and expects
`UNSUPPORTED_OBJECT_OR_NAMESPACE`. Their pre-fault observations include the
explicit fictional inputs; subsequent repair is never implied. These are
proposed first-violation oracles, not test results.

## C42, schema and bounds

V2 C42 metadata listed `T05,T11,T12` while its observations were `T05,T13`.
V3 changes only its transition metadata to `T05,T13`. The observations, first
UNKNOWN at ordinal 1 and `LINKAGE_UNAVAILABLE` reason are unchanged. All
other C02–C41 and C43–C47 case objects are preserved from v2; no unchanged
case acquires evidence from its expected result. Existing positive and negative
coverage, including C07, C18, C21, C22 and C45–C47, remains represented.

V3 changes `schema_version` to 3, adds the closed `v2_binding` object, and adds
the two bounded synthetic fact names above with name-specific allowed values
or explicit unavailable nulls. `namespace_stable` is constrained to boolean or
explicit unavailable null. All other v2 schema rules remain, including closed
objects, unique array items where specified and historical v1 binding. Future
semantic checks must reject duplicate fact IDs and case IDs, enforce contiguous
ordinals, validate transition metadata against actual observations, and verify
same-caller/pair linkage and first UNKNOWN independently before oracle
comparison. Schema validity alone does not compute those semantics.

The finite fixture-collection bounds remain separate from runtime limits:
1–64 unique cases, 1–4096 observations per case, up to 64 facts per observation,
up to 16 fictional registry members and 1–32 ASCII characters per pair token.
This collection contains C01–C53 exactly once. Runtime quantities remain
67,108,864 aggregate bytes, active time strictly below 10 seconds and reap time
strictly below 11 seconds from the same start, 16 live tasks, 4,096 records,
262,144 serialized trace bytes and 4,096 UTF-8 path bytes. Quantity limits are
inclusive; deadlines at equality fail. The finite fixture bounds do not replace
or relax those policy limits.
