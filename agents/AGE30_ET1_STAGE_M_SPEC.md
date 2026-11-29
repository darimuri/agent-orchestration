# AGE30 ET1 Stage M source draft

Classification: **SOURCE_ONLY_UNBUILT_UNTESTED**. This snapshot has not been
compiled, syntax checked, tested, or executed. It is not host qualification,
receiver custody evidence, a deployment, or permission to invoke Stage M.
AGE #28 remains blocked and all seven workload obligations remain UNKNOWN.

## Source and authority bindings

- Owner S8: `c4889adb4e1010fa4c7110fb80890130ebf41d4dbbde27c0d350e0213845d859`.
- Adopted proposal: `c122a6528c3848e03bf868c9730fbcbdc90a8969e986abf3e689f15afaa63259`.
- Job: `age30-agent-orch-dev-et1-stage-m`; actor: Developer A / developer-a.
- Repository: `darimuri/agent-orchestration`; baseRef: `main`.
- Base: `d263b8aeab34773535e81c18962bcecab74cd4fd`.
- Tree: `31bf40a4f0aca91d4e27e7d0db02085d88d4a41a`.
- Branch: `agent/30-et1-stage-m`.
- Workspace: `/workspace/darimuri/agent-orchestration-et1-stage-m-independent`.
- Origin: `git@github.com:darimuri/agent-orchestration.git`.

The source-only scope is exactly this document, the adjacent collector
`tests/offline-git-worker/age30-et1-stage-m.c`, and its synthetic test source
`tests/offline-git-worker/age30-et1-stage-m.test.c`. No existing files, policy,
CI, package configuration, receiver, or verifier are changed. Earlier stopped
grants did not create source; their historical accounting uncertainties remain
uncertainties. They are not retrospectively reconciled by this draft.

Authoritative inert references, adopted from independently verified S7 reads:

| Reference | Body-only Buzz event | Bytes | SHA-256 |
|---|---|---:|---|
| ET1 contract | `468d5e0ca06cfb4ab0ea5a246ea840f1b69dc0a8ee509db37e4df3d4d2b52f1a` | 8155 | `7021e3138026803dbc0f13df48b024ade7ff7750869f5d426d7e88a48dc905d2` |
| R1 | `cbb0fa373f6be841695776c49d19ed76d3605e8a18272b39b009b2a73c9f3340` | 10630 | `67354605e9569d1c00a941868d196c8f2e0c2bf6f7d9910078df29335137e773` |
| R2 | `0bccb0de373efacd662e0a5e5072d93568b94b71070e94af7b97b474d3b90870` | 14435 | `c7b04de51e2088aed2d86a7acabb69f1df5bb3ce753717d42f5c3de8938cac7b` |
| R3 | `c34dc4934f11981e4fd7c2cf64108d6e52d016e41365ea2a0ecc90f9ad224745` | 2855 | `7ebfffa493af2cc4e80eec7b61dcc7cd3080ddd1206b5cce5709e5017332248f` |

These hashes identify the complete decoded Markdown including its terminal LF;
they are not event IDs. R2 controls its specific R1 corrections and R3 controls
counter and signed-decimal semantics. ET2 is excluded.

## Collector design

The Linux C17 source implements the metadata collector, report serializer,
dependency-free SHA-256, strict argument grammar, and a narrow syscall boundary.
Production `main` has an intentionally closed transport/launch gate: it returns
2 without target access. Framing is not defined by the references and is not
invented in this draft. Activating output requires a separately authorized,
reviewed source amendment, new source/binary pins, and fresh invocation consent.
The collector core is exercisable only through the separately compiled
synthetic adapter in this snapshot. This is a material limitation, not a claim
that sender delivery or production invocation is ready.

The immutable production target is
`/home/dormael/buzz-agents/developer-a/workspace/.scratch`. There is no root
argument or environment override. The core validates real/effective/saved
UID10001 before starting the clock or opening the fixed chain. It holds `/`,
`home`, `dormael`, `buzz-agents`, `developer-a`, `workspace`, and `.scratch`.
Named no-follow metadata precedes component opens; held/named rechecks compare
the complete frozen tuple. Linux `statx` mount IDs are mandatory; there is no
device-only fallback. Ancestor mount transitions are permitted; descendants
must match root device and mount. Descriptors remain held through the final
opening-order validation and sorted candidate rechecks.

Only scope directories are enumerated. Root is depth0, allowed age30 children
depth1, and candidate files depth2 or3. Exact candidate names take precedence
over directory type. Depth4 exact candidates or eligible directories stop
without metadata access. Other eligible unknown directory-entry types stop
with TYPE_UNKNOWN; exact candidate DT_UNKNOWN is resolved by the already
permitted candidate metadata request. Unrelated special entries are skipped.
All yielded entries, including dot entries, are charged before filtering.

Directory opens use directory/no-follow flags. No operation exists for opening
candidate content. Repeated directory identities, symlinks, unsafe UID/mode,
hardlinks, mount differences, oversized files, and mutation fail closed. The
identity comparison includes full mode, link count, size, UID/GID, device,
inode, mount ID, signed mtime/ctime nanoseconds; it excludes atime. Current
metadata never authenticates historical build origin.

Caps are global: 64 successfully opened scope directories (root included),
4096 yielded entries, 131072 observed encoded name bytes, 16 in-scope candidate
occurrences, and 16384 report bytes. The refused 65th scope directory is not
statted/opened and leaves the counter64; entry4097 and candidate17 are observed
then rejected before further processing. Name-byte overshoot records the actual
sum, such as131080. Arithmetic is checked before mutation.

The two-second monotonic deadline starts before opening `/` and is checked
around metadata, opens, entry iteration, serialization and hashing. A reversal,
clock error, equality at deadline or overflow fails closed. After failure no
additional target validation is done. Descriptor release does not inspect the
target. No hard bound on blocked kernel I/O is claimed. Report end time is the
latest successful clock observation available at serialization; it is not a
receiver clock or delivery timestamp.

## Serialization and output boundary

Report objects use exactly the R2 version2 keys in ASCII order. Numeric values
are canonical decimal JSON strings. Signed timestamp arithmetic supports the
int64 negative boundary and `-10`, and never emits negative zero. Relative
paths contain validated ASCII components. Candidates are insertion-sorted by
relative path; no filesystem order selects a build. Validated-prefix ancestors,
nullable root and available candidates may appear in an incomplete report.

The fixed report buffer includes room for one terminal LF and a non-payload C
NUL. An oversized candidate array is discarded for a bounded incomplete report
while preserving occurrence counters. A minimal schema failure returns2 rather
than malformed output. SHA-256 covers only the serialized report including LF;
no candidate bytes or executable bytes are read. Helper/runtime pins are
externally supplied report-only assertions and do not establish identity.

The sender callback accepts the exact report, byte length and digest together.
The production callback refuses delivery and creates no sink. The synthetic
callback models accepted/partial delivery in memory. There is no wire format,
receiver receipt writer, schema validator, destination creation, timeout
supervisor, or launch verifier in these files. R2's receiver capture schema
remains a separate design requirement. Exit0 in the synthetic core means only
complete coverage plus callback acceptance; exit1 means a fully accepted
incomplete report, and exit2 means no complete accepted stream. None proves
receiver retention.

Before any production invocation, independently freeze/review the framing,
length/digest fields, transport overhead/backpressure, private receiver identity,
nonce/pins, receiver-owned0700 storage/exclusive0600 files, partial capture and
receipt failure handling, launch verifier, literal descriptors/environment,
trusted build/runtime and external artifact hashes. No self-hash, `/proc`
inspection, environment-derived pin or circular build identity is introduced
by the collector. Stage B and E require separate later designs and grants.

## Synthetic test source and remaining verification

`AGE30_SYNTHETIC_BUILD` excludes the entire production syscall backend and main.
The test translation unit includes the core and provides memory-only clock,
UID, directory-entry, stat, open, release and sender callbacks. It does not
substitute a production root or create host fixtures. All UID, mount, special
type, mutation and kernel-error cases are explicit simulations. Capture nonce,
length and sink tests are a small boolean transport model, not a receiver.

The drafted assertions cover empty/permitted trees; both candidate names;
sorting; ASCII/name/depth rules; directory and candidate symlink/special types;
UID/mode/link/mount checks; ancestor mount transitions; missing mount IDs;
repeated identity; before/after/final directory mutation and candidate recheck;
caps, refused opens and actual name-byte overshoot; negative timestamps and
checked arithmetic; SHA-256 empty/abc/multiblock known-answer vectors; strict
arguments; clock failure/reversal/deadline; I/O errors; report overflow fallback;
partial sink and nonce/truncation models; and absence of candidate-content-open
from the adapter's interface. Serializer stress uses constructed in-memory
records and is not a claim those records were observed from a valid live tree.

No assertion has run. Compilation warnings, test correctness, portability,
uncovered boundary cases and implementation defects remain for independent
review and a separately authorized whole-harness build/test phase. Proposed
C17/static flags remain the R1 flags, subject to trusted toolchain review.
Production/test compilation, syntax checks, dependencies, repository scripts,
runtime probes, live target access, P/T/R publication and cleanup are excluded
from S8. The repository README's test commands are documentation, not approval
to run them. No test or host-readiness PASS follows from this source snapshot.
