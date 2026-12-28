# AGE #75 observer G2 static contract (AGE #76)

Status: STATIC_CANDIDATE / NOT_RUN / INDEPENDENT_REVIEW_REQUIRED.
This contract, schema and synthetic case data are preparation artifacts only.
They contain no observer implementation, executable fixture or validation result.
No compile, syntax check, automated test, schema validation or runtime exercise
has been performed for this candidate. Hashes and Git metadata identify bytes;
they do not establish semantic validity, compatibility or execution safety.

## Authority and binding

Repository: `darimuri/agent-orchestration`. Immutable base:
`1432d1fa496f999e646fe0f9c7a095ba9523832b`, tree
`5d7dd6b96bf994647a4795c478ec87b8b6472efd`. Branch:
`prep/age75-g2-contract`. Kaneo #76: `kplzrj1jbk1wwh9i1sbkjidz`.
Developer job: `age76-dev-observer-g2-contract-r1`.
Owner authorization: Buzz `bb9b2b125f0bcb0a77f3389eb9330a56cad3cd6fa1a2a63ee19b57e60302e55e`;
resume `93d33381055befcadc514fc87a19a7b10a9e004d7b1aab8f2dcdb4e2cd24e79f`;
controller prerequisite receipt: Kaneo comment `pkmyvo4ymrkf5o4audi9nku7`.
The controller receipt attests current public main and exact active job; those
host facts are receipt-derived, not independently read from host state here.
Local HEAD/tree/branch, clean state, absent target paths and configured bot
identity were directly inspected before authoring.

Retained-byte recovery: after restart, the three untracked target paths triggered
the required stop, recorded in Kaneo `yindrl2dsua95nnjab0wz7kd` and Buzz
`2af2caa1d0ea490dba9decc86fe70ab84972ad2e18ce8c37e1aaccd8d4da0113`.
Owner reconciliation `pwlpfyquwf9051l7ulk8obx5` and resume authority
`0ffaf78d242847dbfe1b8c95bef8eb6122173e74d49b4e02898a13bd54a5d381`
permit inspection, in-place edits of these same three retained files and one
local commit within the original expiry. Recovery readback matched all three
owner-recorded hashes/sizes, regular-file ownership/mode/link count, branch,
HEAD and tree. No extra path or file deletion/recreation is authorized. The
active-job/public-ref host facts remain owner-receipt-derived. The contract's
final seal differs from the retained hash solely to record this recovery;
schema and case bytes are retained unchanged.

Preparation expires absolutely at `2026-12-28T14:16:40.456Z`, with no renewal.
This gate authorizes only three new files and one local commit, not publication:

- `agents/scripts/native/age75-g2-contract.md`: at most 32768 bytes.
- `agents/scripts/native/age75-g2-evidence.schema.json`: at most 32768 bytes.
- `agents/scripts/native/age75-g2-cases.json`: at most 524288 bytes, 24 cases.

No existing repository file may change. No push, PR, merge, observer code,
compiler, syntax/test/fixture execution, Docker workload, credentials,
operational network or RustFS is authorized. Control-plane task readback and
Buzz reporting are the explicit collaboration channel, not workload authority.
Any required extra path/action or cap failure stops work for owner resolution.
No future implementation or command/test gate follows automatically. Each
requires separate explicit owner authority, exact scope and a valid window.
Original AGE #75 expiry `1798381546` remains expired and unextended.

## Normative parent and precedence

Accepted implementation-preparation plan SHA-256:
`145c8f7ea205267aa3b7f509baaedf422496423922222dfce2b1ff1243e5aa84`;
archive `ff3ef824aafb13c11be301c2995e1ac48689cceb2d958854438ec9ddc007fa32`.
Parent static acceptance is recorded in task #76 as Buzz
`0aba40159e8f5fe160cfb54d6828eab1a08c438d5b410bda3ec7b79aabdc22b4`;
this is task-reported acceptance, not an independent re-review of that event.
R2 table SHA-256:
`fb2ac4e70f42b1639568cace02eafcdbfccdae90cec59cd0273000a6e9dccefc`;
archive `3f743d3769482499934aa5531746ebac6f771636bbbbfd98e42eb9159c2b3914`.

For stop/task transitions R2 supersedes broader or conflicting parent/addendum
wording. The addendum applies only where nonconflicting. This G2 contract does
not broaden R2 or solve an unsupported transition. Missing or contradictory
requirements are UNKNOWN, never permission to improvise or learn an allowlist.

## Evidence model and interpretation

Schema version 1 describes a closed synthetic collection with immutable
repository/base/plan binding, fixed limits, at most 24 case IDs, responsibility,
transition and invariant IDs, ordered observations and expected classification
plus first reason. The accompanying JSON is data only, not a fixture runner.
No real task IDs, environment, credentials, payload buffers or host paths are
included. TASK_A/TASK_B/TASK_C and uppercase fact tokens name fictional model
objects only. Even a synthetic true claim cannot authenticate a runtime fact.

Each case is a finite fragment from explicitly stated fictional assumptions,
not necessarily an entire start-to-reap run. ACCOUNTED_FRAGMENT means only that
the expected oracle describes no violation in that fragment; it is not PASS,
run completion, proof of byte identity or acceptance of those assumptions.
UNKNOWN is absorbing. Its first observation ordinal/reason is immutable;
subsequent successful cleanup, exact metadata or clean exit cannot erase it.
Actions label proposed future observer responses, never executed commands.
Observations are abstract transition records, not a claimed raw kernel trace.
They summarize a decision boundary and its required completion facts. They do
not authorize skipping intermediate stops: a future trace must account every
actual stop/resume, and any missing required observation remains UNKNOWN.
Every absent identity is explicit null with SYNTHETIC_NO_REAL_IDENTITY reason.
For any other unavailable fact use null and a specific unavailable reason.
Do not omit facts to infer identity, substitute an empty string or invent a hash.

The schema structurally closes every object with additionalProperties false,
requires binding fields, enumerates IDs/actions/reasons, fixes policy limits and
bounds arrays/strings. It does NOT perform temporal verification or assert that
case IDs are distinct by ID, sequence numbers are contiguous, ordinal references
exist, mappings cover the parent, or facts satisfy syscall/kernel semantics.
Those are explicit future semantic obligations, even if JSON structurally fits.
JSON Schema string lengths count characters, not UTF-8 bytes. Paths are not
stored here; future path-byte counting cannot be replaced by maxLength.
Duplicate JSON keys, invalid UTF-8, unknown fields/versions, incomplete parsing,
truncation and out-of-envelope input must be rejected as UNKNOWN by a future
bounded decoder before inference. No decoder or validator was run here.

Observation facts are typed only as bounded scalar assertions, including
measurements deliberately over policy limits in negative cases. Policy limits
are constants; measurements are not capped at those constants in the schema,
so violation evidence can be retained. Contradictory/duplicate facts, missing
required transition facts, wrong types for a named semantic fact or ambiguous
units are future UNKNOWN conditions, not structurally established safety.
Scenario details specify the intended fault, not a proven test result.

## Mandatory resource semantics

| Policy | Bound | Future measurement obligation |
|---|---:|---|
| Aggregate memory | 67108864 bytes | Observer plus workload and capture/hash buffers; external enforcement required. |
| Active deadline | 10 seconds | One common monotonic start S, active phase must end before S+10s. |
| Final reap deadline | 11 seconds | Same S, final death/reap must finish before S+11s; never 11s after cleanup begins. |
| Live tasks | 16 | Closed descendant registry, including stopped and draining tasks until matched death. |
| Trace records | 4096 | Count every serialized trace record; no hidden dropped records. |
| Aggregate serialized trace | 262144 bytes | Sum exact emitted UTF-8 JSON record encodings including delimiters/newlines; no reset per task or chunk. |
| Each path | 4096 UTF-8 bytes | Count complete encoded path, not codepoints or truncated prefixes. |

Memory/task/count/byte maxima are inclusive; one above is UNKNOWN. Deadline
arrival is a timeout (at or after S+10s / S+11s), not extra execution allowance.
S must be externally bound before the first workload/observer active action;
no trace attachment, fork, restart or phase change resets it. Until exact trusted
start/enforcement evidence exists, timing is UNKNOWN. Guardian independence,
its own reviewed budget and aggregate accounting boundary remain prerequisites.
Serialization framing above is the proposed contract for future review; a
runtime changing framing must still count all actual record bytes and cannot
reuse these synthetic numbers as measured results.

## Responsibilities M1-M8

| ID | Required future responsibility | Synthetic case inventory |
|---|---|---|
| M1 | Admit exact current authority/window, source/config/binary/image/runtime/policy provenance; refuse missing proof. | C01, C24 |
| M2 | Decode __WALL waits and closed registry, TID/TGID/share relations, stops, event sequence and named next stop. | C01-C23 |
| M3 | Own sole normal-resume permit; stop siblings; preserve pending capture; exact request with signal zero. | C01-C17, C22-C23 |
| M4 | Bounded stable entry reads; held namespace/root/cwd/dirfd and nofollow lookup chain; external custody. | C01-C02, C10-C12, C15, C17 |
| M5 | Before rescheduling bind result fd, metadata/hash and pre/post chain; commit exactly one bounded record. | C01, C10-C12, C15, C18-C21 |
| M6 | Admit only sole-leader exec, bind intent/fd and exactly one EXEC to actual held ELF and mapped interpreter. | C01, C04-C09, C16 |
| M7 | Retain first UNKNOWN, stop all, permit only irreversible EXIT drain or reviewed exact-ID kill/reap; account final death. | C01-C24 |
| M8 | Bound evidence and resources, detect loss, retain outcome; never retry, learn or expand support. | C01-C24 |

## R2 transition obligations and cases

Every row's failed/missing precondition or required next stop is absorbing
UNKNOWN. A declared event during a syscall must satisfy its own event row;
"declared" is not a generic bypass. All normal resumes use PTRACE_SYSCALL with
signal 0 and at most one task; actions below are prose policy, not operations.

| ID / stop | Preconditions, action, next stop and registry/custody obligation | Cases |
|---|---|---|
| T01 initial child SIGSTOP | Registry only child, leader, required options installed. Record root/cwd/mount namespace; resume to execve entry only. | C01 |
| T02 relevant syscall entry | Siblings verified stopped and path/cwd/dirfd/link chain held. Caller alone enters kernel, no user instruction before same-caller exit or exact declared event. | C01, C11, C14, C17 |
| T03 relevant syscall exit | Siblings still stopped and return attributable. No caller resume until result fd, chain and hashes bound; compare pre/post chain and commit bounded record before scheduling. Failed syscall never invents an fd. | C01, C10, C12, C15, C18-C21 |
| T04 non-relevant entry/exit | Closed registry, no pending relevant capture. Caller alone goes to paired stop, preserving sequence and loss detection. Unknown syscall/namespace mutation cannot be classified away. | C01, C13 |
| T05 CLONE/FORK event | Parent event-stop and child ID from event message. Wait for child's initial verified ptrace-stop before either resumes; register TGID/sharing flags with both stopped. Next schedule still one task. | C02 |
| T06 vfork entry/VFORK event | Unsupported. Preserve both identities where observed; no normal parent/child execution; only terminal kill/exit-drain stops. | C03 |
| T07 sole-leader exec entry | Sole live task AND group leader, held intent and exec fd when applicable. Caller resumes to exactly one EXEC event; no sibling EXIT drain exists in supported exec. | C01, C08 |
| T08 sibling/nonleader exec entry | Unsupported. Preserve registry/intent without resuming exec; no de-thread or registry-collapse attempt. | C04-C05 |
| T09 supported EXEC event | One registered task, exact prior entry, valid event order/TID. Keep stopped while binding actual held executable ELF and mapped PT_INTERP; reconcile former-TID event message while registry stays exactly one, then schedule. | C01, C16 |
| T10 unexpected EXEC | No supported entry: preserve event metadata and prohibit normal resume; terminal handling only. | C06, C09 |
| T11 ordinary EXIT event | Exact registered task, kernel exit event and captured status. Only PTRACE_CONT signal 0 for irreversible termination to matched final death; survivors stay stopped; retain membership until death. Never return to user code. | C01-C02, C07, C14, C22-C23 |
| T12 final wait death | Prior corresponding EXIT or separately explicitly accepted fatal signal. No resume; remove only on matched death. Complete run requires registry empty; fragments do not claim complete run. No fatal-signal support is created here. | C01-C02, C22-C23 |
| T13 UNKNOWN with live tasks | Stop all, retain original uncertainty and stopped/death metadata; request reviewed outer launcher exact-ID kill/reap, drain only EXIT events. Never retry, rerun, learn or clear UNKNOWN. | C03-C17, C19-C24 |

## Invariants I01-I06

| ID | Obligation and future negative exercise | Cases |
|---|---|---|
| I01 | Every live member verified stopped or the sole normal resumed task awaiting one named stop. Unaccounted task/wait, wrong TID/TGID, premature removal and missed child registration are UNKNOWN. | C01-C02, C06-C14, C16-C23 |
| I02 | At most one normal user-code resume. Every surviving sibling stays stopped through relevant capture/binding; no signal handler or second schedule between entry and exit binding. | C01-C02, C04-C05, C14-C15 |
| I03 | EXIT drain is sole multi-task resume exception: PTRACE_CONT signal 0, irreversible kernel termination only; surviving sharers remain stopped. | C01-C02, C07, C14, C22-C23 |
| I04 | Every execve/execveat caller must be sole live member and leader before resume. Sibling EXIT in purported supported exec invalidates precondition and is UNKNOWN. | C01, C04-C09, C16 |
| I05 | vfork and VFORK always terminal UNKNOWN, including parent/child event ordering variants. | C03 |
| I06 | Unexpected stop/event/task/TID/TGID/wait/signal/timeout/resume/registry result is sticky UNKNOWN; later exact metadata or clean exit never repairs it. | C03-C24 |

## Future negative matrix and prerequisites

The 24 cases are representative fragments, not exhaustive permutations. Under
separate future test authority, fault every applicable row independently for
missing/truncated/ambiguous observations, wrong caller/pair/sequence, unexpected
signal/group-stop, wait/resume failure, timeout, absent child stop, stale/reused
ID and malformed status. Also exercise syscall failures, execveat fd/empty-path,
openat2 flag ambiguity, failed duplication, memory-read race, argument overflow,
namespace changes and syscall classification. Compound cases retain the FIRST
reason and are not independent proof for every later fault in the fragment.

M4/M5 require held lookup components, nofollow link text/metadata, tracee namespace
and root/cwd/dirfd identity, mount IDs, pre/post consistency, accepted symlink-to-
target distinction and external exclusive-writer/immutability guarantees. Hash
held fd with dev/ino/type/mode/uid/gid/nlink/size before/after comparison and before
resume. A held fd, read-only mount, matching hash or synthetic true assertion
alone does not establish custody of the lookup interval or mapped-page bytes.
Negative cases must independently vary external writers, symlink swaps, backing
object mutation, descriptor reuse and namespace/root changes. No real lookup
path or byte payload is included in this synthetic artifact.

M6 must bind actual executed held ELF bytes and the actually mapped PT_INTERP
via held mapped-file identity and accepted loader hash, not requested text.
Exactly accepted executable/interpreter inputs are still external prerequisites.
Unsupported scripts/binfmt, inaccessible/ambiguous mapping, wrong former TID,
wrong exec fd and interpreter/executable drift are UNKNOWN. Nonregular/unlisted
objects cannot be promoted. LOADER_CONFIG_CACHE, KERNEL_PSEUDO_FILESYSTEMS,
LIBC_CONDITIONAL_DATA, INTERNAL_DLOPEN and EMBEDDED_CORE_IDENTITY stay unresolved
UNKNOWN. Embedded core remains PINNED_NODE_EXECUTABLE_ONLY, UNKNOWN beyond
executable digest; no-open observations cannot establish source identity.

Before any future build/runtime: exact source/config/tree, deterministic locked
compiler/linker/sysroot/dependency recipe, static binary identity/loader absence,
ABI/syscall review, reproducible source-to-binary evidence and independent review.
Then exact launcher/mount/image identity, default-seccomp/no-cap ptrace and memory-
read compatibility, __WALL/events/fd/proc-map access and stable custody proofs.
The parent pins runtime image
`sha256:8cfe6099de9bd8bfc8b56948979213adf347c548ab6bdf69f2d377f37856711f`
and accounting proposal
`c4183aeb0ae14274f98a8fc93034f3999bb7194ff194f6f7e07558156b8c49b4`;
their byte identity and continuing custody are prerequisites, not observations
made by these artifacts. Required ptrace options remain TRACECLONE, TRACEFORK,
TRACEVFORK, TRACEEXEC, TRACEEXIT, EXITKILL and TRACESYSGOOD. TRACEVFORK enables
loss detection only; it does not make vfork supported. Relevant syscall coverage
remains execve, execveat, open, openat, openat2, creat and memfd_create within
accepted semantics; all unexpected/ambiguous syscalls or mutations are UNKNOWN.
No security policy relaxation, binary, credential or dependency retrieval occurs
in this gate. These prerequisites remain unproved, not synthetic "satisfied".

M7 requires independent external guardian surviving observer crash/hang/OOM,
reviewed exact-ID/anti-reuse termination, descendant scope, final death receipts,
resource independence and bounded no-orphan/reap proof. EXITKILL does not replace
that proof. Future negatives include loss before/after registration, at every
capture stop, control loss, stale ID, partial kill, missed death and deadline
arrival. Never resume normal user code during cleanup or infer success from a
clean surviving task. M8 must test each exact inclusive quantity bound and one
over, deadlines just before/at/after both cutoffs from SAME_START, cumulative
byte/record counts across tasks/chunks, multibyte path lengths and truncation.

## Static handoff and remaining gates

Candidate sealing is one local commit containing exactly the three new regular
files. Handoff reports parent/head/tree, exact paths, byte sizes and SHA-256 plus
coverage inventory; no self-referential commit hash is embedded in these files.
Independent Reviewer must inspect exact sealed bytes for scope/schema/cases and
parent fidelity. No schema parsing, syntax or automated validation claim is made.
Static review may reject or identify gaps; it grants no execution or publication.
In C24, T13 labels the absorbing terminal policy at admission, not a claim that
any workload exists; NO_TASK_OBSERVED carries no inferred registry membership
and cannot authorize a kill. Exact-ID cleanup applies only to proved live tasks.
No task completion or review-state change is inferred without its authoritative
event. All build/runtime/custody/resource/guardian questions above remain open.
