# Pre-Node bootstrap source model

Status: **DOCUMENT_REVIEWED_PENDING / PREREQUISITES_MISSING / EXECUTION_DISABLED**.
Vectors: **WRITTEN_NOT_EXECUTED / RUNTIME_UNVERIFIED**.

This is an inert C17 specification/model, not an installed authenticator,
launcher, IPC protocol, execution receipt or concrete fixture. Every response
is MODEL_ONLY_NOT_AUTHENTICATED, startPermitted=0 and missingMask=0x1f.
Matching input hashes proves only a comparison of unauthenticated model bytes.
No modeled state permits startup or satisfies an external prerequisite.

## Scope and provenance

Repository: `darimuri/agent-orchestration`; Kaneo subtask #34
`n7uppo6ldtj95bor57wio5x7` of AGE #30. Gateway job:
`age30-agent-orch-dev-pre-node-bootstrap-model`. Base:
`e099145b3f491e7043a255e6ab9d0d27e18aecd3`, tree
`a76857303bdf818525e29a8937422cc7f983af1a`.

Exactly three new regular nonexecutable mode100644 files are in scope:

- `host-operator-auth/native/pre-node-bootstrap-model.c`: file-local model API,
  types, immutable pins and bounded framing, without a header or main.
- `tests/host-operator/pre-node-bootstrap-model.test.c`: independent synthetic
  fixture literals and vector assertions, including the model directly; no main.
- This design document. All paths above are relative to `agents/`.

Authority is the owner's exact source-only assignment and ledger-ready follow-up
in Buzz channel `e04d48c5-f100-4e75-9362-aaac11094227`:

| Reference | Event |
|---|---|
| Owner assignment | `d5c3760793ceaf996be656644b1807dfdacb72f696a32f255cd40433bb227583` |
| Ready task and resumption | `424928206de97d13cd088d3422f4f82dd7e1b6afe7b7858a724c3085c4d7cb83` |
| Planner freeze | `3fafee12a965e0974ad754f2aab9422beca8901a5e5476208a3a39fd92543279` |
| Consolidated proposal | `f9b0ebf294b34be782ac64dd28830eb912fa32e467e90e5472937c6b43995e0f` |
| Reviewer criteria | `4e134337f242a9387af2ae1a2e04e8ad1d6c5851fb0d40046f9ec720f6f1db27` |

The governing [PR116 contract](HOST_PYTHON_METADATA_NATIVE_SYNTHETIC_FIXTURE_CONTRACT.md)
is incorporated unchanged, including its complete 18-route terminal table and
exact fixed command/environment policy. Its blob is
`893a87d2d2ad0e030ff14e85c5befe9020dcbbba`, SHA256
`1909832fda2d8821aa38ef6a14a54ab9457996817f407d479d030b86c9a04a21`.
This source-model milestone does not override that contract's operational gates.
No existing repository byte, registration or source grant changes.

## Trust direction and missing premises

The proposed future invoker is an owner-controlled non-LLM native launch
custodian outside the UID10001 conversational candidate's authority, writable
state, runtime and failure domain. This is a proposed role, not an authenticated
installation. The UID1000 fixed revision-only Executor is a different authority
and is not presumed connected or promoted to this role.

Before any gate or candidate Node runs, an upstream owner-controlled installation
and launch context must authenticate the gate's executable and complete loader,
library, dependency and configuration closure. That context must itself have an
independently established trust basis. The chain stops at explicit external
owner/installation/kernel premises; a hash printed by the gate, C implementation
or static linkage is not that basis. No actor, installer, signing service,
key-distribution scheme, broker, daemon, token or launcher is established here.

| Prerequisite group / missing bit | Current fact |
|---|---|
| Upstream actor and independently protected trust anchor / bit0 | MISSING/UNESTABLISHED |
| Actual retained subject/root/mount/runtime/input/privilege binding / bit1 | MISSING/UNESTABLISHED |
| Continuous namespace lifetime and object/mount stability / bit2 | MISSING/UNESTABLISHED |
| Outside supervision, whole-attempt hard deadline and resource enforcement / bit3 | MISSING/UNESTABLISHED |
| Outside evidence custody, publication and terminal handoff / bit4 | MISSING/UNESTABLISHED |

The future owner-controlled authority must specify who can write, replace,
remount or revoke each anchor, how independently accepted inputs reach the gate,
and what protects their delivery and use. Candidate/caller-selected expected
hashes and first-seen enrollment are forbidden. The model's source constants
are review pins, not authenticated deployment trust inputs. No supplied signature
would authenticate itself without a separately established anchor and issuer.

## Immutable policy requirements

The six source pins below are compared with raw input digest fields, in order.
The model does not open or hash files and does not parse these artifacts.
The vector literals are separate from the model's expected-pin array.

| Offset | Artifact | SHA256 |
|---|---|---|
| 40 | Accepted supplement | `11c150b3ce7561e86fe78c34e66e8bf94c361491e50b923acbda97b11dd0820f` |
| 72 | Root correction | `e1e42e0d186b3794b336f8133455d8297618a9b887d8244a31c6f19aa80815c7` |
| 104 | Preserved runner | `c513b31efbf6c0ac6f9cc3f8b73f3731f67d104551fece69b68ff760356f2db4` |
| 136 | Controller C | `e2b8441453a0eb9ca1987a2bd297fb583ff6357e51391595f212f06b7a9cb858` |
| 168 | Controller test C | `248c04c5f4c31379b5d8afd9a86c43f80d975d1c4f7da95ceafa6fdf4da43f42` |
| 200 | Static manifest file | `59a6895495e2de203378d63b25d847a1654112bcbbde47334b96c9f20bc0a4b6` |

The pinned supplement/correction and governing contract also fix these design
requirements; no extra image/manifest-policy input is accepted by this model:

- Linux/amd64 image
  `sha256:b7c07db297956ada31f5ce07c92902cd0a3033dedd4f5910ef8c26de3ff888be`.
- Exactly 17736 captured static rows, including literal links and hardlink
  custody, under `/usr`, `/etc`, `/opt` and `/bin`, `/sbin`, `/lib`, `/lib64`.
  Canonical uint64be-length-framed row digest:
  `83191fcc8ff1ae5a2ec1d62689355381a5a46d7395a973e06505637a27a0ba29`.
  No `/` inventory row was captured. Its UID0/GID0/mode0755 is a separate live
  prerequisite, never invented historical evidence.
- Candidate UID/GID10001/10001, matching real/effective identity and explicit
  supplementary-group/privilege treatment. Absence of `/app` including
  descendants and `/etc/ld.so.preload`. No generated `/etc` exemptions.
- All 18 Node/compiler/linker/loader/library routes, terminal sizes/hashes and
  intermediate traversal rules from the governing contract must match. Include
  the actual Node interpreter `/usr/local/bin/node` and all configuration.
- The governing contract's exact argv/environment JSON remains the sole fixed
  command policy: `/usr/bin/cc`, fixed `-B/usr/bin/`, original test translation
  unit, normal then sanitized build/run, stop at first failure, no retry or
  caller substitution. This model accepts no command data and executes none.
  Child environment starts empty; common keys are HOME, LANG, LC_ALL, PATH,
  SOURCE_DATE_EPOCH, TMPDIR, TZ, with only the stated sanitizer delta. Refuse
  inherited injections, execArgv, NODE_OPTIONS/NODE_PATH, LD_PRELOAD,
  LD_LIBRARY_PATH/LD_AUDIT, compiler search overrides and unlisted options.

Image, manifest, root requirements and pin matches do not identify a live
subject or demonstrate continuous stability. These design requirements remain
unimplemented external work, not extra accepted model observations.

## API, memory and bounded encoding

`hpb_model_init(state)` zero-initializes a caller-owned `hpb_model_state`;
NULL is a no-op. `hpb_model_step(state,input,input_length,output,output_capacity)`
returns 0 for one complete model response, or -1 for an API storage error with
state and output unchanged. Return0 never means admission. Types and functions
are file-local in the single C source; the vector file includes it directly.

State/output must be non-NULL, output capacity at least152, and input non-NULL
when length is nonzero. NULL input with zero length is a malformed empty frame.
Pointers must reference valid ordinary caller memory of the declared extents;
input/output/state regions must not overlap and must not be concurrently changed.
These are C API preconditions, not validated hostile-process memory boundaries.
No arbitrary-pointer or external state-tampering defense is claimed.

Only fixed byte fields, unsigned big-endian integers and exactly one version
are accepted. Bytes are eight-bit; the C source statically requires CHAR_BIT=8.
There is no native struct wire format, padding, strings, optional/duplicate
fields, variable counts/depth, paths, environment, commands, limits or trusted
booleans. Every input read occurs after exact384-byte length validation;
helpers read at most8 bytes. The maximum input extent read is offset383.
The response is assembled in a zeroed152-byte automatic buffer and copied
exactly once; caller capacity beyond152 is untouched. State contains phase,
spent, one384-byte first-frame copy and lastNow, plus compiler-local padding;
its native layout is never an input/output encoding. No allocation exists.

### Canonical input v1: exactly384 bytes

| Offset | Bytes | Field / required value |
|---|---:|---|
| 0 | 4 | ASCII HPB1 |
| 4 | 2 | version=1 |
| 6 | 2 | total length=384 (424 is invalid) |
| 8 | 32 | Nonzero attempt ID, model data |
| 40,72,104,136,168,200 | 32 each | Six digest observations in pin-table order |
| 232,264,296 | 32 each | observerRef, subjectRef, lifetimeRef |
| 328,336,344 | 8 each | startedMonoNs, deadlineMonoNs, nowMonoNs |
| 352,356 | 4 each | required UID/GID=10001/10001 |
| 360,364,368 | 4 each | root UID/GID/mode=0/0/0755 (mode integer493) |
| 372 | 1 | priorPhase, must equal stored phase |
| 373 | 1 | event |
| 374 | 1 | provenance=1 MODEL_ONLY |
| 375 | 1 | reserved=0 |
| 376 | 4 | claimed missingMask, known bits0..4 only |
| 380 | 4 | absentMask=3: bit0 /app, bit1 /etc/ld.so.preload |

Arithmetic:8+32+192+96+24+20+4+8=384. Unknown absent bits are malformed;
known but missing absence bits fail policy. Missing bits may be falsely cleared
in model input; output still includes ALL five. Zero references mean missing;
nonzero values are merely forged-capable model labels, never capabilities or
proof. They are echoed without authenticating the observer or lifetime.

Time units are simulated monotonic nanoseconds, with no real epoch/clock
authority. Require started<=now<deadline; no subtraction/addition or wraparound
is used. At an already matched phase now must not regress below stored lastNow.
No caller time value supplies an actual hard deadline or resource boundary.

### Canonical output v1: exactly152 bytes

| Offset | Bytes | Field / invariant |
|---|---:|---|
| 0 | 4 | ASCII HPBO |
| 4,6 | 2 each | version=1, length=152 |
| 8,9 | 1 each | result, reason |
| 10,11 | 1 each | provenance=1 MODEL_ONLY_NOT_AUTHENTICATED; startPermitted=0 |
| 12 | 32 | Echoed attempt ID |
| 44,76,108 | 32 each | Echoed observerRef, subjectRef, lifetimeRef |
| 140 | 8 | Echoed simulated deadlineMonoNs |
| 148 | 4 | effectiveMissingMask=0x1f |

Arithmetic:8+4+128+8+4=152. Malformed replies zero all bytes12..147;
other replies echo the supplied labels/deadline as UNAUTHENTICATED claims,
including on context mismatch. A consumer must not interpret them as observed
identity, evidence custody, trusted lifetime coverage or runtime permission.

## Complete state and error semantics

All enums are consecutive from zero in this exact order:

| Enum | Values |
|---|---|
| phase | 0 EMPTY;1 IDENTITIES_MATCH_MODEL;2 REFUSED_MODEL;3 UNKNOWN_MODEL;4 SPENT_MODEL |
| event | 0 OBSERVE_IDENTITY;1 REQUIRE_START;2 HANDLE_LOST;3 STABILITY_LOST;4 DEADLINE_ELAPSED;5 SUPERVISOR_LOST;6 HANDOFF_FAILED;7 CRASH |
| result | 0 IDENTITIES_MATCH_MODEL;1 REFUSED_MODEL;2 UNKNOWN_MODEL |
| reason | 0 malformed;1 identity_mismatch;2 missing_prerequisite;3 expired;4 replay;5 loss_of_control;6 handoff_failed;7 crash;8 none_model_match |

Initialization gives EMPTY/spent0. MATCH has spent0; all terminal phases have
spent1. No mutable global state, durable ledger or real-handle registry exists.
The first matched frame fixes bytes8..343 (attempt, pins, references and epoch)
and bytes352..371 (identity policy). now, event, priorPhase and known missing
bits are not part of that immutable comparison. Absence policy stays fixed=3.
lastNow is the first match time; no second OBSERVE is accepted, so it never
advances within this model. Reset is only model initialization, not crash
recovery, an authenticated fresh attempt or a renewed execution grant.

Evaluate the following precedence from top to bottom; the first matching row
wins. This also specifies simultaneous faults and every phase/event pair.

| Condition | Result/reason | Next phase / spent | Echo |
|---|---|---|---|
| API storage error | Return-1, no response | Unchanged | None |
| Bad framing/enum/masks/reserved/zero attempt; invalid stored phase/spent relation; priorPhase disagreement | REFUSED/malformed | REFUSED/1 | Zero |
| Already spent (phases2,3,4) | REFUSED/replay | SPENT/1 | Model labels |
| MATCH immutable context changed | REFUSED/replay | REFUSED/1 | Model labels |
| Pin, UID/GID, root or known absence-policy mismatch | REFUSED/identity_mismatch | REFUSED/1 | Model labels |
| HANDLE_LOST, STABILITY_LOST, SUPERVISOR_LOST | UNKNOWN/loss_of_control | UNKNOWN/1 | Model labels |
| HANDOFF_FAILED | UNKNOWN/handoff_failed | UNKNOWN/1 | Model labels |
| CRASH | UNKNOWN/crash | UNKNOWN/1 | Model labels |
| DEADLINE_ELAPSED or invalid/expired/regressing simulated time | REFUSED/expired | REFUSED/1 | Model labels |
| REQUIRE_START | REFUSED/missing_prerequisite | REFUSED/1 | Model labels |
| MATCH plus OBSERVE_IDENTITY | REFUSED/replay | REFUSED/1 | Model labels |
| EMPTY plus OBSERVE_IDENTITY, all earlier rows pass | MATCH/none_model_match | MATCH/0; save frame/time | Model labels |

Thus only initial OBSERVE can reach MATCH. Initial REQUIRE_START refuses;
initial loss/crash events conservatively record UNKNOWN and spend. Loss events
dominate simulated time invalidity after schema/context/policy validation.
An already terminal UNKNOWN can receive a REFUSED replay diagnostic; this does
not establish that a real attempt terminated, nor erase uncertainty in prior
evidence. No modeled effect occurs, and no response claims quiescence or cleanup.
Partial/truncated input is malformed, never an authenticated partial read.
Wrong-state REQUIRE_START may have an earlier refusal reason but never admits.

## Actual objects, lifetime and outside enforcement

A future custodian must independently authenticate actual retained root/mount
namespace, Node/executable, loader/library/configuration, source/input mounts
and privilege objects BEFORE candidate startup. Use the SAME objects, rather
than check-by-path followed by unrelated open/exec-by-path. A pathname, image
digest, historical inventory, PID/inode tuple or serialized reference cannot
establish actual subject binding. The model has no such objects or live handles.

Handle ownership must remain with the independently authenticated custodian
through authentication, use, reporting and termination. Require continuous
exclusion of backing-object writes through aliases, same-UID writers, mount/root
replacement and remount authority. Retaining a namespace/file FD preserves an
object without making its contents or mount topology immutable. Descriptor
loss/reuse, process replacement, supervisor loss or inability to preserve
stability must prohibit startup; uncertainty after any separately authorized
future effect remains UNKNOWN, never successful cleanup or proven quiescence.

Explicitly account for out-of-region `/dev`, `/proc`, `/sys`, `/run`, `/tmp`,
`/input`, `/output`, including actual source/packet custody and empty/private
output/tmp policy. They are not exemptions that enlarge tool/library search.
Real UID, supplementary groups, capabilities, writers, namespace lifetime,
whole-attempt hard wall/CPU/RAM/PID/scratch/inode bounds and external terminal
evidence remain outside this pure model and MISSING/UNESTABLISHED. Runtime
mount construction, enforcement selection and live collection are not performed.

Do not substitute UID1000 revision-only authority, per-HOME flock, read-only
mounts, repeated scans, cgroup/PIDFD retention, cooperative timeouts or fsync code
for whole-root stability, hard whole-attempt enforcement or independently durable
outside custody. A future concrete enforcement/handoff design requires new exact
source review and separately granted deployment/execution authority.

## Static verification and exclusions

Call graph: init->memset; step->frame_valid, policy_matches, get, put,
memcmp, memcpy; frame_valid->get, nonzero, memcmp;
policy_matches->pin_equal, get; pin_equal->nibble. All helpers loop over fixed
constants or fixed internal widths. The only standard-library calls in the
model are memory operations. No allocation, IO, environment/clock reads,
syscalls, callbacks, traversal, processes, network, live handles or main exists.
This is abstract source inspection, not a claim that a future compiler/libc
startup has no effects. The existing native supervisor's privileged adapters
are not copied, included or invoked; only its byte-order discipline is credited.

Vectors contain separate fixed fixture pins and an explicit golden152-byte
response; all truncations,424/trailing bytes, header/reserved/enum/mask faults,
every pin-byte substitution, identity/root/absence mismatch, zero/forged refs,
all32 known missing masks, every phase/event path and spent replay, immutable
context substitutions, contradictory state, time regression/expiry/max-u64,
API no-publication and output-tail invariants are authored for static inspection.
No vector runner/main or discovery hook is provided. Assertions would need an
explicitly authorized future harness with assertions enabled; no test/compiler
success, memory-safety proof or runtime coverage is claimed here.

Allowed verification in this milestone: complete text, byte/offset arithmetic,
state/precedence, call-graph/effect and vector review; file hashes/sizes/LF/modes;
complete base diff and preservation comparisons. Existing runner remains
`EXECUTION_GRANT=null` with activation disconnected. No production launcher,
Compose, entrypoint, package/build/discovery or supervisor path imports this model.
Only this vector artifact references the model; review this against the full diff.

Do not import/execute Node, run syntax/discovery/self-tests, invoke compiler or
preprocessor/version probes, execute native/vector/sanitizer tests, perform
container/host probes, capture images/filesystems, construct namespaces, install
services/IPC/launchers, access credentials, provision, clean up, retry, change
privileges or activate anything. Stop for a fourth path, existing-file edit,
unverified pin, unresolved framing/transition ambiguity or required effectful
validation. No operational adapter is implied by source acceptance.

Preserve all prior UNKNOWN/NOT_ESTABLISHED/DEFERRED, native89
WRITTEN_NOT_EXECUTED/RUNTIME_UNVERIFIED, the null execution grant and separate
open R5 cleanup obligation. Host qualification remains NOT_ESTABLISHED/DEFERRED.
This model does not unlock the fixture, importer, deployment or product admission.
