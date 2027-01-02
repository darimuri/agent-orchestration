# AGE #70 post-attempt storage preparation

This candidate profile is for offline fixture review. The observation-stage
2.000 CPU-second criterion is applied before this stage. This profile has no
execution authority and does not qualify the intended host or RustFS endpoint.

## Candidate limits

| Limit | Offline fixture candidate | Basis |
| --- | --- | --- |
| Stage wall time | 60 seconds, including role startup, record creation and teardown | Existing evidence-runner maximum |
| CPU | 2,000,000 µs settled across all storage-stage work | Trial budget. Measure startup and teardown before selecting a live budget. |
| Memory | 64 MiB across the entire process tree, swap disabled | Existing runner memory ceiling. Verify that all roles and the SDK fit. |
| Tasks | 32 across the entire tree, including threads, for the isolated storage trial only | The 8-task candidate could not contain two role workers. The 32-task trial peaked at 23 before it was stopped, with no task-limit denials. |
| Encoded evidence | 131,072 bytes including framing | Inert storage profile maximum. A maximum-sized observation transcript may exceed this when encoded. Refuse before PUT if it does. |
| Diagnostics | 131,072 bytes combined | Trial budget. Persist sanitized structured fields only. |
| Independent record | One create-only record of at most 32 KiB per attempt | Trial budget based on the existing custody control-record ceiling. |
| Logical requests | At most one conditional PUT, then one GET of its exact returned version | AGE #70 byte verification. The full v2 readback uses other calls and requires a separate scope. |
| Connections | At most one open connection at a time to the approved HTTPS origin | Existing transport constraint. Bound connection attempts, name resolution, and both directions of wire traffic before live use. |

At initial attempt admission, bind both observation and storage deadlines to the
same boot, attempt and monotonic clock. Pin the storage window in advance,
including its latest permitted start and absolute end. At storage admission use
the earlier of that end and storage-start + 60 seconds, also capped by any
original overall attempt deadline. No storage work starts until observations
stop and settle. A late start can shorten the window or refuse storage.
No deadline is renewed. Account for the recorder and watchdog even if they
operate outside the runner's process tree. A settled CPU criterion does not
bound CPU use during execution. Pin a watchdog, protective limits and a
qualified cleanup path before a live profile can be accepted.

## Independent record

Use an isolated verifier-controlled custody root pre-provisioned outside the
observation workspace and upload custody. Keep the observation's zero disk
writes and the storage runner's no-raw-spool constraints. For offline fixtures,
use a disposable private root. A candidate live root is a new verifier-only
directory under `/home/dormael/buzz-evidence-qualification/age70/`, subject to
owner selection and qualification of parent paths, access control, filesystem
identity and durability. The uploader must have no authority to replace or
write the verifier's record. Reject symlinks, identity changes, and any existing
record for the same attempt.

The verifier records the original attempt/anchor, key, exact version, byte
count, SHA-256, sanitized failure observations, and the storage workers'
accounting and teardown. Create, sync, read back and close the record using
the held directory. Include the verifier, recorder and watchdog in storage
accounting through their exit. An independent outer collector, owned by the
host custodian, observes all those exits and captures final empty-domain
counters before removal. It binds the counters and verifier record digest in
one protected, create-only log and confirms its durable write and readback.
The storage accounting cut is the final empty-domain read. The outer
collector's accounting, final log write and shutdown are infrastructure
overhead, explicitly outside that cut. Use a separate finite resource domain
and deadline for the outer collector, independently enforced by the host
supervisor. This last trust boundary must be pinned and qualified before use.
No record must contain the final measurements of its own write. Missing exit
evidence, counters, or durable log confirmation leaves the outcome UNKNOWN
without another PUT.

## Offline qualification cases

1. Measure cold startup, one maximum-sized synthetic body, and teardown within
   all trial budgets. Inject one unit over each limit and require refusal or
   termination. Check the entire process tree, helper attribution and empty
   domains, including after a stalled recorder or lost watchdog. Cover
   overlapping domains, process migration, missing counters, and equality
   at the deadline.
2. Verify dispatch count and exact version binding with a no-socket fake
   endpoint. Cover lost acknowledgement, conflicting create, truncated body,
   mismatched hash/version, a moved or substituted custody root, and failure
   while writing or syncing the verifier record or outer collector log. Include
   collector timeout and missing exit evidence. All ambiguous outcomes stay
   UNKNOWN with available sanitized evidence and without replay.
3. Verify that the byte-only profile never dispatches retention or bucket
   configuration requests. The current v2 `createReadback` couples the GET
   to additional calls and qualified creation-time metadata. Reusing it as-is
   does not implement this profile. The source-only `createByteReadback`
   accepts an injected verifier and stores a `BYTE_MATCH_ONLY` receipt
   after checking exact-version length and SHA-256. The test transport supplies
   no creation-time evidence. This function uses the existing inert v2
   plan, policy and durable readback claim and grants no execution authority.
   The SDK and runner support this mode in a synthetic boundary with no-socket
   test hooks and have a separately guarded operating path. Both confirm
   verifier readiness before PUT and bound the sequence to a conditional PUT
   and an exact-version GET. Full remote qualification remains blocked pending
   the separate retention/time evidence tracked in AGE #81.

The first Node 22.23.3 fixture run sampled 22 concurrent threads across the
two role workers, excluding the parent process. Their summed RSS at that
sample was 152,260 KiB. RSS can count shared pages twice, so this value does
not establish the cgroup memory charge. The current 8-task candidate cannot
contain this fixture.

A subsequent disposable Node 22.23.3 container ran with no network, a kernel
limit of 32 tasks, 64 MiB memory, and no swap. An outside observer sampled the
container cgroup at 23 peak tasks with zero task-limit hits, 64 MiB peak memory
with 98,080 recorded memory limit events, and 27.554285 seconds of cumulative
CPU including container startup. The observer stopped the fixture before it
completed. There were no recorded OOM kills. The CPU reading is a
pre-termination sample and the 2 CPU-second candidate was a settlement
criterion, with no runtime CPU stop configured for this trial. The container
was removed. This trial did not qualify the storage profile. Further
measurement should use an independent early stop to bound diagnostic runs
that hit the memory limit.

An offline follow-up used a host-side 20 ms observer, a CPU bandwidth setting
of 3,500 µs per 10,000 µs, a 1.5 CPU-second stop trigger, and a 60 MiB memory
stop trigger under the original 64 MiB cgroup ceiling. A transient user
systemd service supplied independent cleanup on observer death. The spin
fixture triggered at 1.503900 CPU seconds. The observer-loss fixture exercised
fallback cleanup. In the SDK fixture the memory trigger fired at 63,098,880
bytes. At that sample the cgroup charged 52,826,112 bytes to anonymous memory
and 6,733,824 bytes to file memory. Peak tasks were 15, with zero task-limit
hits. No fixture contacted RustFS.

All three containers stopped and their cgroups were empty or removed.
Docker removed the cgroups before the final CPU counters could be preserved.
The sample at the stop trigger is useful for diagnosis, with settled CPU
still UNKNOWN. A subsequent fixture must retain an enclosing cgroup until
independent counter collection after teardown. The SDK also needs isolated
startup measurements for the parent and each role before a lower-overlap
configuration or a new memory ceiling can be justified.

A follow-up assigned each container a fresh systemd parent slice. After
Docker reported exit and removed the child scope, the observer verified the
original parent identity and empty membership, then read three identical CPU
samples. The spin fixture settled at 1,520,459 µs and the observer-loss
fixture at 66,697 µs. These counts cover the container process domain only.
Host-side supervision and receipt writing need separate accounting.

Measured startup peaks were 8,441,856 bytes for plain Node, 26,460,160 for the
runner, 26,251,264 for the uploader and 26,234,880 for the verifier in separate
containers. These are individual cgroup peaks and should not be summed to
estimate a combined cgroup peak. The full SDK fixture reached the 60 MiB stop
threshold, did not finish, and Docker reported an OOM kill at exit. Its
retained parent CPU settled at 577,212 µs. Role isolation alone does not make
the combined execution fit. A serial role design must preserve the verifier
check before PUT, one-time authority consumption, independent exact-version
readback, and termination evidence between roles.

The synthetic byte-only runner now checks verifier readiness, waits for the
supervisor to reap that role, runs and reaps the uploader after one settled
PUT, and then starts a fresh verifier for one exact-version GET. The original
attempt inputs are fixed across roles. Failed retirement prevents the next
role from opening or dispatching. The final verifier is reaped by the
supervisor's domain teardown. This fixture does not qualify a live supervisor.

The serial fixture completed with the maximum 131,072-byte body in a
network-disabled container. Peak memory was 62,070,784 bytes, peak tasks
were 18 with zero limit hits, and the empty parent slice settled at
1,063,990 CPU microseconds. This is one run under the candidate limits,
with little headroom to the 60 MiB early-stop trigger. Host-side observation
and logging are outside that cgroup total. The result does not establish a
worst-case limit or RustFS readiness.

## Guarded operating path

A non-synthetic byte-only boundary requires an approved HTTPS origin, a
literal destination IP and independent transmit and receive byte budgets for
the attempt. The SDK connects to the pinned address without a DNS lookup
and verifies the original hostname and approved CA. Test handlers and socket
hooks are incompatible with this path. Verifier readiness and both requests
require an independently verified role binding covering the boot, original
plan digest, deadline, origin and network limits.

The host supervisor installs and verifies external network enforcement before
role startup. The boundary reads the approved policy digest from the trusted
watchdog's authority store, using the original plan digest, and checks the
exact origin, pinned IP and byte limits against that approval. It must limit
the attempt to two connection attempts, one
open connection at a time, zero DNS requests, and directional wire-byte caps
from connection setup through final close. The boundary verifies zero traffic
at admission, verifies cumulative counters before and after each request, and
requires a sealed, idle result after teardown. It passes the final counters,
policy and attempt digests and closure proof to the independent receipt
custodian once before returning a result. The custodian must confirm a
create-only durable write within the original deadline. Missing, regressing,
unsealed, refused, or over-budget observations, and receipt custody failures,
leave the attempt UNKNOWN. Counters record enforcement evidence and never
reopen a consumed claim.

This source supplies the interface to the external network enforcer. Host
configuration, wire budgets and the RustFS endpoint still require separate
qualification. The default full v2 path continues to verify retention and
bucket settings.

The nftables adapter implements the boundary's verification, snapshot and
receipt hooks. The supervisor must supply the full ruleset from the pinned
namespace and independently report connection attempts and final teardown.
The adapter compares the ruleset with the approved digest, pins its kernel
handles, and checks that counters never decrease. Accepted SYN counts
corroborate the supervisor's connection count. Retransmits, dropped traffic
and other mismatches can cause refusal. The directional byte counters record
accepted IP bytes at the filter, with link-layer and pre-filter ingress
outside that accounting.

Network custody uses a private per-attempt root and separate create-only
claim and receipt. The receipt binds the original plan, approved policy,
namespace and ruleset instance to the sealed counters. Live provisioning of
the namespace, rule installation and teardown evidence remain obligations
of the external supervisor.

## Read-only preflight

`validateStoragePreflight` accepts bounded raw JSON for the original plan,
attempt, profile and owner, directional network policy, original approval,
current clock, and supervisor, network, role and custody attestations.
The original approval pins the network policy and each attestation digest.
The matcher checks the attempt and boot bindings, deadlines, policy and
role identities, and separate network custody. Missing, expired, malformed,
or mismatched inputs return `UNKNOWN`.

`EVIDENCE_MATCHED_UNVERIFIED` means the supplied artifacts agree.
The matcher grants no execution or retry authority and performs no host,
credential, namespace or network operations. The host supervisor must
obtain original approval from trusted custody, independently establish
the facts it attests, and enforce the live limits. A successful preflight
does not establish live RustFS or AGE #81 retention qualification.
