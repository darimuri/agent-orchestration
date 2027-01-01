# Read-only qualification packet R1

AGE #13 / Kaneo #70. This package is source-only and inert. It performs no
qualification, host read, command execution, sudo, B1/B2, upload, provisioning or
runtime activation. `executionAuthorized` is always false and `verdict` always
BLOCKED, including for complete synthetic inputs. The existing production
collector and guardian remain unconditionally BLOCKED/DISABLED and unchanged.

Source base: `56b27e8c5ddbaf12b255516614a7dc448973d409`.
Source tree: `70cf206837907bbcc7ba8a43cbe12bf683428495`.
Design receipt: `982d188843bdc43b5844a2d8dd26d94c912ae45647518a6e662569d9ff8ae6ea`.
No resulting tree is embedded into its own tracked input.

## Candidate is not evidence

The fixed candidate is thinkcentre01, identity buzz-host-authority, install root
`/opt/buzz/host-executor-authority`, state root
`/var/lib/buzz/host-executor-authority`, and systemd+cgroup-v2. These are proposed
choices, not facts that the host/account/paths/backend exist or are protected.
No UID/GID, service unit, delegated domain, executable closure, WORM endpoint,
uploader, reader, receipt verifier or credential is selected by this package.
`unitDigest` is only a required reference to later independently selected unit
provenance, not an invented unit name or a command to discover one.

The JSON template fixes the candidate and plan but leaves all actual session,
runner, watchdog, domain/accounting, unit, sink, timing, evidence and receipt
references null. A complete synthetic packet still cannot establish provenance.

## Exact ordinary plan and read scope

Each entry is required, ordinary privilege, read_only effect and one invocation.
All argv are literal arrays; no shell, glob, substitution or fallback applies.

| ID | Literal argv | Allowed fields | Successful combined stdout+stderr cap |
|---|---|---|---:|
| hostname | `["/usr/bin/head","-c","257","--","/proc/sys/kernel/hostname"]` | hostname | 256 |
| boot_id | `["/usr/bin/head","-c","65","--","/proc/sys/kernel/random/boot_id"]` | boot_uuid | 64 |
| process_cgroup | `["/usr/bin/head","-c","4097","--","/proc/self/cgroup"]` | hierarchy_id, controllers, cgroup_path | 4096 |
| process_mountinfo | `["/usr/bin/head","-c","16385","--","/proc/self/mountinfo"]` | mount_id, parent_id, device, root, mountpoint, options, separator, fstype, source, super_options | 16384 |
| available_controllers | `["/usr/bin/head","-c","4097","--","/sys/fs/cgroup/cgroup.controllers"]` | controller_tokens | 4096 |
| systemd_version | `["/usr/bin/systemctl","--version"]` | version, build_features | 8192 |

`readPath` is exactly the head input path, or null for systemctl. Each head entry
has sentinelBytes=maxBytes+1; the version entry has no sentinel. N+1 bytes means
overflow/UNKNOWN, never successful truncation. At the mountinfo boundary the
runner's existing 16384 combined hard cap can fail before retaining the sentinel;
that is correct fail-closed behavior. stderr consumes the same cap as stdout.
This validator checks supplied lengths/truncation flags; it does not read or
parse actual outputs, measure resources or authenticate the provider's claims.
OutputDigest names external bounded evidence, not content produced by this code.

Hostname equality alone does not authenticate thinkcentre01. `/proc/self` belongs
to the command process, not necessarily the authority service. The root
controller list does not prove delegated controllers, membership, escape
protection or actual limits. systemctl --version does not prove watchdog
configuration or custody. Mount data can reveal sensitive metadata and must not
be pasted into chat or retained in an unapproved location.

`ownerSudoObservations` is exactly empty. Permission failure stops; it does not
cause sudo, retry or another command. Actual unit and domain paths remain
UNKNOWN; no privileged unit/config/cgroup-file discovery is authorized.

## Budget and separate B1 plan

The plan reuses immutable `FIXED.limits` and environment from the merged pure
preflight module: each command wall5s, a settled CPU acceptance threshold of 2s,
memory64MiB, maximum8 tasks;
whole packet wall60s and output131072 bytes; per-command combined output hard
cap16384 bytes, further reduced by the table above. At most6 invocations, each
one time, one attempt, no retry, no resume, disk writes0, new sockets/listeners0.
No aggregate CPU total is invented. Shell=false, stdin closed, cwd=/,
LANG=C/LC_ALL=C/TZ=UTC. A future trusted runner must separately prove accounting
boundaries for itself, children, guardian, uploader and any external helpers.

For this six-observation qualification, the owner-selected CPU policy is a
per-command settlement criterion. The legacy budget field
`cpu_seconds_per_command` retains the value 2. Include the command, its
descendants, attributable supervision, and local raw-evidence capture and
recording. Count CPU in that scope once, including work outside the workload
domain. Compare authenticated cumulative counters from before that work starts
and after it finishes and the domains are confirmed empty. Preserve the final
counters in independently held evidence and sum the deltas in microseconds
without rounding. If complete attribution or settlement cannot be proved, the
result is UNKNOWN. A sum above 2,000,000 microseconds fails the observation.
Either result stops the remaining plan, preserves evidence, and bars retry or
resume. The CPU condition must be settled before any next command. Passing it
alone does not qualify the observation or authorize execution.

The 35% cgroup CPU bandwidth quota (10ms period) with a separate 5s systemd
runtime limit is a candidate for limiting consumption while running. Bandwidth
and runtime controls can still permit a cumulative overshoot. Before any actual
observation, the owner must approve a quantitative overshoot tolerance, the
protective configuration and its qualified enforcement, and the independent
accounting and evidence boundaries. That tolerance remains unselected. An
overshoot of the acceptance threshold always fails qualification, even if within
the separate tolerance. The synthetic model only evaluates the supplied
settlement evidence and retains BLOCKED; it starts no processes.

The synthetic trace pins three disjoint cgroup trees per observation for
workload, supervision, and evidence work. It compares empty-domain baseline
and settlement snapshots on the same synthetic time boundaries. Workload
descendants are counted in their parent tree's cumulative usage. Aliased
instances, ancestor/descendant paths, missing or nonempty snapshots, loss of
continuous attribution, regressing counters, and unsafe sums stop the plan.
For real qualification the snapshot source, complete attribution and end of
local raw-evidence work must be independently established. The synthetic
`evidence` domain represents that local scope. A synthetic empty flag or
instance label does not establish an attested operating-system boundary.

## Post-attempt evidence storage

Remote storage begins after the observation stage has settled or stopped and
can never authorize another observation. Its CPU, including the independent
readback and final verification record, is measured and reported separately
from command settlement. Bind its start, deadline, work domains, roles, resource
and request limits, and evidence custody to the same attempt before permitting
any remote work. Set finite CPU, wall, memory, tasks, output, and network limits
in that separately approved profile. Require an independent watchdog and
record measured use and confirmed teardown. The qualification packet supplies
no values or authority for that profile.

Seal the local evidence bytes before dispatch. Use the existing
`agent-orchestration-evidence` RustFS bucket with the exact key
`age70/qualification/<attempt-id>.evidence`. Give the uploader only a single
conditional create at that key. Under separate custody, read the exact returned
version and independently verify its complete length and SHA-256. Bind the
result, resource accounting and teardown evidence to the original attempt,
sealed bytes, key and version in a separately retained record. Do not require
the uploaded object to contain the result or cost of its own upload or readback.
The approved profile must identify who preserves that record, where it is
kept, and where its own recording work ends and is measured. Missing limits,
attribution, custody, or teardown leave the storage stage unqualified.

If the write or readback result is ambiguous or mismatched, retain the available
evidence as UNKNOWN without automatic retry, a new key, or cleanup. Exact
version byte verification is a separate result. AGE #81 tracks the pending
COMPLIANCE retention and time evidence. Until the storage contract is met,
including that evidence, full remote qualification remains blocked. See
[`EXTERNAL_EVIDENCE_STORAGE.md`](EXTERNAL_EVIDENCE_STORAGE.md).

The separate eight-command B1 plan retains its existing resource contract.
Existing `FIXED.commands` eight-command B1 inventory is referenced only as a
separate inert plan. Its getent/stat/namei/findmnt operations are not copied into
this tuple, combined into fourteen invocations, executed or substituted. NSS
network/helper effects remain an independent unresolved B1 constraint.

## Closed pure API

```js
import { validateQualificationPacket } from './scripts/authority-inventory-qualification-packet.mjs';
const report = validateQualificationPacket(packetJSON, originalAnchorJSON, clockJSON);
```

All inputs are raw JSON strings. `parsePreflightJSON` is reused read-only to
reject duplicate decoded keys, malformed input, unsafe structure/string bounds
and input over65536 UTF8 bytes. Object inputs are rejected without invoking
getters/proxies. No file/stdin/environment/time/host/process/network API or CLI
exists. The library imports only the existing pure module and established Node
crypto hashing. It creates no output file and uploads nothing. Tests read only
repository source fixtures; no proposed command is run.

`QUALIFICATION_SCHEMA` is a closed descriptor schema: `{exact:...}` requires that
exact value, `{tuple:[...]}` fixes count/order, `digest` requires a nonzero
lowercase64hex reference, `integer` requires a nonnegative safe integer. Every
object field is mandatory and unknown properties are rejected. Missing/null
objects expand to all mandatory descendant leaves. The template consequently
reports all missing runtime evidence together, without selecting defaults.
Malformed JSON yields an input-level refusal because its structure is untrusted.
Errors return known paths and codes, never supplied unknown names or values.

Packet context requires host/boot/session/nonce/clock references, runner artifact
and full closure, watchdog, domain/accounting, unit and sink references. Sink
requires identity, retention-until epoch, uploader identity/custody, independent
reader and receipt verifier. Evidence is exactly6 ordered records: ID, sequence,
stdoutBytes, stderrBytes, truncated=false, exitCode=0, signal=null, output digest
and binding. Receipt binds that transcript, session context binding, sink,
retention, reader/uploader/verifier and remote object-version digest. Credential
or raw configuration fields are not permitted. Do not put secret values into
fields intended to be digests.

The independent original anchor has exactly version1, source, originalPacketDigest,
bindingDigest, transcriptDigest, receiptDigest, hostDigest, bootDigest,
sessionDigest, nonce, issuedMonotonicMs, originalDeadlineMonotonicMs,
attemptsUsed=0. Clock input has exactly monotonicMs, epochMs, bootDigest.
The caller must authenticate original anchor and clock externally. The function
cannot tell an original from a forged caller-supplied anchor or consume a nonce.
It is deterministic and does not provide durable anti-replay. Re-evaluating the
same input does not authorize a second attempt. Future launcher custody must
retain attempt consumption and refuse restart/continuity uncertainty.

Digests use UTF8 JSON with recursively sorted object keys, unchanged array order,
no whitespace. Binding is SHA256({plan:QUALIFICATION_PLAN,context,timing,attempt}).
Transcript is SHA256(evidence). ReceiptDigest is SHA256(receipt), and
originalPacketDigest covers the entire packet. The anchor's original issued time
and deadline remain separately fixed. Deadline renewal, windows over60000ms,
expiry equality, clock regression/boot mismatch, non-independent reader,
used/retried attempt, mismatched evidence/order/receipt, overflow, failed or
truncated outputs all refuse. These hashes only compare supplied integrity
references; they do not verify OS state, signatures or remote immutability.

`sourceReadiness=SOURCE_ONLY_FOR_REVIEW` describes scope, not an approval.
`packetReadiness=COMPLETE_UNVERIFIED` means only structurally consistent supplied
inputs. Regardless of packet readiness, verdict=BLOCKED and
executionAuthorized=false. There is no execution-ready return path.

## Custody and stop conditions

Actual runner/closure/OS-watchdog/domain accounting, original clock/anchor and
attempt custody, intended-host identity, unit/domain choice, WORM retention,
uploader/independent reader/verifier and explicit owner execution approval remain
BLOCKED. A binary FD hash does not prove loader/library/NSS closure. An uploader
ACK, digest, signature or retention timestamp does not prove WORM. Synthetic
fixture PASS is not installed-host or durability qualification.

A future separately approved existing uploader would own credentials and the
preconnected stream, preserve exact packet/base/tree/artifact/session/clock/
nonce/deadline/argv/exit/signal/output bindings and remote immutable receipts,
and provide independent read verification. No local spool, tee, clipboard/chat
raw dump, arbitrary output directory or retry may fill the current sink gap.
This source package implements no runner, uploader, socket or receipt transport.

Stop for any UNKNOWN/mismatch, missing independent proof or custody, unexpected
file/permission/NSS/mount effect, limit breach, truncation, nonzero exit,
clock/boot discontinuity, renewal/retry/resume request, or need for another
path/privilege/credential/network/write. Never execute the disabled collector or
guardian as a shortcut. Owner must review a fully attributed immutable packet
before any separately authorized collection; this packet is not that approval.

## Verification

The focused tests cover exact literals/fields/order/limits/B1 separation, all
UNKNOWNs, duplicate JSON keys, unknown/missing fields, overflow at N+1 and combined
stream boundaries, expiry/identity/clock changes, retries and receipt/evidence
substitution. Semantic mutations recompute synthetic packet/evidence/receipt
anchors while preserving original deadline authority and assert exact refusal
codes, so an unrelated originalPacketDigest mismatch cannot mask regressions.
Run both qualification and existing pure preflight tests under private Developer
TMPDIR. No full repository/CI/host PASS is implied by these source-only tests.
