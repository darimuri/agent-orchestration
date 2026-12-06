# Existing-host custodian evidence collector source

Status: **DOCUMENT_REVIEWED_PENDING / PREREQUISITES_MISSING / EXECUTION_DISABLED**.
Kaneo #35: `f4ltpm0e0fopo6iibctix3vq`; repository `darimuri/agent-orchestration`.
Gateway job: `age30-agent-orch-dev-custodian-evidence-collector`.
Base: `e7cd8b7eac947c1d41e31de4686e5196044640dd` (`main`).

This disconnected source assesses the existing substrate of the one
owner-designated intended-host PID1/systemd and root-administration premise.
It is neither a deployed custodian nor a native pre-Node gate. The historical
Node wrapper remains a legacy qualifier. The PR118 C file remains an inert
nonexecutable model. Neither is run, imported or qualified by this collector.

Authority: owner assignment Buzz `ac0afc015df3a122fdfa2d12e7fa88a8baf05fb4df352c2df4aa8505d4758505`,
Planner freeze `a0aa2e0cf18adcddef6689e3439ffe4308920a5bb900d7d1f507348aefa8ec2c`,
Reviewer criteria `1eaf21b75c6d2e86fb086cb9a56b997c66ab46e5021954235769a8eea559f948`,
all in Buzz channel `e04d48c5-f100-4e75-9362-aaac11094227`.
The implementation assignment authorizes source/tests/docs and benign isolated
fixtures, superseding the planning milestone's earlier no-implementation state.
It does not authorize collection. Three new mode100644 paths only:

- `host-operator-auth/custodian-existing-evidence.mjs`: inert import, fixed reader,
  schema, canonical parser/serializer and separately gated live CLI.
- `tests/host-operator/custodian-existing-evidence.test.mjs`: synthetic memory-only
  reader and fake-fs fixtures, without live host inspection.
- This document. Paths are relative to `agents/`.

No existing launcher, build, discovery, package script, grant or policy changes.

## Trust direction and later owner boundary

Before any later invocation, an independently authorized human custodian must
identify the intended host, actual host terminal/session, public operator
identity, exact source/runtime/dependency identities, capture authorization,
accepted installation/boot/kernel/root-administration assumptions and protected
external output destination/authorized readers/retention/handoff method.
The UID10001 conversational agent and UID1000 revision backend are distinct
roles; neither is enrolled as that custodian by this source or its fixture tests.
A container's `/proc/1` must never substitute for the intended host's PID1.
Matching collector/PID1 namespaces and root objects only correlates snapshots;
it cannot establish that this session is the host, rather than a container in
which PID1 happens to be called systemd. Host provenance is an external premise.

The human must obtain independent review of this exact method/schema/boundaries
and a separate owner approval of the exact capture method/session/output and
source/runtime hashes. This document grants no host invocation. The ordinary
nonprivileged account must have access already; UID0 or GID0 refuses before
starting. EACCES/EPERM records DENIED, then stops. No retry as root, sudo,
credential request, permission repair or alternate namespace/proc root exists.

A later approved invocation would use only the independently trusted host
runtime and this exact reviewed source with the literal argument
`--collect-existing-evidence`. It takes one canonical JSON request line on stdin;
there are no root/path/service/backend/limit flags, no fixture-root option, no
shell evaluation, subprocess, network, service-manager or candidate invocation.
The runtime is an external trust premise, never the candidate's Node runtime.
Import alone performs no collection. The CLI flag is an intentional invocation
boundary, not proof that the input event was signed or that permission exists.
Authorization is checked by the human/session outside this disconnected source.
No token, signature verifier or self-generated attestation is introduced.

Request fields, in canonical order, are `requestEvent`, `operatorRef`, `hostRef`,
`sessionRef`, `custodyRef`, `upstreamPremiseRef`. The event is lowercase64hex;
other values are 1–128 ASCII characters from `[A-Za-z0-9:/._#-]`. Exactly
`JSON.stringify(request)` plus one LF is accepted; unknown/duplicate keys,
BOM, reordered fields, whitespace variants and trailing data refuse. Maximum
4096 input bytes. References must identify independently retained public
provenance and custody records, not secrets. A syntactically valid reference is
not authentication of its contents, authority or current availability.

No target output/temp files, tee, installation, chmod/chown, locks, fsync,
persistent cross-attempt handles, service creation, reload/start/stop, systemctl,
sudo, container tooling or cleanup is requested. Reads/session transport can
still affect atime/audit/session logs. If literal zero incidental writes is
required, stop for a separately approved method; do not remount or repair.

## Fixed observation method and allowlist

The literal inventory is defined in source; external input selects none of it.
The following proc files are read in memory, with selected sanitized fields only
emitted, never raw status/stat/mountinfo bodies:

| Read | Selection / interpretation |
|---|---|
| `/proc/sys/kernel/random/boot_id` before/after | Boot identity; changed/malformed UUID refuses |
| `/proc/sys/kernel/{ostype,osrelease,version}` | Linux/kernel labels; no version execution |
| `/proc/1/status` | Name, Pid, PPid, Uid, Gid, CapEff, NoNewPrivs only; requires reported systemd/PID1/PPID0/root identity |
| `/proc/1/stat` before/after; `/proc/1/comm` | Start-time correlation and exact `systemd` comm; no inferred activation |
| `/proc/1/mountinfo`, `/proc/self/mountinfo` | Only mounts covering approved ancestry; ID/parent/device/root/mountpoint/type and generic flags; unrelated sources and option values suppressed |

Intentional proc links: `/proc/1/exe`, `/proc/1/root`, `/proc/1/ns/{mnt,pid,user}`,
`/proc/self/ns/{mnt,pid,user}` and `/proc/self/root`. Capture link target,
lstat pre/post and followed object metadata. Compare PID1/self namespace object
IDs and root device/inode with `/`. Recheck boot/start/link objects before and after artifact reads in the
bounded snapshot. These proc link observations are not retained namespace
lifetime handles, writer exclusion or full namespace equivalence.

Root/installation ancestry metadata: `/`, `/usr`, `/usr/local`,
`/usr/local/libexec`, `/usr/local/libexec/darimuri`, `/etc`,
`/etc/darimuri-agent-orchestration`, plus only necessary directories leading to
the six files below. Directory type/root UID/GID and no group/other write bit
are required; before/after metadata and ancestry comparisons around artifact reads detect some
races. They do not authenticate administration or exclude privileged/alias writes.

Ordinary ancestry is anchored at an opened root FD. Each traversed directory
is opened O_DIRECTORY/O_NOFOLLOW, compared with lstat, and held for the attempt;
file reads use O_RDONLY/O_NOFOLLOW/O_NONBLOCK, with fstat before/after and named
metadata comparison. Linux `/proc/self/fd/<held-fd>/<literal-component>` provides
descriptor-relative access; its procfs/kernel semantics are explicit upstream
premises. Directory membership uses an opened no-follow directory FD and
`opendirSync` with bufferSize1, bounded iteration, identity checks and closure.
It enumerates only the historical source subtree, never unrelated roots.

Conservative symlink rule: ordinary symlinks, including usrmerge aliases if
encountered, are recorded as a first-hop target and ELOOP/CONFLICT, then stop.
They are not followed or silently accepted, even within the eight-hop maximum.
No support for following arbitrary installed-path symlinks is claimed. The
fixed intentional proc magic links are distinct; no `/proc/*/environ`, journal,
secret/config body, package database, arbitrary dependency tree or directory
scan is permitted. Capabilities and named POSIX ACL metadata are **UNSUPPORTED**
for all observed files/directories by this standard-fs backend. No getfacl,
getcap, generic xattr dump, native helper or dependency installation is attempted.
Missing security metadata is never interpreted as absence of ACL/capabilities.

The executable observed through `/proc/1/exe` is opened and held while hashing
its complete bounded bytes. Its displayed pathname is metadata-only, correlated
with that object before/after; no bytes are reopened at the displayed pathname.
Deleted/nonregular/mismatched/changed identities stop. This extra displayed-path
metadata query is allowed only for the actual proc executable target. No
executable is run, no `--version`, no maps/library/configuration closure claim.
Handles close within the attempt; no handle is passed to a gate or candidate.

## Historical pins, compared as data only

All require root:root, regular nonsymlink type, nlink1, exact byte count/mode and
full SHA256. A mismatch stops; no first-seen enrollment or expected-pin override.
The source tree must contain exactly these four files and necessary directories,
not a partial/truncated listing. Historical pins are not current host facts.

| Exact path | Bytes | Mode | SHA256 |
|---|---:|---|---|
| `/usr/local/libexec/darimuri/age30-host-python-metadata-qualify.mjs` | 123002 | 0555 | `3dd789ecc7e206ddc1475c520da057ca044bfc3d5cae157da8f9dc974bf63690` |
| `/etc/darimuri-agent-orchestration/age30-host-python-metadata-qualify-trust.json` | 2761 | 0444 | `296d4bd9cae5cdb386210e82fbc43ac40c7059edfc688aaf46683e11f15d4075` |
| `SOURCE/agents/tests/offline-git-worker/host-python-metadata-controller.c` | 217736 | 0444 | `e2b8441453a0eb9ca1987a2bd297fb583ff6357e51391595f212f06b7a9cb858` |
| `SOURCE/agents/tests/offline-git-worker/host-python-metadata-controller.test.c` | 261924 | 0444 | `248c04c5f4c31379b5d8afd9a86c43f80d975d1c4f7da95ceafa6fdf4da43f42` |
| `SOURCE/agents/scripts/host-python-metadata-controller.test.mjs` | 26141 | 0444 | `886cef967c0e4297dfe44f653499fce5a4d8abc554a7d20cba3fe542e436bcc7` |
| `SOURCE/agents/HOST_PYTHON_METADATA_CONTROLLER_SOURCE.md` | 213438 | 0444 | `fa51780a31ca4f6da0c1dc9cd991636cd7a336fb7b6d6311f6fdbcb488d2da2d` |

`SOURCE` means exactly `/usr/local/libexec/darimuri/age30-python-metadata-source`.
These are historical inputs from Planner's frozen inventory, not executable
modules or newly authenticated installation receipts. The later independently
trusted operator must establish source versus installed-byte provenance.

## Bounds and failure semantics

| Bound | Fixed ceiling |
|---|---:|
| Attempts / observation policy | 1 / 30 seconds |
| Object records / symlink hops per path | 96 / 8 (ordinary links stop at first) |
| Source-tree members | 16 total |
| Each proc text / historical artifact | 128KiB / 2MiB |
| PID1 executable / total input payload | 16MiB / 32MiB |
| Complete sanitized stdout report | 256KiB |

Input payload accounting includes file/proc bytes, intentional link targets and
source membership names; metadata syscalls return bounded fixed-shape records.
Hash read loops probe at most one byte beyond a per-file limit to detect overflow;
a failed/partial read never emits a prefix digest as a full object hash. Memory
usage and total syscall overhead are not certified by byte ceilings. Record,
member, timestamp, per-read and aggregate limits refuse closed. Directory
iteration never accumulates an unbounded listing. Root/privilege, read,
malformation, unexpected type/name/ownership/mode/hash, boot/identity/namespace
change, unsupported method, clock reversal, limit or close error stops further
collection. Earlier complete records may remain as attributed partial evidence;
failing records have null digest and NOT_ASSESSED comparison. No retries.

The observation monotonic budget is checked around reads/loops; it cannot
interrupt a blocked synchronous kernel read, stdin or stdout transport. This is
a **stop policy**, not an enforced whole-attempt deadline/resource boundary.
The independently approved collector/transporter must supply the external
bounded time/output mechanism before later capture; absent that mechanism,
capture remains blocked. It must not misrepresent a timeout or killed/truncated
stream as a complete report, absence, quiescence or candidate termination.
This source does not create a supervisor. Final serialization validates all
fields and rejects oversized output; output/serialization/transport failure
refuses with a fixed error and no completion claim. Fixed stderr labels contain
no raw exception/host payload. A receiver requires the entire canonical LF JSON
report; no recoverable fragment is a completed capture.

This backend always returns **INCOMPLETE**, even if every historical pin matches,
because ACL/capability observations are unsupported. `OBSERVATIONS_COMPLETE` is
reserved in the v1 vocabulary for a future separately reviewed complete method;
this parser rejects that value for this method. Neither value is TRUSTED, PASS
or READY. Full upstream provenance, closure, custody and lifetime remain missing.

## Closed report contract

The canonical UTF8 JSON plus LF has exactly these top-level fields:
`schema`, `requestEvent`, `collector`, `context`, `observationWindow`, `records`,
`proposedComponents`, `limits`, `result`, `unresolved`.
`parseReport` rejects unknown/duplicate keys, BOM/trailing data, noncanonical
encoding, oversized output and invalid nested shape/enum/range. Serialization
uses the same closed validator; observed text never becomes a command.

| Structure | Exact fields / constraints |
|---|---|
| `schema`, `requestEvent` | `age30-custodian-existing-evidence-v1`; lowercase64hex or null on request refusal |
| `collector` | operatorRef, hostRef, sessionRef, custodyRef, upstreamPremiseRef; numeric uid/gid; provenance; startPermitted; missing |
| `context` | bootBefore/After; kernel {ostype,release,version}; pid1 {name,pid,ppid,uid,gid,capEff,noNewPrivs,startBefore,startAfter}; links; mounts; rootCorrelation; namespaceCorrelation; securityMetadata; upstreamAuthentication |
| Context links / mounts | links {path,target,object}; mounts {path,rows}; rows {id,parent,device,root,mountpoint,options,filesystem,superOptions}; no raw proc records or source/options secrets |
| `observationWindow` | startedMonoNs, endedMonoNs, startedUTC, endedUTC, inputBytes, completeness |
| Each record | requestedPath, resolvedPath, classification, readStatus, metadataBefore, metadataAfter, symlinkChain, sha256, bytesRead, comparison, provenanceRef, errorCode |
| Metadata | type, dev, inode, uid, gid, mode, nlink, size, mtimeNs, ctimeNs; type FILE/DIRECTORY/SYMLINK/OTHER; null when unavailable |
| `proposedComponents` | unit/nativeGate OWNER_REPORTED_NOT_CREATED; exactName UNSPECIFIED; exactAbsence NOT_ASSESSED |
| `limits`, `unresolved` | Exact frozen limit object; at most32 finite missing-premise/error labels, never free-form exceptions |

IDs/counts/sizes/monotonic/nanosecond metadata are canonical decimal strings
bounded to unsigned64; mode <=4095 (full permission bits, decimal365=0555 and
292=0444). Negative/unrepresentable metadata fails closed at serialization.
UTC labels use ISO milliseconds. Digests are lowercase64hex or null; paths and
link targets <=4096 printable ASCII bytes; selected kernel text <=512, PID1
fields <=128. Uncollected context fields are null/NOT_ASSESSED.
Record requested paths must be in the fixed allowlist. Classification is
OWNER_REPORTED/HISTORICAL/FRESH_OBSERVATION/NOT_YET_EXISTING_REPORTED.
Read status is READ/ABSENT/DENIED/UNSUPPORTED/CONFLICT/LIMIT/NOT_ASSESSED.
ABSENT means only ENOENT for that exact lookup/context, never global absence.
Comparisons are OBSERVED/METADATA_MATCH_ONLY/HISTORICAL_PIN_MATCH_ONLY/
MISMATCH/NOT_ASSESSED; none authenticates authority. Errors are NONE, ENOENT,
EACCES, EPERM, ELOOP, UNSUPPORTED, CONFLICT, LIMIT, IO, INVALID_REQUEST,
ALREADY_ATTEMPTED, ROOT_FORBIDDEN. Unexpected OS errors become IO/CONFLICT.

The collector always preserves MODEL_ONLY_NOT_AUTHENTICATED, startPermitted0,
missing31 (0x1f), upstreamAuthentication NOT_ESTABLISHED, securityMetadata
UNSUPPORTED, null execution grant in existing unrelated code, prior
UNKNOWN/NOT_ESTABLISHED/DEFERRED and separate open R5. No proposed unit/gate name
is invented, checked or discovered. OWNER_REPORTED_NOT_CREATED is not observed
ENOENT, and exact absence stays NOT_ASSESSED.

## Verification and custody

The authorized verification command is only:

```sh
node --test agents/tests/host-operator/custodian-existing-evidence.test.mjs
```

All fixture reads use memory-only synthetic objects or fake fs descriptors.
No test calls `createReader()` with default real fs, live collection entrypoint,
process identity probes, candidate Node/native qualification, compiler, service,
network or host tools. Tests use synthetic bytes that intentionally cannot match
historical pins; they exercise the whole observation method before historical
pin refusal and separately exercise read completion, exact hash construction,
limits, descriptor races, links, closure and schema validation. They do not
claim a positive historical match, real procfs/kernel enforcement, host
compatibility or operational authentication. The broader existing agents suite
includes candidate/native/service-related paths and is excluded by this turn's
explicit fixture-only scope; no broad test pass or CI pass is claimed.

Later stdout is transport only, not durable custody. The owner must retain the
complete exact report externally in the independently approved evidence store,
record byte count and SHA256, identify the public immutable reference and
acknowledge handoff. Publish only a sanitized summary/digest and explicitly
approved reference to Buzz, never the entire host report by default. Retain until
independent review and explicit owner disposition; no automatic expiry, upload,
deletion or on-host artifact creation. Missing custody stops capture; the report
itself continues to label CUSTODY_NOT_ESTABLISHED because it cannot verify
external retention. Self-produced hashes establish byte identity only, not
upstream authenticity or truthfulness of a compromised kernel/root operator.

No current host state has been observed or authenticated by this implementation
or its tests. Actor/anchor/build/loader/library/config closure, gate installation,
pre-Node ordering, actual candidate subject binding, continuous writer/remount
exclusion, namespace lifetime, outside supervision/deadline/resources, terminal
handoff and secure custody remain MISSING/UNESTABLISHED. No deployment,
activation or qualification follows from this source milestone.

## Inert collector integration comparisons (Kaneo #44)

The disconnected `collector-integration-contract.mjs` and `collector-result.mjs`
implement the accepted #43 design's smallest source slice. Operation
`collect.existing-evidence` remains **unregistered**. There is no entrypoint or
existing issuer/launcher/journal import of these modules. No existing parser,
registry, revision receipt/completion or collector behavior is changed.

All five APIs take caller-supplied synthetic data only. They detach plain data,
reject proxies/accessors/custom prototypes and return frozen values. They never
verify a signature or current assignment, reserve an attempt, enforce a bound,
read the host, run a collector, create a store or issue authority. Matching
records establish comparison consistency only; `authority=NOT_ESTABLISHED` and
`grant=null` remain explicit. Metadata is limited to 512 nodes, depth10, 32 keys
per object and 1,100,000 total string bytes per input. No callbacks, arbitrary
executable paths, argv, environment values or free-form error payloads are read.

API signatures (all paths relative to `agents/host-operator-auth/`):

- `validateCollectorDescriptor(descriptor)` returns a detached frozen descriptor.
- `validateCollectorGrantBinding(descriptor, grant, context)` returns binding
  comparison identifiers with no authority.
- `deriveCollectorRequest(descriptor, grant, context)` returns `request`, `text`,
  `byteCount`, `sha256`. Its six fields use the unchanged `parseRequest`; exactly
  one LF is included in the <=4096-byte count. EOF is an external envelope fact,
  never manufactured by derivation.
- `validateCollectorAttemptEnvelope(descriptor, grant, context, envelope)` returns
  detached request/envelope/collector identity and separate transport/settlement
  comparisons. Malformed or mismatched contracts throw a fixed error.
- `validateCollectorResult(descriptor, grant, context, envelope)` reuses unchanged
  `parseReport`/`validateReport`. It returns separate `reportSyntax`,
  `reportBinding`, `transport`, `settlement`, and `evidence` comparisons. Complete
  matching INCOMPLETE/exit1 bytes can only yield `evidence=INCOMPLETE`; ambiguous
  exit1, exit0, null request-event refusals, mismatched references/UID/GID, missing
  custody receipt, malformed reports and unsettled transport stay
  `UNKNOWN_BLOCKED`. Syntax validity alone cannot establish evidence completeness.
  No result is a revision receipt, PASS/READY, qualification or authorization.

Closed v1 schemas are frozen in the reviewed source, without numeric operational
defaults. Descriptor/grant/attempt domains each require their distinct
`age30-collector-*-v1` schema plus `version=1` and the exact operation. Descriptor
binds task/job/repository/base/source, the five references, nonroot UID/GID,
collector/runtime/dependencies/loader/configuration/environment/cwd/supervisor/
receiver/transport/enforcer/custody digests, collector-only one-attempt scope and
all bounds. SHA256 over recursively key-sorted compact JSON binds descriptor,
grant content and closure; their schema fields provide domain separation.
These are content identities, never authentication of their provenance.

Grant content binds descriptor/scope/references/expiry/one attempt; it cannot
contain its own event ID or request hash. A separate comparison context supplies
the externally resolved grant ID/digest, current time, revocation, assignment and
reserved attempt with zero prior attempts. Request-event derives from that ID
only after the comparisons. The context is a DTO, not an authenticated provider;
a future trusted adapter must independently authenticate all these facts. The
pure APIs cannot distinguish coordinated lies or prevent replay across calls.
Consumed/unknown/retry reservation records refuse; no reservation is persisted,
consumed, released or repaired. Restart uncertainty remains blocked externally.

The policy vector requires finite positive whole-attempt/CPU milliseconds,
memory/process/FD, stdin/stdout/stderr/buffer/control-frame/control-byte and
receiver/enforcer overhead caps plus a mechanism reference. Positive phase
allocations for authorization/startup/stdin/observation/serialization/drain/
receiver/settlement must sum within one NONRESETTING WHOLE_CHAIN envelope.
Missing/unknown/nonfinite/reset/cooperative-only fields refuse. Stdin <=4096 and
stdout <=262144 remain inherited ceilings; synthetic numbers are not defaults.
Policy consistency proves neither enforcement capability nor installed facts.
N4 real blocked-I/O enforcement stays UNKNOWN/BLOCKED.

Envelope binds operation/version/descriptor/grant/attempt/closure and exact
request text/count/hash/EOF, distinct stdout/stderr channel labels with immutable
hex byte strings, exact counts/full digests/EOF/truncation, external exit/signal/
timeout/control-loss, collector-only settlement, monotonic timing labels and a
public custody receipt reference or null. No merged channel or prefix digest is
accepted as a complete stream. Missing/late EOF, clock reversal, control loss,
timeout or unproven settlement yields TRANSPORT_INCOMPLETE_UNKNOWN_BLOCKED (N5).
Started/finished/status/channel labels are supplied external facts, not measured
clocks or observed settlement. A receipt reference remains a label: custody and
qualification always remain NOT_ESTABLISHED, even for matching fixture data.

Verification inventory at base `9918688fe47d3d483f82d63ca85e4ec26ea0303c`:
`host-operator-auth/package.json` has no scripts; tracked files contain no
`.github` CI configuration. The complete applicable pure collector tests are:

```sh
node --test agents/tests/host-operator/collector-integration-contract.test.mjs
node --test agents/tests/host-operator/collector-integration-contract.test.mjs agents/tests/host-operator/custodian-existing-evidence.test.mjs
```

The new inline synthetic suite covers N1–N12 comparison/refusal dispositions,
canonical request/whole report bytes, domains both directions against pure
revision protocol functions, immutable data and cold import. Cold-import source
bytes for exactly the three modules are preloaded solely for Node's ESM loader;
filesystem/identity/output operations are then blocked during evaluation. These
fixtures do not prove actual network isolation, EOF delivery, blocked-I/O
interruption, durable replay prevention, containment, human/session provenance,
installed closure, receipt availability or custody. Existing collector fixtures
use fake fs/memory only; their passing does not supply those facts either.

README host build/smoke, broad Docker/scripts suites, GitHub App/runtime
provisioning and separately authorized native/service/ownership fixtures remain
**BLOCKED under this job's validation scope**, not passing skips. No full-host,
CI, publication or integration-ready claim follows from pure test results.
Before publication, independently check the actual forge target/dependency and
arrange exact-head independent review plus separately authorized missing gates.
No push/PR is authorized by this source milestone. #38 remains deferred, grant
null, and all previously recorded AGE #30 states and unresolved premises above
remain unchanged; this source upgrades none of them.

## Disconnected public signed-grant verifier (Kaneo #46)

`host-operator-auth/collector-owner-grant.mjs` adds only public signature
attribution. It is unregistered and has no consumer/issuer/launcher/journal
wiring. The existing revision verifier, registry, collector comparison modules,
package/lockfile, runtime and CI remain unchanged. A signature match is not
current assignment, revocation clearance, a reserved attempt or admission.

The sole API is:

```js
verifyCollectorOwnerGrant(rawEvent, {
  ownerPubkey, targetPubkey, channelId, threadId, descriptor,
  nowMs, maxEventAgeMs, maxGrantTtlMs
})
```

All eight policy fields are mandatory ordinary own data, detached before use.
No key lookup, provider callback, clock default, event fetcher or store exists.
The descriptor is checked by unchanged `validateCollectorDescriptor`; no private
collector binding is called with fabricated assignment/reservation facts. Raw
input is a UTF-8 string or copied ordinary Buffer. Proxies, accessors, custom
prototypes, shared buffers and caller methods refuse without invocation. This
is not a boundary against malicious code already controlling the process.

The event has exactly `id,pubkey,created_at,kind,tags,content,sig`. ID/pubkey are
lowercase64hex, signature lowercase128hex, kind9. Exactly three ordered tags are
accepted: `["h",channelId]`, `["p",targetPubkey]`,
`["e",threadId,"","root"]`. Extra auth/mention/routing tags refuse. This
narrow offline envelope is not acceptance of arbitrary Buzz chat messages.
Content is exactly `{type:"age30.collector-owner-grant",version:1,grant:g}`;
`g` has the unchanged closed collector-grant-v1 schema and binds exact
operation/version/descriptorDigest/task/job/repository/base/five references and
attempts1. It cannot contain eventId/requestEvent/requestHash/grantId. No signing
key, real owner grant or issuer is provided by this source.

The standard Nostr ID preimage uses the original decoded content string, not a
normalized replacement. Recomputed ID and Schnorr signature must match the
explicit owner key. Returned `grantDigest` hashes recursively key-sorted compact
JSON of the verified grant, exactly matching the existing collector comparison
normalization; it is distinct from eventId and raw-content hash. Valid signed
content may use different whitespace/key order; decoded duplicate keys,
including escaped spellings at any object depth, refuse before normalization.

Fixed parser ceilings per decoded document: raw event16384 UTF-8 bytes;
content8192 bytes; nesting10 (root depth0); total512 value nodes (containers and
scalars, excluding object key names);32 keys/object. Tags are exactly3 arrays,
at most4 strings/tag and256 UTF-8 bytes/string. Byte checks precede decoding or
whole-document parsing, and bounded recursive scanning precedes JSON.parse and
signature verification. BOM, malformed UTF-8/JSON, unpaired surrogates, trailing
nonwhitespace, nonfinite numbers, unknown schemas/fields, overflow and wrong
routing refuse. These are parser policies, not installed resource enforcement.
Policy detachment also caps depth10/nodes512/keys32 and total string bytes1100000;
the reused descriptor validator retains all its existing finite bounds.

`created_at` is nonnegative safe-integer seconds with a safe millisecond
conversion. Grant issuedAtMs must equal that conversion. All supplied/current/
issued/expiry times and age/TTL arithmetic must be safe-integer milliseconds.
No future issuance or skew allowance: `issuedAtMs <= nowMs < expiresAtMs`.
Both explicit age/TTL policy maxima are integers1..600000. Age may equal its
maximum; TTL is positive and may equal its maximum; exact expiry refuses.
There is no trusted-clock, actual grant-lifetime or restart-continuity claim.

Output is deeply frozen: `eventId`, `signerPubkey`, `descriptorDigest`,
`grantDigest`, normalized `verifiedGrant`, `signatureAttribution=VERIFIED`,
`binding=MATCH`, and an attribution schema label. The signed content is carried
as `verifiedGrant`; effective `grant` is always null. `currentAssignment`,
`revocation`, `reservation` and `admission` are always NOT_ESTABLISHED;
`execution=DISABLED`. Repeated valid input returns attribution only and prevents
no durable replay. No revision receipt, PASS/READY or dispatch intent is emitted.
Invalid input throws only fixed code/message/stack `collector_owner_grant_denied`.

Verification scope (source task; no publication authority):

```sh
node --test agents/tests/host-operator/collector-owner-grant.test.mjs
node --test agents/tests/host-operator/collector-owner-grant.test.mjs agents/tests/host-operator/collector-integration-contract.test.mjs agents/tests/host-operator/custodian-existing-evidence.test.mjs
```

Inline synthetic events use the public BIP-340 vector-0 test scalar and fixed
auxiliary signing bytes only. Coverage includes correct/incorrect signatures,
original-vs-normalized hashing, exact routing/domain confusion both ways,
mandatory policy and safe time boundaries, byte ceilings, duplicate/deep/node/
key/tag overflows, hostile caller data, deep immutability and attribution-only
replay. Closed schemas cannot express otherwise valid depth10/node512/key32
messages: those scanner boundary fixtures also fail event/content schema checks;
positive byte/time boundaries are independently exercised. Cold import permits
only Node loader reads of the three collector source files and the two pinned
signature-package source trees while blocking identity/writes/output. A separate
valid verification fixture blocks filesystem/identity/clock/output operations.
These checks establish neither sandbox isolation nor installed enforcement.

Read-only inventory at base b0d323d0890d82e30ce4e029e34afebd45f3a678 found only
host-operator-auth/package.json, with no test scripts, and no tracked `.github`
CI configuration. Existing collector fixtures are memory/fake-fs only. The
additional complete `agents/scripts/host-operator-auth.test.mjs` regression suite
was inspected: it uses disposable unprivileged temporary journal fixtures and
synthetic signatures, without child commands, network or host/native/service
operations. Its scratch writes test existing revision behavior; this new module
has no storage path. It is separate from the memory-only collector suite and
must not be described as a full repository/host test pass. Broader README
Docker/build/smoke/App/runtime provisioning and ownership/native/service gates
remain outside this job's scope and BLOCKED, not passing skips. No dependencies
were installed or updated by the implementation; trusted provisioning supplied
the existing lock-pinned curves/hashes2.4.0 tree, which is excluded and untracked.

Authentication of policy inputs, current authoritative assignment/revocation,
atomic durable grant-scoped attempt reservation, write-policy compatibility,
human/host/session provenance, custody and execution mechanisms all remain
separate prerequisites. #38 remains deferred/not waived; effective grant=null,
execution disabled and all AGE #30 unknown/deferred states remain unchanged.
