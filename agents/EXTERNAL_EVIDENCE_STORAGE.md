# External evidence storage — AGE #72 Stage B

This package is inert source until explicitly called. No import selects an endpoint,
credentials, root directory, runtime, service or canary. It grants no AGE #70 rights.
Every result remains executionAuthorized=false, remoteQualification=UNPROVEN and
safeToResend=false. MATCHED_UNVERIFIED means consistency, never authenticated remote
storage, independent OS credential custody or durability qualification.

## Protocol v2 (owner decision otqg3o0tlv6tc429g5pr03yd)

All policy/owner/plan/attempt/ACK/readback/runtime versions are 2. Closed schemas
reject v1 mixing and unknown fields; bounded raw JSON preserves duplicate-key
provenance. SHA256 integrity references do not authenticate their issuer.

The owner-approved predicate is COMPLIANCE retainUntil >= trustworthy exact-version
creation-time upper bound + minimumDays (at least30 days), and retainUntil must be
strictly greater than the trustworthy verification-time upper bound. Safe integer
arithmetic is required. This replaces v1's30-days-remaining-at-verification promise;
it does not preserve that stronger remaining-duration guarantee. No retention
header, policy mutation or renewal implements this change. Bucket default30 days
is unchanged. Timestamp precision/uncertainty must already be included in supplied
upper bounds; rounding down is unsafe. If default30 days cannot satisfy qualified
bounds/precision, stay UNKNOWN; do not silently reduce bounds or mutate retention.

`clock().nowEpochMs` is explicitly a trusted epoch UPPER bound, with a pinned
`timeEvidenceDigest` matching policy.retention.clockEvidenceDigest. Monotonic time
is boot-bound and cannot regress or renew the original deadline. The independent
reader supplies creationUpperBoundEpochMs and creationEvidenceDigest matching the
owner's pinned qualified creation-evidence method. Actual evidence must bind the
same bucket/key/version and trustworthy time semantics. An ordinary HTTP Date,
LastModified field, local pre-PUT time or matching digest alone is not qualified
creation evidence. Inert templates keep these selections null and fail closed.

The immutable pre-PUT plan binds exact source/profile/key/nonce/attempt/bytes/hash
and retention RULE. It contains no future version or fabricated retention date.
Durable consumption must precede the single PUT. Writer ACK binds actual streamed
bytes/hash/version/TLS observation only; it is not retention or storage proof.
Independent exact-version GET computes full byte count/SHA256; exact-version
retention and bucket versioning/default-lock observations are separate calls.
No HEAD/ETag/default-lock substitute is accepted for exact-version byte/retention
readback. No circular receipt is fabricated to validate the ACK.

## Transport and custody boundary

`createUploader({runtimeJSON,profileJSON,ownerJSON,uploader,attemptStore,clock})`
returns async({planJSON,attemptJSON,body:Uint8Array}). `createReadback` instead
receives verifier/observer capabilities and returns async({planJSON,attemptJSON,
ackJSON}). Each factory is single-use. Capabilities carry providerRef/transportRef
and principal/custody references, never JSON credential values. Caller supplies
independent role capabilities; separate objects do not prove separate OS custody.

The exact HTTPS origin, approved CA digest, bucket, safe prefix and final derived
object key are closed inputs. Uploader has only PutObject on that final key;
verifier has only GetObjectVersion/GetObjectRetention on that key/version;
observer has only versioning/lock-config reads on that bucket. No root/admin,
list/delete/copy/multipart/overwrite/ACL/retention/policy API is allowed. Effective
IAM and OS access controls require separate owner evidence, not flags or labels.

One conditional PUT (`If-None-Match:*`), fixed content length and known SHA256;
then at most4 independent read/config calls. No retries, new-key resend, restart
resume, cleanup, redirects, HTTP fallback or endpoint discovery. All headers,
errors, bodies, chunks, calls, connections and memory overhead need finite bounds.
JS promises cannot interrupt synchronous CPU/fsync or enforce process RSS; a
qualified external watchdog/filesystem/resource domain remains required.

Returned PUT and GET metadata is captured through a bounded sanitizing hook BEFORE
post-response clock/deadline refusal. Such a receipt is reconciliation information,
not acceptance. Partial/lost response, malformed version, byte/hash/time/retention
mismatch or custody uncertainty is UNKNOWN/no automatic resend. Retain original
plan/anchor and all known sanitized observations under approved custody. A failed
or timed-out write does not prove the object was not created. Only separately
reviewed owner reconciliation may resolve that uncertainty.

## Source gates and later owner gates

G1 versions the protocol/evidence and closes GET-metadata P3. G2 supplies bounded
create-only original authority/attempt/receipt storage and failure tests. G3 pins
AWS SDK v3 client/Node handler with explicit endpoint/CA/credentials/region/addressing,
one actual PUT dispatch guard and no ambient credential chain, then integrated
source review. Acquisition is limited to owner-approved exact pins and transitive
lock graph; lifecycle scripts/audit/funding lookups are disabled. No SDK option or
synthetic response establishes server conditional-create support.

Development verification uses pure protocol fixtures, disposable local custody
roots/subprocesses and SDK serialization against a no-socket handler. Existing
preflight/qualification pure regressions remain applicable. Synthetic TLS and
fault tests do not qualify real TLS, OS isolation, crash/power-loss or server
behavior. Exact SHA/tree/lock/test logs and independent review are required.

After accepted source, owner must separately qualify stable HTTPS+CA and complete
proxy/backend trust, final-key effective IAM, independent credential providers,
clock/creation evidence, durable filesystem/resources and exact RustFS version's
conditional-create/version/signing/checksum/retention semantics. No credential or
RustFS access, runtime installation, CA/IAM/retention mutation, collision test,
canary, publication, Ready, merge or deployment is implied. A single canary needs
its own sealed finite approval. API COMPLIANCE cannot protect against host root,
volume deletion, clock manipulation or snapshot rollback; never claim otherwise.

## Durable custody implementation (G2)

createCustodyStore receives an explicitly pre-provisioned private per-authority
root, pinned dev/ino/uid/gid, UPLOAD or READBACK stage and independently supplied
original plan/attempt/owner JSON. Nothing creates a production root. Linux held
directory descriptors and fixed filenames prevent caller-selected key paths.
claim.json is exclusively created and its directory synced before filling it;
any partial marker therefore blocks future consumption. Original control records
are bounded32KiB, written fully, file-synced, read back, closed and directory-synced
before a claim succeeds. Two processes compete for the same create-only claim.
A distinct readback-owned root/stage is required; it cannot grant upload rights.

persistResult accepts only a bounded sanitized projection and creates receipt.json
once. Raw body/exception text/unknown receipt types are never stored. The adapter
awaits this handoff inside the original deadline. On a late/failed handoff it
returns UNKNOWN/CUSTODY_UNKNOWN with known observations still in memory, never
claims durable receipt delivery, and never renews the operation deadline or
resends. Owner reconciliation must preserve those returned observations under
separately approved custody. Failed creates/syncs/readback/close are never repaired.
No stale marker cleanup, reset, overwrite, resume or rollback adoption exists.

Injected filesystem/checkpoint capabilities exist for disposable fault tests only.
The store trusts prepared root identity/authority and local filesystem fsync
semantics; hostile same-UID/root replacement, rollback and blocked synchronous IO
require independent OS custody/watchdog evidence. Root provisioning and recovery
are separate owner operations; test cleanup removes disposable test roots only.

## Pinned SDK capability (G3)

The isolated private ESM package pins @aws-sdk/client-s33.1194.0 and
@smithy/node-http-handler4.14.2, including the complete integrity-locked transitive
graph. Node22.23.3/npm10.9.9 are the reviewed development versions. Reproduce with
`npm ci --offline --ignore-scripts --no-audit --no-fund` using an independently
approved complete cache; no install-time credential or endpoint discovery occurs.
Run `npm test` in agents/evidence-storage for the complete evidence package.

createAwsCapability receives closed PROVIDER_SCHEMA configJSON, explicit approved
CA bytes, an explicit role-specific async credentials function, the qualified
clock capability and (for GET) a separately qualified creationEvidence capability.
No environment/default credential chain is used. The credentials function is
trusted code and must itself obey custody/deadline/no-discovery rules. The factory
returns opaque provider and transport objects plus destroy(); it never returns
credentials. Configuration pins the canonical HTTPS origin/port, region, path
addressing, final bucket/key, role/provider/custody/CA digests, expected bytes/hash,
clock/creation evidence digests, boot and original monotonic validity interval.
It performs no startup network IO. Every request must match that configuration.

The actual SDK serializer/signing stack is used with maxAttempts1, fixed content
length and checksum, explicit configuration and a handler-level single-dispatch
guard. Uploader permits one conditional PutObject only. Verifier permits exact
VersionId GetObject and GetObjectRetention; observer permits only versioning and
lock-configuration reads. No list/head/copy/multipart/delete/retention mutation is
implemented. PUT acknowledgment proves neither retention nor durable storage.
Creation evidence is explicitly bound to bucket/key/version and the approved
creation-method digest; Date or LastModified is never promoted to that evidence.

The default Node handler uses a private HTTPS agent, explicit CA/hostname checking,
one connection, no redirects and the original finite deadline. PUT requires the
request stream finish observation; ambiguous/early replies retain only bounded
status/version observations. Responses have8KiB header/control-body bounds,
64KiB chunk and1024-chunk limits, expected full GET byte bounds, and XML entity/DTD
refusal before SDK collection. Abort/destroy releases handler resources; GET holds
the deadline until its stream closes. Known observations remain nonaccepting on
TLS/deserialization failure. SDK exceptions/headers are never returned or logged.

The32MiB overhead admission reserve plus two payload buffers and two chunks is a
conservative source limit, not measured/enforced process RSS. Synchronous signing,
DNS, filesystem stalls and process memory still require the external watchdog and
resource domain. The optional trusted testHandler replaces the Node transport for
no-socket serializer tests; its observationSource is SYNTHETIC_SDK_HANDLER and its
TLS assertions cannot qualify a real peer. This suite tests the actual pinned SDK
against synthetic responses and disposable real local custody, without performing
TLS handshakes, network requests or RustFS effects. Node handler TLS, effective IAM,
OS custody, power-loss durability and server conditional-create remain UNPROVEN.

## AGE #74 R2 source runner and lifecycle boundary

Status: **SOURCE_ONLY_LIVE_UNPROVEN**. The exact R2 source lease is eight paths;
contract, adapter, readback, custody store, package and lock remain unchanged.
No installation, credentials, live endpoint, IAM/retention changes or canary is
provided or authorized by this source. Independent exact-tree review is required.

`createEvidenceRunner` in `runner.mjs` consumes its invocation before awaiting
anything. It takes original runtime/profile/owner JSON, an explicit clock,
separate pre-provisioned UPLOAD/READBACK custody stores, and a branded runtime
boundary. The invocation supplies original plan/attempt JSON and in-memory bytes.
The existing adapter/store burns original attempt and nonce durably before PUT;
the existing readback/store burns its stage before reading. Original authority,
boot, deadline, fixed bytes/length/hash and exact-version retention semantics are
preserved. No payload is spooled. Sanitized ACK/readback are persisted through the
existing store, not a new receipt format. UNKNOWN/crash/replay never reopens a
claim or creates a new key/root. No restart/reconciliation/resend API exists.

`createRuntimeBoundary({watchdog, clock, plan, synthetic:false})` requires an
owner-installed **trusted code capability**, not a policy JSON document. There is
no default watchdog. Its `admitProcessDomain(bounds, onUnknown)` must return only
after independently verifying an external OS process domain covers the runner,
all workers and SDK, with aggregate memory <=64MiB and the ORIGINAL deadline
(total <=60s, including admission, IPC, synchronous work and teardown). Its live
`verifyEnforcement()` must verify actual external enforcement, not echo bounds.
`openRole(role, original, onUnknown)` must supply a private dedicated child-process
IPC channel with advanced serialization; each child bootstrap obtains only that
role's explicit credentials/clock/creationEvidence and calls `createRoleWorker`
and `serveRoleWorker`. All other credential sources must be unavailable in that
process environment. `abortAll()` must terminate the entire supervised domain;
process loss, watchdog failure and late IPC must call onUnknown. These are external
trusted-adapter obligations, not implemented OS enforcement or proven by a JS
boolean. Without that independently qualified adapter, admission is unavailable.
The synthetic switch explicitly selects test doubles; it grants no live authority.
Concurrent Node process overhead may cause a real 64MiB supervisor to refuse/kill
this source; the test domain does not measure or prove RSS or process isolation.

The parent retains a single global permit while a socket may be connecting,
connected or closing. Its exact operation order is PUT, exact-version GET,
retention, versioning, lock-config; each has one permit and cannot borrow unused
budget. Private role-channel/RPC bindings and one-use provider tokens prevent a
JSON receipt or another operation's terminal frame from releasing a permit.
Streaming GET uses one bounded IPC chunk per pull; body drain/abort and lifecycle
completion are distinct from receiving headers or a successful PUT ACK. Missing,
ambiguous, duplicate, late or timed-out observations permanently poison the gate.
If an ACK is returned but lifecycle settlement fails, the upload adapter may retain
the sanitized ACK under custody; the poisoned parent forbids any later dispatch.
A closed socket never implies an unexecuted PUT or permission to resend.

`createAwsCapability` additionally accepts per-request `onLifecycle(opaqueToken)`
and `onUnknown()` callbacks. Registration precedes validation, credentials,
signing, handlers and dispatch. `awaitLifecycle(token)` accepts only a live token
minted by that capability, once; tokens cannot be JSON/structured-clone restored.
Facts are fixed bounded fields: version, TERMINAL/UNKNOWN, socketAttempts,
connected, closed, dispatches, synthetic. They contain no URL, key, version ID,
headers, payload, credentials or exception text. The private HTTPS Agent owns its
pre-connect socket factory; it counts and vetoes a second socket before allocation,
disables Node address-family racing/fallback, and observes raw TCP close plus the
TLS wrapper's close. The underlying socket is observed before DNS/connect begins.
No retry/reconnect/redirect path is introduced. Existing SDK maxAttempts=1,
serializer scope, fixed length/hash, CA/hostname and explicit region/path-style
checks remain. A terminal fact requires request end, response-body drain/close,
handler/Agent teardown, and all owned socket close events before the original
real-time deadline. A teardown call or HTTP response alone is insufficient.

Terminal-path matrix (disconnected source tests):

| Path | Admission consequence |
| --- | --- |
| Credential throw before handler/socket | zero-socket terminal; failed operation never retried |
| PUT ACK, body closed, all socket close observed | one operation terminal; durable ACK handoff |
| Full GET drain then all socket close | permit may advance to exact-version retention |
| Partial GET/abort/stream failure | UNKNOWN outcome; parent poisons, no next operation |
| Slow close | permit held until close or original deadline |
| Missing close, TLS factory failure, destroy throw | UNKNOWN; no permit release |
| Second socket factory invocation | veto before allocation; UNKNOWN |
| Worker exit, replay/foreign frame, role race | UNKNOWN; consumed authority, no restart |
| Custody consume/fsync/write/receipt failure | existing durable-store refusal; no resend |

`testHandler` remains serializer-only and cannot certify lifecycle. The optional
trusted `testHooks` replaces raw socket/TLS/handler factories only for disconnected
instrumentation of the provider's actual pre-connect/teardown path; all its facts
are marked synthetic. Tests also run the real pinned SDK in separate synthetic
role processes with real disposable local custody. They perform no real socket,
TLS handshake, DNS, RustFS or credential discovery. Node22.23.3,
@smithy/node-http-handler4.14.2 and @aws-sdk/client-s33.1194.0 remain pinned as above.
Run the complete `npm test` evidence glob after offline locked-cache preparation.
Synthetic PASS does not prove supported native Node/handler event coverage,
address-selection behavior, proxy replay absence, OS watchdog/RSS enforcement,
DNS limits, effective IAM, filesystem power-loss custody or real retention.

The runner additionally reserves the existing durable UPLOAD claim **before**
external supervisor admission or role startup, then gives the adapter a one-use
view of that exact claim. A parent crash/admission refusal cannot be recovered by
constructing a fresh runner/store against the same root. Invalid bytes refuse
before reservation. The parent never reconstructs claims from receipts. The
NodeHttpHandler regression also uses the actual pinned handler/HTTPS Agent and
HTTP parser with a disconnected Duplex socket double; it verifies the provider's
pre-connect factory binding and close wait, without claiming a native handshake.

### AGE #74 R3 corrective evidence

GET consumption becomes complete only after lifecycle settlement succeeds. A
fully drained body followed by UNKNOWN, malformed or throwing settlement now
immediately poisons the exported boundary, invokes domain abort, retains the
permit and rejects later admission; it does not rely on the runner's outer catch.
The regression reproduces the R2 BUSY state before the correction.

Cross-worker synthetic socket overlap is independently asserted from one shared
append-only event stream written by all three child processes. Test-only records
contain role, PID, operation/count identity and attempt/connect/closing/close
facts, with close recorded by a listener before the provider's listener. Normal
and deliberately delayed close runs both require five attempts/dispatches, one
PUT, maximum aggregate live sockets one and overlap zero. This observer does not
consume the parent admission counters or provider lifecycle receipts; a negative
control verifies it detects overlapping attempts from different workers. Separate
provider regressions exercise raw-connect throw before TLS and distinct raw/TLS
wrapper close events. All new observations remain disconnected synthetic evidence;
no native socket, DNS, watchdog resource limit or live RustFS qualification follows.
