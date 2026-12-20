# External evidence storage contract — AGE #71

This independent source-only package defines an inert contract initially intended
for an owner-managed RustFS S3-compatible store. It implements no client, SDK,
uploader, CLI, startup registration, storage call, credential handling or runtime
configuration. It does not select or activate a sink for AGE #13/#70 and grants
that work no new rights. Existing validators, collector, guardian, IPC and fence
are unchanged. Every result has executionAuthorized=false, remoteQualification=
UNPROVEN and safeToResend=false, even for a completely matching synthetic fixture.

Source basis: darimuri/agent-orchestration at
`33ced8f5845805e2f6c148b770c1ca2c2d868421`, tree
`3a2ea2f1b464272430c0d9af2982014abbeb03d5`.

## Source-only API and trust boundary

`contract.mjs` imports only established Node crypto hashing. It reads no files,
stdin, environment, clock, host, endpoint, credential or network. There is no
ambient configuration or caller-selectable callback. API inputs are raw JSON
strings; objects/proxies/getters are rejected without invoking them. The closed
schemas are exported as descriptors: `exact`, `oneOf`, integer, digest, oid and
text. No optional/unknown property or undeclared action is accepted. Null/absent
required fields report all missing leaves together. Errors include known paths
and codes, never supplied values or unknown field names.

The parser rejects duplicate decoded keys at every level, invalid JSON, lone
surrogates, non-finite numbers and excessive size/depth/nodes/strings. Limits are
32768 UTF8 input bytes per JSON argument, depth10, nodes1024, strings2048 bytes.
Integers must be nonnegative safe integers; digests nonzero lowercase64hex, Git
source object IDs lowercase40hex. Digests provide structural integrity binding,
not service authentication, credential independence or remote proof.

```js
validateStoragePolicy(profileJSON, ownerAnchorJSON, clockJSON)
validateStorageReceipt(profileJSON, ownerAnchorJSON, planJSON,
  originalAttemptAnchorJSON, uploaderAckJSON, independentReadbackJSON, clockJSON)
```

A matching result is MATCHED_UNVERIFIED; any refusal is UNKNOWN_NONACCEPTANCE.
These are source consistency classifications, never storage acceptance or an
execution grant. Caller-supplied labels/digests do not authenticate RustFS, prove
WORM or replace an independent verifier. There is intentionally no verified=true
field. The caller must independently authenticate the original owner/attempt
anchors, clock and external records through a separately approved adapter.

## Inert example and owner selections

`profile.example.json` contains no usable endpoint, CA, prefix, credential or
principal. Its bucket name `agent-orchestration-evidence` is owner-reported only,
not independently qualified. Numeric defaults are conservative source-policy
choices: COMPLIANCE30 days, maximum131072 stream bytes, memory64MiB and deadline60s.
The example is rejected for all its required UNKNOWNs. Do not replace these with
estimates or put secret material into fields intended as digest references.

Actual endpoint, bucket/prefix approval, TLS CA and custodian, principal/custody
and policy evidence, qualified source version, owner approval evidence and policy
expiry remain later owner selections. No owner home path, artifact, live store
or credential has been inspected by this task. Prior owner-reported successful
uploads, retention, restart/migration and locked NAS snapshots remain
OWNER_REPORTED until independently attributed evidence is handed off safely.

## Endpoint, key, TLS and permission policy

Endpoint must be the exact canonical HTTPS origin: no URL userinfo, query,
fragment, encoded path, backslash, non-root path, redirect, HTTP fallback or
endpoint override. Certificate-chain and hostname verification are mandatory.
The profile pins the approved CA digest and separate CA custodian reference; it
does not read/install CA material. Future adapter must verify actual TLS peer
chain/hostname against that approved custody, not merely repeat a profile value.
A mismatch or TLS failure terminates the attempt without fallback.

Bucket is a conservative lowercase3–63 character alphanumeric/hyphen name.
Prefix is at most256 characters, nonempty safe segments with one trailing slash;
no traversal, empty/dot segments, wildcards, URL encoding or backslash. The single
allowed key is exactly `prefix + attemptId + '.evidence'`. No arbitrary key or
bucket is accepted, including one outside the approved prefix. The independent
owner anchor pins the entire canonical profile plus endpoint/bucket/prefix/CA,
uploader/reader principal and custody references, and original policy expiry.
Passing a forged matching anchor does not make it owner-authenticated.

| Logical role | Exact allowed actions | Resource restriction |
|---|---|---|
| uploader | s3:PutObject | exactly the immutable plan object |
| independent reader/verifier | s3:GetObjectVersion, s3:GetObjectRetention | same object and exact versionId |
| configuration observer (may share reader custody) | s3:GetBucketObjectLockConfiguration, s3:GetBucketVersioning | exact approved bucket only |

These are logical allowlists, not an IAM policy generator. There is no wildcard
privilege: a future adapter must scope each upload authorization to the exact
planned object, not broadly grant prefix-star rights. Uploader principal **and**
runtime credential custodian must differ from reader and configuration observer.
Different labels alone do not establish separate runtime credential custody.
Effective IAM policies, credential isolation and independent readback require
external verification. Root/admin access flags must be false, but those flags
alone do not prove the actual principal lacks admin privileges.

No delete/version-delete, retention shortening/change, governance bypass, bucket
policy/admin operation, listing, multipart, copy, overwrite or extra action is
allowed. Conditional create must be `If-None-Match:*` (a create-if-absent header,
not a wildcard IAM privilege). The actual server must independently demonstrate
that conditional-create semantics are enforced; no RustFS compatibility is
assumed here. If an eventual SDK/adapter requires additional actions or cannot
honor this protocol, stop for explicit protocol review rather than widening it.

## Lifecycle without circular requirements

1. **Pre-upload policy**: validate the profile against an independently retained
   owner anchor and supplied clock. It requires prior TLS/default-lock/identity
   policy/source/owner-approval evidence references, not the result of its own
   future upload. A policy must be unexpired and COMPLIANCE minimum30 days.
2. **Immutable original plan**: before any PUT, establish a plan with profile
   digest, source commit/tree, unique attempt/nonce/boot, exact bucket/key,
   expected stream length and SHA256, issued epoch/monotonic times, original
   deadline, retain-until, one attempt/no retry and conditional-create header.
   An independent original-attempt anchor pins its digest and original identity,
   issued times/deadline and attemptsUsed=0. No versionId/ACK/readback is required
   in the pre-upload plan: those do not exist yet.
3. **Single bounded stream**: future adapter streams once without local raw spool,
   retries or restart resume. It must enforce whole-graph memory and deadline
   bounds and account the complete source stream's bytes/SHA256. Source contract
   hard limits: stream4MiB, memory64MiB, deadline60000ms. Profile may choose tighter
   positive limits. No implementation here allocates or uploads evidence bodies.
4. **Writer ACK**: after upload, its record binds originalPlanDigest/profile/
   attempt, writer principal/custody, bucket/key/versionId, complete streamed
   length/SHA256, mode/retain-until and TLS evidence. This is a writer statement,
   not independent storage confirmation. ETag is not SHA256 and is not accepted
   as a digest substitute or extra field.
5. **Independent readback**: separate credential custody performs GET of the exact
   object version, computes full remote-body bytes/SHA256, and queries retention
   for the **same exact version**. Record also binds profile/plan/attempt,
   reader/custody, bucket/key/version, complete-body flag, COMPLIANCE mode,
   retain-until, observed epoch and TLS/versioning/lock-config evidence. Merely
   HEAD/default bucket retention or matching writer digest is insufficient.
6. **Pure receipt comparison**: both records must agree with the original plan
   and profile and with each other's non-null, conservative opaque version ID.
   Currently allowed versionId syntax is1–256 URL-safe alphanumeric/._~- and not
   the literal null version. A deployment with other IDs needs reviewed protocol
   encoding, not silent substitution. All data remains MATCHED_UNVERIFIED until
   actual adapter/service/custody evidence is independently authenticated.

The exact version must still have at least the profile's minimum30 days remaining
at the supplied verification epoch. A default bucket setting alone is not
retention evidence. A future plan should allow sufficient margin for readback;
no deadline/retain-until refresh or retention-shortening API exists here. Epoch
inputs require independently qualified time; monotonic deadlines are boot-bound.
Clock regression, boot mismatch, policy expiry or elapsed original deadline
refuses. No hidden aggregate CPU limit is invented.

Canonical hashes use UTF8 JSON, recursively sorted object keys, original array
order, no whitespace; values are validated before hashing. ProfileDigest covers
only policy; originalPlanDigest covers only the immutable pre-upload plan. ACK
and readback subsequently reference that digest, so no result hashes itself or
requires a future versionId in its own plan. Original-anchor and durable
attempt/nonce consumption custody are external. A pure deterministic function
cannot detect an identical-input replay or prove an anchor was independently
retained. It never consumes a claim, creates a second store or grants resend.

## Failure, custody and threat limits

Lost reply, partial body, missing version/retention/TLS evidence, nonzero or
unknown outcome, readback failure/disagreement, bytes/SHA mismatch, short retention,
expired deadline or changed original binding => UNKNOWN/nonacceptance, with
safeToResend=false. Preserve all already known remote ACK/readback/partial-object
receipts under approved custody. This API leaves its inputs unchanged and does
not write a spool or delete partial records. Do not infer that an unacknowledged
write failed or that a new key/nonce makes a resend safe. Reconciliation or any
new attempt requires separately reviewed owner authorization, never automatic
retry, listing, overwrite, copy, delete or retention change.

RustFS API-level COMPLIANCE/WORM is not protection against a Synology/host root
operator deleting the service, bucket backing volume, disks or snapshots, rolling
back storage state, modifying clocks or replacing server/runtime. Snapshot
retention and backup independence, trusted time, crash/power-loss durability,
restart/migration consistency and administrative control separation require
independent evidence at the actual deployment/version. API denial in an
owner-reported test is not proof against root/volume deletion or rollback. No
production durability, live readiness or hostile-admin qualification is claimed.

## One future runtime integration unit — not authorized now

Only after this source contract's independent review and owner selection of exact
endpoint/bucket/prefix, CA custody, runtime artifact pins, separate principals,
conditional-create/version/retention semantics, clock/attempt custody, retention
and evidence handling, propose one finite adapter unit. Proposed future paths:

- NEW `agents/evidence-storage/adapter.mjs`: injected approved transport and
  credential-provider references, exact protocol dispatch, no ambient defaults.
- NEW `agents/evidence-storage/readback.mjs`: independent credential custody,
  exact-version GET/hash/retention verification and bounded reconciliation report.
- NEW `agents/scripts/external-evidence-adapter.test.mjs`: synthetic transport,
  partial/disconnect/TLS/conditional-create/retention/version/custody failures.
- NEW `agents/evidence-storage/runtime-profile.example.json`: inert deployment
  selection template; never credentials or usable endpoint defaults.

That is a proposal, not a write/network allowlist granted by this commit. Any SDK,
new dependency, other path, IAM action, multipart/copy/list/overwrite protocol,
CA installation, Compose/env/service/runtime change, credential issuance/access,
network activation or even canary upload requires a later explicit owner review
and bounded approval. Live production upload is a separate approval gate after
qualification; no AGE #70 linkage is implicit. Stop instead of expanding scope.

## Synthetic verification

The new Node test file exercises pure prepolicy vs postreceipt lifecycle, closed
schema/duplicates/bounds, HTTPS/CA/endpoint/prefix/key attacks, privilege/custody
substitution, exact-version GET and COMPLIANCE/length/SHA disagreements, clocks,
partial/lost reply and permanent no-resend result. Tests recompute synthetic
owner/plan integrity fields where appropriate so structural digest mismatch
cannot mask semantic checks. Synthetic .invalid URLs and opaque principals are
only test fixtures, never selected deployment values. No external RustFS, owner
artifact, credential, host probe or network connection is used. Safe integrated
suite also runs existing pure preflight and qualification validators unchanged;
it does not run disabled collectors, arbitrary repository scripts or host tests.
Full deployment/CI/package claims require their own attributed evidence.
