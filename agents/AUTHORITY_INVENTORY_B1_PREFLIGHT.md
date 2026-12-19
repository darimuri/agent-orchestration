# Authority inventory B1 owner-selection preflight

This is a source-only, synthetic-only preparation package for AGE #13 / Kaneo
#70. It does not run B1, B2, inventory, provisioning or activation. Neither
collector nor guardian is changed: both production entrypoints remain
unconditionally BLOCKED/DISABLED. No result from this validator is an execution
grant. Owner selection, evidence authentication, independent review and a future
explicit execution approval remain necessary.

## Immutable source contract

Repository: `darimuri/agent-orchestration`.
Source base: `2d4a91e1818ad5a80e3488d93dc6f6a745a68994`.
Source base tree: `7ae54df2149727f6d832e13a89a4e6ef7b3f7366`.
The `FIXED` object pins the source blobs for collector, guardian, build and
readiness manifest at that revision, and copies the exact eight ordered argv
(including the literal stat argument bytes), limits, environment and invocation
caps from the manifest. No caller overrides, alternative executables, new argv,
aggregate CPU ceiling, writable output path, disposable test or retry is allowed.

These source anchors are different from legacy AIC1 protocol base
`d71e6f18731846e7028d4a1ff14306a1d1e6d9f9` and AIG2 base/tree
`577b630ca513dcc3a085faa7792b02cf505fc353` /
`ee1ad156c1d5ed45fe1c75850fd897bff0dfbe36`. They are separately named in
`FIXED`. No resulting source tree is embedded into its own source.

## Inputs and closed schema

`authority-inventory-owner-selection.json` is an inert template, not runtime
configuration. All selected host values and evidence references are null. No
accounts, hosts, roots, peers, artifact hashes or credentials have been selected.
Do not replace UNKNOWNs with estimates or copy secret material into any field.
The validator rejects extra fields rather than accepting credential/endpoint/
command/output-file extensions. Digests identify external evidence objects;
the objects and credentials do not belong in this bundle.

`OWNER_SELECTION_SCHEMA` is the executable closed schema. Its descriptors are
`{const: value}` for an exact immutable value, `{tuple: [...]}` for an exact
ordered array, `digest` for a nonzero lowercase SHA256-shaped reference,
`integer` for a nonnegative safe integer, and recursively closed object fields.
There are no optional properties or extensible maps. Null/missing required
leaves produce MISSING_OR_UNKNOWN errors without defaults. All required missing
leaves across host, launcher, domain, closure, sink, receipt and every proof role
are returned together. Malformed JSON has no trustworthy structure to traverse
and yields a parse error for that input. Errors contain paths/codes, not supplied
values or evidence contents.

The selection requires host/boot/session/nonce, UID/GID and clock references;
collector/guardian/runtime/profile digests; launcher/custody/OS watchdog;
domain/accounting/escape-policy references; eight ordered executable pins,
loader/libraries/NSS configuration/provider/immutable-view/effects evidence;
and sink retention, independent reader, uploader identity/custody and receipt
verifier references. Evidence proof roles additionally require identity,
launcher custody, external OS watchdog, resource accounting, immutable closure,
NSS effects, WORM retention, independent reader, uploader custody, continuity,
owner approval and independent review. Every proof includes an evidence digest,
verifier identity, binding and validity. An assertion or synthetic classification
cannot satisfy the required independently_verified classification. That label
is necessary syntax, **not** evidence authentication by this library.

## Pure API and independent original anchor

```js
import { validateInventoryPreflight } from './scripts/authority-inventory-preflight.mjs';
const report = validateInventoryPreflight(selectionJSON, originalAnchorJSON, clockJSON);
```

All three arguments must be raw JSON strings. The library does not read files,
stdin, environment variables, clock, host, credentials or network, and has no CLI.
It imports only Node's established crypto hashing implementation. The caller
supplies time; no ambient time is consulted. Parsing rejects duplicate decoded
keys at any depth, malformed syntax, non-finite numbers, excessive depth/nodes/
string size and inputs exceeding 65536 UTF8 bytes. Object inputs are rejected
without invoking getters/proxies. No output files or uploads are produced.

The independently retained original anchor is a second closed JSON object with:

- `version: 1`, `sourceBase`, `sourceTree` matching FIXED;
- `originalSelectionDigest`, `bindingDigest`, `receiptDigest`;
- `sessionDigest`, `nonce`, `hostDigest`, `bootDigest`;
- `issuedAtMonotonicMs`, `originalDeadlineMonotonicMs`, `attemptsUsed: 0`.

The clock input has exactly `monotonicMs`, `epochMs`, `bootDigest`. A future
trusted launcher must authenticate that clock and its boot continuity. Epoch
time is used only for retention validity; monotonic time for the original
finite execution window and proof expiry. No clock translation is inferred.

Digest construction uses UTF8 JSON with recursively sorted object keys, original
array order, no whitespace; numeric fields must be safe integers. Binding is
SHA256 of `{fixed, selection}`. Every proof and receipt must name that binding.
Original selection digest covers the entire bundle, including proofs and
receipt. Receipt digest covers that receipt alone. These are evidence integrity
comparisons, not signatures or proof of trusted provenance. They use the
established Node SHA256 implementation without any new cryptographic algorithm.

The anchor must be established once, externally authenticated and retained by
independent custody before any attempt. The validator compares it to the
selection; it cannot establish that a caller-supplied anchor is original. Matching
self-asserted inputs are still unverified. Deadlines must equal the original
anchor and remain within the manifest's 60000ms total wall cap; expiry cannot
extend them. Each proof expires within that original window. The eight command
wall cap remains 5000ms, CPU 2s each, memory 64MiB, task cap8, output16384 each /
131072 total, zero target disk writes and zero new sockets/listeners. Existing
NSS effects must be independently reconciled with those constraints; a source
pin or read-only label is insufficient.

Used attempts, retry, resume, renewed deadline, changed boot/session/artifact/
profile, mismatched proof/receipt or expired retention fail closed. A pure
function cannot detect identical input replay by itself. Durable attempt/nonce
consumption and restart refusal must be enforced by the future trusted launcher;
no new reservation/store is created here. Evaluating this function does not
consume an attempt or justify resending a command.

## Results and unresolved gates

`sourceReadiness: SOURCE_ONLY_FOR_REVIEW` identifies this artifact's limited
purpose, not approval of its implementation. `selectionReadiness` is BLOCKED for
any structural/consistency failure, otherwise COMPLETE_UNVERIFIED.
`b1ExecutionReadiness` is always BLOCKED and `executionAuthorized` always false,
even for completely populated synthetic or externally asserted inputs.

Still required outside this package: actual intended host/boot/session/UID/GID,
trusted launcher and independent OS service watchdog, delegated cgroup domain
and whole-tree accounting/escape evidence, immutable executable/loader/library/
NSS closure, real WORM retention, independent reader and uploader credential
custody, authenticated receipt verifier, original-anchor and clock custody,
durable anti-replay, independent review and explicit B1 owner execution approval.
A verified executable FD hash alone does not prove loader/library/NSS closure.
A signature or retention timestamp alone does not prove WORM storage. A synthetic
PASS does not prove installed-host identity, OS limits or durability.

Stop on any UNKNOWN, extra/duplicate/missing field, mismatch, expired evidence,
clock discontinuity, deadline renewal, retry/used attempt, missing independent
proof or need for additional effects/credentials. Do not run the disabled
collector/guardian or create services/cgroups/mounts/sinks to fill gaps. Gather
owner selections through a separately authorized process; this source package
has no host/read/network/output-file authority.

## Verification

Synthetic tests use in-memory inputs and read only immutable repository fixtures.
No command execution, host inventory, network or generated output file is used
by the focused test. Run through the normal Node test runner with a private
Developer TMPDIR. Tests cover the exact immutable contract, all missing evidence,
strict duplicate-key parsing, bounded inputs, substitutions/unknown fields,
proof deficiency, original-deadline renewal, expiry, boot/time mismatch,
retry/attempt reuse and receipt/independence mismatches. A complete synthetic
bundle must still return execution BLOCKED. Commit-specific evidence belongs in
the external work report; no installed-host claims are made here.
