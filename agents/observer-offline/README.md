# Synthetic offline observer

This package models bounded synthetic observations only. It does not observe or
control host processes, authenticate evidence, establish custody, or provide a
production admission decision. `ACCOUNTED_FRAGMENT` applies to the supplied
abstract fragment only. Historical v1 and v2 `NOT_RUN` data remain unchanged.

The closed decoder reads the v3 collection and the runner derives transitions
before comparing its results with the collection's proposed actions and oracle.
It checks all 53 IDs and transition metadata. A first `UNKNOWN` is sticky; subsequent actions are
limited to synthetic exact-registry kill/reap requests and termination drains.
V3 preserves the missing evidence in C01 as an `UNKNOWN` and corrects C42
metadata. C48 supplies explicitly fictional classification and namespace
facts; C49–C53 exercise missing or mismatched evidence. These symbolic facts
are confined to the synthetic model and do not constitute a production syscall
allowlist. V1 and v2 remain historical inputs, not converted run results.
Unproved `openat2` and `memfd_create` instances remain `UNKNOWN`: this package
does not assert positive coverage for either operation (controller decision
Kaneo `btd6xgvfauw2burn01cmkwaz`).

At EOF, unresolved T01, T02, T04, T07 or T11 named stops become
`OBSERVATION_MISSING` at the next ordinal after the last observed stop (or
`UINT32_MAX` if the ordinal cannot be incremented); an earlier UNKNOWN keeps
its original reason and ordinal. Finalization closes the fragment to further
steps. A registry with surviving tasks is not itself an outstanding stop, nor
is a scheduler decision following a completed T03. No reviewed positive
intervening event during T02 capture is specified by these inputs. An
undeclared or unsupported event fails closed and does not erase the pending
capture. This follows the required-stop
and fragment rules in `agents/scripts/native/age75-g2-contract.md`, R2
transition obligations T01–T04 and T07–T12 and finite-fragment section.

Record accounting provides checked totals for explicitly measured synthetic
record encodings and framing, with an explicit initial baseline. The reviewed
fragments contain aggregate assertions, not serialized record bytes, so
their fragment outcomes do not establish actual byte accounting or prove host
resource enforcement. External custody and guardian properties likewise remain
assertions; no observation here establishes those properties in a real system.

The following commands are proposed for controller execution only after the
controller pins the image, toolchain, scratch paths, exact arguments,
supervisor and receipt procedure. Run Node and the compiler under the proposed
outer 2 GiB envelope. Run each native binary separately with a 64 MiB, zero-swap, 16-PID,
network-disabled envelope and a 9-second timeout plus 1-second kill grace;
Node does not launch either native binary. From the repository root, using
freshly created private output directories:

```sh
node agents/observer-offline/build.mjs /tmp/age77-observer-g3-dev-r5/build-a
node agents/observer-offline/build.mjs /tmp/age77-observer-g3-dev-r5/build-b
# Controller runs both fixed native invocations under separate approved envelopes
# and retains their outputs and supervisor evidence as described below.
AGE77_G3_BUILD_DIR=/tmp/age77-observer-g3-dev-r5/build-a AGE77_G3_SECOND_BUILD_DIR=/tmp/age77-observer-g3-dev-r5/build-b AGE77_G3_RESULTS_DIR=/tmp/age77-observer-g3-dev-r5/results AGE77_G3_NATIVE_EVIDENCE_DIR=/tmp/age77-observer-g3-dev-r5/native-evidence npm test --prefix agents/observer-offline
```

The two independently supervised invocations use the build-a binaries and
the same committed fixture: `observer-unit-tests` and `observer-case-runner`,
each with `agents/scripts/native/age75-g2-cases-v3.json` as its sole argument.
The controller wraps these exact commands in its approved supervisor; these
lines alone do not impose the required limits:

```sh
/tmp/age77-observer-g3-dev-r5/build-a/observer-unit-tests agents/scripts/native/age75-g2-cases-v3.json
/tmp/age77-observer-g3-dev-r5/build-a/observer-case-runner agents/scripts/native/age75-g2-cases-v3.json
```

The controller retains eight regular, non-symlink files in the private
`native-evidence` directory: `UNIT.receipt.json`, `UNIT.stdout`, `UNIT.stderr`,
`UNIT.supervisor`, and the corresponding four names prefixed `CASES`. Each
file is at most 2 MiB; the supervisor files must be nonempty. Standard output
and error are the exact bytes from the invocation. The controller supplies the
independently retained supervisor evidence; the package never constructs it.
The two supervisor files must be distinct and identify their own invocations.

Each receipt is UTF-8, one compact JSON object in the exact key order below,
followed by one newline. All hashes are lowercase SHA-256 hex; `head` and `tree`
are the full Git object IDs. `argv` is the logical binary basename and the
repository-relative fixture path, regardless of the supervisor's mount paths.
The controller fills `exit_code` and `signal` from the actual supervised
invocation, and all five hashes from the corresponding retained bytes:

```json
{"version":1,"head":"<head>","tree":"<tree>","fixture_sha256":"<sha256>","binary_sha256":"<sha256>","argv":["observer-unit-tests","agents/scripts/native/age75-g2-cases-v3.json"],"exit_code":0,"signal":null,"stdout_sha256":"<sha256>","stderr_sha256":"<sha256>","supervisor_sha256":"<sha256>"}
```

The `CASES` receipt uses `observer-case-runner` as its first `argv` element.
The package checks both receipts against the clean source, fixture, build-a
binaries and retained output bytes, checks the two builds agree, and compares
each actual case result with the pinned fixture. Missing, noncanonical, stale,
nonzero, signaled or mismatched evidence fails the suite. `MANIFEST.json`
records hashes of all eight retained inputs; the controller must retain those
files with the manifest.

Receipt consistency does not authenticate the controller or prove that a
resource envelope was enforced. A complete manifest records package-level
consistency only and explicitly marks external supervision unverified. The
controller and independent Reviewer must separately verify the provenance,
exit status and limits against the retained supervisor evidence. A JSON flag,
the fixture oracle, or a complete manifest alone is not that proof.

The builder uses `/usr/bin/cc` and rejects dynamic executables; it does not
install dependencies or download tools. The test receipt records the exact
head, tree, inputs, compiler, binaries and results; external supervision is
recorded separately. No build, test, independent review, or runtime result is
implied by this source alone.
