# AGE #70 storage supervisor preparation

Target candidate is `thinkcentre01`. The storage worker consumes a sealed
observation result after the observation commands finish. Keep the host
observations' existing limits and authority separate.

## Candidate placement and control

| Component | Proposed ownership and operation |
| --- | --- |
| `age70-evidence-storage.service` | Dedicated systemd unit whose trusted launcher checks boot, deadline, plan, network-policy approval and durable attempt claim. The launcher admits only the configured byte-only runner and never releases a consumed claim. |
| `age70-evidence-storage-watchdog.service` | Independent trusted process outside the worker cgroup. It observes cumulative usage and enforces a separate deadline and fail-closed stop path. Observe the same retained cgroup after exit and teardown. |
| Network enforcer | The privileged setup opens a dedicated network namespace for the attempt and installs the approved nftables rules there. Storage roles have no network admin capability. An independent observer reads the pinned namespace rules, accepted directional IP bytes, refusals and connection counts. The worker cannot reach the host network directly. |
| Role processes | Preflight verifier, uploader, and fresh verifier execute serially. Provide only one role credential through its private bootstrap. A credential, role or namespace mismatch blocks dispatch. Only the uploader may conditionally create the exact object, and only the verifier may read its exact version. |
| Independent custody | Use distinct private roots for upload, readback, and network/final records. Bind them to pre-provisioned directory identities and a single plan/attempt. Upload and verification roles cannot overwrite the host's final record. |

The names are reserved candidates. Operational code, the approved identities
and paths, run-as credentials, destination IP and directional limits, and
the installer are still to be selected and reviewed. The fixture's 32
tasks, 64 MiB and no-swap settings remain a storage-only test profile.
CPU settlement must account for the worker and attributed host supervision
and recording without overlap. Establish finite limits for the outer
collector, and verify teardown even when the worker or primary watchdog
fails. The existing storage preflight is a matcher of sealed evidence and
cannot establish any of these properties by itself.

## Source-level attempt and settlement

`createSupervisedStorageAttempt` validates the sealed preflight before opening
the byte-only runner. It consumes a single invocation. Successful upload,
exact-version readback, and network teardown yield `PENDING_ACCOUNTING` and
an immutable handoff bound to the plan, boot, clock, network, and readback.

After both accounting domains have exited, an independent collector must pin
their cgroup identities, prove teardown and non-overlap, and measure cumulative
CPU use. `validateFinalStorageAccounting` validates the collector's submission
against the handoff and original deadline. Combined use above 2,000,000 µs
or missing or inconsistent evidence yields `UNKNOWN_NONACCEPTANCE`.
A matching result remains `MATCHED_UNVERIFIED`. The caller must provide the
trusted watchdog and collector, establish their custody, and enforce limits
during execution.

## Fixed read-only inventory

Run from the repository root:

```sh
node agents/scripts/age70-storage-host-inventory.mjs
```

The inventory first checks the target hostname. It reads cgroup v2 and the
CPU, memory and process controllers, obtains the version of the fixed nft
binary, and asks the local systemd manager for load and activity state of
the two named units. It reads no unit bodies, files containing credentials,
or rulesets, and performs no external network access. The tool always
reports UNKNOWN and lists controls it cannot verify. Missing units indicate
the current installation state only.

## Install and rollback review

Prepare a pinned installer separately from the evidence reader. Review
its exact proposed unit files, runtime paths, user and group assignments,
namespace membership and ruleset, receipt roots, permissions and teardown
before granting privilege. Check all target identities and refuse
replacement of an unexpected file or active unit. Roll back only the
reviewed units and their attempt-local resources after stop/reap and
independent empty verification. Retain one-time claims and result evidence
to preserve the no-retry boundary.

Use the existing loopback integration for initial validation with fake
credentials and no egress. Add failure cases for unavailable execution
authority, watchdog loss, stale namespace or rules, role mismatch, and
incomplete record or teardown. Approval for installation, real host
observations and actual RustFS requests is separate. AGE #81 tracks
retention and trusted creation-time evidence.
