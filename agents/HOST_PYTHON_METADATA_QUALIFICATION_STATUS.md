# Host Python metadata qualification status

Decision recorded 2026-12-04 for AGE #30: owner-approved option C.

> OWNER-APPROVED MILESTONE: SOURCE/PURE EVIDENCE ONLY. Frozen R9 source and its independent static ACCEPT are retained unchanged. F1 establishes only its exact frozen-R9 45-case pure whitelist PASS. R3/R4/R5 host-probe UNKNOWN results remain UNKNOWN; no historical result is relabeled. Strong host qualification: NOT_ESTABLISHED / DEFERRED. Docker, real kernel containment, lifetime, storage/seal and admission qualification: NOT_ESTABLISHED. No product or production admission. Native 89 groups remain WRITTEN_NOT_EXECUTED / RUNTIME_UNVERIFIED until separately evidenced. FILESYSTEM_PARTIAL / SOURCE_INCOMPLETE remain. R5 cleanup remains a separate open obligation. Next eligible proposal: separately authorized nonprivileged compiler/synthetic correctness only.

This supplementary decision record is outside the frozen R9 product-pinned
source set. It grants no capability, execution authority or admission. It does
not change the frozen wrapper, harness, native sources, source document or their
historical acceptance. The identities below refer to the frozen evidence, not
to a claim that this documentation commit publishes those source artifacts.

## Decision and evidence references

These are Buzz event IDs in channel
`e04d48c5-f100-4e75-9362-aaac11094227`, not invented web links.

| Record | Exact event ID |
|---|---|
| Owner option-C decision | `2bbc68ff56de5c2ecd3d0f1b38ced56e9ca8650d206ff6aaaa614eb0a580d508` |
| Normative Planner handoff | `bd7a6cb26eddfd519f7ba41e86527fb7cf7ecc1ab42b7d6232f1ae8cd3d0b7ba` |
| Status-note implementation authorization | `746d0f8d48ac1ed8aa0fb7b2fd4401d4f58eea91cd4ccd4d5354b7c40c89f78a` |
| Frozen R9 Developer handoff | `face9f841c8a68b6335eb0a194661f3399913088dcf14e7251388540f7a73438` |
| Independent R9 static ACCEPT | `8c806a5c95df05c5698ff5e67b7969b5f3429d647d91bd04f867bc150567edfd` |
| F1 exact pure-whitelist result | `324c34ab8d459f5f76d44a8ba6392e45b1509b560ae283978b0585a40eaf8c77` |
| Owner R5 retained-state report | `9e0733dab4f38d18067ac721e9ebe050ed4a2163ec0e6932d7d669eb18f759dc` |
| R5 recovery identity blocker | `5df7413428c60213df6595f4764eeda2825f003750be17645b9c50ab99a8ef1e` |

The static ACCEPT is scoped to the authorized reconstruction of the six frozen
R9 files. It resolved source-review availability, not runtime qualification.
The original Developer review projection was
`/tmp/age30-option-b-r9-review-v3kKkr/source`; the independently reconstructed
Reviewer projection was `/tmp/age30-r9-reviewer-local-9oxFcQ/source`.

F1 evidence root: `/tmp/age30-r9-f1-LbKt1R`. Its two owning-file invocations
reported 41 qualifier cases and 4 controller-harness cases: exactly 45 pass,
zero failures/cancellations/skips/todos. This was the exact admitted pure
whitelist, excluding the ordinary-user compiler/storage test and the separate
D1 trust-schema title. It was not a full-package or host test run.

| F1 evidence file | SHA256 |
|---|---|
| `manifest.json` | `019ec96184d63ca78cf7fc99cd87336079640acb81a7e301c764864bbf09bbcf` |
| `summary.json` | `98159e95be31ac6e9f7db23365b217c5cc2eb7b3d81520b3ad9be293e13aa3b6` |
| `evidence-index.json` | `ee06978cecb080417ff89e8b89e70f8a9b3d1fb232424042d4ed24a8b1e0f706` |

## Frozen R9 identities

These historical byte identities are retained; the status note does not revise
the product's pinned source list or import any frozen source.

| Frozen path | Bytes | SHA256 |
|---|---:|---|
| `agents/scripts/host-python-metadata-qualify.mjs` | 123002 | `3dd789ecc7e206ddc1475c520da057ca044bfc3d5cae157da8f9dc974bf63690` |
| `agents/scripts/host-python-metadata-qualify.test.mjs` | 83615 | `2fea3047983572638ddd8799621fb70758cf10a4e6601fb730bff737b6c71c05` |
| `agents/scripts/host-python-metadata-controller.test.mjs` | 26141 | `886cef967c0e4297dfe44f653499fce5a4d8abc554a7d20cba3fe542e436bcc7` |
| `agents/HOST_PYTHON_METADATA_CONTROLLER_SOURCE.md` | 213438 | `fa51780a31ca4f6da0c1dc9cd991636cd7a336fb7b6d6311f6fdbcb488d2da2d` |
| `agents/tests/offline-git-worker/host-python-metadata-controller.c` | 217736 | `e2b8441453a0eb9ca1987a2bd297fb583ff6357e51391595f212f06b7a9cb858` |
| `agents/tests/offline-git-worker/host-python-metadata-controller.test.c` | 261924 | `248c04c5f4c31379b5d8afd9a86c43f80d975d1c4f7da95ceafa6fdf4da43f42` |

Preserved native bodies/calls/order are source evidence. The 89 native groups
remain WRITTEN_NOT_EXECUTED / RUNTIME_UNVERIFIED; F1 did not compile or run them.

## Host probes and open cleanup

The following are original host-local evidence paths. They are references to
retained owner evidence, not repository artifacts or a claim of current local
availability. Every classification remains UNKNOWN.

| Probe | Retained host evidence path | Original outcome |
|---|---|---|
| R3 | `/tmp/age30-systemd-parent-observe-20261204` | UNKNOWN: image-inspect template failed on absent `Config.Volumes`; no create/start/stop/remove. |
| R4 | `/tmp/age30-systemd-parent-observe-20261204-r4` | UNKNOWN: canonical implicit inactive slice was rejected as preexisting/ambiguous; no create/start/stop/remove. |
| R5 | `/tmp/age30-systemd-parent-observe-20261204-r5` | UNKNOWN: custom-parent mapping/resource/identity observations succeeded, child naturally exited and exact-ID removal completed, but parent-slice disappearance was not established. |

R5's retained `age30pymetaobserver5.slice` has reported original InvocationID
`6788be41d2424660b2829548066f06aa` and ControlGroup
`/age30pymetaobserver5.slice`. It is not claimed removed. Its `removed=true`
observation concerns the disposable Docker container, not this slice.
The owner reported an active empty parent; empty samples do not establish
admission closure or authorize retirement.

Cleanup is a separate open obligation. The recovery preparation reported that
the original parent cgroup dev+ino could not be derived from evidence available
to Developer A; an unavailable historical identity must not be replaced with a
fresh baseline. No recovery execution or successful stop is asserted here.
Recovery requires its own exact identity/request-terminality evidence,
independent review and separate owner authorization. Prior UNKNOWN records must
remain intact even if a later recovery succeeds.

## Remaining scope

Strong host qualification is NOT_ESTABLISHED / DEFERRED. Frozen R9 remains
unsupported for systemd-driver/v2. Docker, real kernel containment, lifetime,
storage/seal and admission guarantees remain NOT_ESTABLISHED. No product or
production admission follows, and AGE #30's host acceptance criteria remain
unmet/deferred. This note does not complete AGE #30 or change its dependencies.

The next eligible proposal is separately authorized nonprivileged
compiler/synthetic correctness only, using the original accepted native bytes
and all 89 groups in their original order. It needs a separately supplied,
authorized compiler-equipped nonroot fixture, closed command/resource bounds,
static effect review and an exact execution grant. Option C does not authorize
installing a compiler, repairing native source, rebuilding containers or running
tests. Any future compiler/assertion result must remain distinct from host
containment, storage, lifetime, sealing and admission qualification.
