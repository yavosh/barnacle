# Release unused allocator pages at startup

The [serial reload allocator experiment](reload-allocator-memory.md) identified unused resident heap pages after building a generation.
Call the same GNU Linux process-local trim immediately after the initial generation loads successfully.
The call runs before opening the listeners or detaching the service.
It changes no matcher, validation, fork, or reload behavior.
On other platforms, the helper does nothing.

In the December 4, 2026 readiness experiment, median anonymous memory decreased by **56.3 MiB (9.2%)**.
All six uninstrumented readiness trials succeeded.

## Results

Start the base first in repetitions one and three.
Start the trim candidate first in repetition two.
Memory values are MiB.

| Variant | Repetition | Startup (s) | Ready current | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Base | 1 | 4.834 | 766.0 | 612.3 | 152.9 | 848.2 |
| Trim | 1 | 4.800 | 707.5 | 555.2 | 151.5 | 846.5 |
| Trim | 2 | 4.999 | 556.3 | 555.5 | 0.1 | 841.5 |
| Base | 2 | 4.861 | 765.6 | 611.7 | 153.3 | 847.8 |
| Base | 3 | 4.758 | 758.5 | 611.7 | 146.1 | 840.8 |
| Trim | 3 | 4.931 | 704.3 | 556.8 | 146.6 | 841.3 |
| Base median | | 4.834 | 765.6 | 611.7 | 152.9 | 847.8 |
| Trim median | | 4.931 | 704.3 | 555.5 | 146.6 | 841.5 |

Every candidate used less anonymous memory and total memory at readiness.
The difference between median current charges was 61.3 MiB.
File-backed charges varied, especially in repetition two.
The startup lifetime peak and time varied between trials.
The trim runs after generation construction, so it cannot reduce memory already charged during that construction.
Do not infer an improvement in startup peak or speed from these results.

The separate [historical stock readiness comparison](ready-memory.md#results) reported 1,064.4 MiB median ready current.
A 30% reduction from that comparison requires at most 745.1 MiB.
The trim candidate's 704.3 MiB median is below that historical comparator.
No stock trial ran in this series.
This result does not qualify the full release memory target.

[Raw stage samples](startup-trim-pairs.csv) include startup time, current and peak memory, anonymous and file-backed charges, and disk counters.

## Inputs and method

Use the same [pinned full-feed readiness platform and inputs](ready-memory.md#platform-and-inputs).
Main v63, daily v28197, and bytecode v339 remained fixed.
Verify the expected archive hashes before and after each private trial.
Stock previously verified these archive signatures.

The pinned Debian 13 arm64 runtime contains clamd `1.4.3+dfsg-1`.
The guest used Linux `7.2.12-orbstack-00394-gbecdd6130068` and cgroup v2.
The scanner and separate driver both use CPU 0 with zero swap.
The scanner has a 1,536 MiB hard limit and the driver has a 512 MiB hard limit.
Neither sets `memory.high`.
Use fresh disposable containers, private archive copies or clones, no external networking, and no privileged mode.
Do not flush host or guest caches.

The driver checks `PING` and the exact `ClamAV 1.4.3/28197/Mon Nov 30 06:27:54 2026` response.
It does not open the corpus or send scans.
Every measured pass report was empty.

The base was commit `be96a3f63df34dc6880155efc5385d30bcf3d04b`.
Its Rust source and lockfile matched the release candidate in the serial reload experiment.
Build both release variants offline with Rust and Cargo 1.99.1.

| Artifact | SHA-256 |
| --- | --- |
| Base release | `671e67b7d4a0fb50b75bcae50641a787c1d77806fa94c1cbdd2e4dbc1c8736cd` |
| Startup trim release | `893a58ef7309a6075eb19155c12b4371d692d8a57c26e046381e4b8a4e613706` |
| Readiness driver | `650eeae519fcc75511d562489463143be1de8baf98aed4bc30fb67fa2c9b0a61` |
| Daemon configuration | `31b17e086c0d9c4e2ec732f1e26164467f8e3dc7092b0a4d841021e46db2eacf` |
| Cargo.lock | `5a29f6cc10135d1f95059af14a348cdfc777d885e247b8affa5e226721059abd` |

Use the existing [paired ready-only instructions](startup-peak.md#platform-inputs-and-reproduction).
Prepare separate disposable output paths for the base and trim release builds.
Invoke the readiness trial with the exact feed, one client, and the alternating order shown above.
Compare medians only after collecting all three matching pairs.

## Regression coverage

The formatting and Clippy gates passed.
The scoped native daemon and runtime suites passed eight tests.
The pinned Debian lifecycle, runtime, and verified archive suites passed 13 tests.
These include background startup, both Barnacle rollback modes, stock serial valid activation, and stock concurrent rollback.
The disposable pinned regression containers used one CPU, a 2 GiB hard limit, and zero swap.

The [ordinary signed differential](../bytecode.md#full-signed-feed-differential-corpus) passed against both verified daily generations.
These are internal qualification results, not production clean verdicts.

| Signed qualification profile | Cases | Exact findings | Internal misses | Incomplete | Disagreements | Errors | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ordinary, two verified generations | 52 | 4 | 48 | 0 | 0 | 0 | 0 |
| Additional diagnostic | 2 | 0 | 2 | 0 | 0 | 0 | 0 |

The test asserts that the production signed-feed gate continues to return incomplete.

The [full-daemon preflight](full-daemon-preflight.md) still fails full equivalence.
Readiness does not establish memory during scans, throughput, or live-update performance.
Keep stock authoritative.

The [compact section follow-up](compact-section-memory.md) measures a more compact resident section index.
