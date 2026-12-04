# Release unused allocator pages during serial reload

The December 4, 2026 idle reload experiment found retained heap pages after the old generation was released.
A GNU Linux process-local allocator trim reduced median settled anonymous memory from **830.2 MiB to 562.8 MiB**.
All six uninstrumented trials activated the replacement database.

The change reduced median reload lifetime peak from 1,525.5 MiB to 1,500.4 MiB.
The peak still exceeds the 1,081.2 MiB stock median from the separate [idle reload comparison](idle-reload-memory.md).
The complete release remains unqualified.

## Attribute retained memory

Serial reload keeps the old validated generation while building the replacement.
It releases that generation only after validation succeeds.
Treating the old generation as disposable before validation would break rollback.

Two disposable diagnostic trials sampled the scanner cgroup, process RSS, and GNU libc `mallinfo2`.
Sample before replacement construction, before swapping generations, after releasing the old generation, and nine seconds after the swap.
The existing driver measures settled cgroup memory after ten seconds.

All memory values in this table are MiB.

| Trial | Stage | Anonymous | Allocator free | Lifetime peak |
| --- | --- | ---: | ---: | ---: |
| 1 | Initial generation | 613.2 | 68.5 | 848.7 |
| 1 | Before swap | 1,257.1 | 160.0 | 1,531.1 |
| 1 | After swap | 846.3 | 302.0 | 1,531.1 |
| 1 | Settled | 846.3 | 302.3 | 1,531.1 |
| 2 | Initial generation | 613.2 | 68.5 | 844.1 |
| 2 | Before swap | 1,222.0 | 112.4 | 1,465.9 |
| 2 | After swap | 911.5 | 362.8 | 1,465.9 |
| 2 | Settled | 911.5 | 363.2 | 1,465.9 |

Settled anonymous memory increased by 233.1 and 298.4 MiB, respectively.
The increase tracks the free-space growth in the process allocator.
Allocator free space measures virtual heap space, not resident pages.

A third disposable trial called `malloc_trim(0)` before the build and after the swap.
Both calls returned nonzero.
After each call, the diagnostic waited 100 milliseconds and sampled the counters.

| Stage | Current before | Current after | Anonymous before | Anonymous after |
| --- | ---: | ---: | ---: | ---: |
| Before build | 747.5 | 686.6 | 617.7 | 556.6 |
| After swap | 1,049.7 | 749.3 | 897.3 | 593.8 |

Anonymous memory fell by 303.5 MiB after the second trim.
The allocator still reported 327.6 MiB of free virtual heap at the settled sample.
This confirms that free allocator bytes alone cannot measure resident memory.
The diagnostic peak was 1,481.0 MiB.
No diagnostic instrumentation or waiting remains in the daemon.

The same disposable trial compared complete validated section index byte vectors before releasing the old generation.
The vectors differed despite identical raw section inputs.
The raw ignore inputs also differed.
Do not reuse an old section table based on the section source files alone.
This comparison emitted only a Boolean result.

[Diagnostic counters](reload-allocator-attribution.csv) include the full aggregate allocator, process, and cgroup measurements.

## Compare the uninstrumented change

Call `malloc_trim(0)` after active scan snapshots drain and again after the replacement build returns.
Both calls run under the existing serial reload write lock.
On failure, the old validated generation remains available.
The helper does nothing outside GNU Linux and leaves concurrent reload unchanged.
It changes no global allocator settings.

Run three fresh base and candidate pairs in alternating order.
The table shows memory in MiB and times in seconds.

| Variant | Repetition | Startup | Activation | Settled current | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Base | 1 | 5.070 | 5.026 | 945.8 | 789.6 | 155.5 | 1,508.7 |
| Trim | 1 | 4.862 | 4.854 | 571.9 | 563.4 | 4.7 | 1,378.0 |
| Trim | 2 | 4.708 | 4.918 | 712.8 | 562.8 | 146.7 | 1,500.4 |
| Base | 2 | 4.834 | 4.929 | 830.3 | 830.2 | 0.0 | 1,525.5 |
| Base | 3 | 4.893 | 4.929 | 979.9 | 830.4 | 148.9 | 1,529.0 |
| Trim | 3 | 4.827 | 5.109 | 568.1 | 562.8 | 1.9 | 1,502.5 |
| Base median | | 4.893 | 4.929 | 945.8 | 830.2 | 148.9 | 1,525.5 |
| Trim median | | 4.827 | 4.918 | 571.9 | 562.8 | 4.7 | 1,500.4 |

Settled anonymous memory decreased by 267.4 MiB (32.2%) between medians.
Every paired trial used less settled anonymous memory and had a lower lifetime peak.
The peak reduction between medians was 25.1 MiB.
The highest candidate peak was 1,502.5 MiB, leaving 33.5 MiB under the hard limit.
File-backed charges varied substantially, so compare anonymous memory separately.
The activation times do not establish a speed improvement.

[Full stage samples](reload-allocator-pairs.csv) record scanner cgroup current, peak, anonymous and file-backed bytes, and I/O counters.
All measured pass reports were empty.
All four input archives retained their expected hashes after the series.

## Inputs and reproduction

Use the exact [idle reload platform, verified inputs and configuration](idle-reload-memory.md#inputs-and-method).
Main v63 and bytecode v339 stayed fixed.
Replace daily v28187 with v28197 only inside the trial's private database directory.
Stock verified the four archives.
The driver checks the initial and activated `VERSION` replies, polls `PING`, and sends `RELOAD`.
It does not send scan commands.

All nine trials used Debian 13 arm64 on Linux `7.2.12-orbstack-00394-gbecdd6130068`.
Both scanner and driver use CPU 0 with zero swap and no `memory.high` limit.
The scanner has a 1,536 MiB hard limit and the driver has a 512 MiB hard limit.
No container uses external network access or privileged mode.
Each trial uses a fresh container and private copies or clones of the archives.
Shared guest and host caches remain warm.

Build the same locked source offline with Rust and Cargo 1.99.1.
The base was commit `2764178e58058d35b086d77dd11162cc9660317c`.
Its Rust source and lockfile matched the measured binary in the preceding idle reload comparison.
The candidate was that base with the serial allocator trim.

| Artifact | SHA-256 |
| --- | --- |
| Disposable allocator diagnostic | `54ec31e758a7d22bd226baad61b8f556747647662f779756f8677cb6cc3385e9` |
| Disposable trim and equality diagnostic | `9da90262db6d3b253b724443867805e06cb9e9516d500ec9e9f7e016d925ee8d` |
| Release base | `bfeeb8b720640790f3be04bc6207b145a86a2be8b06ddc51d05085c5d1133126` |
| Release trim candidate | `671e67b7d4a0fb50b75bcae50641a787c1d77806fa94c1cbdd2e4dbc1c8736cd` |
| Measured driver | `f5135a982cebb206fef66b05b4e3fea53722e0de13d6dec260ac4fbb2b47dd8f` |
| Daemon configuration | `31b17e086c0d9c4e2ec732f1e26164467f8e3dc7092b0a4d841021e46db2eacf` |
| Cargo.lock | `5a29f6cc10135d1f95059af14a348cdfc777d885e247b8affa5e226721059abd` |

The build and runtime image IDs match the [pinned images](ready-memory.md#platform-and-inputs).
Use the existing [idle reload harness](../../scripts/bench/stock_profile_docker/README.md) with both release builds and one shared driver.
Prepare separate disposable output directories with `prepare-idle.sh`.
Invoke `trial.sh "$base_output" idle-barnacle 1 1` then `trial.sh "$trim_output" idle-barnacle 1 1`.
Reverse the order for repetition two and restore it for repetition three.
Collect stage values and calculate medians only when all three pairs succeed.
Stop on a failure without raising the limit.

## Regression coverage

The formatting and Clippy gates passed.
The local daemon runtime suite passed five tests on macOS and five on GNU Linux.
These include invalid-database rollback and self-check recovery in both reload modes.

The existing verified CVD-to-CLD receipt controls also exercise serial reload.
Barnacle must retain its validated generation after a failed replacement.
Stock can defer scan requests during serial activation.
The serial activation poll retries only read timeouts within its existing 180-second deadline.

Stock serial activation returned both exact replacement verdicts and the expected version during diagnosis.
A subsequent corrupt CLD reload logged failure, but the first rollback scan timed out at the client's ten-second limit.
The new stock serial test covers valid activation only.
Serial rollback parity with stock is not established.
Barnacle serial rollback and both original concurrent rollback tests retain their full assertions.
All four intended verified archive tests passed in the pinned Debian runtime.
The disposable regression container used CPU 0, a 2 GiB hard limit, and zero swap.

The [full-daemon preflight](full-daemon-preflight.md) remains failed.
These idle reload measurements do not qualify live-update memory under scans or full detection equivalence.
Keep stock authoritative.

The [startup trim follow-up](startup-trim-memory.md) measures the same helper after the initial generation loads.
