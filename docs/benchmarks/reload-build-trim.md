# Rejected pre-logical reload trim

The December 5, 2026 diagnostic tested another allocator trim during serial database reload.
It reclaimed only **10.88 MiB of anonymous memory** before logical index construction.
An earlier section build had already recorded a substantial lifetime peak.
Do not add this trim to the release.

## Attribute the build peak

Instrument a disposable copy of the current daemon.
Sample only serial reload, not startup or concurrent reload.
Keep the old validated generation alive for rollback.
Use the existing startup and serial reload allocator trims unchanged.

Sample cgroup current, lifetime peak, anonymous and file-backed memory at build boundaries.
Also sample the process allocator's arena, mapped allocations, used bytes, free bytes, and releasable top chunk using GNU libc `mallinfo2`.
Allocator free bytes measure heap accounting, not resident physical pages.

The first diagnostic ran without an additional trim.
The next table shows selected stage samples in MiB.

| Stage | Current | Anonymous | File-backed | Lifetime peak | Allocator used | Allocator free |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Before build | 632.42 | 500.58 | 131.08 | 798.02 | 250.69 | 19.86 |
| After archive extraction | 959.63 | 502.12 | 456.89 | 1,043.55 | 251.95 | 20.49 |
| Whole feed loaded | 1,039.38 | 581.95 | 456.89 | 1,043.55 | 276.00 | 38.53 |
| Whole index ready | 1,004.48 | 544.76 | 458.97 | 1,043.55 | 254.80 | 59.87 |
| Section feed loaded | 1,236.47 | 776.72 | 458.97 | 1,323.80 | 339.09 | 24.24 |
| Compact section ready | 987.95 | 688.12 | 299.29 | 1,323.80 | 257.19 | 77.89 |
| Body ready, before logical | 965.14 | 688.12 | 276.48 | 1,323.80 | 294.93 | 40.14 |
| Logical ready | 1,223.62 | 1,030.96 | 192.14 | 1,336.70 | 525.39 | 53.52 |

The section build had already reached 1,323.80 MiB before logical construction.
The final 1,336.70 MiB lifetime peak exceeded that earlier peak by only 12.90 MiB.
A later trim cannot reduce memory charged before that call.

## Test one additional trim

The second disposable diagnostic adds a single existing process-local `malloc_trim(0)` call immediately before logical index construction.
At this boundary, the whole and section feed temporaries have been released.
Wait 100 milliseconds after the call and sample the counters again.
The wait exists only in the diagnostic.

| Stage | Current | Anonymous | File-backed | Lifetime peak | Allocator used | Allocator free |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Section feed loaded | 1,233.48 | 775.65 | 457.30 | 1,321.04 | 339.08 | 46.81 |
| Compact section ready | 985.21 | 687.06 | 297.62 | 1,321.04 | 257.18 | 100.46 |
| Before trim | 962.41 | 687.06 | 274.82 | 1,321.04 | 294.93 | 62.71 |
| After trim | 951.70 | 676.18 | 274.82 | 1,321.04 | 294.93 | 62.71 |
| Logical ready | 1,280.20 | 1,089.05 | 190.44 | 1,400.56 | 525.38 | 106.27 |

Anonymous memory decreased by 10.88 MiB.
Allocator free bytes remained unchanged.
The second trial's final peak exceeded the first trial's peak.
These are separate diagnostic runs with allocator and file-charge variation.
Do not attribute the difference to the trim.

The small physical reclamation and earlier fixed peak do not support a material improvement.
No uninstrumented paired series was warranted.

[Raw aggregate samples](reload-build-trim-stages.csv) contain all 23 samples, including the whole source removal, imports, body, and pre-logical stages.

## Inputs and method

Use the [current comparison environment and verified archive pins](current-memory-comparison.md#platform-and-reproduction).
The diagnostic base was commit `8d724fb5f6f51ce8b8ea597f5766c099b64d702b`.
Its Rust source and lockfile matched the current measured release.
Build offline with the pinned GNU Linux arm64 Rust 1.99.1 environment.

Use the existing committed idle reload harness.
Prepare the verified main v63, bytecode v339, and daily v28187 to v28197 private replacement.
Keep both containers on CPU 0.
The scanner has a 1,536 MiB hard limit and the driver has a 512 MiB hard limit.
Both have zero swap.
Use fresh private containers with no external networking, privileged mode, or cache flush.

Both trials succeeded with the exact initial and activated `VERSION` replies.
The driver sent no scans.
The diagnostic emits aggregate numeric stage counters only.
Do not emit or retain individual signature contents or names.

| Diagnostic artifact | SHA-256 |
| --- | --- |
| Untrimmed stage diagnostic | `9f544f7eab75a3a8ba4a510b9b15641ead890a432088044d1a27612ce566981d` |
| Pre-logical trim diagnostic | `37e35e5a8d13c9f258d6aa0da5f68209ff5fc920d4dd57dbb50f0a663b26ebec` |
| Committed idle driver | `3377dfb02fda4507b3ac68a994942c80f42ccbdad615941f195b0639d756cbb4` |

Keep the existing [startup](startup-trim-memory.md) and [serial reload boundary trims](reload-allocator-memory.md).
The [section sharing experiment](section-sharing-experiment.md) also failed to establish robust repeated-reload peak savings.
Neither rejected prototype changes production code or the release gate.
Keep stock authoritative.
