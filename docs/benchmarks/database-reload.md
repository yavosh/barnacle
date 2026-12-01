# Database reload verification

Barnacle and Debian clamd `1.4.3+dfsg-1` reloaded from signed daily v28187 to v28197.
The comparison covers the official CVD and the uncompressed CLD that FreshClam generated.
Main v63 and bytecode v339 stayed fixed. [Initial archive digests](../whole-file-hashes.md#reproduce-the-pinned-generation)
The daemons returned identical `VERSION` replies and exact verdicts for the local allowlist and scan-size controls.

| Replacement archive | SHA-256 |
| --- | --- |
| Daily v28197 CVD | `10cace362f256252e103cf9f32ad2733fb6bdd8aaaa5ea3ae8d9a341c8a771a8` |
| Daily v28197 FreshClam CLD | `616426628a8d10596e32fd3a392a1b70b8e5923fd3848636f221269664bb1084` |

The [paired daemon tests](../../tests/daemon_runtime.rs) cover plain `INSTREAM` and `IDSESSION` under both reload modes.
A separate scan confirms activation before the held uploads finish.
The uploads contain a nested ZIP and cross the 64 KiB spill threshold.
Both daemons then detect the child selected by the new generation.
Four parallel clients also completed 339 Barnacle nested scans across reloads.
Each returned one of the two expected signature names.
The [archive tests](../../tests/verified_archive_updates.rs) also cover corrupt archives and activation rollback.

Separate rollback checks truncated a signed daily CLD and limited Barnacle's index writes to 64 KiB.
Barnacle kept serving the old generation after both failures.
A valid retry activated the replacement.
The index write check used `SIGUSR2` for the successful retry.

## Upload transport

The probe sends harmless ASCII invoices through a fresh Unix socket per scan and checks every reply.
Every engine uses one pinned CPU, a 2 GiB cgroup, and zero swap on the same OrbStack host.
The profile alternates the engines across three trials per workload.
Main `a449fff` is the Barnacle baseline.
Small trials time 8,192 requests and large trials time 384.
The first-scan measurement starts after daemon readiness. Host caches stay warm.
The table reports median warm throughput and p95 plus the highest cgroup memory peak.
Memory includes the clients and charged file pages.

| File | Clients | Engine | Throughput | p95 | First scan | Peak memory |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| 4 KiB | 1 | Stock | 81.16 MiB/s | 0.054 ms | 0.770 ms | 19.86 MiB |
| 4 KiB | 1 | Barnacle main | 166.56 MiB/s | 0.027 ms | 0.110 ms | 6.13 MiB |
| 4 KiB | 1 | Barnacle with upload fix | 166.10 MiB/s | 0.026 ms | 0.131 ms | 6.64 MiB |
| 4 KiB | 4 | Stock | 83.80 MiB/s | 0.341 ms | 0.540 ms | 5.75 MiB |
| 4 KiB | 4 | Barnacle main | 183.07 MiB/s | 0.150 ms | 0.106 ms | 4.66 MiB |
| 4 KiB | 4 | Barnacle with upload fix | 181.16 MiB/s | 0.163 ms | 0.115 ms | 4.70 MiB |
| 1 MiB | 1 | Stock | 427.69 MiB/s | 2.403 ms | 3.153 ms | 7.82 MiB |
| 1 MiB | 1 | Barnacle main | 531.10 MiB/s | 1.888 ms | 2.449 ms | 4.21 MiB |
| 1 MiB | 1 | Barnacle with upload fix | 523.92 MiB/s | 2.015 ms | 2.587 ms | 4.22 MiB |
| 1 MiB | 4 | Stock | 426.54 MiB/s | 19.395 ms | 3.090 ms | 13.42 MiB |
| 1 MiB | 4 | Barnacle main | 527.23 MiB/s | 9.014 ms | 2.353 ms | 7.43 MiB |
| 1 MiB | 4 | Barnacle with upload fix | 524.66 MiB/s | 15.716 ms | 2.426 ms | 7.25 MiB |

The fixed daemon matched main throughput within 1.4% in these runs.
The 1 MiB, four-client p95 increased from 9.014 ms to 15.716 ms.
Stock p95 was 19.395 ms for that case.
Admission checks and scanner work differ for other workloads.
Use full-daemon benchmarks for [release qualification](../clamd-roadmap.md#release-criteria).

## Reload under load

Four clients keep sending the allowlist and scan-size controls while each daemon loads the new daily CLD.
The clients issue a new request as soon as the previous one finishes.
The daemons complete requests at different rates under this workload.
Each trial uses one pinned CPU, a 2 GiB cgroup, and zero swap.
The table reports the median of three trials per engine.

| Engine | Peak cgroup memory | Peak temporary disk | Reload activation |
| --- | ---: | ---: | ---: |
| Stock | 1,988.8 MiB | 16 KiB | 8.90 s |
| Barnacle main | 1,875.2 MiB | 559.7 MiB | 25.04 s |
| Barnacle with upload fix | 1,830.9 MiB | 559.7 MiB | 24.41 s |

Activation ends when all four clients see both replacement verdicts.
The probe also checks the exact `VERSION` reply before and after each reload.
All nine trials passed with zero failed requests and zero OOM kills.
The cgroup peak includes charged file pages and client memory.
The disk peak samples daemon scratch files, including open unlinked files.
