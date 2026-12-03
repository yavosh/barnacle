# Profile clamd memory on the reference guest

Logical signatures have the largest measured memory cost in both profiles. Omitting them reduced ready anonymous memory by 688.1 MiB in the latest container refresh. The original guest measured 690.4 MiB. Mapping the PE section hash table saved about 179 MiB, but warm digest throughput at concurrency one fell 5.73%.

The original reference is Debian arm64 `clamav-daemon` 1.4.3+dfsg-1 on one vCPU and 2 GiB RAM without swap. The scanner cgroup has a 1,400 MiB soft limit and a 1,536 MiB hard limit. Clean-file caching is enabled. The verified database snapshots are main 63, daily 28187, and bytecode 339. [Archive digests](whole-file-hashes.md#reproduce-the-pinned-generation) · [Reference daemon configuration](hash-benchmark-run.md#prepare-the-disk-image)

## December 2026 stock profile refresh

The December 3 refresh uses Debian clamd 1.4.3+dfsg-1 and verified main v63, daily v28197, and bytecode v339.
All three archive signatures and their recorded SHA-256 digests were verified. [Daily archive digest](benchmarks/database-reload.md)
The corpus is identical to the original profile: 4,096 requests per pass and 352,325,632 bytes before reuse.

The original fresh guest was unavailable. This refresh uses isolated ARM64 Docker containers on OrbStack with kernel `7.2.12-orbstack-00394-gbecdd6130068`.
The scanner and driver occupy separate cgroups on the same pinned CPU. The scanner has 1,536 MiB and zero swap.
The driver has a 512 MiB limit and zero swap. The scanner has no `memory.high` limit.
Each trial uses a fresh scanner container, but it does not reset the shared guest or host caches.
The scanner has the same default cache and serial reload settings as the original profile.
Three runs at each concurrency alternate the starting concurrency. The following figures are medians.

### Complete signed feed

At four concurrent requests, stock used **995.8 MiB** at warm idle. At concurrency one, it used **973.6 MiB**.
Across the three four-request trials, warm idle ranged from 981.7 to 1,107.2 MiB.
File-backed charges ranged from 0.6 to 119.1 MiB, reflecting shared cache and reclaim behavior.
These container measurements do not replace the frozen fresh-guest release baseline or establish a memory reduction.

The table shows four-request medians. Cold means the first pass after scanner readiness, not a fresh guest boot.
Memory and disk-read figures are MiB.

| Stage | Current | Anonymous | File-backed | Lifetime peak | Cumulative disk reads | Cumulative major faults |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ready | 1,075.5 | 955.9 | 119.3 | 1,075.5 | 11.8 | 25 |
| Cold scans, largest sampled current | 1,118.7 | 998.2 | 120.1 | 1,118.7 | 11.9 | 25 |
| Warm idle | 995.8 | 987.9 | 0.9 | 1,120.0 | 11.9 | 25 |
| Reload pass, largest sampled current | 1,114.5 | 1,004.3 | 109.2 | 1,120.0 | 11.9 | 25 |
| Reload request to activation, largest sampled current | 1,095.7 | 986.4 | 108.9 | 1,120.0 | 11.9 | 25 |
| Activation observed | 1,093.4 | 983.9 | 108.8 | 1,120.0 | 11.9 | 25 |

| Requests in flight | Pass | Files/s | p95 (ms) |
| ---: | --- | ---: | ---: |
| 1 | Cold | 201.9 | 12.09 |
| 1 | Warm | 2,733.6 | 0.71 |
| 1 | During reload | 79.5 | 10.66 |
| 4 | Cold | 191.3 | 53.10 |
| 4 | Warm | 2,457.1 | 3.71 |
| 4 | During reload | 74.4 | 53.90 |

All 73,728 timed uploads returned clean. Median readiness was 3.88 s at concurrency one and 3.94 s at concurrency four.
Median reload activation was 32.89 s and 33.68 s, respectively. Every reload activated while requests remained in flight.
The highest lifetime peak was 1,123.2 MiB across the four-request trials.
[Stage readings](benchmarks/stock-profile-docker-stages.csv) · [Pass timings](benchmarks/stock-profile-docker-passes.csv) · [Measurement metadata](benchmarks/stock-profile-docker-metadata.txt) · [Docker reproduction](../scripts/bench/stock_profile_docker/README.md)

### Family costs

The refresh also runs three readiness trials for each extracted-family profile.
The table subtracts each omission profile's median from the all-family median. Values are MiB.

| Family omitted | Anonymous saving | Paired anonymous range | File-backed saving | Total saving |
| --- | ---: | ---: | ---: | ---: |
| Logical signatures | 688.1 | 688.1–688.1 | 87.7 | 776.2 |
| PE section hashes | 177.1 | 177.1–177.1 | 159.7 | 337.5 |
| Whole-file hashes | 51.5 | 51.4–51.5 | 36.4 | 88.2 |
| Body patterns | 41.2 | 41.2–41.2 | 23.6 | 65.0 |
| Container metadata, icons, and URL rules | 11.2 | 11.2–11.2 | 0.1 | 11.4 |

All extracted families used 996.5 MiB of anonymous memory and 1,305.4 MiB total at readiness.
The fixed base used 10.5 MiB of anonymous memory. Logical signatures remain the largest measured marginal cost.
The section-storage experiment below retains its original measurements. It has not been repeated in this refresh.

## Original fresh-guest stock profile

At four concurrent requests, stock used **1,127.8 MiB** at warm idle. Anonymous pages accounted for 986.8 MiB and file-backed pages for 132.8 MiB. At concurrency one, warm idle was 1,114.0 MiB. The table shows medians of three independent boots at concurrency four. All memory and disk-read figures are MiB.

| Stage | Current | Anonymous | File-backed | Lifetime peak | Cumulative disk reads | Cumulative major faults |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Ready | 1,077.5 | 955.6 | 119.5 | 1,077.7 | 119.2 | 79 |
| Cold scans, largest sampled current | 1,127.1 | 997.8 | 125.6 | 1,127.2 | 119.5 | 81 |
| Warm idle | 1,127.8 | 986.8 | 132.8 | 1,131.1 | 119.5 | 81 |
| Reload pass, largest sampled current | 1,162.8 | 1,009.2 | 133.9 | 1,164.3 | 119.5 | 81 |
| Reload request to activation, largest sampled current | 1,144.0 | 989.2 | 133.2 | 1,144.1 | 119.5 | 81 |
| Activation observed | 1,144.0 | 989.2 | 133.2 | 1,144.1 | 119.5 | 81 |

| Requests in flight | Pass | Files/s | p95 (ms) |
| ---: | --- | ---: | ---: |
| 1 | Cold | 205.0 | 11.28 |
| 1 | Warm | 1,390.5 | 1.32 |
| 1 | During reload | 75.5 | 13.04 |
| 4 | Cold | 205.2 | 47.97 |
| 4 | Warm | 1,502.8 | 6.03 |
| 4 | During reload | 76.6 | 48.82 |

All 73,728 timed uploads returned clean. Median readiness took 3.80 s at concurrency four. Stock activated the reloaded generation after 33.20 s. In every trial, the scan workload was still running when the driver observed activation. The reload used the same verified generation. [Stage readings](benchmarks/stock-profile-stages.csv) · [Pass timings](benchmarks/stock-profile-passes.csv) · [VM reproduction](profile-vm.md)

## Measurement method

Start each trial in a fresh guest. Launch clamd inside the scanner cgroup so that loading the database charges that cgroup. The Rust driver lives in a separate cgroup. It checks the file corpus before timing. The 4,096 requests replay the same objects and order as the [whole-file experiment](hash-baseline.md). The packed corpus contains 352,325,632 bytes with SHA-256 `ceb040d353d99e018381733c3331f2cffe2f4f8489e400865823d562aaad199d`.

The full-feed trials use the signed archives and the stock daemon's full scan pipeline. Record readiness after the first successful `PING`. Replay a cold pass and a warm pass. Read warm idle memory ten seconds after the warm pass. Request a serial database reload during a third pass. Check daemon activation and scan a harmless file after reload.

`memory.current` measures total cgroup memory. `anon` and `file` come from `memory.stat`. Other memory charges account for the difference. `memory.peak`, storage reads, and major page faults are cumulative since cgroup creation. The sampled active high point is the largest observed `memory.current` during each pass. It can miss brief peaks between samples. Cold measurements include a loaded engine and a fresh scan-result cache.

## How to interpret a family comparison

Compare the diagnostic configuration with every family present against an otherwise identical configuration omitting one family. Each difference measures the marginal cost of loading that family alongside the others. Subtract anonymous and file-backed bytes separately. The results include shared compiled tables, allocator overhead, and changes in allocation behavior. Adding the marginal costs does not reconstruct the total.

The diagnostic runs use extracted main and daily members so individual families can be omitted. They retain the signed bytecode archive, configuration, file types, ignore entries, and allowlists. Extracted names can acquire an unofficial suffix, and input caching and load order can change. Use the full signed-feed trials for actual scanner memory and speed.

## Storage candidate

The storage experiment uses PE section hashes. A section lookup has a well-defined input, the bytes and length of a PE section, and a named result that stock clamd can verify. Logical signatures also require compiled pattern and expression evaluators. Fetching their source text would measure a different operation.

Both candidate backends use the same full section table. The payload trace times hashing and lookups on harmless section-sized buffers. The digest trace times lookups for known keys and modified digests. Full-file parsing and the rest of clamd's pipeline are outside those timings. Compare the two backends within each trace, pass, and concurrency level.

Before collecting candidate timings, we chose to report the observed memory saving, throughput ratio, and p95 ratio for every workload. A claim of unchanged speed requires throughput at least as high and p95 at most as high across all measured conditions. Mixed results stay visible. Three repetitions describe this guest and generation. The complete daemon has a separate release test. [Candidate inputs and reproduction](section-storage-run.md)

## Ranked family costs

The table subtracts each omission profile's median ready memory from the all-family median. The range shows the three paired anonymous differences. Every value is in MiB.

| Family omitted | Anonymous saving | Paired anonymous range | File-backed saving | Total saving |
| --- | ---: | ---: | ---: | ---: |
| Logical signatures | 690.4 | 688.0–691.1 | 88.4 | 780.3 |
| PE section hashes | 177.7 | 176.4–178.3 | 159.7 | 338.2 |
| Whole-file hashes | 52.8 | 51.6–53.8 | 36.4 | 89.4 |
| Body patterns | 39.2 | 37.9–41.4 | 23.6 | 62.9 |
| Container metadata, icons, and URL rules | 10.7 | 9.5–12.0 | 0.1 | 10.8 |

All extracted families together used 998.5 MiB of anonymous memory at readiness. The fixed base used 10.4 MiB. Logical signatures account for the largest measured difference. When building the [logical matcher](https://github.com/yavosh/barnacle/issues/3), measure pattern tables, expression programs, and per-scan state separately. The readiness measurement includes shared initialization costs. It cannot attribute bytes to individual compiled tables or measure scratch space allocated during a scan.

## PE section storage results

Mapping the 179.27 MiB section table saved **177.38–179.27 MiB** of warm idle memory. The mapped backend missed the unchanged-speed criterion. At one outstanding warm digest lookup, throughput fell 5.73% and p95 rose 8.40%. Keep this result as an engineering tradeoff when implementing [section detection](https://github.com/yavosh/barnacle/issues/10). A complete daemon comparison is required before adopting this layout.

| Trace | In flight | Pass | Idle saved (MiB) | Resident requests/s | Mapped requests/s | Resident p95 (µs) | Mapped p95 (µs) |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| Payload | 1 | Cold | 179.27 | 6,465 | 6,627 | 474.458 | 457.375 |
| Payload | 1 | Warm | 179.27 | 6,645 | 6,650 | 455.042 | 453.042 |
| Payload | 4 | Cold | 179.27 | 6,622 | 6,629 | 474.666 | 472.333 |
| Payload | 4 | Warm | 179.27 | 6,647 | 6,617 | 471.375 | 476.166 |
| Digest | 1 | Cold | 177.38 | 2,240,202 | 2,141,728 | 0.542 | 0.583 |
| Digest | 1 | Warm | 177.38 | 2,426,540 | 2,287,479 | 0.500 | 0.542 |
| Digest | 4 | Cold | 178.39 | 2,212,018 | 2,159,436 | 0.542 | 0.542 |
| Digest | 4 | Warm | 178.39 | 2,348,263 | 2,347,274 | 0.541 | 0.541 |

Idle memory was measured once per trial, ten seconds after its warm pass. Both backends agreed on all 98,304 payload requests and 1,572,864 digest queries. The Rust regression test and stock clamd also returned the same winning signature for a harmless PE section with competing rules. [Raw candidate measurements](benchmarks/section-profile-samples.csv)
