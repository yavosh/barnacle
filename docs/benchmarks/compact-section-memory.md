# Compact the resident section hash index

The December 4, 2026 compact section table experiment reduced median anonymous memory at readiness by **56.0 MiB**.
Median idle reload lifetime peak fell by 167.4 MiB.
All 12 uninstrumented readiness and idle reload trials succeeded.

The focused synthetic lookup comparison also improved throughput and p95 latency.
It does not establish full-daemon scan performance.
The complete release remains unqualified.

## Representation

Keep the existing `BNHASH01` disk format and its full validation.
Only the daemon's section hash index uses the compact resident representation.
Whole-file and import indexes keep their existing representations.

After validation, compact the record table in place.
The original 48-byte row contains the algorithm, a padded 32-byte digest, size flag and value, absolute name offset, and name length.
The compact row stores only the algorithm's digest width, big-endian size, relative 32-bit name offset, and 16-bit name length.
Size zero represents a wildcard; validation excludes zero and the reserved maximum exact size.

| Algorithm | Digest bytes | Original row bytes | Compact row bytes |
| --- | ---: | ---: | ---: |
| MD5 | 16 | 48 | 26 |
| SHA-1 | 20 | 48 | 30 |
| SHA-256 | 32 | 48 | 42 |

Keep the global sparse block directory and lookup order.
For a selected block, search only its intersection with the relevant algorithm group.
Preserve exact keys, names, and wildcard ordering.
Invalid digest padding and reserved exact sizes still miss.

The conversion copies one original row to the stack before writing its shorter representation.
It moves the name blob once and shrinks the vector.
It keeps the original validated format if the relative offsets cannot represent the name blob.
No second full table is required for conversion.
The allocator's actual reallocation behavior depends on the platform.

A disposable diagnostic build reported aggregate counts and lengths after compaction.
It did not emit individual keys, names, or signatures.

| Measurement | Value |
| --- | ---: |
| Records | 2,670,539 |
| MD5 records | 2,670,538 |
| SHA-1 records | 0 |
| SHA-256 records | 1 |
| Original vector length and capacity | 187,974,429 bytes |
| Name blob | 59,788,509 bytes |
| Compact vector length and capacity | 129,222,539 bytes |
| Difference | 56.03 MiB |

The compact vector reduced table storage by 31.3%.
The sparse directory remains separate and unchanged.
The diagnostic trial reached the exact expected version; its ready anonymous memory was 500.8 MiB.
The diagnostic trial is excluded from the paired measurements.
[Raw layout counters](compact-layout.csv)

## Focused synthetic lookup comparison

Generate 2,670,539 deterministic synthetic ledger rules, matching the observed record scale.
Use 2,539,467 MD5 records and 65,536 records each of SHA-1 and SHA-256 to exercise every algorithm.
A quarter of the synthetic rules have wildcard sizes; the rest have exact sizes.
Generate 262,144 deterministic queries, alternating intended hits and misses.
The existing digest replay first tries the exact size and then the wildcard.

Use fresh processes, one pinned CPU, a 1,536 MiB hard limit, and zero swap.
Run three independent pairs for each concurrency, alternating which representation runs first.
The first pass follows index validation; it is not a cold disk read.
Run a second pass in the same process for the warm result.
All 24 passes returned 131,072 hits and identical aggregate result checksums.

Report median throughput in million lookups per second and p95 in nanoseconds.

| Concurrency | Pass | Memory throughput | Compact throughput | Memory p95 | Compact p95 |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | First | 2.268 | 2.802 | 583 | 541 |
| 1 | Warm | 2.291 | 2.806 | 583 | 541 |
| 4 | First | 2.229 | 2.762 | 583 | 542 |
| 4 | Warm | 2.285 | 2.786 | 583 | 541 |

These measurements time synthetic direct digest lookups, not file hashing or daemon scans.
[Raw synthetic lookup samples](compact-synthetic-lookups.csv)

Run the following in the pinned offline Linux build and runtime environments.
Use a private directory for the synthetic index and trace.

```sh
cargo build --offline --locked --release --example compact_fixture --example hash_bench
bench=target/release/examples
"$bench/compact_fixture" "$scratch/ledger.bhi" "$scratch/trace.bin" 2539467 65536 65536
printf 'run\nrun\n' | "$bench/hash_bench" memory "$scratch/ledger.bhi" synthetic-digest "$scratch/trace.bin" 1
printf 'run\nrun\n' | "$bench/hash_bench" compact "$scratch/ledger.bhi" synthetic-digest "$scratch/trace.bin" 1
```

Repeat with concurrency four and alternate the representation order across three repetitions.
The new synthetic trace mode preserves the existing digest mode's original query count.
The final generator reproduced the measured index and trace byte for byte.
Both representations also reproduced the measured hit count and aggregate result checksum.


## Full-feed readiness

Use the unchanged signed main v63, daily v28197, and bytecode v339 archives.
The driver checks only `PING` and the exact database version.
Each pair starts the base first in repetitions one and three, and compact first in repetition two.
Memory values are MiB.

| Variant | Repetition | Startup (s) | Ready current | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Base | 1 | 4.873 | 712.7 | 556.8 | 154.9 | 849.6 |
| Compact | 1 | 4.755 | 653.3 | 501.0 | 151.6 | 790.6 |
| Compact | 2 | 4.792 | 646.8 | 499.5 | 146.1 | 790.0 |
| Base | 2 | 5.282 | 701.0 | 554.4 | 146.1 | 840.9 |
| Base | 3 | 4.876 | 702.3 | 555.5 | 146.1 | 845.6 |
| Compact | 3 | 5.042 | 645.6 | 498.3 | 146.1 | 785.8 |
| Base median | | 4.876 | 702.3 | 555.5 | 146.1 | 845.6 |
| Compact median | | 4.792 | 646.8 | 499.5 | 146.1 | 790.0 |

Every paired trial reduced anonymous memory, total ready memory, and lifetime peak.
Median ready current fell by 55.5 MiB and peak by 55.5 MiB.
Startup times vary; do not infer a startup speed improvement.
[Raw readiness stage samples](compact-ready-pairs.csv)

The separate [historical stock readiness comparison](ready-memory.md#results) reported 1,064.4 MiB median ready current.
The compact candidate is below the historical 745.1 MiB diagnostic comparator.
No stock trials ran in this paired series.

## Idle reload

Use the initial daily v28187 and replace it with v28197 inside each disposable trial.
Keep main and bytecode fixed.
Verify the initial and activated versions and collect settled memory ten seconds after activation.
Memory values are MiB.

| Variant | Repetition | Startup (s) | Activation (s) | Settled current | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Base | 1 | 5.103 | 5.121 | 719.4 | 562.8 | 153.2 | 1,498.0 |
| Compact | 1 | 7.698 | 4.934 | 661.3 | 506.6 | 151.0 | 1,393.0 |
| Compact | 2 | 5.226 | 4.977 | 665.6 | 514.6 | 147.2 | 1,330.6 |
| Base | 2 | 4.896 | 5.074 | 726.2 | 576.5 | 146.2 | 1,432.9 |
| Base | 3 | 4.919 | 4.991 | 715.2 | 563.3 | 148.4 | 1,502.5 |
| Compact | 3 | 5.042 | 5.141 | 534.3 | 530.6 | 0.0 | 1,271.1 |
| Base median | | 4.919 | 5.074 | 719.4 | 563.3 | 148.4 | 1,498.0 |
| Compact median | | 5.226 | 4.977 | 661.3 | 514.6 | 147.2 | 1,330.6 |

Every compact trial decreased settled anonymous memory and lifetime peak.
The difference between median settled anonymous readings was 48.7 MiB.
File-backed charges varied between trials.
Do not infer startup or activation speed gains.

The 1,330.6 MiB median peak still exceeds the separate 1,081.2 MiB historical stock peak from the [idle reload comparison](idle-reload-memory.md).
[Raw idle reload stage samples](compact-idle-pairs.csv)

## Platform and inputs

The experiments used the same pinned Debian 13 arm64 stock runtime and Rust 1.99.1 build environment as the preceding [startup trim](startup-trim-memory.md).
The guest used Linux `7.2.12-orbstack-00394-gbecdd6130068`.
The scanner cgroup limit was 1,536 MiB and the separate driver's limit was 512 MiB.
Both used CPU 0, zero swap, and no `memory.high` limit.
No container used external networking or privileged mode.

Use the same verified archives and [archive pins](idle-reload-memory.md#inputs-and-method).
Each trial uses new private copies or clones.
Verify archive hashes before and after every measured trial.
The original signed archives remain unchanged.
Do not flush cached disk pages.

The base was commit `8918237c3e975e732db0663d0bf5b0377ce55099`.
Its Rust source and lockfile matched the preceding startup trim binary.
The candidate adds only the compact representation and uses it for the section table.

| Artifact | SHA-256 |
| --- | --- |
| Release base | `893a58ef7309a6075eb19155c12b4371d692d8a57c26e046381e4b8a4e613706` |
| Release compact candidate | `07b62030715b9a8cbd4934cb006a829ebe1d602d80c0b6d577c30e5a38817197` |
| Readiness driver | `650eeae519fcc75511d562489463143be1de8baf98aed4bc30fb67fa2c9b0a61` |
| Idle reload driver | `f5135a982cebb206fef66b05b4e3fea53722e0de13d6dec260ac4fbb2b47dd8f` |
| Measured synthetic lookup driver | `dc3db42eb0f17d7e532286aa7b1da967a5fb269f24bd333f914a762c4838fa87` |
| Measured synthetic generator | `0c71a84feea157d63c3ba4ff876c7bce00620b4b6b840ee16b77ad33adbd11a7` |
| Daemon configuration | `31b17e086c0d9c4e2ec732f1e26164467f8e3dc7092b0a4d841021e46db2eacf` |
| Cargo.lock | `5a29f6cc10135d1f95059af14a348cdfc777d885e247b8affa5e226721059abd` |

Reproduce readiness and reload using separate output directories for the two variants.
Follow the [paired ready-only](startup-peak.md#platform-inputs-and-reproduction) and [idle reload](idle-reload-memory.md#reproduce-the-idle-only-comparison) methods.
Compare medians only after all three matching pairs succeed.
All measured full-feed pass reports were empty; neither driver sent scans.

## Regression coverage

Formatting and Clippy passed.
The scoped native suites passed 14 tests covering index storage, section matches, and daemon runtime.
The pinned Debian suites passed 19 tests, including the stock section comparison and verified archive activation and rollback controls.
The scoped regressions used harmless local fixtures and the existing verified generations.

The index tests cover empty and absent groups, every synthetic record, wildcard and exact precedence, UTF-8 names, and block boundaries.
They also check candidate rejection order, invalid padding and size misses, and corrupt disk index rejection.
The existing section fixture returns the same competing winner through all resident and mapped representations.

The [ordinary signed differential](../bytecode.md#full-signed-feed-differential-corpus) passed against both verified daily generations.
These internal qualification observations do not establish production clean verdicts.

| Signed qualification profile | Cases | Exact findings | Internal misses | Incomplete | Disagreements | Errors | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ordinary, two verified generations | 52 | 4 | 48 | 0 | 0 | 0 | 0 |
| Additional diagnostic | 2 | 0 | 2 | 0 | 0 | 0 | 0 |

The test asserts that the production signed-feed gate still returns incomplete.

The [full-daemon preflight](full-daemon-preflight.md) still fails full equivalence.
Keep stock authoritative until complete detection parity and equivalent full workloads are qualified.

The [current direct stock comparison](current-memory-comparison.md) reruns both full-feed memory diagnostics and the release preflight.
