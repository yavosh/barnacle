# Rejected section partition sharing experiment

The December 5, 2026 experiment assessed immutable sharing of compiled section index partitions across verified generations.
The raw section sources were equal, but the ignore inputs and complete validated section table differed.
Do not reuse a table based only on raw section sources.

The experiment found **121.79 MiB of equal compact payload**.
A disposable partitioned representation reduced median peak by 75.28 MiB in a one-reload series.
It also increased settled anonymous memory by 32.61 MiB.
The repeated-reload series did not establish a robust peak reduction.
Do not adopt either prototype.

## Measure exact partition overlap

Use the same verified main v63, bytecode v339, and daily v28187 to v28197 transition as the [current direct comparison](current-memory-comparison.md).
Instrument a disposable copy of the current daemon.
After validating the replacement, compare the old and new compact section tables before the generation swap.
Do not release the old generation or allocate another complete table.

Partition each sorted algorithm group by the first digest byte.
For each nonempty union partition, compare all ordered digest and size keys and complete name bytes.
Do not compare the old absolute or relative-to-global-blob name offsets.
They can change when earlier partitions change.
Count equal partitions, records, and compact row plus name bytes.
Assert that the aggregate counted bytes equal the lengths of both resident compact vectors.
Emit only the aggregate counters.

The diagnostic completed one exact idle reload at the fixed cap.

| Measurement | Value |
| --- | ---: |
| Old nonempty partitions | 257 |
| New nonempty partitions | 257 |
| Union nonempty partitions | 257 |
| Equal partitions | 254 |
| Old rows | 2,670,542 |
| New rows | 2,670,539 |
| Equal rows | 2,639,243 |
| Old compact payload | 129,222,684 bytes |
| New compact payload | 129,222,539 bytes |
| Equal compact payload | 127,708,414 bytes |

Equal payload represents 98.83% of the replacement compact bytes.
This is potential shared payload, not measured memory savings.
A finer partition has at most 1.44 MiB of additional potential in this transition.
No finer partition measurement was necessary.

[Raw aggregate overlap](section-overlap.csv)

## Compare lookup designs

Both prototypes build tentative immutable partitions during the existing full disk validation loop.
Each partition contains ordered compact rows and a separate name buffer with partition-relative offsets.
Compare complete canonical rows and names before sharing the previous partition.
A different partition receives new immutable storage.
Do not publish the replacement before validating the full checksum.
Keep old generation rollback behavior.
The prototypes fall back to the original validated resident representation if compact offsets cannot represent the data.

The first prototype retains the global sparse directory and intersects its selected block with the relevant partition.
The second prototype uses the algorithm and prefix to select a partition directly.
It builds a local sparse directory of compact block-first keys and searches that partition.
The local directory shares storage only with its identical complete payload.
The original on-disk format and existing noncompact backends remain unchanged.

Both disposable prototypes passed eight synthetic index tests.
The tests cover exact sharing identity, changed names, sizes and keys, global offset changes, corrupt replacement rejection, and ordering boundaries.
They preserve the previous winner and rejection order.

Use the same [synthetic fixture and replay mode](compact-section-memory.md#focused-synthetic-lookup-comparison).
Generate 2,670,539 synthetic records and 262,144 deterministic queries.
Run the existing `hash_bench compact` mode separately for the original and prototype executables.
Run three alternating pairs at concurrency one and four.
Each fresh process runs a first pass after validation and a second warm pass.
No signed keys or files enter the lookup benchmark.

All 24 passes of each experiment returned 131,072 hits and identical aggregate output checksums.
The first prototype nevertheless failed the focused lookup speed criterion.
The second passed it.
The following medians report throughput in million lookups per second and p95 in nanoseconds.

| Experiment | Clients | Pass | Base throughput | Prototype throughput | Base p95 | Prototype p95 |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Global intersection | 1 | First | 2.722 | 2.441 | 542 | 542 |
| Global intersection | 1 | Warm | 2.719 | 2.444 | 542 | 542 |
| Global intersection | 4 | First | 2.554 | 2.400 | 583 | 583 |
| Global intersection | 4 | Warm | 2.637 | 2.401 | 542 | 583 |
| Local directory | 1 | First | 2.708 | 3.375 | 542 | 459 |
| Local directory | 1 | Warm | 2.708 | 3.388 | 542 | 458 |
| Local directory | 4 | First | 2.668 | 3.393 | 542 | 459 |
| Local directory | 4 | Warm | 2.636 | 3.441 | 542 | 458 |

These separate paired experiments measure direct synthetic lookup only.
The global-intersection prototype did not proceed to full-feed memory trials.

[Raw synthetic samples from both experiments](section-sharing-lookups.csv)

## Single-reload comparison

Use the local-directory prototype only.
Run three alternating base/prototype pairs for readiness on v28197.
Run three more pairs for idle reload from v28187 to v28197.
Use the same caps and driver as the current comparison.
All 12 trials succeeded without scans.

All memory values in this section are MiB.

| Series | Variant | Startup (s) | Activation (s) | Ready or settled current | Anonymous | File-backed | Lifetime peak |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Ready | Base | 5.235 | | 646.43 | 499.43 | 146.09 | 789.65 |
| Ready | Local directory | 5.137 | | 646.38 | 497.84 | 146.09 | 783.78 |
| Idle reload | Base | 5.012 | 5.243 | 659.61 | 507.43 | 148.91 | 1,390.80 |
| Idle reload | Local directory | 4.994 | 5.230 | 693.18 | 540.05 | 146.61 | 1,315.53 |

Readiness stayed nearly unchanged.
The single-reload lifetime peak decreased by 82.86, 25.70, and 120.67 MiB in the three pairs.
Settled anonymous memory increased by 9.37, 32.61, and 32.70 MiB.
The cause of the settled increase is unproven.
The single-reload series does not establish repeat-update stability.

[Raw readiness stages](section-sharing-ready.csv) and [raw idle stages](section-sharing-idle.csv)

## Repeated idle reload

Run three alternating pairs with one fresh scanner per trial.
Each trial starts from v28187, and performs three private replacements:

1. v28187 to v28197.
2. v28197 to v28187.
3. v28187 to v28197.

Stage separate ordinary archive copies for all three transitions.
Verify each pinned SHA-256 before startup.
The disposable driver uses the existing private-directory check and verifies the exact initial and target archive lengths.
Atomically replace only the private trial daily file.
Request `RELOAD`, poll `PING` and `VERSION`, and check the exact target version again ten seconds after activation.
Sample scanner counters every 20 milliseconds during each activation.
Retain the largest sampled current memory for that cycle and the cumulative cgroup lifetime peak.
Do not reset the lifetime peak or increase the cap.

All 18 transitions activated the expected versions.
The driver sent no scan commands.
The reverse transition is a disposable diagnostic, not a production downgrade procedure.

The following are medians of three matched repetitions.
Sampled current peak is per cycle; lifetime peak is cumulative from daemon startup.
Memory values are MiB.

| Variant | Cycle | Activation (s) | Sampled current peak | Settled current | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Base | 1 | 5.104 | 1,322.96 | 523.44 | 514.61 | 4.99 | 1,336.59 |
| Base | 2 | 5.553 | 1,334.52 | 664.26 | 505.66 | 151.07 | 1,346.31 |
| Base | 3 | 5.442 | 1,392.48 | 708.74 | 546.55 | 151.07 | 1,392.48 |
| Local directory | 1 | 5.323 | 1,317.98 | 697.57 | 540.10 | 150.98 | 1,317.98 |
| Local directory | 2 | 5.487 | 1,329.60 | 680.83 | 519.66 | 150.98 | 1,329.60 |
| Local directory | 3 | 5.372 | 1,380.75 | 567.26 | 547.22 | 5.32 | 1,380.75 |

The next table shows the final cumulative peak in each matched pair.
A positive difference indicates higher prototype memory.

| Repetition | Base | Local directory | Prototype minus base |
| ---: | ---: | ---: | ---: |
| 1 | 1,392.48 | 1,380.75 | -11.73 |
| 2 | 1,393.17 | 1,376.64 | -16.53 |
| 3 | 1,372.48 | 1,419.68 | +47.20 |

The difference between final peak medians was only 11.73 MiB.
One prototype trial peaked 47.20 MiB above its base pair.
This does not establish a robust repeated-update peak reduction.

Prototype anonymous memory after cycle three differed from cycle one by -10.34, +14.69, and +7.18 MiB.
The three transitions did not show consistent monotonic accumulation.
Longer-run stability remains unqualified.
The highest prototype settled current was 719.62 MiB.
This is below the earlier 745.0 MiB stock readiness diagnostic comparator, not a warmed release qualification.

[Raw repeated stage samples](section-sharing-repeated.csv)

## Platform and decision

Use the [current comparison environment and verified archive pins](current-memory-comparison.md#platform-and-reproduction).
The base commit was `0209bab30a8cb5f7c425d3baddf2c96da21ae974`.
Its Rust source and lockfile matched the current measured release.
Build offline with pinned Rust and Cargo 1.99.1 and Debian 13 arm64 runtime.
Every scanner uses CPU 0, a 1,536 MiB cgroup limit, and zero swap.
The separate memory driver uses CPU 0, 512 MiB, and zero swap.
Use fresh private trials with no external network, privileged mode, or cache flush.
All 76 post-run source and private archive hash checks matched their pins.

| Disposable artifact | SHA-256 |
| --- | --- |
| Overlap diagnostic release | `0dbfede2b87b02be94cf54bc4178762f007ae0f94847af445f6e582838cb6d08` |
| Base release | `4320e427fe6cdf0cc0d9ea6e463c25cb73d3ab3fcb2308fd363373da92a4994e` |
| Global-intersection release | `673c00306c1aeadd2521ec9b0d7a5ea57c502e7529e355f4714eba3b1c1bb324` |
| Local-directory release | `eb3a90e6dc38ceb5344c42fc6696351cf37bb5674ed1606949bad65cd0e6e054` |
| Base synthetic driver | `e55c2819a3373f37b8334e2114b006535cfe0a579a0381895b612deb6d386035` |
| Global-intersection synthetic driver | `cff5005b73ba3faa8927f19f30abb099550adbc47089021eeeba59291791be2f` |
| Local-directory synthetic driver | `7c192017a8249e0674a801fd794f90f83397e4f9611bdec92b9e3c89979e8e07` |
| Committed memory driver | `3377dfb02fda4507b3ac68a994942c80f42ccbdad615941f195b0639d756cbb4` |
| Disposable repeated driver | `e0af0a2f22196b4421a8e0d280f3ff62ab2cebaf76b9f306a48cc18c6cdfc83e` |

Repeat the diagnostic in an isolated copy using the partition comparison and repeated driver steps above.
Retain only aggregate counters, not partition keys, names, IDs, or digests.
The prototypes and disposable diagnostic code are not part of the release.

Reject partition sharing for now.
The first design fails focused lookup speed.
The second improves synthetic lookup speed but does not reliably reduce repeated-reload peaks.
It also increases settled anonymous memory in the single-reload series.
Keep the current compact section storage and generation semantics unchanged.

The full release [preflight](current-memory-comparison.md#current-release-preflight) still fails equivalence.
Keep stock authoritative.

The [pre-logical trim follow-up](reload-build-trim.md) also rejected an additional reload memory optimization.
