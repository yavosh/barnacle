# Reduce generation startup peak memory

Early release of consumed private hash and section files reduced median startup peak memory by **375.0 MiB (30.26%)**. Readiness memory stayed approximately unchanged. The December 4, 2026 comparison used three independent base and optimized pairs.

These are readiness-only results. The full-daemon release criteria remain unqualified, and stock clamd remains authoritative.

## Attribute the peak

Start with a disposable source copy of base commit `0611427ed671784d9fcc7dd1f6f25072493e8403`. Add numeric probes at generation loading boundaries. Sample `memory.current`, `memory.peak`, and the `anon` and `file` fields of `memory.stat`. Sample process `VmRSS` and `VmHWM` from `/proc/self/status`. Convert the process counters from KiB to bytes.

The [raw attribution readings](startup-peak-attribution.csv) contain 35 ordered samples for each of three trials. The elapsed clock starts at entry to `Generation::load_sources`. The repeated feed reduction samples cover whole-file, section, and import tables in that order. Sample before and after the stable group sort, bucket processing, and deduplication. The kernel peak and process high-water mark accumulate between samples.

The table shows medians in MiB. The diagnostic build records aggregate counters only. Its instrumentation is not part of the production executable.

| Stage | Current | Lifetime peak | Anonymous | File-backed | Process RSS | Process HWM |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Archives extracted | 413.9 | 497.9 | 2.0 | 411.0 | 6.5 | 6.5 |
| Whole index built | 515.7 | 515.7 | 65.5 | 449.5 | 71.4 | 86.6 |
| Section index built | 906.3 | 906.3 | 276.5 | 628.8 | 282.5 | 370.0 |
| Section index open | 902.2 | 906.3 | 272.4 | 628.8 | 278.4 | 370.0 |
| Body loaded | 879.4 | 906.3 | 272.4 | 606.0 | 278.5 | 370.0 |
| Logical loaded | 1,156.6 | 1,239.0 | 634.6 | 521.6 | 640.8 | 723.0 |
| Generation returned | 781.1 | 1,239.0 | 634.6 | 146.1 | 640.8 | 723.0 |

The global peak first appeared during logical loading in all three trials. It ranged from 1,238.4 to 1,248.7 MiB. The section group sort raised process high-water memory from 278.4 to 370.0 MiB. Its cgroup peak was 814.3 MiB, below the final peak.

The generation return released about 375.5 MiB of file-backed charges without reducing anonymous memory. Much of the released data belonged to files that the loaders had already consumed.

## Shorten private file lifetimes

A separate diagnostic reads file sizes after source classification and index construction. It records only aggregate group totals, not signature contents. The [size samples](startup-peak-source-sizes.csv) identify three large private groups.

| Group | Bytes | MiB |
| --- | ---: | ---: |
| Whole-file hash and ignore sources | 38,183,980 | 36.415 |
| Section hash sources | 167,425,910 | 159.670 |
| Section table after resident index opening | 187,974,429 | 179.266 |
| Total | 393,584,319 | 375.351 |

Unlink the private whole-file hash and ignore snapshots after their feed loads. The feed and ignore set own the parsed data. Unlink the private section sources after their feed loads. Unlink the section index file after `Index::open_memory` validates its resident bytes. That backend retains memory, not a file descriptor.

The whole-file `pread` index remains live and unchanged. Original database files, archive provenance, generation validation, rule ordering, and the production coverage gate also remain unchanged. The update releases only these three consumed private groups. The existing body and logical loaders already release their private sources.

## Uninstrumented readiness comparison

Build the unchanged base and the optimized version from the same source revision. Run the base first in repetitions one and three. Run the optimized version first in repetition two. Use the same signed archives and configuration in independent scanner containers. The driver validates `PING` and `VERSION` only; it submits no scans or reload requests.

| Variant | Repetition | Startup (s) | Ready current (MiB) | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Base | 1 | 8.358 | 786.9 | 634.1 | 152.4 | 1,244.6 |
| Optimized | 1 | 6.655 | 787.1 | 634.9 | 151.6 | 869.4 |
| Optimized | 2 | 4.949 | 635.1 | 634.6 | 0.0 | 777.5 |
| Base | 2 | 13.426 | 781.5 | 634.6 | 146.1 | 1,239.1 |
| Base | 3 | 15.434 | 781.5 | 634.8 | 146.1 | 1,239.1 |
| Optimized | 3 | 5.060 | 781.9 | 634.9 | 146.1 | 864.1 |

| Variant | Startup median (s) | Ready current (MiB) | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: |
| Base | 13.426 | 781.5 | 634.6 | 146.1 | 1,239.1 |
| Optimized | 5.060 | 781.9 | 634.9 | 146.1 | 864.1 |

The paired peak reductions were 375.2, 461.6, and 375.0 MiB. The difference between medians was 375.0 MiB, consistent with the measured private file sizes. Optimized repetition two retained no file-backed charges at readiness. The shared cache and reclaim affect these readings.

Startup times varied widely, especially for the base. These observations do not establish a startup speed guarantee. The [raw paired readings](startup-peak-pairs.csv) retain baseline and readiness counters for every trial.

The earlier [stock readiness series](ready-memory.md) measured a 1,064.4 MiB stock median peak. The optimized median here is 864.1 MiB, about 200.2 MiB lower. These are separate series, not a new paired comparison against stock. The optimized readiness current also exceeds the earlier 745.1 MiB diagnostic comparator. No warm idle, full scan, or live-update release gate passed.

## Platform, inputs, and reproduction

All trials used the [ready-memory configuration and signed inputs](ready-memory.md#platform-and-inputs): main 63, daily 28197, and bytecode 339. The runtime image was `sha256:ec58da8b850d4a14a055dd07901d0e4921ec9758be95493cceee0878b2f5d0ac`. It used pinned Debian 13 arm64 clamd `1.4.3+dfsg-1` and Linux `7.2.12-orbstack-00394-gbecdd6130068`. Both containers used CPU 0 and zero swap. The scanner used a 1,536 MiB hard limit and the driver used a 512 MiB hard limit. Neither had a `memory.high` limit. No container used privileged mode or external networking.

The shared Docker guest does not reproduce the original one-vCPU VM. Each trial used freshly copied or cloned database files without flushing shared caches. All six uninstrumented trials returned `ClamAV 1.4.3/28197/Mon Nov 30 06:27:54 2026` and empty pass reports.

Build with Rust 1.99.1 and Cargo 1.99.1. The offline builds used the verified locked cache. The build image was `sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7`. The base source revision is given above; the optimized build adds the private file releases in this change.

| Artifact | SHA-256 |
| --- | --- |
| Base release | `7c8fbae0457f14bcd38329346d0195190bda28cb132bc4212ea7e1fd7f6ced8c` |
| Optimized release | `3f318bc432aeffb54004c70872dd5e1d2622632c011be9a138663e7149605c7a` |
| Disposable attribution build | `8af1da98251d1380ee04c7f89ad964b62639dcaa68ddf5805f812e28a4004f5b` |
| Disposable attribution and size build | `3f050fb999368e319d73bdf51aba355dc60e0bd2865921636535445fb7314d42` |
| Release stock readiness driver | `650eeae519fcc75511d562489463143be1de8baf98aed4bc30fb67fa2c9b0a61` |
| Daemon configuration | `31b17e086c0d9c4e2ec732f1e26164467f8e3dc7092b0a4d841021e46db2eacf` |

Use the existing [Docker readiness harness](../../scripts/bench/stock_profile_docker/README.md). Prepare two new output directories using identical verified inputs and the same release driver. Copy the respective base and optimized binaries as `bin/barnacle` in `base_dir` and `optimized_dir`. Invoke only its `ready-barnacle` trials, alternating the order shown in the table.

```sh
harness=scripts/bench/stock_profile_docker
for rep in 1 2 3; do
  if [ "$rep" = 2 ]; then
    "$harness/trial.sh" "$optimized_dir" ready-barnacle 1 "$rep"
    "$harness/trial.sh" "$base_dir" ready-barnacle 1 "$rep"
  else
    "$harness/trial.sh" "$base_dir" ready-barnacle 1 "$rep"
    "$harness/trial.sh" "$optimized_dir" ready-barnacle 1 "$rep"
  fi
done
```

The measured disposable harness selected the two release binaries explicitly inside each scanner container. The driver and counters were unchanged. Collect the three readiness reports for each variant and compare medians only after all six trials complete.

## Regression evidence

The new generation test checks that original local hash, ignore, and section files remain unchanged. It checks whole-file and section precedence, ignore handling, and prior-generation findings after a rejected and repaired reload. The test passed before and after the update. The paired stock section fixture and the daemon's invalid-reload retention test also passed.

The existing ordinary signed-feed differential passed against both verified daily generations. The additional two-case diagnostic and the signed-bytecode-only suite also passed. Results below are aggregate internal qualification outcomes, not production clean verdicts.

| Qualification | Cases | Exact findings | Internal misses | Incomplete | Disagreements | Errors | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ordinary, two generations | 52 | 4 | 48 | 0 | 0 | 0 | 0 |
| Separate diagnostic | 2 | 0 | 2 | 0 | 0 | 0 | 0 |
| Signed bytecode only | 84 | 3 | 81 | 0 | 0 | 0 | 0 |

The qualification tests assert the production gate still returns incomplete. See the [signed-feed regression method](../bytecode.md#full-signed-feed-differential-corpus). The [full-daemon preflight](full-daemon-preflight.md) still fails full equivalence. Keep stock authoritative until complete detection parity and equivalent full workloads are verified.
The [resident rule follow-up](resident-memory.md) measures capacity shrinking and shared rule layout.
