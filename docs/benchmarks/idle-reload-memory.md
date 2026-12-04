# Compare idle database reload memory

The December 4, 2026 idle reload comparison replaced the signed daily archive in three independent stock and Barnacle pairs. All six daemons activated the replacement without scans or an out-of-memory failure. Barnacle's median reload lifetime peak was **1,527.4 MiB**, compared with 1,081.2 MiB for stock.

The highest Barnacle peak was 1,531.9 MiB, only 4.14 MiB below the scanner's hard limit. This diagnostic fails the proposed peak comparison. It does not qualify live-update memory or full release performance.

## Results

Start stock first in repetitions one and three. Start Barnacle first in repetition two. The table shows startup time, reload activation time, and settled memory ten seconds after activation. All memory values are MiB.

| Daemon | Repetition | Startup (s) | Activation (s) | Settled current | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Stock | 1 | 3.836 | 3.782 | 972.2 | 971.4 | 0.3 | 1,081.2 |
| Barnacle | 1 | 5.097 | 5.140 | 938.0 | 785.6 | 152.0 | 1,527.4 |
| Barnacle | 2 | 5.415 | 5.180 | 790.4 | 790.1 | 0.0 | 1,497.7 |
| Stock | 2 | 3.740 | 3.771 | 1,098.0 | 971.5 | 125.6 | 1,098.0 |
| Stock | 3 | 5.667 | 4.310 | 972.2 | 971.4 | 0.0 | 1,079.8 |
| Barnacle | 3 | 5.205 | 6.030 | 982.7 | 830.2 | 151.8 | 1,531.9 |

Median activation took 3.782 seconds for stock and 5.180 seconds for Barnacle. The paired Barnacle lifetime peak excesses were 446.17, 399.70, and 452.05 MiB. The difference between median peaks was 446.17 MiB.

The next table shows stage medians. `reload_active_peak` records the largest sampled current memory during reload. The lifetime peak includes startup and can exceed the sampled peak.

| Daemon | Stage | Current | Anonymous | File-backed | Lifetime peak |
| --- | --- | ---: | ---: | ---: | ---: |
| Stock | Ready | 1,065.7 | 955.9 | 109.3 | 1,065.7 |
| Stock | Reload begin | 1,043.3 | 955.9 | 86.9 | 1,065.7 |
| Stock | Reload active peak | 1,081.2 | 971.3 | 109.3 | 1,081.2 |
| Stock | Activation | 1,079.8 | 971.3 | 107.6 | 1,081.2 |
| Stock | Settled | 972.2 | 971.4 | 0.3 | 1,081.2 |
| Barnacle | Ready | 765.8 | 613.2 | 151.8 | 848.0 |
| Barnacle | Reload begin | 743.4 | 613.2 | 129.5 | 848.0 |
| Barnacle | Reload active peak | 1,488.7 | 1,297.4 | 190.5 | 1,488.7 |
| Barnacle | Activation | 938.0 | 790.1 | 151.8 | 1,527.4 |
| Barnacle | Settled | 938.0 | 790.1 | 151.8 | 1,527.4 |

The [raw stage readings](idle-reload-samples.csv) include baseline counters, cumulative storage reads, and major faults. The driver collected 189 to 299 reload samples per trial. Component medians are independent and need not sum to the median total.

## Interpret the peak

Barnacle's ready memory is lower than stock. Its reload peak is much higher, with a small remaining hard-limit margin. Barnacle's median anonymous memory increased from 613.20 to 790.08 MiB after activation. The measurements do not attribute these retained bytes to specific allocator behavior.

Barnacle's [serial reload](../../src/daemon/mod.rs) waits for old scan snapshots to finish. It keeps the old validated generation while loading and validating the replacement. This preserves the active generation if an update fails. Releasing the old generation first would change that correctness contract.

File-backed charges varied between repetitions. The Docker guest shares caches and does not reproduce a cold isolated VM. Do not infer cold disk performance or memory behavior under active scans from these observations.

The earlier [resident rule experiment](resident-memory.md) reduced ready memory and startup peak. That result does not remove the need to qualify update peaks. Keep stock authoritative until the complete daemon satisfies the release criteria.

## Inputs and method

The uninstrumented candidate came from commit `4afe7914094dcd619a6a5d4ece1a1b80fbea2428`. The release build used Rust 1.99.1 and Cargo 1.99.1. The offline build used the verified locked dependency cache.

Use the same pinned Debian 13 arm64 runtime and [configuration](../../scripts/bench/stock_profile_docker/clamd.conf) as the readiness series. Stock `clamav-daemon`, `clamav`, `clamdscan`, and `libclamav12` all reported `1.4.3+dfsg-1`. The guest used Linux `7.2.12-orbstack-00394-gbecdd6130068` and cgroup v2.

Each trial used separate scanner and driver containers. Both used CPU 0 and zero swap. The scanner had a 1,536 MiB hard limit, and the driver had a 512 MiB hard limit. Neither had a `memory.high` limit. No container used privileged mode or external networking.

| Archive | Version | SHA-256 |
| --- | ---: | --- |
| Main | 63 | `0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365` |
| Initial daily | 28187 | `423f7774182bfbc82b50c7796c68a93f8b1817ef7ebbc88d7def444bc2c8f35b` |
| Replacement daily | 28197 | `10cace362f256252e103cf9f32ad2733fb6bdd8aaaa5ea3ae8d9a341c8a771a8` |
| Bytecode | 339 | `6d4aa01f219e988060fc419f495d07f27e0cdf1a2cccc065971da922c76f7ffb` |

Stock `sigtool` verified all four archive signatures. Before each trial, copy the three initial archives and the replacement daily into a private directory. The scanner mounts only its private database directory read-only. The driver mounts the private trial directory writable.

Check the initial `PING` and exact `ClamAV 1.4.3/28187/Wed Nov 18 06:28:39 2026` response. Atomically rename the staged daily file over the private daily file. Send `RELOAD` and check its `RELOADING` reply. Poll `PING` and `VERSION` until the daemon reports `ClamAV 1.4.3/28197/Mon Nov 30 06:27:54 2026`.

The driver samples real scanner cgroup counters every 20 ms during activation. It uses short socket timeouts and a 90-second activation deadline. Ten seconds after activation, check the new version again and record settled memory. The driver never opens a corpus or sends scan commands. All six measured pass reports were empty.

Verify the private archive hashes again after each trial. The initial and replacement source archives also retained their expected hashes after the series.

| Artifact | SHA-256 |
| --- | --- |
| Release `barnacle` | `bfeeb8b720640790f3be04bc6207b145a86a2be8b06ddc51d05085c5d1133126` |
| Measured idle reload driver | `f5135a982cebb206fef66b05b4e3fea53722e0de13d6dec260ac4fbb2b47dd8f` |
| Daemon configuration | `31b17e086c0d9c4e2ec732f1e26164467f8e3dc7092b0a4d841021e46db2eacf` |
| `Cargo.lock` | `5a29f6cc10135d1f95059af14a348cdfc777d885e247b8affa5e226721059abd` |

The build image and runtime image match the [pinned images](ready-memory.md#platform-and-inputs). The measured driver was a disposable extension of `stock_profile`. The committed idle mode uses the same measurement method and checks private replacement paths.

## Reproduce the idle-only comparison

Use the [Docker benchmark harness](../../scripts/bench/stock_profile_docker/README.md). Prepare the original snapshot and replacement daily file in read-only locations. Set `output_dir` to a new disposable directory.

```sh
cargo build --offline --locked --release --bin barnacle --example stock_profile
harness=scripts/bench/stock_profile_docker
"$harness/prepare-idle.sh" "$image" target/release "$initial_snapshot" "$next_daily_cvd" "$output_dir"
"$harness/run-series.sh" "$output_dir" idle-pair
python3 "$harness/summarize.py" "$output_dir"
```

Run one series at a time. Stop on a failed trial and retain its private logs and scanner status. Do not raise the scanner limit. The summary reports pair medians only when both daemons have all three repetitions.

The benchmark example passed both counter and private-path tests. The summary preserved existing stock and readiness outputs and rejected an incomplete idle pair. One additional stock-only smoke verified the final preparation and replacement path. It is not part of the measured pairs.

The [full-daemon preflight](full-daemon-preflight.md) still fails full equivalence. Idle reloads do not test in-flight scan retention, rejection behavior under load, or live-update peaks with traffic. Issue [#12](https://github.com/yavosh/barnacle/issues/12) remains open.

The [allocator follow-up](reload-allocator-memory.md) attributes retained anonymous pages and measures a serial reload trim.
