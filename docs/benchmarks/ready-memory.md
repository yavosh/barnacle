# Compare full-feed readiness memory

The December 4, 2026 readiness comparison measures startup, not complete scan behavior. Barnacle used 26.65% less median cgroup memory at readiness than stock. Its median startup peak was 16.34% higher. Both daemons responded to `PING` and reported the same database version in all six trials.

## Results

Run three independent pairs. Start stock first in repetitions one and three. Start Barnacle first in repetition two. Report memory charges in MiB.

| Daemon | Repetition | Startup (s) | Ready current | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Stock | 1 | 3.577 | 1,066.3 | 956.0 | 109.5 | 1,066.3 |
| Barnacle | 1 | 4.926 | 678.9 | 634.9 | 43.5 | 1,136.6 |
| Barnacle | 2 | 4.731 | 786.2 | 639.0 | 146.7 | 1,243.8 |
| Stock | 2 | 3.581 | 1,064.3 | 956.0 | 107.7 | 1,064.3 |
| Stock | 3 | 3.476 | 1,064.4 | 956.0 | 107.6 | 1,064.4 |
| Barnacle | 3 | 4.741 | 780.7 | 634.1 | 146.1 | 1,238.3 |

| Daemon | Startup (s) | Ready current | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: |
| Stock median | 3.577 | 1,064.4 | 956.0 | 107.7 | 1,064.4 |
| Barnacle median | 4.741 | 780.7 | 634.9 | 146.1 | 1,238.3 |

The difference between median ready memory readings was 283.7 MiB. The anonymous saving was 321.1 MiB, or 33.59%. Barnacle's median startup took 1.163 seconds longer. Its highest measured startup peak was 1,243.8 MiB.

A diagnostic 30% reduction from this paired stock readiness baseline requires at most 745.1 MiB. Barnacle's 780.7 MiB median misses that comparator. The historical release target concerns warm idle memory, not readiness. No release memory, speed, or detection gate passed on the basis of this diagnostic.

File-backed charges ranged from 107.6 to 109.5 MiB for stock. Barnacle's charges ranged from 43.5 to 146.7 MiB. This variation affects total memory. The table uses independent medians for each counter, so the median components need not sum to the median total.

The [raw stage readings](ready-memory-samples.csv) retain all twelve baseline and readiness samples. They include cumulative storage reads, major faults, and the kernel memory peak. Do not infer cold-disk behavior from these measurements.

## Platform and inputs

The candidate came from commit `65ea6c21086f3fea9be4c706bd166fad1ead8296`. The release build used Rust 1.99.1 and Cargo 1.99.1. The offline build used the locked dependency cache and arm64 image `sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7`.

Both daemons used the same Debian 13 arm64 runtime image `sha256:ec58da8b850d4a14a055dd07901d0e4921ec9758be95493cceee0878b2f5d0ac`. It contained `clamav-daemon`, `clamav`, `clamdscan`, and `libclamav12` version `1.4.3+dfsg-1`. The runtime used cgroup v2 and Linux `7.2.12-orbstack-00394-gbecdd6130068`. The shared Docker guest reported ten CPUs and 16,818,991,104 bytes of memory.

| Limit | Scanner | Driver |
| --- | ---: | ---: |
| `memory.max` (bytes) | 1,610,612,736 | 536,870,912 |
| `memory.swap.max` (bytes) | 0 | 0 |
| `memory.high` | `max` | `max` |
| `cpuset.cpus.effective` | 0 | 0 |

The driver verified the hard limits, swap limits, and CPU affinity in every trial. It recorded `memory.high`. Each scanner used a fresh container and a separate copy of the same signed database files. The driver used a separate cgroup and the existing [stock profile configuration](../../scripts/bench/stock_profile_docker/clamd.conf). Both containers disabled external networking. Neither used privileged mode.

The trial used the later daily generation from the [stock memory profile](../stock-memory-profile.md). Stock `sigtool` verified each archive signature before the trials. Both daemons reported `ClamAV 1.4.3/28197/Mon Nov 30 06:27:54 2026`.

| Archive | Version | SHA-256 |
| --- | ---: | --- |
| `main.cvd` | 63 | `0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365` |
| `daily.cvd` | 28197 | `10cace362f256252e103cf9f32ad2733fb6bdd8aaaa5ea3ae8d9a341c8a771a8` |
| `bytecode.cvd` | 339 | `6d4aa01f219e988060fc419f495d07f27e0cdf1a2cccc065971da922c76f7ffb` |

| Artifact | SHA-256 |
| --- | --- |
| `Cargo.lock` | `5a29f6cc10135d1f95059af14a348cdfc777d885e247b8affa5e226721059abd` |
| Release `barnacle` | `075c4ceeb7d5e9c84037d8dc7024c90fbe4ff53f1b51964752d308e326ad8232` |
| Release `stock_profile` | `650eeae519fcc75511d562489463143be1de8baf98aed4bc30fb67fa2c9b0a61` |
| Daemon configuration | `31b17e086c0d9c4e2ec732f1e26164467f8e3dc7092b0a4d841021e46db2eacf` |

## Reproduce the measurement

Prepare the verified archives in `snapshot_dir`. Build the Linux arm64 binaries and use the existing [Docker profile harness](../../scripts/bench/stock_profile_docker/README.md). Set `image` to the pinned Debian image and `output_dir` to a new disposable directory.

```sh
cargo build --offline --locked --release --bin barnacle --example stock_profile --example hash_bench
harness=scripts/bench/stock_profile_docker
"$harness/prepare.sh" "$image" target/release/examples "$snapshot_dir" \
  scripts/bench/select_profile_db.sh "$output_dir"
cp target/release/barnacle "$output_dir/bin/barnacle"
"$harness/run-series.sh" "$output_dir" ready-pair
python3 "$harness/summarize.py" "$output_dir"
```

The harness starts the scanner through the stock driver's existing launch proxy. It reads actual scanner cgroup counters from the driver container. The startup interval ends at the first successful `PING`. The driver records readiness memory and requests `VERSION`. The harness validates the exact reply. It never opens the corpus, submits a scan, or requests reload in ready-pair mode. All six measured trials had empty pass reports.

The kernel peak includes charges from the scanner's startup process and database loading. The baseline samples retain the small scanner shell charges before daemon launch. No baseline subtraction was applied.

The shared Docker guest does not reproduce the original fresh one-vCPU, 2 GiB VM. The harness clones or copies each database file but does not flush shared caches. The guest's page-cache ownership and reclaim can affect measured file-backed charges. Both cgroups have hard limits but no `memory.high` soft limit.

The [full-daemon preflight](full-daemon-preflight.md) failed full equivalence. Ready-only trials neither change the coverage gate nor test scan parity. Keep stock clamd authoritative. Measure warmed memory, throughput, p95 latency, and live-update peaks only after equivalent verdicts are available.
The [startup peak follow-up](startup-peak.md) attributes and reduces transient private file charges.
