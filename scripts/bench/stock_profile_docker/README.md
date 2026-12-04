# Reproduce the Docker stock profile

Use an existing Debian 13 arm64 image with `clamav-daemon=1.4.3+dfsg-1` and `sigtool`.
Use Docker with cgroup v2 and the cgroupfs driver. The scanner and driver both use CPU 0.
Build `stock_profile` and `hash_bench` for Linux arm64 in release mode.

```sh
cargo build --release --locked --example stock_profile --example hash_bench
```

Place the verified archives in `snapshot_dir` as `main.cvd`, `daily.cvd`, and `bytecode.cvd`.
The preparation script checks versions through their exact SHA-256 digests and verifies the archive signatures.
It prepares the original 4,096-request corpus and checks its SHA-256 digest.
Use a new output directory. The host needs Bash, Python 3.9 or later, `shasum`, and Docker.

```sh
harness=scripts/bench/stock_profile_docker
"$harness/prepare.sh" "$image" "$linux_release_examples_dir" "$snapshot_dir" \
  scripts/bench/select_profile_db.sh "$output_dir"
"$harness/run-series.sh" "$output_dir" full
"$harness/run-series.sh" "$output_dir" diagnostic
python3 "$harness/summarize.py" "$output_dir"
```

Run one series at a time. The full series runs six trials, alternating the initial concurrency between one and four.
The diagnostic series rotates seven ready-only profiles over three repetitions.
Each trial uses a fresh disposable scanner container and a separate driver container.
The scanner has a 1,536 MiB hard limit. The driver has a 512 MiB hard limit. Both disable swap.
A private Docker volume connects the Unix socket, start signal, and daemon log.
The original Rust driver uses a launcher shim to start the daemon in its assigned container.
The driver reads the scanner's actual cgroup statistics through a read-only cgroup namespace.
Only the writable `cgroup.procs` mailbox is synthetic. No kernel cgroup membership is changed by the shim.

The scripts create no privileged containers and disable container networking.
They remove only each trial's disposable scanner container and control volume.
The output contains the raw JSON, stage and pass CSVs, resource-limit checks, image ID, and input digests.

This profile does not reproduce the original fresh one-vCPU VM.
Docker's shared guest kernel and host page caches can affect memory charges and disk reads.
Each trial clones or copies its database inputs to separate files without flushing shared caches.
The cold pass starts with a fresh scanner and clean-file result cache, not a cold host page cache.
Docker's standard resource flags do not set the historical `memory.high` limit.

## Compare ready-only memory

Prepare a new output directory with the same verified archives and configuration.
Build the release Barnacle executable for Linux arm64 and copy it into the output directory.

```sh
cargo build --release --locked --bin barnacle
cp target/release/barnacle "$output_dir/bin/barnacle"
"$harness/run-series.sh" "$output_dir" ready-pair
python3 "$harness/summarize.py" "$output_dir"
```

The ready-pair series runs three stock and Barnacle pairs, alternating the first daemon.
Both use the same signed feed, memory limits, CPU, and private configuration.
The driver stops after `PING`, readiness counters, and the exact `VERSION` reply.
It does not open the corpus or submit scans. A startup failure stops the series with its logs and scanner status.
These results measure startup, not warm idle memory, scan throughput, or release parity.

## Compare idle reloads

Use the initial daily archive v28187 and the replacement daily archive v28197.
The preparation script verifies both daily files and the unchanged main and bytecode archives.
Use a new output directory. It contains only disposable copies, not the original databases.

```sh
cargo build --release --locked --bin barnacle --example stock_profile
"$harness/prepare-idle.sh" "$image" target/release "$initial_snapshot" "$next_daily_cvd" "$output_dir"
"$harness/run-series.sh" "$output_dir" idle-pair
python3 "$harness/summarize.py" "$output_dir"
```

The idle-pair series runs three alternating stock and Barnacle pairs with serial reloads.
The scanner reads its private database directory through a read-only mount.
The driver atomically renames the staged daily file inside that private trial directory.
It sends only `PING`, `VERSION`, and `RELOAD`. It verifies the exact initial and replacement versions.
The driver samples scanner memory during reload and again ten seconds after activation.
A failed trial stops the series with its private logs and scanner status; do not increase the limit.
The lifetime peak includes startup. Samples of active current memory can miss brief peaks.
These results do not measure traffic, warm scan behavior, or full release parity.
