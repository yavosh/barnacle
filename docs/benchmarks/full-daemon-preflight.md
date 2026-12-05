# Full daemon release preflight

The December 4, 2026 preflight reproduced the pinned stock daemon reference. The Barnacle candidate passed the partial contract but failed full equivalence. Keep stock clamd authoritative for upload decisions.

## Inputs and platform

The candidate came from commit `5ca6feca49d43639997f093c71176d238b95b9fa`. The release build used Rust 1.99.1 and Cargo 1.99.1. The arm64 Rust container image was `sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7`. The offline build used the locked crate archives and verified their checksums.

The reference and candidate ran in separate Debian 13 arm64 containers. Both used Linux `7.2.12-orbstack-00394-gbecdd6130068` and image `sha256:ec58da8b850d4a14a055dd07901d0e4921ec9758be95493cceee0878b2f5d0ac`. The `clamav-daemon`, `clamav`, `clamdscan`, and `libclamav12` packages all reported `1.4.3+dfsg-1`.

Each container used one CPU through `cpuset.cpus.effective=0`. Both had a 2 GiB hard memory limit and zero swap. The runner used an ordinary user and no external network. It tested private Unix sockets and loopback TCP. The [configuration template](../compatibility/oracle.conf.in) disables caching and timed self-checks. It sets the stream limit to 1 KiB.

Use the original pinned generation, not the later daily archive from the stock memory refresh. Stock `sigtool` verified all three archive signatures. The historical daily archive triggered the expected age warning.

| Archive | Version | SHA-256 |
| --- | ---: | --- |
| `main.cvd` | 63 | `0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365` |
| `daily.cvd` | 28187 | `423f7774182bfbc82b50c7796c68a93f8b1817ef7ebbc88d7def444bc2c8f35b` |
| `bytecode.cvd` | 339 | `6d4aa01f219e988060fc419f495d07f27e0cdf1a2cccc065971da922c76f7ffb` |

| Artifact | SHA-256 |
| --- | --- |
| `Cargo.lock` | `5a29f6cc10135d1f95059af14a348cdfc777d885e247b8affa5e226721059abd` |
| Release `barnacle` | `7ee7be5353b7c874d202344464e03a9c20677a1f76b68f870b87d6b87c3c9dac` |
| Release `compat_oracle` | `1046962ef8f474d779a4219a3c8e7da98bc68c95cffb9b4f01ba32e99aa4e234` |
| Configuration template | `59b4205b7e3b47ed4c9b6d015c33b22fcb08667893f2ddf7a8b2953d5f5c0294` |
| Fresh stock JSON | `299c382ca2ae3a48c62273fe52a605b8375ddc42ecd3873a6a5719aa0e8daaf3` |
| Candidate JSON | `320eec3a792e6ecd6e85478709078dd396acf38181364c6b015beb45fe26cbd7` |

## Reproduce the preflight

Use the [reference replay guide](../compatibility/replay.md) with the verified archives in `snapshot_dir`. Build the release executables from the specified commit. Set `reports_dir` to a writable directory outside the checkout.

```sh
cargo build --offline --locked --release --bin barnacle --example compat_oracle
oracle=target/release/examples/compat_oracle
"$oracle" record "$snapshot_dir" > "$reports_dir/stock.json"
"$oracle" compare docs/compat-reference.json "$reports_dir/stock.json"
status=0
"$oracle" check "$snapshot_dir" target/release/barnacle docs/compat-reference.json > "$reports_dir/candidate-full.json" || status=$?
printf 'check=%s\n' "$status"
"$oracle" check-partial "$snapshot_dir" target/release/barnacle docs/compat-reference.json > "$reports_dir/candidate-partial.json"
```

Run each capture in a separate container and share `reports_dir` across them. Retain the full `check` output even when the comparison exits unsuccessfully.

| Command | Exit status | Result |
| --- | ---: | --- |
| `record` | 0 | Fresh stock results |
| `compare` | 0 | Exact match to the committed reference |
| `check` | 1 | Full equivalence failed |
| `check-partial` | 0 | Exact match to the partial contract |

The fresh stock JSON was byte-identical to the [committed reference](../compat-reference.json). Both candidate captures produced the same [complete JSON report](full-daemon-preflight-candidate.json). Configuration, package versions, fixture hashes, and database hashes matched in all captures.

## Results

Each profile contains five raw `INSTREAM` scans, six wire observations, and eight unmodified `clamdscan` observations. Compare each complete reply or client result, including signature names, verdicts, framing, and exit status.

| Profile | Observation | Exact stock | Expected incomplete |
| --- | --- | ---: | ---: |
| Local | Raw `INSTREAM` scans | 4 | 1 |
| Local | Wire | 5 | 1 |
| Local | `clamdscan` | 6 | 2 |
| Official | Raw `INSTREAM` scans | 1 | 4 |
| Official | Wire | 5 | 1 |
| Official | `clamdscan` | 1 | 7 |
| Total | | 22 | 16 |

Barnacle preserved the local detection names and winners. Both daemons reported `Barnacle.Oracle.Detected.UNOFFICIAL` for the direct and nested positive fixtures. Both reported `Barnacle.Oracle.Exact.UNOFFICIAL` for the competing hash fixture. The raw stream-limit error also matched stock.

The full comparison reported its first difference:

```text
/profiles/local/clamdscan/stream-clean/exit: expected 0, observed 2
```

Barnacle returned the expected incomplete-scan response for local misses and the official scan probes. The truncated `clamdscan` stream-limit probes also returned incomplete results. The partial comparison requires these exact errors. They do not count as clean verdicts or full stock equivalence.

## Release decision

The production candidate did not pass the detection-parity gate. This preflight did not change the existing coverage gate. The harmless replay covers these 38 observations, not the complete upstream regression suite.

Do not compare full-daemon throughput or memory while the daemons return different verdicts. The candidate's cold, warm, and live-update performance remain unqualified. The one-vCPU, 2 GiB release baseline still needs a complete and equivalent scan workload.
The [ready-only memory comparison](ready-memory.md) measures startup, not full-daemon performance.

Depot staging, upload flows, and rollback rehearsal also remain untested in this preflight. Keep [issue #12](https://github.com/yavosh/barnacle/issues/12) open until the [release criteria](../clamd-roadmap.md#release-criteria) pass.

The [current release follow-up](current-memory-comparison.md) repeats this preflight and compares readiness and idle reload memory.
