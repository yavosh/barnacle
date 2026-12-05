# Current full-feed readiness and idle reload comparison

The December 5, 2026 direct stock comparison measures the current release after the [compact section experiment](compact-section-memory.md).
All six readiness trials and six idle reload trials completed at the fixed scanner limit.
Neither memory workload sends scan commands.

Barnacle used **39.1% less median cgroup memory at readiness** than stock.
Its median idle reload lifetime peak was **285.1 MiB higher**.
These are readiness and idle-update diagnostics, not full-scan release qualification.

## Readiness results

Use the complete signed main v63, daily v28197, and bytecode v339 generation.
Start stock first in repetitions one and three, and Barnacle first in repetition two.
All six daemons returned `PONG` and the exact `ClamAV 1.4.3/28197/Mon Nov 30 06:27:54 2026` version.

All memory values are MiB.

| Daemon | Repetition | Startup (s) | Ready current | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Stock | 1 | 3.820 | 1,066.5 | 955.9 | 109.8 | 1,066.5 |
| Barnacle | 1 | 9.343 | 506.4 | 501.0 | 4.7 | 782.9 |
| Barnacle | 2 | 4.777 | 648.5 | 501.0 | 146.6 | 785.9 |
| Stock | 2 | 3.579 | 1,064.3 | 955.9 | 107.6 | 1,064.3 |
| Stock | 3 | 3.576 | 1,064.3 | 955.9 | 107.6 | 1,064.3 |
| Barnacle | 3 | 6.608 | 647.7 | 501.0 | 146.1 | 785.2 |
| Stock median | | 3.579 | 1,064.3 | 955.9 | 107.6 | 1,064.3 |
| Barnacle median | | 6.608 | 647.7 | 501.0 | 146.1 | 785.2 |

The 30% reduction comparator from this paired stock median requires at most 745.0 MiB at readiness.
Barnacle's median is below that diagnostic comparator by 97.3 MiB.
Its median startup peak is 279.1 MiB lower than stock.
Barnacle's startup took longer in these trials.
Its file-backed charges varied substantially.
The readiness comparison does not qualify the warmed program memory target.

## Idle reload results

Keep main and bytecode fixed.
Start from daily v28187 and replace it with v28197 inside the private trial directory.
Check the initial exact version, the `RELOADING` response, and the exact activated version.
All six daemons activated the replacement without an OOM failure.
Sample settled memory ten seconds after activation.

| Daemon | Repetition | Startup (s) | Activation (s) | Settled current | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Stock | 1 | 3.517 | 3.556 | 1,079.5 | 971.4 | 107.6 | 1,079.5 |
| Barnacle | 1 | 5.342 | 4.990 | 683.8 | 529.5 | 150.8 | 1,362.5 |
| Barnacle | 2 | 4.919 | 4.909 | 659.0 | 507.3 | 148.0 | 1,390.3 |
| Stock | 2 | 3.538 | 3.597 | 1,036.3 | 971.4 | 64.3 | 1,073.1 |
| Stock | 3 | 3.518 | 3.560 | 1,086.7 | 971.4 | 114.8 | 1,086.8 |
| Barnacle | 3 | 4.792 | 4.819 | 529.2 | 520.4 | 4.7 | 1,364.6 |
| Stock median | | 3.518 | 3.560 | 1,079.5 | 971.4 | 107.6 | 1,079.5 |
| Barnacle median | | 4.919 | 4.909 | 659.0 | 520.4 | 148.0 | 1,364.6 |

The next table shows stage medians.
The sampled reload peak is distinct from the cgroup lifetime peak.

| Daemon | Stage | Current | Anonymous | File-backed | Lifetime peak |
| --- | --- | ---: | ---: | ---: | ---: |
| Stock | Ready | 1,071.0 | 955.9 | 114.8 | 1,071.0 |
| Stock | Reload begin | 1,048.6 | 955.9 | 92.4 | 1,071.0 |
| Stock | Reload active peak | 1,079.5 | 970.5 | 107.6 | 1,079.5 |
| Stock | Activation | 1,079.5 | 971.4 | 107.6 | 1,079.5 |
| Stock | Settled | 1,079.5 | 971.4 | 107.6 | 1,079.5 |
| Barnacle | Ready | 648.6 | 499.5 | 148.0 | 786.1 |
| Barnacle | Reload begin | 626.2 | 499.5 | 125.7 | 786.1 |
| Barnacle | Reload active peak | 1,361.7 | 1,174.2 | 186.7 | 1,361.7 |
| Barnacle | Activation | 675.3 | 520.3 | 150.8 | 1,364.6 |
| Barnacle | Settled | 659.0 | 520.4 | 148.0 | 1,364.6 |

The median lifetime peak excess for Barnacle is 285.1 MiB, or 26.4%.
The highest Barnacle peak was 1,390.3 MiB, leaving 145.7 MiB under the hard limit.
Barnacle's serial reload must retain the validated old generation until the replacement validates.
This memory diagnostic does not establish live-update behavior under traffic.

[Raw stage samples](current-memory-stages.csv) contain all 48 stage observations from the committed summarizer.

## Platform and reproduction

The uninstrumented candidate came from commit `487b6f22f5e0efb1ef2405424453356f282f285a`.
Build the release, committed `stock_profile`, and `compat_oracle` offline using Rust and Cargo 1.99.1.
The build and runtime image IDs match the [pinned images](ready-memory.md#platform-and-inputs).

The Debian 13 arm64 runtime contains stock clamd `1.4.3+dfsg-1`.
The guest used Linux `7.2.12-orbstack-00394-gbecdd6130068` and cgroup v2.
Both scanner and driver use CPU 0 and zero swap.
The scanner has a 1,536 MiB hard limit and the separate driver has a 512 MiB hard limit.
Neither has a `memory.high` limit.
No container uses privileged mode or external network access.
Use private archive copies and fresh disposable containers.
Do not flush host or guest cache pages.

Use the same four [archive pins](idle-reload-memory.md#inputs-and-method).
The committed idle preparation verified the four hashes and stock verified all four archive signatures.
The readiness directory contains the same verified later snapshot and an empty unused corpus placeholder.
The preparation does not extract signed rule members.
All twelve measured pass reports were empty.
All 47 source and private trial archive hash checks passed after the measurements.
The local Docker API initially stalled before trial preparation.
No timed trial started until the API recovered.

| Artifact | SHA-256 |
| --- | --- |
| Release Barnacle | `4320e427fe6cdf0cc0d9ea6e463c25cb73d3ab3fcb2308fd363373da92a4994e` |
| Committed memory driver | `3377dfb02fda4507b3ac68a994942c80f42ccbdad615941f195b0639d756cbb4` |
| Compatibility oracle | `1046962ef8f474d779a4219a3c8e7da98bc68c95cffb9b4f01ba32e99aa4e234` |
| Memory configuration | `31b17e086c0d9c4e2ec732f1e26164467f8e3dc7092b0a4d841021e46db2eacf` |
| Compatibility configuration template | `59b4205b7e3b47ed4c9b6d015c33b22fcb08667893f2ddf7a8b2953d5f5c0294` |
| Cargo.lock | `5a29f6cc10135d1f95059af14a348cdfc777d885e247b8affa5e226721059abd` |

Run the committed [Docker harness](../../scripts/bench/stock_profile_docker/README.md) in ready-pair and idle-pair modes.
Collect medians only from three complete matching repetitions per engine.
Stop on a failed trial without raising its memory limit.

## Current release preflight

Rerun the existing [release oracle](full-daemon-preflight.md#reproduce-the-preflight) with main v63, daily v28187, and bytecode v339.
Use the same harmless built-in fixtures, configuration, and pinned package versions.
All four stock packages reported `1.4.3+dfsg-1`.
Each capture runs separately as an ordinary user on CPU 0 with a 2 GiB hard limit and zero swap.
The preflight does not measure scan performance.

| Command | Exit status | Result |
| --- | ---: | --- |
| `record` | 0 | Fresh stock reference |
| `compare` | 0 | Exact committed reference |
| `check` | 1 | Full equivalence failed |
| `check-partial` | 0 | Exact partial contract |

| Profile | Observation | Exact stock | Expected incomplete |
| --- | --- | ---: | ---: |
| Local | Raw INSTREAM | 4 | 1 |
| Local | Wire | 5 | 1 |
| Local | clamdscan | 6 | 2 |
| Official | Raw INSTREAM | 1 | 4 |
| Official | Wire | 5 | 1 |
| Official | clamdscan | 1 | 7 |
| Total | | 22 | 16 |

The fresh stock JSON was byte-identical to the [committed reference](../compat-reference.json).
Both candidate reports were byte-identical to each other and the [previous preflight report](full-daemon-preflight-candidate.json).
The stock report SHA-256 is `299c382ca2ae3a48c62273fe52a605b8375ddc42ecd3873a6a5719aa0e8daaf3`.
The candidate report SHA-256 is `320eec3a792e6ecd6e85478709078dd396acf38181364c6b015beb45fe26cbd7`.

The full release detection gate still fails.
The partial comparison confirms these exact incomplete responses.
They do not count as clean verdicts.
No full-daemon throughput, warm scan memory, or live-update workload under traffic ran.
Keep stock authoritative and issue [#12](https://github.com/yavosh/barnacle/issues/12) open until the [release criteria](../clamd-roadmap.md#release-criteria) pass.

The [section sharing experiment](section-sharing-experiment.md) found substantial exact partition overlap but rejected adoption after repeated reload measurements.

The [pre-logical trim diagnostic](reload-build-trim.md) rejected an additional serial reload trim after attributing the earlier section peak.

The [local Depot upload preflight](depot-upload-preflight.md) checks real service quarantine, fail-closed behavior, and an authoritative stock retry.
