# Run the Barnacle daemon

Build the service, compiler, and validator with one command. The release executable is `target/release/barnacle`.

```sh
cargo build --locked --release --bin barnacle
target/release/barnacle serve --foreground --config-file /path/to/clamd.conf
```

Barnacle reads external databases from `DatabaseDirectory`. Use `TemporaryDirectory` for the compiled index during startup and reload.
Keep FreshClam responsible for downloads. Barnacle accepts signed `main`, `daily`, and `bytecode` CVD and CLD archives with supported members and functionality levels.
For CVD inputs, Barnacle checks the outer signature. For both formats, it authenticates the signed `.info` manifest and checks each database member's SHA-256 and length.
If CVD and CLD versions coexist, Barnacle selects the newer header version. It selects CLD when versions are equal.
It authenticates the selected manifest before activation. An older CLD's manifest does not affect selection.
The daemon logs each loaded archive's version, functionality level, SHA-256, and index format after activation.
Paired tests cover compressed and uncompressed CLDs and switching between two signed bytecode versions. The historical test disables bytecode execution. [Update coverage](compatibility-matrix.md#database-coverage)
A live reload from daily v28187 to v28197 matched stock version replies and allowlist verdicts for both CVD and CLD inputs. [Reload verification](benchmarks/database-reload.md)
The Linux arm64 executable links to libc and the GCC runtime. It starts its own scanner and listeners.

For offline use, compile a local whole-file signature database and verify the resulting index.

```sh
target/release/barnacle build index.bhi local.hdb
target/release/barnacle validate index.bhi
```

## Service and clients

The default configuration path is `/etc/clamav/clamd.conf`. Barnacle accepts the packaged service's `--foreground=true` argument.
For a separate test installation, place the executable at `/usr/local/bin/barnacle`.
The [systemd drop-in](../packaging/systemd/barnacle.conf) selects that executable for the packaged `clamav-daemon.service`.
The existing socket unit supplies the listener. The service account needs database read access and a writable temporary directory.
For a private foreground instance, specify a separate configuration, socket, and runtime directory.

`PING` reports readiness after the initial generation validates. Each scan pins its generation.
For `INSTREAM`, the daemon selects the generation after accepting the final upload frame.
An unsuccessful reload leaves the previous generation active. Use `RELOAD` or SIGUSR2 to request a reload.
Use SIGHUP to reopen logs and SIGTERM to stop the service.

## Scan results

Barnacle can report a confirmed local whole-file or body signature with its stock name.
The daemon stages `INSTREAM` uploads and body-scan snapshots in memory up to 64 KiB. Larger inputs use private temporary files.
Each upload retains up to `StreamMaxLength` or one byte beyond `MaxFileSize`, whichever is smaller.
A zero `MaxFileSize` leaves `StreamMaxLength` as the storage limit.
The experimental Stage 1 candidate scans authenticated official generations and can report immediate findings.
It returns incomplete coverage for misses, traversal skips, deferred findings, and recorded limits or handler omissions.
The root size and tiny-file policies remain separate.
[Document findings](document-stage-audit.md#immediate-findings-from-signed-generations) require ordered evidence through the winning child, including earlier siblings.
Only the pinned archive-only profiles with caching disabled and a 25 MiB stream limit can publish these findings.
A database overlay, a different profile or an unsupported document path keeps the reply incomplete.
The [local text scope](coverage-gates.md#local-text-scope) admits only one reviewed hash database and short lowercase ASCII input.
A clean reply requires a complete matching traversal and an independently verified release.
No document or signed generation qualifies for a clean verdict.
See the [body signature inventory and comparison](body-patterns.md).
Set `ExtendedDetectionInfo yes` to include the file's MD5 and byte count in detection logs.
INSTREAM log entries identify the Unix connection or IPv4 peer. FILDES logs the resolved path when available.
A miss outside the approved scope, an unsupported detection stage, or an ambiguous winner produces an error.
With `AlertExceedsMax no`, scan-time expiry returns the incomplete-scan error.
Keep stock clamd authoritative for complete scan verdicts. An ordinary unmatched upload produces the following NUL-terminated reply.

```text
stream: Incomplete scan: unsupported detection coverage. ERROR
```

The unmodified Depot upload client reported the same local signature over Unix and TCP with Barnacle and stock clamd.
Both daemons returned the same size-limit error for a 1,025-byte upload with `StreamMaxLength 1K`.
Depot treated an incomplete Barnacle scan as an error. The reference clamd returned clean on that fixture.
During partial uploads, Depot preserved both context cancellation and deadline expiry. A subsequent ping succeeded on both transports.
The test used Depot revision `531704866a5d1881f23a4beb633dcdefb0da6bb9` in an isolated Debian 13 arm64 container.

## Verification

Run the ordinary Rust tests with `cargo test --locked --all-targets`.
Use the pinned Debian environment for the stock lifecycle, real signature archive, and systemd socket activation tests.
Set `snapshot_dir` to the directory containing the verified archives.
Set `cbc_fixture` to the pinned upstream CBC fixture. [Bytecode comparison](bytecode.md)
Set `historical_bytecode_cvd` to the signed version 19 CVD from the upstream reference tests. [Historical fixture](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/unit_tests/input/bytecode_sigs/bytecode.cvd)

```sh
BARNACLE_CVD_DIR="$snapshot_dir" \
BARNACLE_CBC_FIXTURE="$cbc_fixture" \
BARNACLE_HISTORICAL_BYTECODE_CVD="$historical_bytecode_cvd" \
  cargo test --locked --all-targets -- --include-ignored
```

The activation test invokes the packaged `systemd-socket-activate` launcher on a private Unix socket.
Both daemons accept the inherited listener and leave its path under launcher ownership.
The [compatibility matrix](compatibility-matrix.md) tracks command and option coverage.
The [replay guide](compatibility/replay.md) explains how to reproduce the comparison.
