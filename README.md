<img src="docs/assets/barnacle-logo.svg" alt="Barnacle logo" width="64" height="64">

# Barnacle

Barnacle is an independent Rust implementation of `clamd`, the ClamAV scanning daemon.
The goal is a drop-in replacement that works with existing clients, configuration, and ClamAV signature databases.
Barnacle builds as a single executable. It aims to use less memory while matching stock scan throughput and p95 latency.

Barnacle can report findings from whole-file hashes, body patterns, logical signatures, and selected archive and file checks.
Findings use the ClamAV signature name. Scans that require unsupported coverage return an incomplete-scan error.
Use stock `clamd` for production scan verdicts while the gaps below remain. [Body signature coverage](docs/body-patterns.md)

## Current gaps

| Area | Remaining work | Tracking |
| --- | --- | --- |
| Official signature databases | Barnacle loads file type, mail URL, PE certificate, and optional PUA rules from verified archives. Official-feed scans still report incomplete coverage. Additional URL formats remain open. | [Auxiliary signatures and precedence](https://github.com/yavosh/barnacle/issues/10) |
| Logical signatures, bytecode, and heuristics | Verify the remaining logical rules, bytecode hooks, and heuristic outcomes against the pinned ClamAV feed. | [Logical signatures](https://github.com/yavosh/barnacle/issues/3) · [Bytecode and heuristics](https://github.com/yavosh/barnacle/issues/4) |
| Executable unpacking | Test more UPX releases and compiler outputs. Match stock handling of unusual UPX streams and add the remaining PE unpackers. | [UPX releases](https://github.com/yavosh/barnacle/issues/24) · [Compiler coverage](https://github.com/yavosh/barnacle/issues/25) · [Other unpackers](https://github.com/yavosh/barnacle/issues/26) · [UPX stream handling](https://github.com/yavosh/barnacle/issues/27) |
| Database updates | Barnacle authenticates CVD and CLD inputs. Verify later signed generations, nested scans during reload, and live-update resource peaks. | [Database generation updates](https://github.com/yavosh/barnacle/issues/11) |
| Production qualification | Test existing clients and Depot upload flows. Measure full-daemon memory, throughput, and p95 latency against stock. | [Release qualification](https://github.com/yavosh/barnacle/issues/12) · [Release criteria](docs/clamd-roadmap.md#release-criteria) |

Follow detailed compatibility and overall release readiness in the project tracker. [Compatibility matrix](docs/compatibility-matrix.md) · [Drop-in replacement](https://github.com/yavosh/barnacle/issues/5)

## Build and test

Build and test the executable with `cargo build --release --locked` and `cargo test --locked`.
Run a private daemon with `barnacle serve --foreground --config-file /path/to/clamd.conf`. [Daemon guide](docs/daemon.md)
See the [offline matcher guide](docs/whole-file-hashes.md), [benchmark protocol](docs/hash-baseline.md), and [measured results](docs/hash-benchmark-results.md).

Use the [Rust compatibility runner](docs/compatibility/replay.md) to compare a candidate daemon with the pinned Debian clamd.

The [stock memory profile](docs/stock-memory-profile.md) measures clamd during scans and reloads and compares signature-family storage costs.

## License

Barnacle is licensed under the [MIT License](LICENSE). [Licensing and provenance](docs/licensing.md)
