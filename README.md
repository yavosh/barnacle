<img src="docs/assets/barnacle-logo.svg" alt="Barnacle logo" width="64" height="64">

# Barnacle

Barnacle is an independent Rust implementation of `clamd`, the ClamAV scanning daemon.
The goal is a drop-in replacement that works with existing clients, configuration, and ClamAV signature databases.
Barnacle builds as a single executable. It aims to use less memory while matching stock scan throughput and p95 latency.

## Current implementation

The compatibility reference is Debian 13 arm64, with ClamAV 1.4.3+dfsg-1.

- The daemon supports tested Unix and TCP clients, command framing, session handling, reloads, and local logging.
- Whole-file hashes, body patterns, and logical signatures report ClamAV signature names. Selected bytecode, heuristic, and object checks also produce findings.
- The daemon authenticates CVD and CLD archives and validates each generation. Failed reloads preserve the active generation.
- Paired tests cover legacy patterns and metadata, PE import hashes, OpenIOC, and selected YARA and CUD formats.

Scans that require unsupported coverage return an incomplete-scan error.
Use stock `clamd` for production scan verdicts while the gaps below remain.
See the [compatibility matrix](docs/compatibility-matrix.md) for qualified features and the [body signature coverage](docs/body-patterns.md).

## Current gaps

| Area | Remaining work | Tracking |
| --- | --- | --- |
| Signature coverage | Official-feed scans still report incomplete coverage. Remaining local formats, unsupported rule forms, and full-feed detection precedence need qualification. | [Auxiliary signatures and precedence](https://github.com/yavosh/barnacle/issues/10) |
| Bytecode and heuristics | Qualify remaining bytecode operations, hook interactions, and heuristic outcomes against the pinned feed. | [Bytecode and heuristics](https://github.com/yavosh/barnacle/issues/4) |
| Executable unpacking | Ordinary UPX 3.96, 4.2.4, and 5.3.1 fixtures match stock. More compiler outputs and remaining PE unpackers need qualification. | [Qualified UPX releases](https://github.com/yavosh/barnacle/issues/24) · [Compiler coverage](https://github.com/yavosh/barnacle/issues/25) · [Other unpackers](https://github.com/yavosh/barnacle/issues/26) · [UPX stream handling](https://github.com/yavosh/barnacle/issues/27) |
| Production qualification | Test existing clients and Depot upload flows. Measure full-daemon memory, throughput, and p95 latency against stock. | [Release qualification](https://github.com/yavosh/barnacle/issues/12) · [Release criteria](docs/clamd-roadmap.md#release-criteria) |

Follow detailed compatibility and overall release readiness in the project tracker. [Compatibility matrix](docs/compatibility-matrix.md) · [Drop-in replacement](https://github.com/yavosh/barnacle/issues/5)

## Build and test

Build and test the executable with `cargo build --release --locked` and `cargo test --locked`.
Run a private daemon with `barnacle serve --foreground --config-file /path/to/clamd.conf`. [Daemon guide](docs/daemon.md)
See the [offline matcher guide](docs/whole-file-hashes.md), [benchmark protocol](docs/hash-baseline.md), and [measured results](docs/hash-benchmark-results.md).

Use the [Rust compatibility runner](docs/compatibility/replay.md) to compare a candidate daemon with the pinned Debian clamd.

The [stock memory profile](docs/stock-memory-profile.md) includes the December 2026 container refresh and the original fresh-guest measurements.

## License

Barnacle is licensed under the [MIT License](LICENSE). [Licensing and provenance](docs/licensing.md)
