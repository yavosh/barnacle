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

The experimental Stage 1 candidate runs official generations through the scanner.
[Document findings](docs/document-stage-audit.md#immediate-findings-from-signed-generations) require verified stage order on one of two pinned archive profiles.
Other document outcomes remain incomplete.
Only a verified release with the [reviewed local text profile](docs/coverage-gates.md#local-text-scope) can report a completed clean scan.
Signed-generation misses remain incomplete.
The [coverage gate evidence](docs/coverage-gates.md) is not complete. Do not deploy this candidate.
Use stock `clamd` for production scan verdicts while the gaps below remain.
See the [compatibility matrix](docs/compatibility-matrix.md) for qualified features and the [body signature coverage](docs/body-patterns.md).

## Current gaps

| Area | Remaining work | Tracking |
| --- | --- | --- |
| Signature coverage | Official finding qualification remains incomplete. Full-feed detection and precedence parity remain unverified. | [Auxiliary signatures and precedence](https://github.com/yavosh/barnacle/issues/10) · [Coverage gates](https://github.com/yavosh/barnacle/issues/102) |
| Bytecode and heuristics | Full-feed bytecode and heuristic parity remain unverified. | [Bytecode and heuristics](https://github.com/yavosh/barnacle/issues/4) · [Drop-in replacement](https://github.com/yavosh/barnacle/issues/5) |
| Executable unpacking | Ordinary UPX 3.96, 4.2.4, and 5.3.1 fixtures match stock. MSVC and Delphi toolchains are unavailable in the current test environment. Other unpackers and UPX stream handling remain open. | [Qualified UPX releases](https://github.com/yavosh/barnacle/issues/24) · [Compiler coverage](https://github.com/yavosh/barnacle/issues/25) · [Other unpackers](https://github.com/yavosh/barnacle/issues/26) · [UPX stream handling](https://github.com/yavosh/barnacle/issues/27) |
| Production qualification | Qualify full-feed detection parity before measuring full-daemon memory, throughput, and p95 latency. Test existing clients and Depot upload flows in staging, including rollback. | [Release qualification](https://github.com/yavosh/barnacle/issues/12) · [Release criteria](docs/clamd-roadmap.md#release-criteria) |

Follow detailed compatibility and overall release readiness in the project tracker. [Compatibility matrix](docs/compatibility-matrix.md) · [Drop-in replacement](https://github.com/yavosh/barnacle/issues/5)

## Current evidence

The December 5, 2026 comparison measured median cgroup readiness memory of 647.7 MiB (Barnacle) and 1,064.3 MiB (stock).
Barnacle used 39.1% less memory at readiness.
Median idle reload lifetime peak was 1,364.6 MiB for Barnacle and 1,079.5 MiB for stock.
The release preflight matched 22 stock outcomes and returned 16 expected incomplete responses.
Full equivalence still fails.
These diagnostics do not qualify warm scan memory, throughput, or production release readiness. [Current comparison report](docs/benchmarks/current-memory-comparison.md)

## Build and test

Build and test the executable with `cargo build --release --locked` and `cargo test --locked`.
Run a private daemon with `barnacle serve --foreground --config-file /path/to/clamd.conf`. [Daemon guide](docs/daemon.md)
See the [offline matcher guide](docs/whole-file-hashes.md), [benchmark protocol](docs/hash-baseline.md), and [measured results](docs/hash-benchmark-results.md).

Use the [Rust compatibility runner](docs/compatibility/replay.md) to compare a candidate daemon with the pinned Debian clamd.

The [stock memory profile](docs/stock-memory-profile.md) includes the December 2026 container refresh and the original fresh-guest measurements.

## License

Barnacle is licensed under the [MIT License](LICENSE). [Licensing and provenance](docs/licensing.md)
