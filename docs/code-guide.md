# Rust code guide

Use these patterns when changing Barnacle's Rust code. Follow the repository's development and review rules. [Repository instructions](../AGENTS.md)

## Types and errors

- Use enums for distinct outcomes. Preserve the difference between a matcher miss, a finding, and an incomplete scan.
- Use `Option` for expected absence and `Result` for failures the caller needs to handle. Use `?` to propagate errors.
- Preserve error kinds for I/O failures, malformed input, unsupported features, and cancellation. Add context where it identifies the failing file or rule.
- Use private fields and checked constructors when a type represents validated data. Give each API the narrowest visibility its callers need.

[Scan outcomes](../src/objects.rs) · [Rust error handling](https://doc.rust-lang.org/book/ch09-00-error-handling.html) · [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/checklist.html)

## Parsing and scan limits

- Accept `&[u8]` when the caller already owns the bytes. Allocate when the result needs its own storage.
- Check offsets and lengths before slicing. Propagate a failed bounds check according to the parser's error contract.
- Stream large inputs in bounded chunks. Check cancellation during long reads, copies, and decode loops.
- Keep unsafe code scoped to the operation. Document why its safety assumptions hold, including how a memory map's backing file stays immutable.

Use checked arithmetic and slice access together for byte ranges.
The helper returns `None` when the range overflows or extends past the input.

```rust
fn bytes_at(input: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    let end = offset.checked_add(len)?;
    input.get(offset..end)
}
```

## Modules and database generations

- Reuse existing parser, matcher, and index types where their contracts fit. Keep parsing, traversal, and signature lookup focused on their own responsibilities.
- Keep scan rules immutable once a database generation is active. Give each scan one generation for its lifetime.
- Build and validate a replacement generation before activating it. Preserve the active generation if validation fails.

[Database generation and scan entry point](../src/daemon/engine.rs) · [Object traversal](../src/objects.rs)

## Tests and pull requests

- Use a `#[cfg(test)]` child module to test private behavior. Move large test suites into a separate `tests.rs` in the module directory.
- Put tests that exercise daemon commands and replies in `tests/`. Use small, harmless fixtures.
- For detection changes, compare verdicts, signature names, and errors against the pinned stock ClamAV profile. Cover limits and competing rules when they affect the change.
- Before opening a PR, check changed Rust modules for large inline test suites. Run the repository checks from its root.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

[Daemon engine tests](../src/daemon/engine/tests.rs) · [Compatibility matrix](compatibility-matrix.md) · [Rust test organization](https://doc.rust-lang.org/book/ch11-03-test-organization.html) · [Clippy](https://doc.rust-lang.org/clippy/)

## Performance

- Measure performance on the relevant workload. Record throughput, p95 latency, and memory use together.
- Use the same inputs and concurrency for comparisons. Include file-backed pages in memory measurements.
- Measure allocation and copying costs before optimizing a hot path.

[Barnacle release criteria](clamd-roadmap.md#release-criteria) · [Rust Performance Book](https://nnethercote.github.io/perf-book/)
