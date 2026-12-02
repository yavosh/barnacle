# Body signatures

Barnacle compiles the extended body signatures in the pinned ClamAV feed.
Stock clamd remains authoritative for complete upload verdicts. [Daemon behavior](daemon.md#scan-results)

## Reference inventory

The reference uses Debian ClamAV `1.4.3+dfsg-1`, functionality level 213, and default detection settings with PUA disabled.
The archive versions are main 63, daily 28187, and bytecode 339. [Archive digests and verification](whole-file-hashes.md#reproduce-the-pinned-generation)

| Source | Records | Outside functionality level | Ignored | Active |
| --- | ---: | ---: | ---: | ---: |
| main.ndb | 101,587 | 161 | 6 | 101,420 |
| daily.ndb | 324 | 0 | 0 | 324 |

Both Barnacle and the pinned stock scanner loaded **101,744 active records** from these sources.
The table counts each feature once per active record. One record can use several features.

| Pattern feature | main.ndb | daily.ndb |
| --- | ---: | ---: |
| Literal pattern | 90,457 | 174 |
| Masked bytes or nibbles | 3,242 | 45 |
| Alternatives | 800 | 7 |
| Brace gaps | 5,294 | 72 |
| Unbounded star gaps | 4,673 | 63 |
| Bracket ranges | 263 | 0 |
| Floating offsets | 517 | 6 |

Active rules use unrestricted, absolute, end-relative, entry-point, and section offsets.
The targets include generic bytes, PE, OLE2, HTML, mail, graphics, ELF, normalized text, Mach-O, PDF, Flash, and Java.
Run the inventory on the extracted database directory for exact counts by target and offset, and each source's SHA-256.
It reads the daily ignore lists before compiling the daily and main rules.

```sh
cargo run --release --locked --example body_inventory -- "$extracted_db"
```

The daemon benchmark uses the complete body database and a harmless local marker.
It reports cgroup memory, startup peaks, throughput, and p95 on one vCPU. [Measured results and workload](body-benchmark.md)

## Match one object

`BodyIndex::scan` emits a rule ID and a half-open byte range for each occurrence.
Callers can count occurrences by rule ID. Offsets are relative to the supplied object.
`BodyIndex::first_match` returns the winning name for that object.
Local names use the stock `.UNOFFICIAL` suffix. Unsupported active syntax reports the source file and line.

`ObjectContext::raw` identifies the outer object. Use `ObjectContext::typed` when a parser supplies a normalized or extracted object.
Every object needs its own context and offset calculations. [Object extraction work](https://github.com/yavosh/barnacle/issues/9)

## Compare with stock

Run the Rust tests inside the pinned Debian environment. The daemon comparisons use harmless local signatures and private Unix sockets.
They check signature names, offset boundaries, competing matches, read boundaries, and occurrence counts.
The archive test loads the verified generation and checks its active rule count. [Reference environment](compatibility/replay.md)

```sh
BARNACLE_CVD_DIR="$snapshot_dir" cargo test --release --locked --all-targets -- --include-ignored
```

The matcher uses the ClamAV body pattern and extended offset formats.
[Body signature format](https://docs.clamav.net/manual/Signatures/BodySignatureFormat.html) · [Extended signatures](https://docs.clamav.net/manual/Signatures/ExtendedSignatures.html)

## Legacy content signatures

Local `.db` files use `name=pattern` records with generic targets and unrestricted offsets.
They share the extended body matcher and retain stock load order alongside `.ndb` records.
The loader skips comments and disabled `name==pattern` rows. Disabled rows do not count toward the inventory.
Ignore rules match the name or the MD5 digest of the original database row.
`PhishingSignatures` filters extended database names but not legacy `.db` names.
Malformed records and empty databases fail to load.
Paired daemon tests cover harmless literal and bounded-gap patterns, ignores, disabled rows, mixed-format winners, and these scan options.
[Legacy content tests](../tests/legacy_body_profile.rs)

### Self-protection signatures

Local `.sdb` files use the extended body signature format.
At least one active SDB rule selects the early raw scan for the database generation.
The same body, hash, and logical matchers run before file type parsers, even for HTML.
The early scan uses the classified object type without embedded raw type recognition.
The remaining enabled parsers and child scans still run after a miss.
The ordinary late raw scan does not repeat. The final binary pass remains separate.
An SDB file with only ignored or ineligible records leaves the usual scan order unchanged.
Paired controls cover stored ZIP precedence, compressed ZIP child scans, ordinary HTML, and file allowlists.
Both engines also agree on active and ineligible SDB controls with daily v28187 and v28197 attached.
Production official-feed scans remain incomplete. The comparison uses the existing test-only matcher.

```sh
BARNACLE_CVD_DIR="$snapshot_dir" BARNACLE_LATER_DAILY_CVD="$later_daily" cargo test --release --locked --bin barnacle stock_self_protection_across_generations -- --ignored
```
Unclassified maps retain conservative raw admission. Other format and bytecode-hook interactions remain unqualified.
[Self-protection tests](../tests/self_protection_profile.rs)

## Local logical signatures

Local `.ldb` rules can combine extended patterns with Boolean expressions, occurrence counts, and distinct subsignature counts.
The loader applies functionality levels and ignore rules. It supports `Target`, `FileSize`, `Container`, `EntryPoint`, `NumberOfSections`, and `Intermediates`.
Executable conditions use the parsed PE, ELF, or Mach-O layout. The entry point is a file offset.
`Container:CL_TYPE_ANY` selects root objects. A named container selects children with that parent type.

`Intermediates` checks the ancestor chain in outer-to-inner order.
Normalized layers count toward depth. Named types select non-normalized ancestors.
`CL_TYPE_ANY` adds one required level. Named types consume one visible ancestor each.

Barnacle supports the pinned feed's graphics, PDF, script, and ZIP `HandlerType` rules.
A matching handler can scan the same bytes as a typed child before later logical rules run.
The child retains the original type as a parent and counts against scan limits.
When stock has no reference digest, including with `DisableCache yes`, it reports the handler's name.
Stock also reports the handler's name when the digest matches the last handler's digest in the scan.
If a limit denies the rescan, the raw logical pass ends. A later stage can still report a finding.
For an aliases configuration in the ASCII text class, the rescan retains stock's `CL_TYPE_POSIX_TAR` parent type.

PE logical rules can require `IconGroup1`, `IconGroup2`, or both.
When a rule requires both groups, one `.idb` row must satisfy both conditions.
Group names are case-sensitive. `*` selects any group in that column.
Barnacle reads grouped bitmap icons only after the rule's content and other metadata match.
`MaxIconsPE` defaults to 100. Stock treats zero as one and still checks icon groups with `ScanPE no`.
If an unsupported bitmap layout prevents a decision, Barnacle reports an error for the affected rule.
[Paired PE icon tests](../tests/logical_pe_icons.rs)

The `VI` offset matches the start of a Unicode key in a PE version resource.
Body patterns check each part at a key offset. The PCRE matcher uses the entire executable subject.

The matcher supports ASCII case folding (`i`), wide bytes (`w`), ASCII with wide bytes (`a`), and fullword boundaries (`f`).
Case folding applies to literal letters. Wide patterns still measure offsets and brace gaps in bytes.
ASCII and wide variants share a logical subsignature ID. Two single-part variants at the same start count once.
Fullword checks run inside the pattern matcher. For multipart patterns, they check the outer edges.
Patterns support single-arm groups and trailing empty arms after preceding atoms.

Byte comparisons read binary integers or numeric text at a signed offset from a matched body pattern.
They use the latest match offset and run at the end of each scan window, before PCRE.

Image fuzzy rules compare an eight-byte hash for BMP, GIF, JPEG, PNG, and TIFF.
Barnacle computes the hash once for each eligible image and uses exact matches.
Both `ScanImage` and `ScanImageFuzzyHash` must be enabled.
A fuzzy hash can trigger PCRE. The two options default to enabled.
Barnacle checks decoded pixel buffers and resizing against a 64 MiB budget.
The Rust reference tests matched 17 stock hashes, including transparent and 16-bit fixtures.

PCRE subsignatures run after the indexed patterns for the current scan object.
A trigger can use occurrence counts from earlier patterns and PCRE subsignatures.
Exact offsets rebase the regex subject. Shifted offsets bound the reported match start. The `e` flag bounds the subject itself.
Global matching advances after an empty match.

The daemon uses the pinned reference defaults for `PCREMatchLimit` (100,000), `PCRERecMatchLimit` (2,000), and `PCREMaxFileSize` (100 MiB).
Match and depth limits stop the current regex. The size limit skips PCRE on larger objects.
Barnacle caps PCRE backtracking heap use at 8 MiB per scan object and reports exhaustion as an error.
Most regex programs poll for cancellation while matching.
Programs that exceed PCRE2's compiled size limit with polling enabled retry compilation and poll before and after matching.

On the tested raw objects, stock tries extended body rules, whole-file hashes, and then logical rules.
A target-specific logical rule wins over a generic rule. Within the selected target, the first matching record wins.
Logical rules receive each new object's context, including extracted children and normalized views.
In an unmapped script view, absolute offsets use normalized bytes and `FileSize` uses the source length.
Mapped script views use the normalized length and inherit the source's container.

The Rust tests compare exact named results on local rules with pinned Debian clamd 1.4.3+dfsg-1.
They cover overlap, duplicate subsignatures, count limits, compressed ZIP contents, normalized text, and competing matches.

```sh
cargo test --locked --test logical_signatures -- --include-ignored
```

With PUA disabled, stock loads 312,303 logical records from the pinned `main.ldb` and `daily.ldb`.
The inventory applies the pinned functionality level and ignore lists.
It counts 1,459,845 extended patterns, 1,208 PCRE subsignatures, 111 image fuzzy hashes, and one byte comparison.
PCRE appears in 1,186 records. Group counts appear in 3,724 records.
The inventory counts each expression feature once per eligible record. A record can use several features.
Reproduce the expression and target counts from the verified snapshot.

```sh
python3 -B scripts/logical_inventory.py "$snapshot_dir"
```

| Expression feature | Records |
| --- | ---: |
| AND (`&`) | 306,612 |
| OR (`\|`) | 8,907 |
| Parenthesized group | 9,703 |
| Equal count (`=`) | 180 |
| Greater-than count (`>`) | 4,143 |
| Less-than count (`<`) | 13 |
| Distinct subsignature count (`,`) | 3,678 |

Barnacle compiled all 1,186 PCRE-bearing records in one local index on macOS.
The test preserved offsets, triggers, and sibling patterns and replaced the rule names.

| Target attribute | Records |
| --- | ---: |
| `FileSize` | 1,298 |
| `Container` | 2,234 |
| `NumberOfSections` | 44 |
| `HandlerType` | 11 |
| `Intermediates` | 1 |
| `IconGroup1` | 52 |
| `IconGroup2` | 28 |

The target inventory includes these eligible records.

| Target | Records |
| --- | ---: |
| Generic | 3,026 |
| PE | 297,076 |
| OLE2 | 5,212 |
| HTML | 389 |
| Mail | 177 |
| Graphics | 60 |
| ELF | 4,033 |
| Normalized text | 768 |
| Mach-O | 1,311 |
| PDF | 128 |
| Flash | 94 |
| Java | 29 |

Patterns use absolute, end-of-file, entry-point, section, and PE version-info offsets.
Unsupported active subsignatures, offsets, and target attributes fail loading with a source location.
The generation loader verifies the pinned CVD digests before reading the logical and icon members.
The verified snapshot test loads all 312,303 eligible logical records and 222 icon records into one generation.
The loaded logical index and pinned clamd both name the local control `MixedLogical.UNOFFICIAL`.

### Verified-generation comparisons

The [verified archive test](../src/daemon/engine/tests.rs) attaches all three pinned archives and four local logical rules.
It tests the scan pipeline behind the official-generation gate without changing production behavior.
The stock comparison uses Debian 13 arm64 clamd `1.4.3+dfsg-1`, the same archives and local rules, and its default detection settings.
Both use `MaxScanSize 1024`, `AlertExceedsMax yes`, and the default cache setting.

| Control | Stock clamd | Barnacle test pipeline |
| --- | --- | --- |
| Raw receipt matching two logical rules | `MixedLogical.UNOFFICIAL` | Same finding |
| Receipt matching a body and logical rule | `MixedBody.UNOFFICIAL` | Same finding |
| Uppercase text with repeated spaces | `MixedNormalizedLogical.UNOFFICIAL` | Same finding |
| Gzip child with two receipt occurrences | `MixedNestedLogical.UNOFFICIAL` | Same finding |
| Gzip child with one receipt occurrence | OK | Incomplete |
| Both nested controls without the gzip parent | OK | Incomplete |

Run the verified generation tests serially and the paired logical tests in the pinned reference environment.

```sh
BARNACLE_CVD_DIR="$snapshot_dir" cargo test --release --locked --bin barnacle verified_archive -- --ignored --test-threads 1
cargo test --release --locked --test 'logical_*' -- --include-ignored
```

The five logical integration suites cover expression counts, offsets, PCRE, ancestry, byte comparisons, image hashes, and PE icons.
Unsupported active syntax fails the load with its source location.
Missing executable layout cannot satisfy an entry-point or section-count condition.
When missing match evidence makes the winning rule uncertain, Barnacle reports an error rather than a clean verdict.

One Linux ARM64 run with one CPU, 2 GiB RAM, and no swap measured 599 MiB at readiness and 718 MiB peak during startup.
A serial reload peaked at 1,231 MiB. The cgroup measurements include file-backed pages.

Official database scans still report incomplete coverage until the remaining detection families and precedence are qualified. [Bytecode and heuristics](https://github.com/yavosh/barnacle/issues/4) · [Auxiliary signatures](https://github.com/yavosh/barnacle/issues/10)

### Local benchmark

One Linux ARM64 CPU, 2 GiB, four INSTREAM clients, and the cache disabled.
Each of three runs issued 16,384 scans against a 64 KiB fixture and 1,025 local rules.
All replies named the same expected signature. The table shows medians from `59d09eb` and Debian clamd `1.4.3+dfsg-1`.

| Rules | Scanner | Scans/s | p95 | Peak cgroup memory |
| --- | --- | ---: | ---: | ---: |
| Exact body | Barnacle | 48,567 | 0.136 ms | 4.52 MiB |
| Exact body | Stock clamd | 5,486 | 1.464 ms | 6.68 MiB |
| Case-insensitive logical | Barnacle | 46,307 | 0.145 ms | 3.95 MiB |
| Case-insensitive logical | Stock clamd | 3,387 | 2.471 ms | 11.63 MiB |
| Triggered PCRE | Barnacle | 45,580 | 0.150 ms | 4.59 MiB |
| Triggered PCRE | Stock clamd | 2,984 | 2.867 ms | 11.75 MiB |

The exact-body build before modifiers (`89e7140`) reached 48,631 scans/s at 0.137 ms p95.
[Raw results](benchmarks/logical-local.csv)

### Supported pinned subset

Both daemons loaded the same 312,081 eligible logical records and one harmless local PCRE rule.
The benchmark used the earlier 312,081-record subset. Both daemons used the same pinned ignore lists.
Each one-CPU, 2 GiB trial used four INSTREAM clients and issued 1,024 scans of a 64 KiB binary.
A padded fixture used repeated punctuation. A varied fixture replaced that padding with changing bytes.
Every reply named the local PCRE rule. The table shows medians of three trials.

| Fixture | Scanner | Scans/s | p95 | Peak cgroup memory |
| --- | --- | ---: | ---: | ---: |
| Padded | Barnacle before seed change (`10ef879`) | 854 | 18.003 ms | 497.21 MiB |
| Padded | Barnacle | 3,698 | 1.909 ms | 496.06 MiB |
| Padded | Stock clamd | 1,090 | 8.023 ms | 722.39 MiB |
| Varied | Barnacle before seed change (`10ef879`) | 1,897 | 3.698 ms | 497.42 MiB |
| Varied | Barnacle | 1,804 | 4.269 ms | 496.40 MiB |
| Varied | Stock clamd | 1,389 | 6.294 ms | 722.46 MiB |

The seed selector now prefers a byte change within the required literal.
This removed repeated candidate checks on the padded fixture. [Raw results](benchmarks/logical-supported-feed.csv)

### Complete logical and icon tables

Both daemons loaded the same 312,303 eligible logical records, 222 icon records, and pinned ignore lists.
Each workload added one local logical control. The PE workload also added one local icon record.
The stock loader reported 312,526 signatures for the PCRE profile.
Each trial ran in a fresh Linux ARM64 container with one CPU, 2 GiB RAM, and no swap.
Four INSTREAM clients issued 1,024 requests with `DisableCache yes`.
Every reply named `Workspace.Reference.UNOFFICIAL`.

The padded and varied 64 KiB inputs use a PCRE control. The 5 KiB PE fixture uses a 32-pixel icon and an icon-group control.
The table shows the median of three trials per workload for `a209637` and Debian clamd `1.4.3+dfsg-1`.
Throughput and p95 measure client requests after daemon startup. Peak cgroup memory includes startup and charged file-backed pages.

| Fixture | Scanner | Scans/s | p95 | Peak cgroup memory |
| --- | --- | ---: | ---: | ---: |
| Padded binary | Barnacle | 3,628.39 | 2.000 ms | 495.07 MiB |
| Padded binary | Stock clamd | 1,040.18 | 8.638 ms | 723.33 MiB |
| Varied binary | Barnacle | 1,736.14 | 4.237 ms | 494.56 MiB |
| Varied binary | Stock clamd | 1,266.91 | 6.954 ms | 722.89 MiB |
| PE icon | Barnacle | 2,640.63 | 2.864 ms | 493.34 MiB |
| PE icon | Stock clamd | 80.84 | 59.287 ms | 1,335.94 MiB |

A separate one-trial check used the [Rust PE fixture generator](../tests/common/pe_icons.rs) with the same icon.
Barnacle reached 2,632 scans/s at 2.675 ms p95. Stock reached 85 scans/s at 56.885 ms p95.
The benchmark used the default `ScanPE yes` setting. [Raw measurements](benchmarks/logical-full-feed.csv)
