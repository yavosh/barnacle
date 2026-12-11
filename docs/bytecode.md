# Bytecode requirements for the pinned ClamAV feed

The reference is Debian 13 ClamAV 1.4.3+dfsg-1 at functionality level 213.
The [effective configuration](compatibility/clamd-options.txt) enables bytecode in Auto mode.
It uses `TrustSigned`, disables unsigned bytecode, and sets a 10,000 ms timeout.

The following historical comparisons describe the original generation gate.
The [experimental Stage 1 candidate](coverage-gates.md) runs official matching through the production path.
Do not infer complete official-feed coverage or clean verdict qualification from these results.

## Signed archive

`sigtool --info` verified `bytecode.cvd` version 339.
The bytecode inventory reads only the [pinned archive](../src/bytecode.rs) from the recorded database generation.
It checks the SHA-256 before opening any tar member.

```sh
cargo run --locked --release --example bytecode_inventory -- /path/to/bytecode.cvd
BARNACLE_CVD_DIR=/path/to/snapshot cargo test --locked --lib matches_stock_archive_inventory -- --ignored
```

Stock `clambc --info` and `clambc --printbcir` provided independent hook and instruction counts.
Run those commands on each extracted CBC file with the pinned package.
Barnacle's inventory matches the stock instruction count and the exact opcode and host API sets.
Functionality-window eligibility here refers to the pinned engine level.

| Hook | Wire ID | Members | Engine-eligible |
| --- | ---: | ---: | ---: |
| Logical | 256 | 74 | 72 |
| PE unpacker | 257 | 6 | 6 |
| PDF | 258 | 2 | 2 |
| PE all | 259 | 2 | 2 |
| ELF unpacker | 261 | 1 | 0 |
| **Total** | | **85** | **82** |

All 10 format-6 members are eligible. Of 75 format-7 members, 72 are eligible.
Two logical modules expire at level 82. One ELF unpacker expires at level 119.
The eligible modules contain 115 functions and 15,034 instructions across 44 opcodes.
They declare 28 distinct host APIs. Output uses the one-based wire IDs.
Stock disassembly uses zero-based host API indices.

The opcode set includes arithmetic, comparisons, control flow, calls, and pointer and memory operations.
The host APIs include file reads, seeks, PE and PDF queries, extraction, and detection name reporting.
The inventory reports each opcode ID and API name with its ID.
It also checks the Rust compiler against every eligible module.
The compiler accepts all 82 eligible modules, including 72 logical modules, both PDF hooks, both `PE_ALL` hooks, and six `PE_UNPACKER` hooks.
The archive test loads those modules into one generation and verifies each hook count.
It also checks harmless PDF traversal with that generation using a test-only override of the official-feed gate.
The daemon loads CBC members from the exact verified bytecode archive when `Bytecode yes` is enabled.
It compiles the authenticated member bytes directly from memory.
Local CBC files still require `BytecodeUnsigned yes`.
`Bytecode no` skips CBC activation but still authenticates the pinned archive.
The existing CVD scan policy returns an incomplete verdict before executing any matcher, including these modules.
Full-feed verdict qualification depends on auxiliary coverage and match precedence. [Auxiliary coverage issue #10](https://github.com/yavosh/barnacle/issues/10)
[ClamAV bytecode format](https://docs.clamav.net/manual/Signatures/BytecodeSignatures.html) · [Stock hook definitions](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/bytecode_api.h#L63-L85)

## Harmless stock control

The upstream test CBC matches a plain-text marker at byte zero and calls `setvirusname`.
A one-byte prefix leaves the stream clean in each profile.
All profiles use a private stock clamd instance.

| Stock configuration | Marker verdict |
| --- | --- |
| Default, or explicit `BytecodeUnsigned no` | `stream: OK` |
| `Bytecode yes` and `BytecodeUnsigned yes`, with Auto or ForceInterpreter | `stream: BC.Clamav-Unit-Test-Signature FOUND` |
| `Bytecode no` and `BytecodeUnsigned yes` | `stream: OK` |

The fixture SHA-256 is `36d282680ef43be4eb5fc1aec95b6d262460c3a5ffb2563a280a35dbe64bc8b3`.
[Pinned upstream fixture](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/unit_tests/input/bytecode_sigs/Clamav-Unit-Test-Signature.cbc)

### Signed EICAR logical rule

Stock clamd loads only verified `bytecode.cvd` v339 with `BytecodeUnsigned no` and `BytecodeMode ForceInterpreter`.
Barnacle loads its authenticated member `6327695.cbc` into the logical index as an official rule.
The comparison runs its logical prefilter and bytecode on the standard EICAR test string. [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/)

Both report `Eicar-Signature` for the canonical 68 bytes and space padding to 128 bytes.
They also match a suffix containing space, tab, LF, CR, and Control-Z.
Changing the first byte, removing the last byte, appending a letter, and padding to 129 bytes all miss.
Stock reports clean on every input with `Bytecode no`.
The production Barnacle daemon still returns incomplete before matching a CVD generation. [Paired regression](../tests/bytecode_reference/eicar.rs)

```sh
BARNACLE_CVD_DIR=/path/to/snapshot cargo test --locked --test bytecode_reference verified_eicar_logical_rule -- --ignored
```

## Full signed-feed differential corpus

The [opt-in qualification test](../src/daemon/engine/tests/feed_differential.rs) compares the actual loaded signed-feed pipeline with pinned Debian clamd.
Both engines use the signed main archive and bytecode v339.
The test changes only the daily archive between two verified generations.
It checks the package version, exact daily generation, archive size, and SHA-256 before scanning.

| Archive | Version | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| `main.cvd` | Pinned snapshot | 89,072,577 | `0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365` |
| `daily.cvd` | 28187 | 23,450,852 | `423f7774182bfbc82b50c7796c68a93f8b1817ef7ebbc88d7def444bc2c8f35b` |
| `daily.cvd` | 28197 | 23,445,922 | `10cace362f256252e103cf9f32ad2733fb6bdd8aaaa5ea3ae8d9a341c8a771a8` |
| `bytecode.cvd` | 339 | 281,702 | `6d4aa01f219e988060fc419f495d07f27e0cdf1a2cccc065971da922c76f7ffb` |

The test uses only these signed archives, with no additional local signatures.
It compares clamd 1.4.3+dfsg-1, using `ForceInterpreter` and `BytecodeUnsigned no`.
Both engines enable bytecode, disable caching, exclude PUA, and use deferred heuristic precedence.
The profile limits files to 100 MiB, scans to 400 MiB, recursion to 17, and file count to 10,000.
It sets the bytecode timeout to 10,000 ms and disables the overall scan timeout.
The stock daemon uses a private Unix socket and disables automatic database checks.

Run the test in the pinned Debian environment with both verified archive paths.
Use a disposable network-disabled container with one vCPU and 2 GB of memory.
The opt-in feature records non-content interpreter invocation counters on the scanning thread.
It does not change the production gate or the daemon protocol.

```sh
BARNACLE_CVD_DIR=/path/to/28187-snapshot \
BARNACLE_LATER_DAILY_CVD=/path/to/28197/daily.cvd \
cargo test --release --locked --features qualification --bin barnacle signed_feed_differential -- --ignored --nocapture
```

The corpus explicitly selects 26 harmless fixtures.
It covers plain and UTF-8 receipts, HTML, XML, mail, stored and deflated ZIP, gzip, and tar.
It includes one ordinary qpdf document, four macro-free office packages, and three legacy XLS files.
It also covers JPEG, PNG, TIFF, Java class data, XAR, an ordinary compiled ledger PE, and Mach-O data objects.
The positive controls are the canonical EICAR test file and a normal ZIP containing that same file.
Do not execute the test files.

The initial run produced the following results.

| Daily version | Cases | Exact findings | Internal misses | Internal incomplete | Disagreements | Errors | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 28187 | 26 | 2 | 23 | 1 | 0 | 0 | 0 |
| 28197 | 26 | 2 | 23 | 1 | 0 | 0 | 0 |
| **Total** | **52** | **4** | **46** | **2** | **0** | **0** | **0** |

The production gate returns incomplete for all 52 scans.
Only the test exercises the matching pipeline past that gate.
An internal miss is not a production clean result.
The test fails on uncovered cases, mismatches, errors, or skips. It records them separately.

Both stock generations and the qualified pipeline report `Eicar-Test-Signature` for both positive controls.
An earlier rule wins before logical bytecode runs.
The separate signed bytecode-only EICAR test above supplies logical execution evidence, not this full-feed test.

The invocation counters are identical for the two daily generations.

| Interpreter category | Invocations per generation |
| --- | ---: |
| PDF Pre | 2 |
| PDF Parsed | 2 |
| PDF PostDump | 8 |
| PDF End | 0 |
| PE unpacker | 1 |
| PE_ALL | 0 |
| Logical | 0 |

These are interpreter entries, not loaded module counts or proof that all instructions ran.
The ordinary qpdf object-stream document accounts for the single incomplete outcome in each generation.
Its PDF hook metadata cannot establish the complete flag word.
The hook finish stage therefore reports incomplete rather than assume an END outcome.
The paired `Bytecode no` diagnostic yields a stock miss and an internal miss for this document in both generations.
It exercises no interpreter entries.
The [ordinary qpdf metadata probe](../tests/bytecode_reference.rs) isolates the flag query using harmless diagnostic bytecode.
Stock runs PRE, PARSED, and four POSTDUMP calls with flags zero. Stock does not run END.
Before the proof, Barnacle ran PRE, then reported unsupported PDF flags rather than guess the next phase's metadata.
The initial ignored probe failed for that reason.

```sh
cargo test --release --locked --test bytecode_reference ordinary_qpdf_hook_metadata -- --ignored --nocapture
```

The ordinary qpdf proof validates the complete supported layout before qualifying its two metadata dictionaries.
It bounds the document and combined proof decompression to 64 KiB, also subject to the remaining scan budget.
It accepts at most 256 cross-reference entries and checks cancellation during verification.
The proof verifies ordinary direct Flate streams, physical object boundaries, packed directory members, and cross-reference rows.
The supported decoder and ordinary PDF parser still extract and scan the same objects.
Other metadata stays unknown. The proof does not reset unknown flags.

The independent [qpdf control](../tests/fixtures/pdf/qpdf-object-stream-generated.pdf) uses qpdf 12.4.2.
Generate it from the existing ordinary PDF with:

```sh
qpdf --object-streams=generate --deterministic-id tests/fixtures/pdf/open/ordinary.pdf /tmp/qpdf-object-stream-generated.pdf
qpdf --check /tmp/qpdf-object-stream-generated.pdf
```

Its SHA-256 is `eb11c3a421a3719b172537fabd8c01da7df5794a0a1301951a8c6720055da8a6`.
The original qpdf fixture SHA-256 is `ff4bade39a324df942689af30ab7f26a8def5a7a3af7cb423d786955102f0b2a`.
The local phase probe verifies the exact flag word and physical object count on both documents.
Both engines now agree on each phase's flag word and object count.
The count is zero in PRE and four in PARSED and POSTDUMP.
Barnacle still reports incomplete at the daemon boundary, where a matcher miss cannot produce a clean verdict.

The full corpus rerun after the bounded proof passes in both verified daily generations.

| Daily version | Cases | Exact findings | Internal misses | Internal incomplete | Disagreements | Errors | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 28187 | 26 | 2 | 24 | 0 | 0 | 0 | 0 |
| 28197 | 26 | 2 | 24 | 0 | 0 | 0 | 0 |
| **Total** | **52** | **4** | **48** | **0** | **0** | **0** | **0** |

Both bytecode-disabled PDF diagnostics still agree.
The interpreter invocation counts and production partial gate remain unchanged.
The proof applies only to the tested ordinary stream profile.
This corpus does not establish complete official-feed detection coverage.

### Signed-feed profile matrix

The [profile matrix](../src/daemon/engine/tests/feed_differential/matrix.rs) extends the same verified corpus to 40 ordinary fixtures.
It adds the independent qpdf control, a classic PDF, and three ordinary encrypted PDF controls.
It also adds XZ, data-only ELF and Mach-O objects, ordinary DMG and UDF images, and example-domain HTML mail.
The remaining controls are a nested receipt ZIP and ZIP containers with an encrypted PDF.
One ZIP includes the canonical EICAR test file as a second member.

The matrix tests every combination of `Bytecode`, `HeuristicAlerts`, and `HeuristicScanPrecedence`.
All eight profiles enable `AlertEncryptedDoc` and use the full 40-file corpus.
Two additional profiles enable `AlertExceedsMax` and set either `MaxRecursion 1` or `MaxFiles 1`.
They each scan a plain receipt, stored and deflated ZIPs, nested ZIP, and the XZ control.
The two limit profiles enable bytecode and heuristic alerts, use deferred precedence, and disable encrypted-document alerts.
Other settings and archive verification match the preceding differential suite.

```sh
BARNACLE_CVD_DIR=/path/to/28187-snapshot \
BARNACLE_LATER_DAILY_CVD=/path/to/28197/daily.cvd \
cargo test --release --locked --features qualification --bin barnacle signed_feed_profile_matrix -- --ignored --nocapture
```

Both signed daily generations pass all ten profiles on the one-vCPU, 2 GB reference.
The test asserts exact stock outcomes and the actual matching pipeline's verdicts.
It also asserts interpreter entry counts for every profile.

| Daily version | Profiles | Cases | Exact findings | Internal misses | Incomplete | Disagreements | Errors | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 28187 | 10 | 330 | 50 | 280 | 0 | 0 | 0 | 0 |
| 28197 | 10 | 330 | 50 | 280 | 0 | 0 | 0 | 0 |
| **Total** | **20** | **660** | **100** | **560** | **0** | **0** | **0** | **0** |

Each full profile has five exact findings and 35 internal misses.
Both limit profiles report their exact `Heuristics.Limits.Exceeded.*` names on all five controls.
The password-protected PDF and its ZIP report `Heuristics.Encrypted.PDF`.
The ordinary openable encrypted documents miss.
The two standard EICAR controls report `Eicar-Test-Signature`.
The ZIP with both positive controls confirms the configured precedence, with both engines reporting the same finding.
All 660 production gate responses remain incomplete.

The counts for each full profile are identical across the two daily generations.
The enabled-bytecode counts are also identical for both `HeuristicAlerts` settings.

| Profile | PDF Pre | PDF Parsed | PDF PostDump | PDF End | PE unpacker | PE_ALL | Logical |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Bytecode enabled, deferred precedence | 16 | 16 | 40 | 10 | 1 | 0 | 0 |
| Bytecode enabled, immediate precedence | 16 | 10 | 28 | 4 | 1 | 0 | 0 |
| Bytecode disabled | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Either limit profile | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

The ordinary encrypted PDFs supply genuine PDF END execution evidence.
The full feed still selects an earlier EICAR rule before logical bytecode runs.
The separate signed bytecode-only EICAR comparison supplies logical execution evidence.
No input was derived from malware rule patterns.
This matrix does not exercise PE_ALL or full-feed logical bytecode.
The production partial gate remains mandatory.

### Distinct executed modules

The opt-in qualification feature also counts distinct interpreter entries by hook category.
It deduplicates each module using a private opaque digest identity.
Only aggregate counts leave the observer; it does not report module identities or contents.
Each profile resets the distinct counts before scanning.
The normal production build does not include this instrumentation.

The representative full signed-feed differential records two distinct PDF modules and one distinct PE unpacker module in each generation.
It records no distinct logical or PE_ALL module entries.
The bytecode-disabled controls record zero entries.
The expanded profile matrix also asserts these distinct counts for each enabled full profile.
Its bytecode-disabled and limit profiles assert zero distinct entries.

The separate [signed-bytecode-only profile](../src/daemon/engine/tests/feed_differential/matrix/bytecode_only.rs) authenticates only `bytecode.cvd` v339.
It omits the main and daily archives so earlier ordinary database rules cannot win.
Both engines use the preceding reference options, with default encrypted-document alerts disabled.
The profile compares bytecode enabled and disabled using 42 harmless ordinary files.
It adds a signed ledger PE and an [independent compiled receipt GUI](../tests/fixtures/pe/README.md) to the 40-file matrix corpus.
The EICAR controls use only the canonical standardized test file, directly and inside ordinary ZIP containers.
The test uses genuine stock and Barnacle eligibility; it never invokes a module directly.

```sh
BARNACLE_CVD_DIR=/path/to/28187-snapshot \
cargo test --release --locked --features qualification --bin barnacle signed_bytecode_only_coverage -- --ignored --nocapture
```

Pinned Debian clamd and the qualified Barnacle pipeline agree on all 84 cases.

| Profile | Cases | Exact findings | Internal misses | Incomplete | Disagreements | Errors | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Bytecode enabled | 42 | 3 | 39 | 0 | 0 | 0 | 0 |
| Bytecode disabled | 42 | 0 | 42 | 0 | 0 | 0 | 0 |
| **Total** | **84** | **3** | **81** | **0** | **0** | **0** | **0** |

The enabled positive controls report `Eicar-Signature`.
The production gate still reports incomplete for all 84 inputs.
The test asserts both the exact internal outcomes and the public result mapping.

| Profile | Logical entries | PDF Pre | PDF Parsed | PDF PostDump | PDF End | PE unpacker entries | PE_ALL entries |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Bytecode enabled | 3 | 16 | 16 | 40 | 10 | 3 | 0 |
| Bytecode disabled | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

| Hook category | Distinct enabled modules | Engine-eligible modules |
| --- | ---: | ---: |
| Logical | 1 | 72 |
| PDF | 2 | 2 |
| PE unpacker | 1 | 6 |
| PE_ALL | 0 | 2 |

All disabled-profile distinct counts are zero.
These counts show actual interpreter entry, not every instruction or branch executing.
This qualification applies to the pinned Debian reference.
Other platforms retain explicit errors for unqualified environment metadata.
The full signed feed still has no observed logical module entries.
PE_ALL and most logical and PE unpacker modules remain unexercised by this ordinary corpus.
No input targets a malware signature.
Do not infer complete official-feed coverage or change the production gate from these results.

### Synthesized signed trigger coverage

Main records these results with its loader contract. The Stage 1 candidate uses the harmless paired controls for qualification.

The [trigger test](../src/daemon/engine/tests/feed_differential/matrix/module_triggers.rs) reads each logical trigger from the authenticated `bytecode.cvd` v339.
It skips members outside the pinned engine level, as both engines do.
For each remaining trigger, it builds a small input that satisfies the trigger.
It builds these inputs in memory at test time, as [issue #102](https://github.com/yavosh/barnacle/issues/102) allows. They never enter Git.
Each input places trigger bytes inside a minimal raw, PE32, HTML, ASCII text, PDF, or Flash wrapper.
A graphics trigger restricted to PDF containers gets an unfiltered PDF stream.
Both engines use the signed-bytecode-only profile. Barnacle uses the test-only matcher path.

The builder supports fixed, entry-point, section, and end-of-file offsets.
It also supports wildcards, ranges, alternatives, and `=` and `>` count conditions.

This invocation applies to the main branch.

```sh
BARNACLE_CVD_DIR=/path/to/28187-snapshot \
cargo test --release --locked --features qualification --bin barnacle signed_module_triggers -- --ignored --nocapture
```

Of the 85 archive members, 82 are within the pinned engine level, and 79 of those yield an input.
The other three eligible members are the two PDF hooks, which have no trigger, and one trigger that needs an OLE2 compound file.
No input produces a disagreement. Barnacle returns incomplete for four inputs where stock replies `OK`.
Two runs produced identical results.

| Eligible members | Inputs | Inputs that enter a Barnacle hook | Exact findings | Internal misses | Incomplete | Disagreements | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 82 | 79 | 74 | 9 | 66 | 4 | 0 | 0 |

Nine inputs produce signed bytecode detections. Barnacle reports the exact stock name for each one.
The test asserts both the internal outcome and the public result mapping.

The qualification counters measure Barnacle. A separate stock debug trace scanned the same 79 inputs.
Stock runs 79 of the 82 eligible modules. Barnacle enters 76.
The trace used this command on each input in the pinned Debian image.

```sh
clamscan --debug --no-summary --database=bytecode.cvd --bytecode=yes --bytecode-timeout=10000 --heuristic-alerts=yes "$input"
```

Each `Bytecode N: executing` line identifies one module run. Builtin module 0 runs once at engine startup.

| Hook category | Barnacle distinct entered modules | Engine-eligible modules | Ordinary corpus |
| --- | ---: | ---: | ---: |
| Logical | 67 | 72 | 1 |
| PDF | 2 | 2 | 2 |
| PE unpacker | 5 | 6 | 1 |
| PE_ALL | 2 | 2 | 0 |

Neither engine runs these three modules on the built inputs:

- One logical trigger needs an OLE2 compound file, which the builder cannot create.
- One logical trigger requires a PE icon group. The bytecode-only profile loads no icon database.
- One PE unpacker trigger spans the PE header structure. The builder overwrites the header.

Stock runs three more logical modules that Barnacle does not enter.
Their inputs begin with malformed RTF, CHM, and Windows imaging headers.
Barnacle returns incomplete for these inputs. Stock replies `OK`.

One input runs a logical module until the 10-second bytecode timeout.
Stock runs that module twice on the same binary data and replies `OK` after 20 seconds.
In this profile, Barnacle runs it once and stops after 10 seconds. Its internal verdict is a miss.
In two traces, stock ran 0.7 to 1.9 billion opcodes per run without finishing. The opcode count depends on host speed. Every run ended in a miss.

#### Complete signed feed

A second test scans the same 79 inputs with the complete signed feed: main v63, bytecode v339, and each daily generation.
Ordinary signatures load with the signed modules, so an earlier rule can win before a module runs.

```sh
BARNACLE_CVD_DIR=/path/to/28187-snapshot \
BARNACLE_LATER_DAILY_CVD=/path/to/28197/daily.cvd \
cargo test --release --locked --features qualification --bin barnacle signed_triggers_full_feed -- --ignored --nocapture
```

Both daily generations give the same results.

| Daily version | Inputs | Exact findings | Internal misses | Incomplete | Disagreements | Errors |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 28187 | 79 | 9 | 67 | 3 | 0 | 0 |
| 28197 | 79 | 9 | 67 | 3 | 0 | 0 |

Barnacle enters 67 logical, 2 PDF, 2 PE_ALL, and 5 PE unpacker modules, the same counts as the bytecode-only profile.
One logical module differs. Two inputs change their result:

- The EICAR input reports the ordinary `Eicar-Test-Signature` in both engines. Barnacle no longer enters the signed `Eicar-Signature` module.
- With the complete feed, Barnacle enters the Windows imaging module. Stock replies `OK`. Barnacle's internal verdict is a miss.

Barnacle also enters most modules for raw inputs twice per input, including the timeout input.
Stock traces of the bytecode-only profile show the same two runs on binary data.
Barnacle never enters the icon-group module. It needs a PE icon that matches a daily icon group.
No stock trace covers the complete feed.

### Standard qpdf document qualification

The [document profile](../src/daemon/engine/tests/feed_differential/documents.rs) adds 80 ordinary-document comparisons.
It scans 20 unmodified [qpdf 12.4.2 controls](../tests/fixtures/pdf/open/README.md) in both verified daily generations with bytecode enabled and disabled.
The classic documents include RC4 R2 through R4, AES R4 through R6, cleartext metadata, stored streams, restricted extraction, and two attachments.
The corpus also contains the plain and locked controls.
It includes seven standard qpdf-generated object-stream documents, including the stored, restricted, and two-attachment versions.
Qpdf's validity check succeeds for all 19 openable documents.
The documented locked control requires a credential, which this test does not supply.
The test excludes Rust-authored or modified documents and attachment-only files that qpdf reports have no pages.
It uses the same standard full-feed settings as the representative differential.

```sh
BARNACLE_CVD_DIR=/path/to/28187-snapshot \
BARNACLE_LATER_DAILY_CVD=/path/to/28197/daily.cvd \
cargo test --release --locked --features qualification --bin barnacle signed_qpdf_document_qualification -- --ignored --nocapture
```

| Daily version | Bytecode | Cases | Exact findings | Internal misses | Incomplete | Disagreements | Errors | Skipped |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 28187 | yes | 20 | 0 | 20 | 0 | 0 | 0 | 0 |
| 28187 | no | 20 | 0 | 20 | 0 | 0 | 0 | 0 |
| 28197 | yes | 20 | 0 | 20 | 0 | 0 | 0 | 0 |
| 28197 | no | 20 | 0 | 20 | 0 | 0 | 0 | 0 |
| **Total** | | **80** | **0** | **80** | **0** | **0** | **0** | **0** |

Both engines report no finding in every case.
Barnacle's internal miss maps to incomplete at the daemon boundary.
All production gate responses remain incomplete.
Each enabled profile runs 40 PDF PRE, 40 PARSED, 112 POSTDUMP, and 38 END interpreter entries.
These entries cover the same two distinct PDF modules as the preceding suites.
The disabled profiles enter no modules.
This expands ordinary document coverage, not distinct module coverage.
The gap in full-feed logical and PE_ALL coverage remains unchanged.

### Generic VM regression

At commit `ce2a4a55c30c3ad12f548a05326eda7fca924a5a`, the existing inventory and standard qpdf tests passed again.
This follows the live-frame registration, nested scalar record, scalar array, and typed helper argument changes.
The isolated Debian 13 arm64 container used ClamAV 1.4.3+dfsg-1, one CPU, 2 GiB, no swap, and no network.
The sizes and SHA-256 hashes matched for all four pinned archives.
All four archive signatures verified.
The compiler accepted all 82 eligible modules without errors.

The same 80 document comparisons produced 80 internal misses matching stock.
No findings, disagreements, internal incomplete outcomes, errors, or skips occurred.
All 80 production gate responses remained incomplete.
Each enabled profile retained 230 PDF interpreter entries across the same two distinct PDF modules.
Each disabled profile entered no modules.
This regression verifies the existing ordinary document coverage, not additional distinct modules or full-feed verdict parity.

### Ordinary compiler-generated PE qualification

The new [ordinary PE profile](../tests/fixtures/ordinary-pe/README.md) passed using the scanner at commit `b0329b3407686cd9d60e30997e67cf629c44a46d`.
The corpus contains 12 unmodified, unpacked MinGW GCC 16.2.0 outputs.
It covers console receipt programs, GUI receipt dialogs, and arithmetic-only DLLs.
Each program has i686 and x86_64 builds at `-O0` and `-O2`.
All 12 artifact hashes matched independent rebuilds.
The test checks the [manifest](../tests/fixtures/ordinary-pe/manifest.tsv) before scanning and never executes the binaries.
It uses the same pinned signed feeds and standard full-feed settings as the ordinary document profile.
The isolated Debian 13 arm64 container used ClamAV 1.4.3+dfsg-1, one CPU, 2 GiB, no swap, and no network.
All four pinned archive sizes, hashes, and signature checks passed.

| Daily version | Bytecode | Cases | Matching internal misses | Production incomplete | PE unpacker entries | Distinct PE unpacker modules |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 28187 | yes | 12 | 12 | 12 | 6 | 1 |
| 28187 | no | 12 | 12 | 12 | 0 | 0 |
| 28197 | yes | 12 | 12 | 12 | 6 | 1 |
| 28197 | no | 12 | 12 | 12 | 0 | 0 |

All 48 comparisons matched stock misses.
There were no findings, internal incomplete outcomes, disagreements, errors, skips, or boundary discrepancies.
All other hook categories had zero entries.
These are aggregate category counts, not per-file outcomes or module identities.
This adds ordinary compiler-output coverage without claiming any new distinct module.
It does not qualify packed executable coverage, PE_ALL coverage, or full-feed verdict parity.
The production gate remains unchanged.

### Public benign application and document qualification

The [public examples profile](../tests/fixtures/public-examples/README.md) uses the scanner at commit `dc0cd1275ee0151fb36905bc1f31de996386b2df`.
It contains six unpacked Microsoft Windows classic sample GUI executables built for i686 and x86_64.
It also contains five XLS, six XLSX, and one DOCX document generated by published Apache POI 5.2.3 examples.
The pinned source hashes, build instructions, and exact [artifact manifest](../tests/fixtures/public-examples/manifest.tsv) accompany the test.
The [source catalog](../tests/fixtures/public-examples/SOURCES.md) maps each artifact to its pinned upstream example.
A separate [additional collection](../tests/fixtures/public-examples/additional/README.md) has its own false-positive comparison below.
The corpus is preserved outside Git.
An independent replay reproduced all six PE and five XLS files byte for byte.
The seven OOXML files differed; the qualification uses the original generated bytes without normalization.

The test uses the same pinned archives and standard full-feed settings as the ordinary PE profile.
The isolated Debian 13 arm64 container used ClamAV 1.4.3+dfsg-1, one CPU, 2 GiB, no swap, and no network.
All four pinned archive sizes, hashes, and signature checks passed.

| Daily version | Bytecode | Cases | Matching internal misses | Production incomplete | PE unpacker entries | Distinct PE unpacker modules |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 28187 | yes | 18 | 18 | 18 | 3 | 1 |
| 28187 | no | 18 | 18 | 18 | 0 | 0 |
| 28197 | yes | 18 | 18 | 18 | 3 | 1 |
| 28197 | no | 18 | 18 | 18 | 0 | 0 |

All 72 comparisons matched stock misses.
There were no findings, internal incomplete outcomes, disagreements, errors, skips, or boundary discrepancies.
All other hook categories had zero entries.
The test reports aggregate category counts only.
This adds public benign application and document coverage without claiming new distinct modules.
The production gate remains incomplete.
Full-feed logical and PE_ALL verdict parity remains unqualified.

### Additional public example false-positive comparison

The [additional profile](../tests/fixtures/public-examples/additional/README.md#false-positive-comparison) uses 15 exact manifest-pinned benign files.
It uses the same two verified daily generations and bytecode settings as the original public examples profile.
The isolated Debian 13 arm64 container used ClamAV 1.4.3+dfsg-1, one CPU, 2 GiB, no swap, and no network.
All four archive signature checks passed.

| Daily version | Bytecode | Matching misses | Production incomplete | Errors | Disagreements |
| --- | --- | ---: | ---: | ---: | ---: |
| 28187 | yes | 15 | 15 | 0 | 0 |
| 28187 | no | 15 | 15 | 0 | 0 |
| 28197 | yes | 15 | 15 | 0 | 0 |
| 28197 | no | 15 | 15 | 0 | 0 |
| **Total** | | **60** | **60** | **0** | **0** |

All 60 comparisons matched stock misses.
The production gate remained incomplete for all 60 observations.
The test reports only aggregate verdict counts.
This result checks false-positive behavior on the fixed benign files, not detection coverage or full-feed parity.

## Supported execution

The Rust interpreter executes logical bytecode with typed integer locals, arithmetic, comparisons, casts, branches, and loops.
Direct helper calls accept integers and exact typed pointers to i8, i16, i32, i64, or supported scalar-only records.
Pointer arguments must be nonaddressable registers with the declared pointer type.
Pointer-to-pointer and other aggregate pointer arguments remain unsupported.
Helpers can return integers, not pointers.
Each call gets a fresh frame. A helper can read and write through a live caller's pointer.
Paired receipts verify direct and nested helpers update shared caller fields through typed scalar and record pointers.
Calls share the scan object's cursor and execution deadline. The interpreter bounds stack depth and storage.
The frame supports pointer arithmetic, loads, stores, byte swaps, and bounded memory operations.
Heap and module byte-array pointer conversions use the pinned interpreter's object IDs and offsets.
Typed copies can move module pointers through aligned pointer locals. Module data stays read-only.
Byte-pointer registers can convert live frame addresses to integers during and after direct calls.
Each call and return advances the pinned interpreter's synthetic frame ID.
Existing live pointers keep their registration. Newly formed pointers use the resumed frame's ID.
Conversion uses a validated byte offset, never a native address.
The interpreter retains at most 4,096 earlier registrations across live frames.
Only registrations used to form persistent pointers consume this budget.
Paired receipt tests check base and interior pointers, integer differences, repeat conversions, and nested helper calls.
Pointers to retired frames remain inaccessible.
Integer-to-pointer conversion remains unsupported.
Each invocation can allocate up to 1 MiB of heap payload across at most 4,096 allocations.
Separate bounded storage tracks which heap bytes are initialized. Memory copies use at most 4 KiB of scratch space.
The decoder accepts structured API declarations.
Addressable local arrays support i16, i32, and i64 elements with the scalar width's size and alignment.
Array storage has a positive size within the frame byte budget.
GEPZ accepts constant or runtime byte displacements aligned to the element width.
Each address requires a complete element inside the live array's checked span.
Paired receipts cover typed stores, loads, computed displacements, layout, and neighboring scalar locals.
Addressable local records support i8, i16, i32, i64, and nested scalar-only records.
The layout allows eight record levels and 64 aggregate fields, including record-valued fields.
The pinned interpreter aligns each local record to eight bytes.
Scalar fields occupy consecutive bytes without padding, including within nested records.
This applies to both packed and ordinary structure declarations.
A constant field index can produce a matching typed pointer to a scalar or nested record.
A live nested-record pointer can address its own fields after checking the full parent record's span.
Memory operations retain the original record's checked storage bounds.
Pointer-valued and array-valued fields remain unsupported.
Nonconstant record field indexes remain unsupported.
Paired receipt tests cover typed field stores, loads, frame alignment, and initialized flat and nested record bytes.
Host calls can seek, read, search, report the engine level, and set a detection name.
Host calls can read decimal and hexadecimal integers and emit diagnostics when clamd debug logging is enabled.
Bytecode can read the object size, subsignature counts, and first offsets.
PE bytecode can read the entry offset and section count, fetch section records, and translate virtual addresses.
The `get_environment` host call supplies the architecture byte used by the verified archive.
The paired controls verify the architecture value on Debian arm64 and the destination's copy boundaries.
Reads from copied fields that Barnacle does not model return an explicit unsupported error.
The `disasm_x86` host call decodes supported legacy 32-bit instructions at the current cursor.
The return value is the next absolute offset. The cursor stays in place.
An earlier comparison with pinned stock covered 6,384 instruction records, including operand metadata and result length.
One verified module checks for `PUSHAD`. Paired daemon tests check the complete records and next offsets for `PUSHAD` and `PUSHA`.
Another verified module checks for `BSWAP`. Tests cover all eight registers and confirm that the operand-size prefix preserves the 32-bit register.
One verified module checks for `PUSH` with a 32-bit memory operand. Tests cover the `FF /6` memory and register forms.
Paired daemon tests also cover `POPAD`, `POP`, `PUSHF`, `POPF`, sign-extension instructions, `SAHF`, `LAHF`, `ENTER`, and `CMC`.
Stock increments the opcode ID for word-sized forms of operand-less instructions such as `POPAD`.
The tests verify operand-size and address-size prefixes, both `ENTER` immediates, and register and memory `POP` operands.
Paired daemon tests cover invalid instructions, EOF, and which result bytes change on failure.
Paired x87 tests cover selected floating-point constants, unary operations, stack arithmetic, and floating memory load/store records.
These tests compare operand metadata and next offsets. The decoder does not execute the instructions.
Stock's x87 records use their own stack register IDs and preserve raw short displacement bytes.
Paired tests cover ordinary two-byte bit scans, register and immediate bit-index operations, canonical SETcc, XADD, and CMPXCHG records.
These include register and memory operands, operand-size prefixes, and truncated instruction data.
The stock SETNZ record uses the SETNO operation ID.
Both Debian InstallShield CAB fixtures call through a 32-bit memory operand at file offset 49,694.
The internal MSI reaches an SGDT instruction at offset 25,750 in a child.
Paired tests check the full records, next offsets, and truncated operands for these encodings.
Logical bytecode reads a zero PE entry point for objects without a DOS header.
Unmodeled encodings return an explicit unsupported error.
These include remaining x87 forms, far indirect calls, indirect jumps, and several two-byte groups.
Programs that use first offsets currently require indexed pattern subsignatures.
An ASCII-target bytecode rule forces a normalized file map for script scanning.
An unmapped script scan matches normalized text. Its bytecode reads the owning file map.
[ClamAV 1.4.3 script scan](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L2092-L2190)

The interpreter checks the bytecode timeout every 5,000 instructions, matching the pinned stock interpreter.
`BytecodeTimeout 0` uses the stock engine's 60-second fallback.
Scan cancellation applies at each instruction and during host searches.
Local CBC files require `BytecodeUnsigned yes` and `Bytecode yes`.
An eligible module with unsupported instructions, APIs, or metadata prevents activation.

The comparison covers exact names, offsets, match counts, scalar widths, search boundaries, and a 1 ms timeout.
Frame tests compare short reads, EOF, cursor position, nested archive members, and both script map modes.
Helper tests compare nested calls and shared cursor behavior. Host-call tests cover numeric reads and debug settings.
The heap and PE tests compare helper writes, short reads, in-memory search, and section lookup against stock.
The icon tests compare an icon-qualified logical trigger and the `matchicon` host call.
The trigger checks the PE icon before bytecode runs.
In pinned stock, the host call uses an empty resource table and returns zero for valid arguments.
Logical bytecode can write a child to a spool. The scan checks that child before reporting the bytecode's own name.
The tests cover output that survives a rejected write, VM abort, or script normalization.
Stock charges the output once at extraction and again when admitting the child, so both charges affect scan limits.
The tests also cover competing generic logical signatures.
When both rules match, stock evaluates the one loaded first from the database directory.
Barnacle returns its existing incomplete-scan error for misses while detection coverage remains partial.
[Comparison tests](../tests/bytecode_reference.rs)

```sh
BARNACLE_CBC_FIXTURE=/path/to/pinned/fixture.cbc cargo test --locked --test bytecode_reference -- --include-ignored
```

## Local receipt matrix

The [local receipt matrix](../tests/bytecode_reference/receipt_matrix.rs) uses a fixed receipt marker and a harmless local CBC.
It pairs positive and negative text, HTML, PE, PDF, and deflated ZIP fixtures.
The PE has no entry point and uses a non-executable data section.
Two local hash rules cover an inventory note and a competing bytecode match.
The hash rule takes precedence when both rules match.

Both daemons scan the same 12 fixtures under three bytecode policies.
The test enables the unsigned interpreter, disallows unsigned bytecode, and disables bytecode in separate profiles.
Each profile checks exact finding names and preserves the difference between stock misses and Barnacle incomplete results.
The test loads no signed archives and does not establish official signature detection parity.

Replay the candidate and reference tests in the pinned Debian 13 environment:

```sh
cargo test --locked --test bytecode_reference local_receipt_matrix -- --include-ignored
```

## Focused interpreter timing

The ARM64 Debian comparison used one CPU, 2 GiB RAM, and `ForceInterpreter`.
Each daemon warmed up with 64 requests. Five trials sent 1,000 sequential `INSTREAM` requests each.
The table reports the median trial throughput and p95 latency.

| Fixture | Build | Requests/s | p95 |
| --- | --- | ---: | ---: |
| 512-iteration scalar loop | Stock | 20,123 | 68 µs |
| 512-iteration scalar loop | Previous Barnacle | 18,531 | 65 µs |
| 512-iteration scalar loop | Current Barnacle | 18,004 | 68 µs |
| Read, seek, and byte swap | Stock | 18,259 | 69 µs |
| Read, seek, and byte swap | Current Barnacle | 80,664 | 16 µs |

The scalar comparison motivated a direct register path for programs without addressable locals.
Full-feed throughput, latency, and memory qualification remain open.

## Scan stages and built-in heuristics

For PE32, stock runs `PE_ALL` after overlay scanning and before import hashing and native heuristics.
It runs `PE_UNPACKER` after native unpackers. Both hooks receive the original PE and parsed metadata.
Stock runs PDF hooks before discovery, after discovery, after recursive child scans, and at PDF completion.
The completion phase requires remaining parser flags. The post-extraction phase sees the extracted bytes.
[Pinned PE scanner](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pe.c) · [Pinned PDF scanner](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c)

Barnacle runs supported `PE_ALL` programs after overlay scanning. A matching logical prefilter enables the hook for that PE object.
PE hooks can read the entry RVA, PE header offset, optional header size and magic, and the PE32 `BaseOfData` field.
They can also read the PE resource directory RVA and size. All three stock directory tables return zero for an absent entry.
The comparison covers earlier raw and overlay findings, sibling archive members, PE32+, and the `ScanPE` and unsigned bytecode options.
On PE32+, the scan skips the overlay and hook phase. A `PE_ALL` break skips later PE checks.
Barnacle runs supported `PE_UNPACKER` hooks when native UPX does not unpack the PE.
An unpacker can run unconditionally or use a logical prefilter.
An unchanged harmless ledger PE32 selects one signed unpacker from the verified archive on Debian arm64.
Stock completes 3,291 interpreter instructions and returns cleanly without output. Neither signed `PE_ALL` module runs.
The Rust qualification selects the program through the actual logical index.
It requires exactly 3,290 VM checks, `Continue`, and no output.
Stock counts one synthetic entry call. Rust enters the function directly.
An inactive PE32 control selects no PE hooks.
The packed ledger selects no signed hook at its root. Stock runs the unpacker on the reconstructed child.
Barnacle selects one unpacker on the 69,632-byte child at depth one. Enabling it adds 3,290 checks.
Both Barnacle traversals visit only the packed file and its child and return a matcher miss.
The production official-feed gate stays in effect. Signed detection and extraction branches still need coverage.
Native macOS arm64 leaves the architecture field unmodeled. This runtime qualification is limited to Linux arm64.
[Signed unpacker controls](../tests/bytecode_reference/pe_unpacker.rs)

```sh
BARNACLE_CVD_DIR=/path/to/snapshot cargo test --locked --lib signed_pe_unpacker_receipt -- --ignored
BARNACLE_CVD_DIR=/path/to/snapshot cargo test --locked --lib signed_pe_unpacker_recursive_receipt -- --ignored
BARNACLE_CVD_DIR=/path/to/snapshot cargo test --locked --test bytecode_reference stock_signed_receipt_selection -- --ignored
```

The hook scans its written output before reporting its own name. A matching child takes precedence.
The paired tests cover hook breaks, clean native unpacking, and exact file and scan-size limits.
The `extract_new` host call scans the current output before the VM continues.
It returns 0 for an empty or clean output and 1 for an immediate finding.
It reports recursion, size, and file-count limits using the pinned engine's numeric codes.
The paired tests cover finding preservation, repeated extraction, and deferred heuristic alerts.
[PE unpacker tests](../tests/bytecode_reference/pe_unpacker.rs)

Both signed PDF hooks query the current phase and configuration functionality level, which is 213.
One queries document flags. The other uses discovery order, object offsets, and object spans.
Post-extraction calls retain the parent object table while reading extracted bytes.
[Pinned bytecode host APIs](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/bytecode_api.c)

Local unconditional PDF hooks run at all four phases under the daemon's bytecode policy.
The stock comparison checks prefixed offsets, object sizes, child precedence, and `BREAK`.
Conditional PDF hooks can use plain hex literals on the generic or PDF target.
They support a single literal or a presence-only AND/OR expression using up to 64 literals.
The logical matcher validates the expression syntax and literal indices.
Paired receipt controls verify two- and three-literal compounds, explicit grouping, and hook load order.
Raw logical matching enables the hook for its owning map before PDF parsing.
Nested scans have separate eligibility state. The owner's eligibility persists across its PDF phases.
Paired ordinary receipt PDFs cover PRE, PARSED, POSTDUMP, and the absent END phase for a flag-free document.
The same tests cover ignored triggers, bytecode settings, and raw and extracted-child precedence.
Conditional PDF hooks can read match counts and offsets from fixed metadata slots.
Stock uses zero-initialized hook match arrays, not the raw prefilter's match metadata.
Paired receipt controls check these defaults at every PDF phase and across owning maps.
Other conditional trigger forms remain unsupported.
Unverified parser metadata remains unsupported.
Unsupported metadata produces an explicit error when a hook queries it.
An uncertain END phase leaves the scan incomplete. [PDF hook comparisons](../tests/bytecode_reference.rs)

Stock sets `MANY_FILTERS` (`0x4000`) when distinct filter families account for more than two registered filter names.
DCT alone qualifies. ASCIIHex and LZW together also qualify. Repeating one LZW family counts only once.
Barnacle checks direct names and flat filter arrays in the first aligned physical dictionary, up to 64 KiB.
The check accepts simple stream and image fields. Comments, strings, nested dictionaries and crypt filters leave the flag uncertain.
A proven bit schedules END even if other document flags remain unknown.
With the signed hooks, Barnacle reaches END and returns a matcher miss on `lzw.pdf`, `hex-lzw.pdf`, and `lzw-late.pdf`.
Both engines skip END on `ordinary.pdf`. Barnacle verifies its passive metadata and its direct page-content reference to a unique physical Flate stream.
For a single `FlateDecode` or `Fl` filter, Barnacle checks the raw stream marker, line ending, and declared length.
Hook flag verification requires nonempty decoded output of at most 64 KiB under the active scan limits.
During physical stream discovery, both engines skip one extra LF immediately after CRLF at the first raw stream marker.
The cleartext, AES R6, and RC4 R2 fixtures retain the same decoded 36-byte attachment.
Both cleartext POSTDUMP phases report zero flags.
An LF after an LF opening or a second extra LF triggers one cleartext Flate retry.
Barnacle verifies that the first zlib header cannot produce output, then skips the first run of line breaks.
Retry input and output are limited to 64 KiB. Nonempty output can succeed when the declared length clips the zlib trailer.
The attachment keeps its hash. PARSED reports zero, and POSTDUMP and END report `BAD_FLATESTART` (`0x40`).
With a lone CR opening and a failed zlib header, the successful retry sets both start flags (`0xc0`).
Corrupt checksums and unverified retries leave the scan incomplete.
Stock retains a lone CR when measuring a Flate stream, then strips it before decoding.
For the 44-byte compressed attachment, that CR makes the raw stream 45 bytes long.
Direct lengths 43 and 44 clip two and one trailer bytes, respectively. Length 42 selects the full stream.
Lengths 45 and 46 also preserve all compressed bytes. Both engines recover the same 36-byte attachment in each case.
Barnacle streams direct-length output under the active scan limits, including attachments larger than 64 KiB.
For a clipped span, the decoder accepts exhausted input after producing bytes.
Stock can scan bytes produced before a checksum error. Barnacle reports an incomplete scan in that case.
Barnacle sets `BAD_STREAMSTART` (`0x80`) after a qualifying decode.
An earlier raw object terminator inside the encoded data leaves direct-length extraction incomplete.
POSTDUMP sees the new bit for that stream. PARSED and earlier streams retain their prior flags.
Missing or ambiguous page references, unverified stream boundaries, and incomplete decoding preserve uncertainty.
Stock reports clean on all four fixtures.

The test invokes both verified modules directly at the PRE phase on an ordinary PDF.
On Debian arm64, the ordinary receipt reaches PRE, PARSED and POSTDUMP. The escaped receipt also reaches END.
Stock records 8 and 7 opcodes at PRE, 5 and 14 at PARSED, and 5 and 7 at each later phase.
Both programs return zero without output at each invocation.
Barnacle traverses each receipt with both programs, then with each alone. Each scan visits the 39-byte attachment and its normalized view.
The first program adds 15 checks on the ordinary receipt and 19 on the escaped receipt. The second adds 25 and 31.
The comparison isolates work before and after the attachment. Each stock invocation counts one additional synthetic entry call.
The ordinary receipt gives a matcher miss. The escaped receipt gives `Heuristics.PDF.ObfuscatedNameObject`.
The daemon smoke comparison uses all three signed archives in both daemons, plus separate profiles with extracted PDF modules.
Local profiles report the escaped common-name alert and preserve their expected replies on ordinary documents and plain text.
Full-archive qualification remains open: Barnacle's CVD policy prevents matching and suppresses this stock heuristic verdict.
The daemon test asserts this existing policy with bytecode both enabled and disabled.
Signed profiles use `BytecodeUnsigned no`; local profiles use `BytecodeUnsigned yes`.

```sh
BARNACLE_CVD_DIR=/path/to/snapshot cargo test --locked --test bytecode_reference stock_and_barnacle_run_verified_pdf_modules -- --ignored
```

A separate verified-generation test compares the same benign PDF and ZIP controls with stock.
The test uses all three pinned archives, one local receipt hash, Debian arm64 clamd `1.4.3+dfsg-1`, and `DisableCache yes`.
It runs the Barnacle matcher pipeline behind the existing test-only override. Production official-feed scans remain incomplete.

| Options | Escaped-name catalog, raw or nested | ZIP with a later receipt hash finding |
| --- | --- | --- |
| Bytecode enabled, default heuristic precedence | `Heuristics.PDF.ObfuscatedNameObject` | `Profile.Receipt.UNOFFICIAL` |
| Bytecode disabled, default heuristic precedence | Same heuristic | Same receipt finding |
| Immediate heuristic precedence | Same heuristic | `Heuristics.PDF.ObfuscatedNameObject` |
| Heuristic alerts disabled | No finding | `Profile.Receipt.UNOFFICIAL` |

Both engines report the receipt hash on the receipt alone.
Stock reports OK on the ordinary catalog and other no-finding controls. Barnacle reports incomplete.
The bytecode-enabled profiles use `ForceInterpreter` and disallow unsigned bytecode.

```sh
BARNACLE_CVD_DIR="$snapshot_dir" cargo test --release --locked --bin barnacle stock_verified_archive_heuristic_precedence -- --ignored
```

The reference enables `HeuristicAlerts` and disables `HeuristicScanPrecedence`.
Default precedence lets later detections win over a deferred heuristic finding.
Use the effective daemon options and engine module flags together to determine which detectors run.
[Daemon options](compatibility/clamd-options.txt) · [Engine module flags](compatibility/engine-modules.txt)

| Enabled stock detector | Barnacle verification |
| --- | --- |
| PE Parite heuristic | Stock comparisons cover the exact verdict, option gates, raw signature priority, and `PE_ALL` breaks. The fixture uses inert data in a non-executable section. [Parite tests](../tests/bytecode_reference/parite.rs) |
| PE Magistr heuristics | Paired tests cover A and B, truncated sections, and precedence against Parite. Rust metadata tests cover both `.dam` names. [Magistr tests](../tests/bytecode_reference/magistr.rs) |
| PE Polipos heuristic | Stock comparisons cover all three target prefixes, section selection, target limits, and detection order. The PE entry point returns immediately. [Polipos tests](../tests/bytecode_reference/polipos.rs) |
| PE Kriz heuristic | Stock comparisons cover DLLs, entry-point bounds, scan options, and precedence with Parite and Magistr. [Kriz tests](../tests/bytecode_reference/kriz.rs) |
| PDF obfuscated names | Stock comparisons cover physical and packed dictionaries, escaped Flate filters, and competing child signatures. |
| Mydoom log checksum | Stock comparisons cover binary and UTF-16BE inputs, checksums, minimum size, the early word screen, and precedence against a hash signature. [Log tests](../tests/object_mydoom.rs) |
| RIFF animated cursors | Payload-free header controls cover both byte orders, groups, padding, options, and body/hash priority. [RIFF tests](../tests/object_riff.rs) |
| XZ dictionary limit | A final decoder memory refusal reports `Heuristics.XZ.DicSizeLimit` and discards the decoded prefix. The stock test forces a refusal on an ordinary receipt. |
| URL phishing checks | Verified URL rule loading and detection are tracked in [issue #10](https://github.com/yavosh/barnacle/issues/10). |
| ZIP overlapping-file heuristic (`Heuristics.Zip.OverlappingFiles`) | Stock indexes members with nonempty data and allows a two-byte overlap. Above five overlaps it alerts and extracts no member. Exact duplicates count but never trigger the alert. Paired tests cover the limit, duplicates, data descriptors, excluded members, the file cap, precedence, disabled alerts, member signatures, an outer hash, and a later end record. Barnacle returns incomplete before it extracts a member when its end record, sort order, file cap, or ZIP64 layout could differ from stock. Below the limit, Barnacle's member walk reports an earlier member's signature or returns incomplete. [Overlap tests](../tests/object_zip_overlap.rs) · [Pinned ZIP index](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/unzip.c#L1081-L1131) |
| YC unpacker bounds check (`Heuristics.BoundsCheck`) | The remaining PE unpackers are tracked in [issue #26](https://github.com/yavosh/barnacle/issues/26). |

Stock runs the JPEG parser, including the MS04-028 check, only when `AlertBrokenMedia` is also enabled. The reference disables that option, so stock never reports `Heuristics.Exploit.W32.MS04-028`. Barnacle reports incomplete for images when the option is enabled. [Pinned JPEG dispatch](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L4813-L4836)

When Parite and Magistr both match, pinned stock can report either name with default settings.
Barnacle consistently reports Magistr in that case. Immediate heuristic precedence reports Parite in both scanners.
[Pinned alert selection](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav_rust/src/evidence.rs#L116-L119)

The pinned profile disables encrypted-document and encrypted-archive alerts, partition-intersection alerts, and scan-limit alerts.
It also disables structured-data detection, broken media and executable alerts, macro alerts, and optional phishing SSL and cloaking alerts.
Barnacle does not claim complete parity for these options.
Separate opt-in fixtures verify encrypted PDF and partition-intersection precedence against stock.
[PDF alert tests](../tests/object_pdf_security.rs) · [Partition alert tests](../tests/object_partition.rs)

The [XZ stock test](../tests/object_archives.rs) lowers the data limit of a private Debian clamd process after startup.
The receipt's 8 MiB dictionary then triggers the alert even with `HeuristicAlerts no`.
Restoring the limit lets stock scan the child and report its hash signature.
Barnacle's reduced-limit test covers retry, refusal, and both `HeuristicScanPrecedence` settings.
