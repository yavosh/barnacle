# Coverage gate qualification

Track the evidence required by [issue #102](https://github.com/yavosh/barnacle/issues/102).
The Stage 1 candidate is experimental. Keep stock clamd authoritative for upload decisions.
Do not activate the candidate before the acceptance criteria pass.

## Stage 1 publication policy

Report a finding only after the production scanner selects it.
The [publication gate](../src/daemon/engine/precedence.rs) checks common dispatch calls on each receipt through the winning object.
Consumed stops and missing stage evidence keep the reply incomplete.
The [document gate](document-stage-audit.md#immediate-findings-from-signed-generations) also checks ordered calls and child visits.
It rejects incomplete stages except for a stale PDF cross-reference diagnostic with independent evidence of physical order.
This exception applies only to immediate findings.
XDP, HWPML, HWP-wrapped OLE, Word 2003 XML and SpreadsheetML remain outside this policy.
The [signed controls](../src/daemon/engine/tests/document_precedence.rs) check internal winners separately from public replies.
Archive scans with an omitted object or limit return incomplete, with one verified exception.
The pinned corpus profile disables caching and limit alerts.
A gzip branch can reach the recursion limit before a later sibling in the same POSIX TAR detects a PE.
The gate requires one verified gzip denial, the later sibling stop, and an immediate PE signature.
A second denial, another omitted object, a different archive generation, or a different scan profile blocks publication.
[Corpus profile and measured replies](compatibility/test-corpora.md#debian-corpus-parity)
Defer publication of deferred findings until their type groups qualify.
Ordinary misses remain incomplete. The root size and tiny-file policies remain separate.
Scan-time expiry reports the enabled limit alert when no allowlist is active.
With alerts disabled or an active allowlist, expiry returns the incomplete-scan error.

The scanner records the traversal verdict, whether finalization selected a deferred finding, and whether a limit occurred.
It also records tiny, ignored, and trusted objects omitted by common visit paths.
The result records the first classified root type and each distinct encountered type.
This includes reclassified objects and match-only views.
Tracked native handler omissions have a separate flag.
The flag covers truncated CHM members, exhausted OLE scan budgets, and encrypted ZIP members whose contents Barnacle skips.
The `finished` flag means root traversal reached finalization without a pending or consumed stop verdict.
An immediate finding can stop traversal. Its receipts must still pass the publication gate.
The daemon applies the archive publication policy to this evidence.
Other native parser-level omissions that bypass the common visit paths remain untracked.
These flags do not establish that every enabled stage or object type received complete coverage.
[Traversal](../src/objects.rs) · [Daemon policy](../src/daemon/engine.rs) · [Policy tests](../src/daemon/engine/tests.rs)

The [stage evidence](../src/objects/coverage.rs) counts observed common dispatch returns by type, stage, and outcome.
A normal return does not establish complete parser coverage.
An unrecognized dispatch does not establish a qualified policy exclusion.
An unobserved stage has no count.
The aggregate cannot establish that each individual object completed its required stages.
Per-object receipts now record the observed call boundaries for each classified object, virtual view, and embedded map.
They distinguish the root and retain reclassifications within the same receipt.
Identical receipts share an occurrence count.
The ledger limits active frames and distinct receipt patterns; overflow rejects qualification.
The ledger checks attribution and aggregate counts against the grouped receipts.
These checks do not prove a parser enumerated every applicable object or stage.

## Clean-verdict gate

The [daemon policy](../src/daemon/engine/coverage.rs) binds database inputs to the requested and effective scan profile.
An identity requires verified main, daily, and bytecode archives or the exact local database below.
Extra database entries and path exclusions keep the generation out of the approved scope.
The identity includes the reference and candidate platform settings.
It also binds the configured scratch directory, canonical path, device, and inode.
The gate rechecks the binding at generation load and scan boundaries.
Matching metadata does not prove directory ordering.
The approved scope needs independent evidence of scratch stability and ordering.
A separate release record binds an independently reviewed revision to the executable digest.

A clean verdict requires a matcher miss, an approved root type, and matching per-object receipt patterns and encountered types.
Each approved pattern assigns a disposition to every receipt stage for each type in the pattern.
An observed disposition specifies expected `Returned` and `Unrecognized` counts.
The audit rationale explains the stage-specific meaning of those outcomes.
An excluded disposition specifies an audit rationale and requires zero observations.
The gate rejects missing entries and any disagreement between the approved dispositions and the receipt counts.
The scan must reach finalization without unresolved stops, omitted objects, incomplete outcomes, or limits.
Each classified object must have its classification observation.
The gate rejects unaccounted receipts and incomplete or stopped stage observations.
An unrecognized observation requires explicit approval of its applicability.

### Local text scope

The [only built-in scope](../src/daemon/engine/coverage/local.rs) covers one local-only database and one classified ASCII map.
The database directory must contain only `receipt.hdb` with the following line and a final LF.

```text
372d30dd2849813ef674855253900679:9:Receipt
```

This harmless exact-size rule detects `warehouse`. The loader checks the private snapshot before compiling it.
The scope requires default scan options, including the enabled cache, and no path exclusions.
Only 6 to 64 lowercase ASCII letters can qualify. The raw matcher must also admit the input.
The scanner must record one classification and one raw evaluation.
The before-raw, embedded type, and after-raw dispatchers must each report unrecognized once.
The database has no body or logical rules that require a script view.
The gate rejects extra maps, stages, reclassifications, limits, and incomplete finalization.
No handler in this scope enumerates scratch files. Directory iteration order therefore cannot affect this result.
The [OLE temporary passes](../src/objects/ole/temporary.rs) and [PowerPoint traversal](../src/objects/ole/powerpoint.rs) remain outside this scope.

### Release evidence

The [release check](../src/daemon/engine/coverage/release.rs) runs when loading the database generation.
Only a Linux arm64 release without debug assertions or qualification instrumentation can qualify.
The system package administrator must independently verify the source revision and artifact before installing any release record.
The fixed path is `/usr/share/barnacle/qualified-build`.
The record contains a 40-digit hexadecimal Git revision, one space, the 64-digit executable SHA-256, and LF.
Root must own the regular file and its parent directories. The gate rejects symlinks and group or other write access.
The daemon hashes `/proc/self/exe` and compares it with the trusted record.
The administrator attests the source-to-artifact mapping. The daemon cannot reconstruct that mapping from executable bytes.
Missing or invalid evidence keeps the scan incomplete. No release approval ships with the repository.

The [paired local tests](../tests/coverage_gate_local.rs) compare stock and Barnacle in a disposable Debian arm64 container.
They cover the matching rule, a same-size miss, lower and upper length boundaries, excluded text, and three document families.
The test record exercises the verification path only. It grants no release approval.
All 12 controls passed in each of four runs.
A missing record, a mismatched digest, and a writable record each kept all misses incomplete.
With a matching test record, three eligible misses returned clean and the eight excluded misses stayed incomplete.
All four runs detected `warehouse` as `Receipt.UNOFFICIAL`.

## Stage inventory

Use the ClamAV 1.4.3 `scanners.c` dispatch as the reference, including the raw recognition and post-processing stages.
The [document stage audit](document-stage-audit.md) maps the applicable phases for PDF and all six Office formats.
The compatibility matrix records coverage by configuration, rule family, and object handler.
This inventory identifies the evidence to consult. It does not prove complete stage qualification.

| Stock stage | Barnacle code | Existing evidence |
| --- | --- | --- |
| Database activation and active rule selection | `src/daemon/engine.rs`, `src/feed.rs` | [Database coverage](compatibility-matrix.md#database-coverage), [generation tests](../tests/verified_archive_updates.rs) |
| Root policy, file limits, and traversal order | `src/daemon/engine.rs`, `src/objects.rs` | [Daemon coverage](compatibility-matrix.md#daemon-and-client-coverage), [object comparisons](object-handling.md) |
| File type recognition and handler selection | `src/objects/classify.rs`, `src/objects/file_magic.rs` | [Object handling coverage](compatibility-matrix.md#object-handling-coverage), [file magic tests](../tests/file_magic_profile.rs) |
| Raw body and whole-file matches, logical evaluation, and bytecode | `src/daemon/engine.rs`, `src/body/`, `src/bytecode.rs` | [Body coverage](body-patterns.md), [logical tests](../tests/logical_signatures.rs), [bytecode coverage](bytecode.md) |
| Nested archive and installer stages | `src/objects/archive.rs`, `src/objects/embedded.rs` | [Object comparisons](object-handling.md#reference-handlers), [archive tests](../tests/object_archives.rs) |
| Script, mail, and document normalization | `src/objects/text.rs`, `src/objects/classify.rs` | [Object comparisons](object-handling.md#reference-handlers), [text tests](../tests/object_text.rs) |
| Executable, media, and disk stages | `src/objects/classify.rs`, `src/objects.rs` | [Object handling coverage](compatibility-matrix.md#object-handling-coverage), [executable containers](object-handling.md#executable-containers) |
| Metadata matches, section hashes, import hashes, certificate and file allowlists | `src/container_metadata.rs`, `src/objects.rs`, `src/authenticode.rs`, `src/feed.rs` | [Database coverage](compatibility-matrix.md#database-coverage), [import hash tests](../tests/import_profile.rs) |
| Heuristics, PUA selection, ignores, and deferred alerts | `src/objects.rs`, `src/daemon/engine.rs`, `src/feed.rs` | [Bytecode and heuristic coverage](bytecode.md), [database coverage](compatibility-matrix.md#database-coverage) |

[Reference scanner dispatch](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c)

The stock dispatch includes these additional handler groups. Use the pinned source for the precise module and option checks.

| Dispatch group | Reference type names | Barnacle evidence location |
| --- | --- | --- |
| Office and document | HWP3, HWPOLE2, XML_WORD, XML_XL, XML_HWP, XDP, OOXML_WORD, OOXML_PPT, OOXML_XL, OOXML_HWP, ONENOTE, MSOLE2, RTF, PDF | [Document handlers](object-handling.md#reference-handlers) |
| Archives and compression | RAR, EGG, ALZ, LHA_LZH, ZIP, GZ, BZ, XZ, ARJ, MSSZDD, MSCAB, 7Z, POSIX_TAR, OLD_TAR, CPIO_OLD, CPIO_ODC, CPIO_NEWC, CPIO_CRC | [Archive handlers](object-handling.md#reference-handlers) |
| Embedded objects and installers | RARSFX, EGGSFX, ZIPSFX, CABSFX, ARJSFX, 7ZSFX, NULSFT, AUTOIT, ISHIELD_MSI, MSCHM, XAR, SIS | [Object handlers](object-handling.md#reference-handlers) |
| Text and messages | HTML, HTML_UTF16, SCRIPT, MAIL, MHTML, TNEF, UUENCODED, BINHEX, SCRENC, CRYPTFF, TEXT_ASCII, TEXT_UTF8, TEXT_UTF16LE, TEXT_UTF16BE | [Text handlers](compatibility-matrix.md#object-handling-coverage) |
| Executables | MSEXE, ELF, MACHO, MACHO_UNIBIN, PYTHON_COMPILED | [Executable containers](object-handling.md#executable-containers) |
| Media and storage | SWF, RIFF, GRAPHICS, GIF, PNG, JPEG, TIFF, DMG, ISO9660, UDF, MBR, GPT, APM, PART_HFSPLUS | [Media and disk coverage](compatibility-matrix.md#object-handling-coverage) |
| Root and generic data | IGNORED, BINARY_DATA | [Daemon policy](daemon.md#scan-results) |

Each name denotes a stock `CL_TYPE_*` value. Coverage remains conditional on the active scanner options and parser evidence.

## Qualification environment

Use Debian 13 arm64 and ClamAV `1.4.3+dfsg-1`.
The stock `sigtool --info` command verified main v63, daily v28187 and v28197, and bytecode v339.
Their digest pins match the [recorded archive hashes](whole-file-hashes.md#reproduce-the-pinned-generation) and the [idle reload inputs](benchmarks/idle-reload-memory.md#inputs-and-method).
Run stock and candidate separately in offline containers with one CPU, 2 GiB RAM, and no swap.

The December 5 public corpus archives were unavailable for this run.
Rebuild the original 18 and additional 15 examples using the pinned source manifests and verified Apache POI release.
All 41 source hashes passed. Seventeen generated files match their historical hashes.
Sixteen regenerated Office documents have different bytes, as the original corpus documentation predicts.
Keep the [rebuilt original manifest](benchmarks/stage1-public-examples-manifest.tsv) and [rebuilt additional manifest](benchmarks/stage1-additional-examples-manifest.tsv) separate from the historical ones.
The local ignored directory `target/qualification-artifacts/102-2026-12-10/` contains both corpus archives and licenses.
Do not delete the local artifacts or treat this directory as durable remote storage.

| Local archive | SHA-256 |
| --- | --- |
| public-examples-rebuilt.tar.gz | `d0c1ba1064c3a6de98e746b80e55bfb181fa2d3755e0683ace9ae0f4197c8128` |
| additional-examples-rebuilt.tar.gz | `7bef7df96a600582d0f9d6060d00e7af3f4d7de66d444ded7cd84ec57fa6de5c` |

A durable artifact location still needs owner approval.

The temporary v28197 CVD archive disappeared after the initial comparison.
A later run must not silently replace its digest pin.
The surviving same-version CLD is 86,212,608 bytes and has SHA-256 `616426628a8d10596e32fd3a392a1b70b8e5923fd3848636f221269664bb1084`.
Stock `sigtool --info` verified v28197 and its November 30 build time.
The ignored local artifact directory now also contains the pinned v28187 CVD files and the verified v28197 CLD.
Treat the CLD as separate qualification input, not a byte-identical CVD replacement.
Set exactly one of `BARNACLE_LATER_DAILY_CVD` or `BARNACLE_LATER_DAILY_CLD` for later-generation comparisons.
The 12 ordinary PE compiler outputs all match their historical manifest.

Qualification uses only ordinary fixtures, local test signatures, and the standard harmless EICAR control.
It does not synthesize inputs from actual malware signatures.

## Candidate results

The initial Stage 1 candidate passed seven signed-feed comparison tests.
These tests used ordinary fixtures, both verified daily generations, and bytecode or heuristic policy variations.
These results predate the skipped-object and finished-status evidence described above.
Rerun the comparisons for the new revision before claiming unchanged qualification.
The public corpus comparisons used the regenerated manifests in a disposable test build.

| Corpus | Observations | Exact published findings | Incomplete replies |
| --- | ---: | ---: | ---: |
| Signed-feed differential and PDF diagnostic | 54 | 4 | 50 |
| Ordinary compiler PE | 48 | 0 | 48 |
| Ordinary qpdf documents | 80 | 0 | 80 |
| Original public examples | 72 | 0 | 72 |
| Additional public examples | 60 | 0 | 60 |
| Signed-bytecode-only controls | 84 | 3 | 81 |
| Signed-feed policy matrix | 660 | 64 | 596 |
| Total | 1,058 | 71 | 987 |

No other public reply differences occurred in these observations.
Formatting, Clippy, and the candidate build passed.
The regression run passed 425 tests, with 187 ignored and the specialized overlap-trigger tests excluded.
The separate root-limit test passed 112 stock/candidate pairs across both daily generations.
It covers file-size limits, scan-size limits, stream quotas, tiny files, and both alert settings.
The strict local-rule matrix passed 40 pairs across both generations.
It covers the harmless EICAR test control, local allowlists and ignores, exact and wildcard receipt hashes, and wrong-size misses.
Each test asserts the expected stock and candidate reply separately.
The pre-existing full-daemon preflight still matches 22 of 38 observations and returns 16 incomplete replies.
Its official profile contains no positive official signature control.
The schema 2 oracle adds raw and gzip EICAR controls to the official profile.
It preserves the original schema 1 reference for historical replay.
The [new stock reference](compat-reference-stage1.json) and [candidate report](benchmarks/stage1-preflight-candidate.json) contain 42 observations.
The candidate matches 26 stock outcomes and returns 16 expected incomplete responses.
The expanded `check-partial` comparison passed.

```sh
cargo build --offline --locked --release --bin barnacle --example compat_oracle
target/release/examples/compat_oracle record-stage1 "$snapshot_dir" > /tmp/stage1-stock.json
target/release/examples/compat_oracle compare docs/compat-reference-stage1.json /tmp/stage1-stock.json
target/release/examples/compat_oracle check-partial "$snapshot_dir" target/release/barnacle docs/compat-reference-stage1.json
```

These results do not establish all enabled stage coverage.

## Omission evidence and alternate archive run

The next candidate revision records common traversal omissions and consumed stop verdicts.
The original CVD and independently pinned later CLD are the inputs for this run.
The ordinary signed-feed, PE, document, public corpus, and configuration comparisons passed 974 observations.
Sixty-eight published findings match stock. The remaining 906 public replies remain incomplete.
The updated bytecode-only comparison passed 84 observations.
That earlier check published three matching findings and returned 81 incomplete replies.
Two benign XLSX observations record omitted objects rather than complete internal misses.
The earlier run recorded 1,058 observations, with 71 exact findings and 987 incomplete replies.

The strict root-limit and local-rule comparisons passed all 152 pairs on the CVD and CLD.
Three new limit matrices passed:

| Matrix | Paired observations | Scope |
| --- | ---: | --- |
| Text and regex | 26 | HTML normalization, tag-free normalization, script normalization, PCRE file size, match and recursion limits |
| Object types | 48 | Embedded PE size, partitions, icons, and HWP3 depth |
| Time limits | 14 | Scan-time expiry and bounded local bytecode timeout controls |

Both matrices use fixed harmless local test signatures and ordinary files.
Each case checks stock applicability and the candidate's exact or explicitly incomplete response.
All 240 strict root, local-rule, text, object, and time comparisons passed.
The first time-limit run found two generic timeout replies; both now return explicit incomplete coverage.
The expanded preflight remained byte-identical to the earlier candidate report.
The final regression run passed 428 tests, with 190 ignored and the specialized overlap-trigger tests excluded.
The ignored local artifact directory contains the 12 raw logs and preflight report under `revision-cld-evidence/`.
Raw ZIP recognition inside other carrier types still needs Stage 1 qualification.
Stock checks `MaxZipTypeRcg` only for `CL_TYPE_ZIP`. Its raw scanner excludes that type from file type recognition at every size.
Barnacle accepts the pinned default and rejects nondefault values.
[Stock option check](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L4923-L4937) · [Stock raw exclusions](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L3275-L3293)

## Document clean-verdict qualification

The target groups are PDF, modern Office (DOCX, XLSX, PPTX), and legacy Office (DOC, XLS, PPT).
No document group qualifies for a clean verdict yet.
The observed types and finalization flags do not prove that all applicable stages ran.

The [document qualification tests](../tests/coverage_gate_documents.rs) declare this fixed ordinary corpus before comparison.
The two [legacy Office controls](../tests/fixtures/legacy-office/README.md) are locally generated inventory documents.
The public documents use the separately pinned rebuild manifests.

| Format | Tracked controls | Rebuilt public controls |
| --- | ---: | ---: |
| PDF | 3 | 0 |
| DOCX | 1 | 6 |
| XLSX | 1 | 6 |
| PPTX | 1 | 4 |
| DOC | 1 | 0 |
| XLS | 4 | 5 |
| PPT | 1 | 0 |
| Total | 12 | 21 |

Stock must return OK for the 33 ordinary documents, and Barnacle must return incomplete.
A separate test adds one harmless local whole-file hash rule for an ordinary document of each format.
Stock must report the expected local rule name.
Barnacle must return incomplete for each unqualified document.
These controls test the envelope matcher and publication policy, not all parser stages.

The fixed corpus passed 66 stock and candidate pairs across both verified generations.
Stock returned OK in every pair. Barnacle returned incomplete in every pair.
The previous local hash controls produced 12 exact findings and two incomplete replies.
The updated gate withholds all 14 document findings.

The [internal comparisons](../src/daemon/engine/tests/document_precedence.rs) use daily 28187 CVD and 28197 CLD.
The internal verdict and any reported name matched stock in 198 paired cases across both generations.
The cases cover 52 competing document rules, 24 Office header and disabled-parser checks, and six exact-budget checks.
Sixteen comparisons cover classic PDFs with exact, zero and exchanged offsets and a mismatched generation.
A stream rule won before page text. Page text won when tested alone.
Local overlays kept all 16 public replies incomplete.
The signed policy accepted 12 observed sequences and rejected all four with a generation mismatch.
Another 22 comparisons cover the spaced and compact forms of a packed AES document.
Both scanners selected the carrier, attachment and page operators in that order as earlier rules were removed.
Only the compact form yielded page text. That text won before the cross-reference rows.
Without the text rule, the rows won on both feeds. The spaced form missed with only the text rule.
All 22 public replies remained incomplete with local rules.
Four additional checks evaluated the compact text and cross-reference receipts against each signed profile.
Both profiles accepted both sequences. These checks do not establish direct public findings on signed feeds alone.
The competitions include packed page text, encrypted attachments, Word streams and an inert project selector.
Two workbooks reverse the order of the competing workbook and note streams.
The Word directory checks compare each raw stream separately against the enclosing document.
Another 24 comparisons check Word and plain project streams paired with a directory in both insertion orders.
A report header rule competed with each raw stream and the enclosing document.
Both scanners selected the same raw stream or document. Local overlays kept all 24 public replies incomplete.
The 36 Package comparisons tested one byte below, at and above the 8,192-byte and 16,384-byte boundaries.
Both scanners selected the same copied attachment, raw stream or enclosing document.
Local overlays kept all 36 public replies incomplete.
The stored AES controls check the attachment before the page. A separate rule set selects the page alone.
The workbook controls check the report before the picture and the picture before the enclosing document.
Two distinct JPEGs compete in both store orders. Both scanners selected the first image on each feed.
The [local workbook tests](../tests/coverage_gate_ole_payloads.rs) verify the exact report bytes before each picture.
For the empty worksheet controls, the report grows from 117 to 4,213 bytes at 27 sheets.
It reaches 8,309 bytes at 54 sheets. Denied report admission leaves a later picture unqualified.
The header checks include generic ZIP rules alone and with competing whole-file hashes.
The remaining 18 cases check XML attachments and both orders of ZIP siblings.

Eight additional [stored PDF comparisons](../src/daemon/engine/tests/document_precedence.rs) checked the uncompressed revision 6 fixture.
Stock and Barnacle selected the raw carrier, attachment, page and cross-reference stream as earlier rules were removed.
The signed policy accepted all eight observed sequences. Public replies with local rules stayed incomplete.

The [workbook report comparisons](../src/daemon/engine/tests/document_precedence/workbook.rs) cover 1, 26, 27, 32, 53, 54 and 64 worksheets.
On each feed, a report hash won before the picture and document hashes.
A generic body rule won before the report hash. A text-only rule left the picture first without a report hash.
All 42 internal names matched stock. The signed policy accepted each observed sequence while local rules kept public replies incomplete.
With only the signed databases, both scanners reported the later ZIP finding in all 14 cases.
Run these checks with `cargo test --release --locked --bin barnacle signed_workbook_report -- --ignored --nocapture`.

A further 28 [local rule comparisons](../src/daemon/engine/tests/document_precedence.rs) checked which rule wins after suppression.
Each feed used two configurations for PDF, DOCX, XLSX, PPTX, a compound Package, XLS and PPT.
Ignoring the PDF envelope rule selected the embedded note.
Ignoring Office child rules or allowlisting those children selected the enclosing document.
All internal names matched stock. The overlays kept all 28 public replies incomplete.

The [mixed Office checks](../src/daemon/engine/tests/document_precedence/temporary.rs) combine six root layouts, two insertion orders and two note names.
On each feed, 24 controls placed EICAR in the note. Another 24 placed it after the document in a ZIP file.
Another 12 controls placed EICAR in both notes. Barnacle published all 60 stock findings per feed.
An incomplete workbook survey kept one additional finding per feed incomplete.
Separate local rules compared the workbook, Word, project and directory streams against the enclosing document and a report header.
Both scanners selected the targeted stream or, without a stream rule, the document.
All 20 internal names matched across both feeds. The local rules kept public replies incomplete.

The [modern Word checks](../src/daemon/engine/tests/document_precedence/temporary.rs) cover five header layouts from Word 97 through Word 2007.
They cover simple documents and documents with workbook, project, and directory streams.
On each feed, Barnacle published 40 single-note findings, 20 findings with two matching notes and 40 later ZIP findings.
An overflowing WordBasic end offset kept one additional finding per feed incomplete.
Run these checks with `cargo test --release --locked --bin barnacle signed_modern_word_order -- --ignored --nocapture`.

The [Debian checks](compatibility/test-corpora.md#debian-corpus-parity) separately compare the four previously withheld signatures on each feed.
They require the exact internal and public name, including two nested OLE proofs for the PowerPoint case.
Twelve direct controls per feed use the standard EICAR test string.
They cover two Package attachments, three Office ZIP packages, two workbook layouts and five plain-text project cases.
Four project cases pair a project stream with a directory in both insertion orders.
One Package also contains an inert VBA project selector. Stock scans the attachment first.
Each ZIP control visits an ordinary member before the test string.
All twelve findings matched stock on each feed.

Eight more controls per feed pair a Word stream with a named note in both insertion orders.
ZIP controls place each document after a text member or a PDF with a shifted or zero row offset.
Stock selected EICAR in each note. Barnacle published all 32 findings on each feed.
On each feed, 16 of the 32 cases required replay. Filesystem order can change this count.
A PDF generation mismatch blocked each of the eight later Word findings on both feeds.
Eight more cases per feed included two or three matching notes, both insertion orders and standalone or nested documents.
Each replay checked every stream and confirmed the same signature on the original winning stream last.
Barnacle published all eight findings on each feed. Enabling the cache disabled replay and kept all 60 Office controls incomplete.

Together, the three Office comparisons checked 40 documents with multiple matching streams per feed.
All 40 required a verified replay. The [stage audit](document-stage-audit.md) describes the checks for each child.

```sh
cargo test --release --locked --bin barnacle -- \
  signed_office_member_precedence signed_mixed_office_order signed_modern_word_order \
  --ignored --nocapture --test-threads=1
```

The [classic PDF image comparisons](../src/daemon/engine/tests/document_precedence/images.rs) cover stored, Flate, `DCT` and `DCTDecode` images.
Each image appears before and after a compressed attachment.
On each feed, Barnacle published eight attachment findings and nine findings in later ZIP entries.
All 17 names matched stock. The ninth ZIP case included page text and a Flate image.
Stock also found the later control after a stale table offset or a zero image width.
Barnacle withheld both findings on each feed.
With local image and attachment rules, the internal matcher agreed with stock on 12 findings and four misses per feed.
All 16 public replies remained incomplete under the modified databases.

```sh
cargo test --release --locked --bin barnacle signed_classic_image -- --ignored --nocapture --test-threads=1
```

The [sibling comparison](../src/daemon/engine/tests/document_precedence.rs) places each of 61 documents before and after the standard EICAR control.
It covers 30 PDFs, 23 compound documents and eight Office ZIP packages on each feed.
Stock selected EICAR in all 244 cases. Barnacle published 240 matching findings and withheld four.
The stored revision 6 PDF allowed publication in both orders on both feeds.
The zero-offset control now permits the later finding on both feeds.
The five compact encrypted PDFs added 20 cases across both orders and feeds. All 20 published the stock finding.
The original 48 cases now all publish the stock finding.
Five pairs of spaced and compact AES controls cover revisions 4 through 6, restricted extraction and two attachments.
Word and plain project documents with rejected directory readers complete both raw visits in either insertion order.
The original short Package and six additional block boundary cases now permit the later finding.
Two earlier documents on each feed still prevent publication.

| Earlier input | Reason for withholding |
| --- | --- |
| Mismatched PDF generation | The active row and physical object disagree on the generation number. |
| Locked PDF | The security handler cannot establish access. |

The internal matcher selected EICAR in both withheld cases per feed.
Reversing the order published the finding before the unqualified document was visited.
The [stage audit](document-stage-audit.md#earlier-document-siblings) lists the evidence for each completed document.
These checks apply to finding precedence only. Signed misses remain incomplete.
The [large compound stream comparison](../tests/coverage_gate_ole_payloads.rs) checks two file versions on both feeds.
Stock selected the child in version 3 and the envelope in version 4.
Both local overlays remained incomplete. The native precedence check accepts only version 3.

The earlier traversal revision recorded 1,058 observations, 71 exact published findings, and 987 incomplete replies.
Those totals predate the document precedence gate.

The updated signed-feed policy matrix matched all 100 internal findings and 560 internal misses.
Barnacle published 32 matching findings and returned 628 incomplete replies.
The updated bytecode-only comparison published two matching findings and returned 82 incomplete replies.
In the bytecode-only profile, a locked PDF before the standard EICAR control now prevents publication.
The [profile test](../src/daemon/engine/tests/feed_differential/matrix/bytecode_only.rs) still checks the exact internal winner.

The earlier traversal revision also passed all 240 strict limit and local-rule comparisons.
The expanded preflight report remains byte-identical to the earlier candidate report.
The first preflight command lacked the reference JSON in its disposable build.
The separate replay passed after copying the pinned reference.
The regression suite passed 434 tests, with 193 ignored.
The specialized overlap-trigger tests remained excluded.
The ignored local artifact directory preserves the raw logs under `revision-stage2-evidence/`.

Run the comparisons with the pinned Linux reference and rebuilt public artifact directories.
Set the two archive inputs as described in the qualification environment.

```sh
BARNACLE_REBUILT_PUBLIC_EXAMPLES_DIR=/path/to/original/artifacts \
BARNACLE_REBUILT_ADDITIONAL_EXAMPLES_DIR=/path/to/additional/artifacts \
cargo test --release --locked --features qualification --test coverage_gate_documents \
  -- --ignored --nocapture --test-threads=1
```

| Group | Remaining qualification gate |
| --- | --- |
| PDF | Complete accounting for applicable extraction, normalization, and signature evaluation stages. |
| Modern Office | Complete package traversal and nested object coverage. |
| Legacy Office | Complete applicable compound-document passes, embedded object coverage, macro coverage, and encryption handling. |
| All groups | Bind the approved scope to verified databases, scan options, and every encountered object type. Establish complete stage coverage and finding precedence. |

Retain incomplete verdicts for every unqualified miss.
Keep stock clamd authoritative and leave the deployment gate closed.

## Root preparation cost

The [root capture benchmark](../examples/root_capture_bench.rs) isolates input preparation from signature matching.
It compares reading to a sink with reading, hashing, and preparing a snapshot.
It also compares upload snapshot preparation with and without hashing.
Each mode uses three separate one-CPU Debian arm64 containers with a 2 GiB limit and no swap.
The runtime image is `sha256:ec58da8b850d4a14a055dd07901d0e4921ec9758be95493cceee0878b2f5d0ac`.
The build image is `sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7`.
Use Rust and Cargo 1.99.1. The guest kernel is `7.2.12-orbstack-00394-gbecdd6130068`.
Each run uses 100 iterations. Alternate mode order in the second repetition.
Do not flush the host cache. The first observation is not a controlled cold-cache result.

The table uses the median of three repetitions. Latency values are microseconds.
Cgroup peaks include file-backed pages and the container's shell.

| Bytes | Mode | First | Warm median | Warm p95 | Peak MiB |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1,024 | Read | 33.1 | 10.6 | 14.7 | 4.32 |
| 1,024 | Capture | 34.9 | 13.1 | 19.4 | 4.03 |
| 1,024 | Upload | 30.0 | 10.9 | 15.1 | 3.93 |
| 1,024 | Upload and hash | 30.8 | 12.8 | 17.0 | 4.17 |
| 65,536 | Read | 42.7 | 13.2 | 17.8 | 4.42 |
| 65,536 | Capture | 161.8 | 123.7 | 145.8 | 3.99 |
| 65,536 | Upload | 42.9 | 15.0 | 21.4 | 3.77 |
| 65,536 | Upload and hash | 167.4 | 124.6 | 158.6 | 4.60 |
| 1,048,576 | Read | 116.2 | 49.5 | 64.3 | 4.08 |
| 1,048,576 | Capture | 2,161.4 | 1,842.5 | 1,966.5 | 4.26 |
| 1,048,576 | Upload | 272.6 | 165.4 | 208.5 | 4.00 |
| 1,048,576 | Upload and hash | 2,161.8 | 1,925.0 | 2,099.6 | 4.41 |

The 1 MiB capture adds about 1.79 ms to the warm median input read.
The upload hash adds about 1.76 ms to the warm median upload preparation.
Memory peak measurements vary within a small range in this isolated benchmark.
They do not establish full-daemon scan peaks or throughput.
[Raw samples](benchmarks/root-capture-samples.tsv)

Generate each input by repeating this UTF-8 line and truncating to the table's byte length:

```text
Quarterly inventory receipt: twelve blue folders and three cartons of paper.
```

Include a newline after each repetition. Check the resulting input hashes before measuring.

| Bytes | SHA-256 |
| ---: | --- |
| 1,024 | `3f94a980c040ece8ada1b575d246d2ac23b68eebe92f4e455b9b2f2fd1dd580d` |
| 65,536 | `d13ac162256e6027b875fe34a8a171de298efa54447dc77b2b44ebf869c2ad20` |
| 1,048,576 | `adeb863aacd3ce0b79a01122c0196912d08d93c91aa653faa4578a7ae4c80a24` |

Use `read`, `capture`, `upload`, or `upload-hash` for the mode.
Run each mode and input in a fresh container. Read the peak from `/sys/fs/cgroup/memory.peak` after the benchmark exits.

```sh
cargo build --offline --locked --release --example root_capture_bench
target/release/examples/root_capture_bench capture /path/to/ordinary-text.txt 100
```

## Remaining release gates

Independent review approved the experimental evidence with nits.
Global detection and winning-name qualification remains a release blocker.

- Establish all enabled stage and signature-family coverage for the intended publication scope.
- Confirm limits, suppression, and precedence with the production path and deployment options.
- Verify the root preparation measurements in the complete daemon workload.
- Qualify type groups and explicit traversal completeness before returning clean verdicts.
- Rerun the full release preflight and record the new partial and full results.

Stage 2 still requires an owner decision on the qualification corpus.
Use ordinary public fixtures and fixed harmless local signature controls rather than generation of actual malware-signature inputs.
The workload can use a predeclared mixture without collecting production Depot counts.
No document type group qualifies for clean verdicts in this candidate.

Do not interpret a matching internal miss as a clean public verdict.
