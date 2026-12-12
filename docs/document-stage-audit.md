# Document scan stage audit

## Scope

This audit covers PDF, DOCX, XLSX, PPTX, DOC, XLS, and PPT.
Use the ClamAV 1.4.3+dfsg-1 Debian 13 arm64 daemon as the reference.
The pinned [scanner dispatch](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c) defines the applicable stages.
The local `stock-scanners.c` reference copy has SHA-256 `591abfd9c277089836150216fe33c45d2d92830d16e8f917b7996f11688dc1d1`.
`cli_magic_scan` runs the common stages and dispatches each classified object to its handlers.
It also dispatches objects produced by other handlers.

The implementation audit starts from the Barnacle candidate at commit `8a2ce3f`.
The runtime stage evidence described below extends that baseline.
It does not qualify clean verdicts or authorize deployment.
Keep stock clamd authoritative.

## Evidence status

Use these three terms consistently:

- **Supported:** Barnacle implements a stage for some inputs and options.
- **Observed:** A specified comparison exercised a supported stage or its public outcome.
- **Qualified:** Evidence establishes the required behavior for the entire approved scope.

A stage can be supported and observed without being qualified.
A stock clean reply and a Barnacle matcher miss do not establish completeness.
The tables identify existing implementation and evidence, then state the evidence still required.
No document group qualifies for a clean verdict.

### Immediate findings from signed generations

The [publication check](../src/daemon/engine/precedence.rs) requires one stopped root and reconciled receipts for all encountered types.
The check covers common before-raw dispatch, raw matching, and after-raw dispatch through the observed stop.
An active self-protection rule moves raw matching before the first dispatch and disables raw type recognition.
HTML processing can replace the normal raw call.
The classification receipt records whether the input and carrier type allow raw type recognition.
Normalized maps and mailbox letters skip this recognition.
For eligible ordinary files, a loaded file magic table requires a preparation receipt.
A first-pass raw match stops before the recognizer finishes.
Otherwise, the gate requires a finish receipt for active patterns and a dispatch receipt for each eligible file.
Virtual views require a matcher receipt. Embedded maps require a handler receipt.
An incomplete stage, a consumed stop, or an unexplained termination blocks publication.

The [ordered document policy](../src/daemon/engine/precedence/documents.rs) applies to archive-only generations in the Debian corpus profile.
It requires the exact verified archive digests below, disabled caching, a 25 MiB stream limit and otherwise default settings.
It verifies the effective scanner modules and matcher options on Linux arm64.
The gate rejects local overlays, extra files, exclusions and different profiles.
The configured and resolved scratch paths must still identify the same directory.
Both paths must fit within 159 bytes.
Stock uses a [1,024-byte OLE file path buffer](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/ole2_extract.c#L843-L894).
The gate reserves 120 bytes for generated directories and 700 for up to 100 storage folders.
It reserves another 45 bytes for the file name, separator and terminator.
This bound excludes path truncation. It cannot guarantee successful writes on a failing filesystem.
Local-only findings retain their existing policy.

The [ledger](../src/objects/coverage.rs) keeps call order separately from grouped receipt counts.
A map records its allowlist result before matching. Each child links to its own earlier receipt in postorder.
The ledger reserves at most 16,384 steps per scan. Reaching that bound disables document publication.
The gate checks every earlier map and requires each parent to propagate the last child's stop.
PDF, compound and ZIP scans require distinct child receipts in scan order.
It rejects suppressed maps, uncertain classification changes, omitted objects, unrecognized paths, deferred findings and limits.
The approved paths include ordinary text and its normalized view, binary data, JPEG and executable maps.
They also cover the installer and cabinet calls used by the Debian comparison.
The [policy tests](../src/daemon/engine/precedence/documents/tests.rs) check omitted, duplicated and reordered calls.

| Handler | Evidence required before publishing an immediate finding |
| --- | --- |
| PDF | Raw evaluation and recognition, pre and parsed hooks, physical inventory and a separate sequential proof. Each earlier stream needs admission, its post-dump hook and any page-text child. |
| DOCX, XLSX, PPTX | Applicable central and local header checks precede the catalog. Each earlier primary member must complete. A stopping child needs a verified member and catalog prefix. |
| Compound document | The complete directory and normalized selectors determine whether processing uses temporary files. Each earlier stream must complete or report the same verified raw finding during replay. The stopping child needs a native precedence receipt. |

The [PDF proof](../src/objects/pdf/precedence.rs) compares decimal object headers, raw end markers, indirect references and dump decisions.
Stock [discovers objects in physical order](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L3592-L3655).
The pinned bytecode programs use [read-only PDF APIs](../src/bytecode/program/pdf.rs).
A verified physical stop can therefore precede an unresolved later object.
A stale classic table still records an incomplete cross-reference check. The gate permits this diagnostic only with independent physical evidence.
The [table validator](../src/objects/pdf/xref.rs) must independently confirm the trailer, active objects, generations and free list.
Stock [checks the table marker](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L127-L149) and discovers objects independently of active row offsets.
For an unencrypted classic PDF, the gate requires `PdfPhysicalOrder` after the parsed hook when strict validation fails.
An unrelated active offset requires the exact table start, a complete physical inventory and zero flags through the stop.
Otherwise, each offset must identify its object header or the whitespace immediately before it.
In that case, the declared table position must still fall within the table header or first subsection header.
Missing table pointers and unresolved references block the proof.
The proof bounds the input and each decoded stream to 64 KiB.
Incremental updates remain unqualified. No cross-reference exception applies to an image or a clean verdict.

For images, the gate requires an unencrypted classic PDF with an exact table and a complete physical inventory.
Each image needs a direct length, positive dimensions and an eight-bit RGB or grayscale color space.
The declared raster must fit in 64 KiB. The gate rejects images used as page contents.
It checks the stored raster size. It does not validate decoded pixels.
The signed controls use the resource name `/Tile`. An unknown name such as `/Logo` leaves hook flags unresolved.
The gate then withholds the finding. For DCT images, each stream child must have the JPEG classification.
[Stock selects image objects](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L1484-L1494) before decoding streams.
Stored and Flate images produce an exclusion. A single direct `DCT` or `DCTDecode` filter requires a JPEG child visit.
[Stock counts matching filter names](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L2469-L2482).
Three [table entries](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L1925-L1930) share the DCT flag.
This sets `MANY_FILTERS`, so a completed DCT document requires a successful end hook on both signed profiles.

The [standard security handler](../src/objects/pdf/security.rs) supplies access evidence for openable, classic AES PDFs.
The gate requires a direct Standard dictionary, an exact cross-reference table and complete evidence for each stream.
The verified revision 6 controls include an openable file with extraction restricted.
[Stock reads the permissions field during document opening](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L3345-L3353).
[Stock reads trailer metadata from the last 2,048 bytes](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L3768-L3817).
The file ID and encryption reference must both be unambiguous in that window.
For Flate streams, both the AES padding and the compressed input length must agree with the decoded output.
The filter must precede any supported nested attachment metadata.
For stored streams, [stock scans the original stream bytes](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdfdecode.c#L161-L185).
The [stored AES controls](../tests/object_pdf_security.rs) verify the declared length, complete blocks and exact physical visits.
The stored page must produce no text in a single bounded read.
The controls check both stream stops, both post-dump hooks on return, and file and byte limits.
These checks establish scan order for the physical bytes. They do not establish plaintext coverage.
A successful return also requires the encrypted document's end hook.
An unsupported hook query fails the scan. Locked documents remain unqualified.

The [encrypted directory check](../src/objects/pdf/hooks/ordinary/encrypted.rs) covers one AES object stream from qpdf.
It verifies the physical catalog and security dictionary, every stream boundary, and each cross-reference row.
The decoded directory must agree with the carrier ID and every packed index.
The proof reads at most 64 KiB of directory output within the remaining scan budget.
With Flate, stock visits the decoded carrier, attachments, page operators and predictor rows in physical order.
A spaced carrier has no separate packed member or page text visit.

For a compact carrier, [stock parses the packed members](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L3498-L3555) before the carrier's post-dump hook.
Barnacle checks that both decodes produce identical bytes and that both directory readers resolve the same page targets.
Every member must be passive. Each direct page reference must resolve to a later physical data stream.
Barnacle checks each original member boundary before trimming whitespace.
The [stock dictionary reader](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L2222-L2291) must have enough input to recognize the outer close.
The [gate](../src/daemon/engine/precedence/documents.rs) requires the text decision before each physical visit.
A page stream must return through its post-dump hook before its text can win.
A later finding requires that text visit to return.
A full return also requires the packed member pass and the end hook.
The [local checks](../tests/object_pdf_security.rs) cover stops at each visit, full returns, incorrect rows and scan limits.
The [paired comparisons](../src/daemon/engine/tests/document_precedence.rs) check which rule wins as earlier matches are removed.

For stored streams, the gate requires a spaced carrier and unfiltered cross-reference rows with widths `[1 2 1]`.
Barnacle decrypts the carrier to validate the directory. The matcher sees the original stream bytes.
The [stock length calculation](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L1530-L1573) can select a shorter range than the declared length.
The [revision 6 control](../tests/fixtures/pdf/open/README.md) has a 48-byte page stream.
Competing hashes confirmed that stock checks 47 bytes. The last visit includes the 44 cross-reference bytes and a line feed.
This evidence covers physical scan order only. It cannot establish complete plaintext coverage.
Compact stored carriers, multiple encrypted carriers and deferred member dumps remain unqualified.

The [packed PDF verifier](../src/objects/pdf/hooks/ordinary.rs) checks the first carrier, every physical stream and the complete cross-reference stream.
The [unfiltered cross-reference layout](../src/objects/pdf/hooks/ordinary/raw.rs) requires direct lengths and seven-byte rows with widths `[1 4 2]`.
Each physical offset must match the next object in file order. The first object must contain the packed directory.
The directory can use stored or Flate data. Every packed row must identify the matching carrier and member index.
The [stream controls](../tests/object_pdf_streams.rs) reject stale physical offsets and incorrect packed indices on both stops and returns.
The [paired comparisons](../src/daemon/engine/tests/document_precedence.rs) cover one and two spaces before the length in stored stream headers.
Stock [searches for a contiguous object stream marker](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L2497-L2513).
With a space between the names, the carrier produces a physical dump only.
With contiguous names, every packed member must be passive. Direct page references must resolve to physical streams.
Both forms require matching directory and member decisions on return. Deferred member dumps remain unqualified.

The [compound proof](../src/objects/ole.rs) checks admission and exact consumption of each relevant version 3 stream.
Version 4 remains unqualified. Stock [reads 128 allocation entries](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/ole2_extract.c#L452-L469) even with larger sectors.
The [selector](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/ole2_extract.c#L1269-L1276) enables a temporary pass for Package, Word, PowerPoint or VBA project names.
A root [Package runs before VBA](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L2517-L2557).
A later Package needs a single storage chain and every earlier raw walk must account for its entire subtree.
Before a nested Package, all earlier raw visits must return without a finding. An order-dependent finding remains incomplete.
The [PowerPoint check](../src/objects/ole/powerpoint.rs) requires one applicable record and complete decompression with matching input and output lengths.
Unsupported macro, workbook and encryption paths remain incomplete.

The [paired comparisons](../src/daemon/engine/tests/document_precedence.rs) verify the reported signature separately from the internal match.
The [Debian replay](compatibility/test-corpora.md#debian-corpus-parity) covers two verified daily generations.
These observations do not qualify arbitrary documents, scratch order, other database generations or the deployment profile.
XDP, HWPML, HWP-wrapped OLE, Word 2003 XML and SpreadsheetML remain unqualified.
An unsupported earlier sibling blocks publication. Later siblings after the winning stop are irrelevant.

### Earlier document siblings

The [gate](../src/daemon/engine/precedence/documents.rs) checks each earlier document and every child it visited.
A returned document can establish precedence for a later finding. It cannot authorize a clean verdict.

| Earlier document | Evidence needed before publishing a later sibling |
| --- | --- |
| PDF | Verify the table start and every physical object. Complete each applicable stream, page-text child and hook. |
| DOCX, XLSX, PPTX | Finish the catalog, primary members and raw matching. Account for the offset-zero header and each additional single-member ZIP pass. |
| Compound document | Complete every eligible version 3 root stream and the following raw scan. Check the Office survey and any temporary pass. |

Stock [runs the PDF end hook only for nonzero flags after successful extraction](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L3870-L3894).
The [PDF checks](../tests/coverage_gate_pdf_text.rs) require an exact table start for a classic return.
A stale row requires independent physical order, matching active IDs and generations, and verified zero flags.
A generation mismatch, pending inline content or denied page text blocks the return.
The ordinary font resource names have no [stock action](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L1911-L1970).
The gate still requires the preceding hooks and all post-dump calls.

The [raw ZIP dispatch](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L3583-L3604) can scan a local header again inside an Office package.
Primary offsets must start at zero and increase strictly, including members without a child.
Each suffix must match its primary header offset and descriptor flag.
The primary pass verifies each member's decoded length and checksum.
Stock [skips empty stored entries](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/unzip.c#L713-L717) and [does not scan outputs of five bytes or fewer](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L5130-L5136).
For those members, the Office gate requires a verified `ZipMember` exclusion without a child.
A larger member requires a child visit.
After local metadata checks, an ordinary suffix must repeat the primary admission decision.
For a [streaming descriptor](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/unzip.c#L665-L703), stock checks metadata and returns without extracting another child.
An unrecognized header alone cannot prove this exclusion.
The [policy tests](../src/daemon/engine/precedence/documents/tests.rs) reject skipped calls, duplicate calls and an unrelated child.

The [compound checks](../tests/coverage_gate_ole_payloads.rs) exclude storage trees, extended allocation tables and MSO decoding from this return proof.
The [workbook survey](../src/objects/ole/office.rs) requires complete BIFF5 or BIFF8 records and matching worksheet offsets.
The survey must finish before a raw workbook finding can win.
Encryption and XLM sheets prevent a verified workbook return.
The [drawing pass](../src/objects/ole/drawing.rs) requires a sole passive BIFF8 Workbook with one drawing group.
[Stock writes the preamble directly](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/xlm_extract.c#L4644-L4685) and buffers the record listing.
[Stock matches the report before closing the writer or checking pictures](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/xlm_extract.c#L4943-L4973).
The [report builder](../src/objects/ole/drawing/report.rs) reproduces the 117-byte preamble and each flushed 4,096-byte block.
The final block remains buffered until another byte arrives, even when the block is full.
The [generation check](../src/daemon/engine/coverage.rs) probes a regular file on the configured scratch device.
A missing or different block size prevents publication through a workbook report.
The policy checks that the generic map belongs to this workbook and agrees with its report outcome.
A report stop ends the workbook pass before image processing. A skipped report cannot establish precedence.
After a report miss, the gate requires a complete inline JPEG store and checks each admitted image in order.
A return needs every image. An image stop needs all earlier images and the matching stop from the workbook pass.
Delayed pictures and unresolved report bytes remain unqualified.
A Word stream needs a readable header with zero WordBasic length. A missing declared section leaves the scan incomplete.
This rule applies to legacy headers. The modern Word check below handles fields that have a different meaning.
For either header, a verified unencrypted stream with zero WordBasic length follows the ordinary path.
The scanner records `OleOfficeKind` as `Returned` and skips `OleWordBasic`.
A Package return requires an exact outer length. A complete copy must account for the entire attachment.
The [short copy check](#legacy-office) also accepts a verified single root Package with fewer bytes than declared.
The scanner checks any retained attachment before the raw temporary file.

A plain root `_VBA_PROJECT` stream can accompany Word, Book, Workbook, ordinary streams and one optional `dir` stream.
The [project reader](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/vba_extract.c#L1381-L1425) requires a 34-byte header and a binary marker.
Barnacle requires at least 34 bytes and checks the entire project stream for plain ASCII text.
A binary project still blocks a later finding.

Stock [surveys Book and Workbook streams](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/ole2_extract.c#L1340-L1351) even when another stream selects temporary files.
For a mixed document, Barnacle requires a complete ordinary BIFF survey before the temporary readers.
In this path, the gate pairs each `OleWorkbookSurvey` with `OleTemporaryWorkbook` and the corresponding `OleOfficeKind`.
The [project reader precedes WordBasic](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L1849-L1972), independent of stream insertion order.
Mixed documents with storage folders, Package, PowerPoint, HWP, pictures, encryption or XLM remain outside this proof.

Modern Word headers can reuse the [legacy WordBasic fields](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/vba_extract.c#L1985-L1999) for other table data.
The [Word header check](../src/objects/ole/office.rs) validates the supported table size, extension and stream length.
For a nonzero legacy length, the offset must be at or beyond the end of the stream.
Both the seek and the end calculation must fit in 32 bits.
The [stock reader](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/vba_extract.c#L2225-L2287) then returns without a macro.
The gate requires the `OleWordBasic` exclusion after the project check and before any directory or raw stream visit.
Readable macro sections and unresolved headers still block publication.

For a root Word or project stream paired with `dir`, [stock checks the first reader before the directory reader](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L2517-L2557).
The [directory check](../src/objects/ole/office.rs) requires the full plain-text stream and a verified Word or project header.
It accounts for the [reference reader's first window](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/vba_extract.c#L1608-L1678).
A missing mandatory word ends the read before report creation.
Otherwise, the reader can write a report header before [checking the first record](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/vba_extract.c#L458-L487).
Barnacle checks for a truncated first record header or a declared size larger than the remaining output.
It uses only known leading literal bytes to establish a lower bound on that size.
Stock [discards a rejected report before scanning it](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L1631-L1679).
An actual read error propagates. An unresolved reader or a window boundary prevents qualification.
The [tests](../tests/coverage_gate_ole_payloads.rs) check both insertion orders and require a raw visit for every temporary file.

For [multiple temporary files](../src/objects/ole/temporary.rs), the gate requires distinct names and exactly one visit per stream.
The candidate reserves space for the largest temporary view and one additional file slot.
Only ordinary text and binary children may complete this pass.
Any earlier Package payload must return before the raw pass.

The first pass uses filesystem order. An early finding leaves other streams unchecked.
For the pinned profiles, Barnacle can [replay the scan once](../src/objects.rs) with the winning stream last.
The replay uses the original input, database generation, deadline and cancellation checks.
Each pass applies the same byte and file limits independently.
Both passes must stop on the same document, stream index and signature.
Barnacle checks the document's position in the traversal and compares SHA-256 digests for nested documents.
The scanner checks the profile before hashing a nested document for replay.
A stale PDF row still requires independent physical evidence. A generation mismatch blocks a later finding regardless of temporary file order.
Only a complete sequence of [verified child visits](../src/daemon/engine/precedence/documents.rs) permits publication.
On replay, another raw stream may stop with the same immediate signature.
The ledger keeps its stopped receipt and marks that child occurrence with `office_agreement`.
Only a classified text or binary child with a direct raw signature stop can carry this marker.
The gate pairs each marker with its own stopped `OleStream` call.
The replay must account for every stream and repeat the original finding last.
A different signature, missing final match, unresolved child or limit prevents publication.

The [paired checks](../src/daemon/engine/tests/document_precedence.rs) vary the note name and insertion order in standalone and nested documents.
The [local checks](../tests/coverage_gate_ole_payloads.rs) cover 60 replay scenarios across Word, project, workbook and Package layouts.
They include late disagreements, incomplete siblings, changed or absent final matches, limits and cancellation.
The [mixed Office comparisons](../src/daemon/engine/tests/document_precedence/temporary.rs) exercise temporary findings and later ZIP siblings.
Run both checks with `cargo test --release --locked --bin barnacle signed_mixed_office -- --ignored --nocapture`.
The [stock encryption check](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/ole2_extract.c#L2567-L2575) runs independently of the stream names.
Possible encrypted on-the-fly handling excludes both a stream stop and a completed return.

Run the paired tests with both verified feeds and the pinned daemon.

```sh
cargo test --release --locked --bin barnacle signed_classic_pdf_physical_order -- --ignored --nocapture
cargo test --release --locked --bin barnacle signed_document_siblings -- --ignored --nocapture
cargo test --release --locked --bin barnacle signed_packed_aes_winners -- --ignored --nocapture
cargo test --release --locked --bin barnacle signed_stored_packed_aes_winners -- --ignored --nocapture
cargo test --release --locked --bin barnacle signed_compact_aes_receipt_policy -- --ignored --nocapture
```

## Qualification inputs

The [coverage gate evidence](coverage-gates.md) pins the reference package and archive digests.
Use main v63, bytecode v339, and daily v28187 or the independently verified daily v28197 representation.
Treat the later CVD and CLD as distinct inputs.
A daily version reply alone does not identify the database bytes.
[`VerifiedArchive::provenance`](../src/daemon/engine/cvd.rs) records the verified archive SHA-256.
The generation's `has_archive` flag only identifies the presence of authenticated archives.
It does not establish membership in a qualified profile.

Bind approval to the exact archive bytes, local overlay set, binary revision, and reference platform.
Record the effective detection options and dynamic module settings.
Include object parsing, bytecode, PUA, phishing, PCRE, scan limits, and detection precedence.
An archive update or configuration change needs qualification for the resulting profile.

The document comparisons use both verified daily generations and the ordinary corpus recorded in the coverage gate evidence.
They cover 33 documents across the seven formats.
The 66 stock clean replies correspond to 66 Barnacle incomplete replies.
The earlier seven local hash controls per generation produced 12 exact findings and two incomplete replies.
The controls verify those envelope outcomes, not the full content of any format.
The [PDF document comparisons](bytecode.md#standard-qpdf-document-qualification) broaden ordinary PDF and bytecode evidence.
The [strict limit and policy comparisons](coverage-gates.md#omission-evidence-and-alternate-archive-run) add bounded coverage under different settings.

## Stage-specific controls

The [stage matrix](../tests/coverage_gate_document_stages.rs) uses fixed local rules for ordinary extracted content.
It verifies PDF attachments, Office package members, and legacy XLS picture and report views.
It compares child-only and competing envelope and child rules.
It also tests disabled parsers and scan-size boundaries.

The first full-feed run recorded 54 observations: 40 exact findings and 14 incomplete replies.
Two stock applicability expectations differed from the earlier local-only comparison.
Both verified generations selected the same ordinary spreadsheet member rule, and Barnacle agreed.
The isolated stylesheet rule produced four stock OK and candidate incomplete responses.
This does not provide a positive normalization control for that stylesheet under the full-feed profile.
The legacy PPT raw-stream matrix compares the ordinary presentation stream against its container and unrelated text.
The initial 16 paired observations produced eight exact findings and eight incomplete replies.
The standard reader could not extract a stream from the ordinary DOC fixture.
A separate normal inventory DOC generation had the same result.
No repair or alternate parser was attempted.
Legacy DOC child matching and full PPT attachment coverage remain unqualified.

The receipt revision replayed all 58 stage and stylesheet pairs and all 16 PPT pairs.
Every pinned outcome passed without reply mismatches.
Run the two comparisons with the verified archive inputs:

```sh
cargo test --release --locked --features qualification --test coverage_gate_document_stages \
  --test coverage_gate_legacy_stages \
  -- --ignored --nocapture --test-threads=1
```

The receipt revision also replayed 80 qpdf comparisons and 80 ordinary document and hash controls.
Eight additional benign PDF observations checked each hook phase under both bytecode settings and both verified generations.
The locked and open security controls checked distinct receipt outcomes.

```sh
cargo test --release --locked --features qualification --bin barnacle \
  signed_pdf_native_stage_receipts_follow_profile -- --ignored --nocapture
```

The receipt revision passed 455 safe regression tests, with 197 ignored.
The specialized overlap-trigger tests remained excluded.
The time-limit matrix passed all 14 pairs on a standalone retry.
The first run timed out while waiting for a daemon to start.
The expanded preflight report is byte-identical to the previous candidate report.
The new raw logs are under `revision-object-receipts/` in the ignored qualification artifact directory.

### Earlier stage audit verification

The regression run passed 436 tests, with 195 ignored and specialized overlap-trigger tests excluded.
A prior parallel run encountered a local listener port collision. The serial replay passed.
Formatting, Clippy, and build passed.
The ignored qualification artifact directory contains the raw logs under `revision-document-stage-audit/`.

### Page-text and OLE payload controls

The PDF page contains ordinary text in a Flate-compressed stream.
The [PDF matrix](../tests/coverage_gate_pdf_text.rs) compares decoded and normalized text rules, parser options, and scan-size boundaries.
The original 24 comparisons produced 12 exact findings and 12 incomplete replies.
The current policy produced four exact findings on direct inputs and 20 incomplete replies.
The decoded stream finding wins when both rules match.
One byte below the decoded stream budget, stock reports the size-limit alert and Barnacle returns incomplete.
At the exact page-text budget, stock rejects the decoded stream's mapped script view and then reports the page-text finding.
With `HeuristicScanPrecedence yes`, the same rejection stops traversal before the page-text child.
Stock reports the size-limit alert in that profile. [Stock limit and precedence handling](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/others.c#L1325-L1360)
Barnacle follows the same internal order on both feeds and returns incomplete for both limit-affected profiles.
The one-byte-short control raises the stock size-limit alert and returns incomplete in Barnacle.
The [signed receipt test](../src/daemon/engine/tests/feed_differential/documents.rs) checks these outcomes and an exact-budget diagnostic with HTML processing disabled.
In that diagnostic profile, Barnacle selects the text finding internally and withholds it on both generations.
The [local receipt controls](../src/objects/tests.rs) check both Flate and unfiltered streams.
They verify that denied streams leave an incomplete parent receipt and no classified child receipt.
Combined limits and the remaining PDF decoder outcomes still need paired controls.

The [OLE matrix](../tests/coverage_gate_ole_payloads.rs) compares passive text extracted from Package and PowerPoint objects.
The original 26 comparisons produced 16 exact findings and ten incomplete replies.
Under both generations, an extracted text match wins over the corresponding whole-file match.
Both daemons reported the attachment finding at the exact byte budget in that run.
Barnacle returns incomplete on the short-budget controls.
The local traversal tests verify each child finding and the corresponding `Stopped` stage receipt.

Use the verified archive inputs to replay the matrices and receipt checks.

```sh
cargo test --release --locked --features qualification --test coverage_gate_pdf_text \
  --test coverage_gate_ole_payloads -- --ignored --nocapture --test-threads=1
cargo test --release --locked --features qualification --bin barnacle \
  signed_pdf_text_budget_receipts -- --ignored --nocapture
```

The original PDF page-text and OLE payload revision passed 457 regression tests and reproduced the prior preflight report.
The raw logs are under `revision-page-text-and-payloads/` in the ignored qualification artifact directory.
The PDF stream admission and precedence revision passed 477 regression tests, with 205 ignored.
The expanded PDF stream and precedence observations are under `revision-pdf-stream-precedence/`.

### Script normalization

The [script matrix](../tests/coverage_gate_script.rs) compares ordinary mixed-case text and its normalized view.
It checks matching precedence, an unrelated text control, stage disablement, and the normalization and scan-size boundaries.
Both pinned generations produced the expected replies in all 16 comparisons, with eight exact findings and eight incomplete replies.
The [PDF receipt check](../src/daemon/engine/tests/feed_differential/documents.rs) attributes the budget denial to the classified ASCII source inside the PDF.
The default exact-budget profile records one denied script normalization and a PDF page-text finding.
With HTML processing disabled, the scanner records no denial and withholds the internal PDF finding.

```sh
cargo test --release --locked --features qualification --test coverage_gate_script \
  -- --ignored --nocapture --test-threads=1
cargo test --release --locked --features qualification --bin barnacle \
  signed_pdf_text_budget_receipts -- --ignored --nocapture
```

Eleven modeled gate tests passed, including rejection of a missing required stage in an otherwise matching receipt.
The safe serial suite passed 461 tests with 201 ignored.
The raw logs are under `revision-stage-dispositions/` in the ignored qualification artifact directory.

## Common stages

A generation has one database preparation stage.
Apply the object stages to the root object and each admitted nested object.
Finalization applies to the whole scan.
A handler can create new objects, normalized views, or additional matching passes over the same bytes.
Each such stage has its own applicability and completion status.

| Stock stage | Barnacle implementation and observed evidence | Remaining qualification |
| --- | --- | --- |
| Engine and database preparation. `cl_load` and `cl_engine_compile` activate rule families before `cli_magic_scan`. | [`Generation::load_sources`](../src/daemon/engine.rs) validates archive inputs and builds immutable indexes. [Database coverage and reload tests](compatibility-matrix.md#database-coverage) | Bind qualification to authenticated archive bytes, local rules, active rule eligibility, and the exact effective options. Reject unknown or unqualified scope. |
| Object admission, classification, and context. `cli_magic_scan` updates limits and determines the file type. | [`Traversal::visit` and `visit_map`](../src/objects.rs), [`FileType`](../src/objects/classify.rs), and [file magic](../src/objects/file_magic.rs) preserve parent context. Ordinary document tests record the first root type and encountered types. | Qualify the classifier and the admission, skip, limit, and error outcomes at every depth. Include reclassified and match-only views. |
| Cache, hashes, and prescan policy. `cli_magic_scan` checks the cache and calculates a map digest when required. | [`Generation::scan_checked_observed` and `scan_upload`](../src/daemon/engine.rs) capture bytes and root hashes. [Allowlist and configuration tests](compatibility-matrix.md#database-coverage) cover selected policies. | Compare applicable cache, certificate, allowlist, and suppression behavior. Use the same options for stock and Barnacle. |
| Pre-parser raw matching with self-protection rules. `cli_magic_scan` runs `scanraw` before normal handlers when those rules are active. | [`Traversal::scan_classified`](../src/objects.rs) supports this order. [Signature-family tests](compatibility-matrix.md#database-coverage) exercise local self-protection controls. | Verify the effective rule family, early findings, later-stage precedence, and errors on the approved document profiles. |
| Before-raw parsers, `scanraw`, and after-raw parsers. `cli_magic_scan` selects the applicable handlers and matching order. | [`FileType::before_raw` and `after_raw`](../src/objects/classify.rs) and [`Traversal::match_layer`](../src/objects.rs) implement the existing phases. [Object order comparisons](object-handling.md#reference-order-and-limits) cover selected nested findings. | Establish explicit stage completion for each applicable phase. Keep parser omissions distinct from verified policy exclusions. |
| Raw and typed signature evaluation. `scanraw` and `cli_scan_fmap` apply active matching rules and may recognize another type. | [`Generation::scan_prepared`](../src/daemon/engine.rs), [body matching](../src/body/), [hash indexes](../src/index.rs), and the [bytecode interpreter](../src/bytecode.rs) evaluate supported rules. [Signature coverage](compatibility-matrix.md#database-coverage) | Qualify all eligible rule families, exact names, matching context, and precedence. Account for handler requests and any unresolved evaluation. |
| Nested objects. `cli_magic_scan_nested_fmap_type`, `cli_magic_scan_desc_type`, and `cli_magic_scan_dir` return extracted content to the scanner. | [`ChildSink` and `Traversal`](../src/objects.rs) admit extracted snapshots, normalized views, and nested maps. [Object tests](object-handling.md#reference-handlers) compare selected children and limit behavior. | Check child enumeration and matching, retained parent context, shared budgets, omitted objects, and nested errors. Every visited type must have qualified stages. |
| Finalization. `result_should_goto_done` and `cli_magic_scan` resolve return status, detection evidence, and postscan policy. | [`TraversalResult`](../src/objects.rs) and [`Generation::scan_prepared`](../src/daemon/engine.rs) record observed types, stops, limits, known omissions, and the verdict. [Policy tests](../src/daemon/engine/tests.rs) preserve incomplete replies. | Prove completion of all required stages before allowing a clean verdict. Qualify exact winners and errors under immediate and deferred precedence. |

The common matcher includes whole-file and section hashes, body patterns, logical rules, metadata rules, bytecode, and heuristics.
Some stages also use local rule formats, PUA settings, dynamic configuration, ignore lists, and file allowlists.
A rule family being loaded does not establish its matching behavior.
Use the [signature matrix](compatibility-matrix.md#database-coverage) to track each applicable family and its remaining evidence.

### Runtime stage evidence

The [stage ledger](../src/objects/coverage.rs) observes these call boundaries.
The ledger does not establish stage applicability or completion.

| Stage | Observed boundary |
| --- | --- |
| `Classification` | Common classification returns for admitted or explicitly ignored maps. |
| `BeforeRawDispatch` | Before-raw dispatch returns for a classified object or retyped view. |
| `RawSignatureEvaluation` | Common matching returns, including match-only views. |
| `RawTypeRecognition` | Raw recognition setup, finish-call, and dispatch returns. |
| `AfterRawDispatch` | After-raw dispatch returns for a classified object. |
| `EmbeddedHandler` | Tracked embedded-handler returns. |
| `Finalization` | Scan-level finalization when the traversal reaches it. |

Counts combine calls from objects with the same type.
An absent count does not establish non-applicability.
An I/O failure returns an error rather than a traversal ledger.
The per-object receipts retain these call boundaries for each admitted map or view.
They distinguish raw recognition preparation, finish, and dispatch.
The receipt counts must reconcile with the aggregate stage counts.
Missing identity, ambiguous attribution, unclosed frames, and overflow reject qualification.

The ledger also observes these native document calls.

| Native stage | Observed boundary |
| --- | --- |
| `PdfPrecedence` | A verified physical stop or a completed traversal with independent object, cross-reference and hook evidence. |
| `PdfInventory` | The PDF parser returns its inventory or reports incomplete processing. |
| `PdfCrossReference` | The classic table or bounded stream layout reconciles with the discovered physical object IDs and positions. Unverified layouts record `Incomplete`. |
| `PdfPhysicalOrder` | An independent inventory confirms physical order for an unencrypted classic PDF with an incomplete cross-reference check. The gate still requires `PdfPrecedence`. |
| `PdfSecurity` | The document security handler returns an access outcome. |
| `PdfStream` | The recovered stream enters child scanning, produces a stop, is too short to scan, or is denied admission. |
| `PdfEncryptedDirectory` | The AES layout check records `Returned` when the physical objects, decoded carrier and cross-reference rows agree. A failed check records `Incomplete`. |
| `PdfPackedDirectory` | An inspected carrier needs the declared member count, nonempty bodies, and a consumed numeric index. Its IDs must be distinct from all discovered physical objects and previously inspected packed members. A verified spaced carrier records `Unrecognized`. Other uninspected carriers record `Incomplete` on normal return. |
| `PdfPackedContents` | Before each verified compact AES stream, `Returned` requires page text after the dump. `Unrecognized` excludes a text visit. |
| `PdfPackedMembers` | The deferred member pass records its outcome or the verified exclusion for a spaced carrier. A denied member or page-text view records `Incomplete`, even if the pass can continue. |
| `PdfImage` | `Unrecognized` pairs with a physical exclusion. `Returned` requires a stream child in physical order. |
| `PdfPhysicalObject` | Each accounted physical object records its dump or exclusion outcome on the enclosing PDF. A denied selected view, unresolved exclusion, or inventory discrepancy records `Incomplete`. |
| `PdfText` | An admitted normalized text child returns or stops. The receipt also records short output and denied admission as distinct outcomes. |
| `PdfHookPre`, `PdfHookParsed`, `PdfHookPostDump`, `PdfHookEnd` | Each eligible hook phase returns. A verified zero flag word records the end hook as `Unrecognized`. |
| `ScriptNormalization` | The source object records the normalized view's result, a source-size policy exclusion, or denied admission. The view's matcher has its own receipt. |
| `ZipDirectory` | The source package records the catalog outcome before member visits. An absent or partial catalog records `Incomplete`. Reaching `MaxFiles` also records `Incomplete`, even on the final declared record. A metadata finding can stop cataloging. |
| `ZipMembers` | A full pass visits every retained record in a validated, uncapped ZIP catalog. A primary child stop records `Stopped` only with a complete catalog, no duplicate removal, and no recorded limit. A missing catalog or local-header retry leaves the pass incomplete. |
| `ZipCentralMetadata`, `ZipLocalMetadata` | Each central or local header records its rule evaluation on its active object. The ZIP metadata aggregate combines both stages. |
| `ZipCandidate` | The source records whether an observed ZIP candidate can proceed to dispatch. An eligible marker hidden by a recognition cutoff or omitted at a cap records `Incomplete`. |
| `ZipEmbedded` | The source object records the embedded ZIP dispatch outcome. A denied view records `Incomplete`, and a disabled ZIP module records `Unrecognized`. |
| `ZipLocalHeader` | An embedded ZIP header records `Returned` when it produces a member to visit. A verified descriptor-only path records `Unrecognized`. Uncertain headers record `Incomplete`. |
| `ZipMember` | The parent package records member admission, a confirmed short result, a finding, or incomplete processing. An admitted child has its own receipt. |
| `OlePrecedence` | A verified stream or attachment stop, or a full pass over eligible ordinary root streams. |
| `OleInventory` | The compound directory walk finishes, or records incomplete for a failed or partial inventory. |
| `OleVbaEligibility` | The compound records an exclusion only after the supported inventory shows no stream name that enables stock VBA dispatch. A verified selector records `Returned`. An uncertain inventory records `Incomplete`. |
| `OleVbaProject` | A verified plain-text project in an eligible root layout records `Unrecognized`. A short header, binary data or an unverified layout records `Incomplete`. |
| `OleWordBasic` | A verified modern Word header records `Unrecognized` when the nonzero legacy length and offset exclude a readable section. The offset must be at or beyond EOF. Neither 32-bit addition may wrap. |
| `OleVbaDirectory` | For Word or a plain project paired with `dir`, verified rejection before report scanning records `Unrecognized`. An unresolved directory check records `Incomplete`. |
| `OleWorkbookSurvey` | Each inspected Book or Workbook stream records whether its BIFF survey reached the exact declared stream boundary. This covers headers, sheet-type prefixes and the complete record bodies. The HWP path records incomplete coverage for workbook candidates it skips. |
| `OleTemporaryWorkbook` | A complete ordinary workbook qualifies for the temporary raw pass. Each later reader and raw visit still needs its own evidence. |
| `OleWorkbookReport` | The bounded BIFF report reaches its generic matcher. Only a returned report can precede a qualified image. |
| `OleWorkbookImage` | Each matching inline image must enter one child scan. A missing admission or a limit invalidates the proof. |
| `OleOfficeKind` | Stream classification records `Returned` or `Incomplete`. A verified project, WordBasic, or directory exclusion records `Unrecognized`. |
| `OlePackageShortCopy` | A verified short copy records `Unrecognized` for empty output or `Returned` for retained blocks. The attachment visit follows this check. |
| `OleStream`, `OleNativePayload` | The parent records whether the full raw stream or copied attachment reached an admitted child. An empty copy needs no child. Unverified short copies record `Incomplete`. |
| `OleMso` | The parent records MSO decoding and child admission. Complete evidence requires decoder completion, exact compressed input consumption, and agreement with the declared output length. |
| `OleTemporaryPass`, `OleWorkbookPass`, `OlePowerPoint` | Applicable Office-specific pass calls return. |

A returned native call is still an observation, not a proof that every applicable operation completed.
The approved scope registry must contain independently qualified stage and object dispositions.
No document scope is approved yet.
The gate also rejects unverified build identities and unqualified scratch directory ordering.

## PDF

Stock dispatches `CL_TYPE_PDF` through `cli_scanpdf` to `cli_pdf` after the ordinary raw scan.
`ScanPDF` and the PDF dynamic module determine whether that handler is active.
Raw matching remains a separate applicable stage.
An embedded PDF can also enter the PDF handler through raw recognition.

| Stock PDF stage | Barnacle implementation and observed evidence | Remaining qualification |
| --- | --- | --- |
| PDF identification and parser dispatch. `cli_magic_scan`, `scanraw`, and `cli_scanpdf`. | [Classifier](../src/objects/classify.rs), [type recognition](../src/objects/file_magic.rs), and [`pdf::extract`](../src/objects/pdf.rs). Ordinary qpdf files cover root dispatch. | Qualify both root and nested PDF dispatch under the applicable options. Check that parser entry or a verified exclusion is recorded. |
| PDF object inventory, document security, and stream extraction. `cli_pdf` in the [pinned PDF parser](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c). | [PDF parser](../src/objects/pdf.rs), [object streams](../src/objects/pdf/object_stream.rs), and [security handling](../src/objects/pdf/security.rs). [PDF comparisons](../tests/object_pdf.rs), [stream comparisons](../tests/object_pdf_streams.rs), and [security comparisons](../tests/object_pdf_security.rs) cover selected layouts. | Establish coverage for every supported object and security mode in the approved scope. Record unsupported content and incomplete extraction. A locked document does not prove content was visited. |
| Stream decoding, normalized content, and extracted document children. `cli_pdf` and nested scan dispatch. | [Filter implementation](../src/objects/pdf/filters.rs), [PDF child and page-text handling](../src/objects/pdf.rs), and common traversal. Ordinary page stream controls cover admission, matching, short streams, and byte, file-count, and recursion limits. | Reconcile the full PDF inventory with stream and child receipts. Qualify filter stages and their limit and error outcomes. |
| PDF bytecode phases and heuristic evaluation. `cli_pdf` invokes eligible hooks. | [PDF hook state](../src/objects/pdf/hooks.rs), [bytecode runtime](../src/bytecode.rs), and [phase comparisons](bytecode.md#standard-qpdf-document-qualification). The qpdf corpus observes two distinct PDF modules. | Validate scope of applicable hooks, metadata, and completion status. The observed modules and phases do not qualify all detection branches. |
| PDF findings and finalization. `cli_magic_scan` resolves the raw and parser results. | [Traversal finalization](../src/objects.rs) retains findings, known omissions, and ambiguous outcomes. [Document tests](../tests/coverage_gate_documents.rs) keep ordinary misses incomplete. | Compare benign positive and negative content controls, option variations, competing findings, and parser errors. Do not qualify a root solely because its outer hash misses. |

The PDF implementation has substantial ordinary extraction and hook evidence.
It does not establish complete applicable stage coverage for all PDFs.

Stock ClamAV discovers packed members from decoded object streams and adds them to its PDF object list.
Barnacle records directory enumeration and deferred member scanning on the enclosing PDF receipt. [Stock object-stream enumeration](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L371-L453)
An early physical finding can stop before deferred members run.
The local controls cover stored and decoded carriers, mixed directory outcomes, and file-count denials before and after the deferred member dump.
The [paired controls](../tests/object_pdf_streams.rs) compare ordinary packed pages and an earlier cross-reference finding on both pinned feeds.
Stock reported eight signature matches, two file-count alerts and four clean replies.
Barnacle returned incomplete in all 14 cases because these tests add local rules.
The [internal checks](../src/daemon/engine/tests/document_precedence.rs) use the [same profiles](../tests/common/pdf_streams.rs) as the daemon comparisons.
They check the deferred page, competing physical stream, exact file count and file limit on both feeds.
All eight internal signature names matched stock.
The four clean replies corresponded to internal misses.
In both file-count cases, Barnacle recorded the limit but could not finalize the alert because the end hook remained unresolved.

```sh
cargo test --locked --test object_pdf_streams packed_receipts_account_for_directories_and_deferred_members
cargo test --release --locked --test object_pdf_streams \
  signed_packed_directory_and_deferred_member_match_stock -- --ignored --nocapture
```

All discovered physical and packed objects share an identity ledger, including physical objects that need no dump.
An object identity outside the reference engine's representation leaves incomplete evidence. [Stock physical and packed IDs](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L293-L370), [stock physical ID assignment](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L631-L633)
A repeated packed identity leaves its directory incomplete even when the member count matches.
Valid incremental controls repeat an identity across carriers and across physical and packed objects.
They cover a physical font omitted from dumping, competing findings, and the packed carrier's file-count limit.
Stock reported ten signature matches, two file-count alerts and two clean replies.
Barnacle returned incomplete in all 14 cases under the mixed database profile.
The same profiles check the internal winner for each carrier, earlier page text and the exact file count.
With bytecode disabled, the internal matches, misses and deferred file-count alerts agreed with stock in all 14 cases.

```sh
cargo test --locked --test object_pdf_streams packed_receipts_account_for_identity_across_revisions
cargo test --release --locked --test object_pdf_streams \
  signed_pdf_revisions_keep_stock_precedence -- --ignored --nocapture
cargo test --release --locked --bin barnacle signed_pdf_stream_overlay_precedence -- --ignored --nocapture
```

Stock checks the trailer's cross-reference target before running the pre hook.
Its physical object discovery then walks the file independently. [Stock trailer and object discovery](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L3524-L3591)
Barnacle models the trailer flags and checks bounded cross-reference layouts for ordinary PDF hook metadata. [Trailer flags](../src/objects/pdf/hooks.rs), [bounded layout check](../src/objects/pdf/hooks/ordinary.rs)
Strict validation checks each classic table row against the discovered object ID, generation and byte offset.
Independent physical order can qualify a finding while the strict check remains incomplete.
The table must cover `/Size` in adjacent subsections, use 20-byte rows, and link its free entries back to object zero. [PDF Reference, section 3.4](https://stuff.mit.edu/afs/sipb/contrib/doc/specs/software/adobe/pdf/PDFReference.pdf#page=85)
The bounded stream proof checks the declared cross-reference entries and their packed directory. Barnacle also compares its physical object inventory with that proof, with bytecode enabled or disabled.
Linked revisions and hybrid tables still need qualification. The new receipts keep them incomplete while normal matching proceeds.
The controls include a split classic table with CRLF rows and a linked free entry, a distinct incremental metadata update, and ordinary qpdf cross-reference streams.
The 10 paired cross-reference cases produced six exact findings and four expected incomplete replies.
The raw logs for these controls are under `revision-pdf-cross-reference/` in the ignored qualification artifact directory.

```sh
cargo test --locked --test coverage_gate_pdf_text pdf_physical_receipts_account_for_inventory_and_admission
cargo test --release --locked --test coverage_gate_pdf_text \
  verified_archive_pdf_xref_shapes_preserve_scan_order -- --ignored --nocapture
```

Stock applies dump flags per object and skips non-DCT images unless bytecode forces a dump. [Stock dump selection](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/pdf.c#L1484-L1494)
Barnacle reconciles parser discoveries with retained objects and ordinary no-dump objects.
It also accounts for passive destinations promoted into the scan list.
When PDF hooks apply, dump exclusions with unresolved override behavior remain incomplete.
The physical object outcome includes the decoded stream and any applicable page-text admission.
The local controls compare object counts, a passive destination, and separate file-count denials before and after the raw page stream.
A valid incremental font update also repeats a physical object identity. The earlier revision returned inventory evidence for this file. The revised receipt marks the inventory incomplete.
The paired controls use the same inert bytes as an image and as an attachment, with bytecode disabled.
They also check the earlier page-stream finding and the attachment's exact file-count boundary.
Stock reported six attachment or page findings, two file limits and two misses. Barnacle returned incomplete for all 10 modified-database scans.
The signed receipt test checks the same Flate image exclusion with bytecode enabled and disabled on both feeds.

```sh
cargo test --locked --test coverage_gate_pdf_text pdf_physical_receipts_account_for_inventory_and_admission
cargo test --release --locked --test coverage_gate_pdf_text \
  verified_archive_pdf_physical_selection_matches_stock -- --ignored --nocapture
cargo test --release --locked --features qualification --bin barnacle \
  signed_pdf_native_stage_receipts_follow_profile -- --ignored --nocapture
```

The raw logs are under `revision-pdf-physical-receipts/` in the ignored qualification artifact directory.

## Modern Office

Stock identifies `CL_TYPE_OOXML_WORD`, `CL_TYPE_OOXML_XL`, and `CL_TYPE_OOXML_PPT` separately.
`cli_magic_scan` can run `cli_process_ooxml` when XML document processing and metadata collection apply.
It then dispatches to `cli_unzip` when archive parsing and the ZIP module are active.
Stock indexes the directory before extracting unique members. [ClamAV 1.4.3 ZIP handler](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/unzip.c#L1119-L1147)
The ordinary raw scan follows the before-raw handlers.

| Stock OOXML stage | Barnacle implementation and observed evidence | Remaining qualification |
| --- | --- | --- |
| Package type recognition. `cli_determine_fmap_type` and `cli_magic_scan`. | [`office::classify`](../src/objects/office.rs) and [file magic](../src/objects/file_magic.rs) distinguish Word, Excel, and PowerPoint packages. [Office package tests](../tests/object_office_packages.rs) exercise ordinary package types. | Qualify package classification and context. Do not treat a recognized package type as proof its members were visited. |
| Optional OOXML semantic metadata collection. [Stock dispatch](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L4215-L4228) | The pinned daemon profile disables JSON metadata collection. Barnacle rejects startup with `GenerateMetadataJson yes`. The stage is inapplicable to this profile. | Qualify collection before admitting a profile that enables it. ZIP header matching remains applicable. |
| ZIP header signature matching. `cli_unzip` calls `cli_matchmeta` with directory and local header fields. [Stock matcher](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/matcher.c#L1351-L1395) | Barnacle [loads exact ZIP, DOCX, XLSX, and PPTX rules](../src/container_metadata.rs) and [evaluates headers by active object type](../src/objects.rs). [Container metadata tests](../tests/container_metadata_profile.rs) cover selected ordinary ZIP cases. | Qualify the optional raw ZIP route, remaining exact metadata policies, and signature precedence. |
| ZIP member enumeration and extraction. `cli_unzip` before raw matching. | The [ZIP handler](../src/objects/archive/zip.rs) records directory cataloging and per-member admission. [Ordinary archive and document controls](object-handling.md#reference-handlers) cover extraction and selected limits. | Reconcile every cataloged member with its eligibility and decode outcome. Qualify encryption, optional raw ZIP recognition, and remaining methods and limit cases. |
| Recursive processing of package XML, media, embedded documents, and attachments. Stock dispatches each extracted object through the common scanner. | [XML](../src/objects/xml.rs), [text](../src/objects/text.rs), [OLE](../src/objects/ole.rs), [PDF](../src/objects/pdf.rs), and the [common traversal](../src/objects.rs). Public POI controls cover ordinary package content. | Qualify all required nested stages and normalization. Include supported embedded content and match-only views. A macro-free fixture does not qualify macro-enabled content. |
| Raw package and nested signature evaluation, then finalization. `scanraw` and `cli_magic_scan`. | [Daemon matcher and publication policy](../src/daemon/engine.rs). [Document local hash controls](../tests/coverage_gate_documents.rs) exercise outer rules on three ordinary OOXML formats. | Qualify applicable families and exact ordering of parent, child, and deferred findings. Keep ordinary misses incomplete until all required stages have known completion. |

The modern Office controls test ordinary package behavior.
Two benign XLSX observations in the prior comparisons recorded omitted objects.
The corpus therefore does not prove complete package traversal.

The ZIP directory receipt records cataloging before extraction.
It can reject a capped catalog even when the member handler returns normally.
The [signed receipt check](../src/daemon/engine/tests/feed_differential/documents.rs) covers DOCX, PPTX, and XLSX across both pinned feeds.
It checks the directory and member pass together in all 18 scans.
Both stages returned by default, recorded incomplete at `MaxFiles 1`, and recorded no observation with `ScanArchive no`.
Barnacle returned `INCOMPLETE` for these scans with only signed rules.
The [paired stage matrix](../tests/coverage_gate_document_stages.rs) also checks the file cap with a benign child rule loaded.
Stock reported `Heuristics.Limits.Exceeded.MaxFiles` and Barnacle returned `INCOMPLETE` in all six capped pairs.

A returning member needs output with the declared length. Above five bytes, it also needs an admitted child.
Deflate and BZIP2 need decoder EOF and a consumed-byte count equal to the declared compressed size.
Deflate64 withholds the final byte until the decoder needs it, then requires completion with no unread input.
If the changed chunking can affect the outcome, Barnacle retries with the original chunking and leaves completion unverified.
A clipped prefix records incomplete even when traversal reports no limit.
The member receipt also requires the CRC32 of the delivered bytes to agree with the archive declaration.
For an ordinary directory entry, the local and central checksum, sizes, flags, and method must agree.
A classic data descriptor must agree with the central declaration, accounting for the local header's streaming placeholders.
The receipt accepts the classic descriptor with or without its optional marker.
ZIP64 and ambiguous data descriptor layouts still require qualification.
The raw local path uses the bounded local header when no central record is available.
Checksum disagreement leaves the member evidence incomplete. The scanner preserves its existing matching and limits.
Stock's ZIP metadata matcher checks the header fields separately.
[ZIP format specification](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) · [Stock ZIP handler](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/unzip.c) · [Barnacle member extraction](../src/objects/archive/zip.rs)
The catalog reconciliation counts retained records before the existing duplicate removal step.
A deduplicated catalog needs separate evidence before it can qualify.
Nested ZIP objects reconcile their own catalogs.
The parent counts one visit for the enclosing member.

The [small Office member checks](../src/daemon/engine/tests/document_precedence/small_members.rs) cover DOCX, XLSX, and PPTX packages.
They compare members of zero, one, five, and six bytes in the first or a later position.
The matrix includes stored, Implode, Deflate, Deflate64, and BZIP2 members, with ordinary headers or streaming descriptors.
For each signed feed, Barnacle published 30 direct member findings and 30 findings in a later ZIP sibling.
An incorrect checksum and an incorrect expanded length each kept a separate finding incomplete.
The [native checks](../src/objects/tests.rs) cover all five methods and a six-byte member declared as five bytes.
Five remaining bytes of scan budget block that member. Six available bytes allow traversal, but the length mismatch still prevents qualification.

On each feed, 24 additional local comparisons checked exact and wildcard hashes against a package hash or local ZIP metadata.
The five-byte entries never matched a child rule. Six-byte entries matched before the package or metadata rule.
Both engines agreed on every internal name. The local rules kept public replies incomplete.

```sh
cargo test --release --locked --bin barnacle signed_small_office_member -- --ignored --nocapture --test-threads=1
cargo test --locked --lib ooxml_
```

The [ZIP member matrix](../tests/coverage_gate_zip_members.rs) compares stored, Deflate, Deflate64, and BZIP2 members on both pinned feeds.
It covers member order, a member finding before an envelope finding, unrelated and tiny members, and exact and one-byte-short scan budgets.
The competing rule control also covers a classic data descriptor for each of the four compression methods.
It also checks an ordinary Deflate64 ledger as a root archive and as an embedded archive.
Before the checksum change, all 60 comparisons met their expected replies.
Barnacle returned 36 exact findings and 24 incomplete replies.
The expanded 68-case comparison passed on the tree merged as `ced3836`.
The same run passed 18 signed Office XML receipt checks.
A stopping member now requires complete decoding, matching size, and a verified checksum before publication.
The [native checks](../src/objects/tests.rs) compare member receipts with child admission counts and verify catalog reconciliation for nested ZIPs.
They check clipped Deflate and BZIP2 output at `MaxFileSize` 8192 and 8193, and a clipped Deflate64 ledger at 16384.
The [codec controls](../src/objects/archive/zip/codec_tests.rs) compare matching and mismatched CRC expectations on identical decoded bytes.
They also check unread compressed suffixes, clipped output, and both forms of the classic descriptor.

```sh
cargo test --release --locked --features qualification --bin barnacle \
  signed_ooxml_zip_directory_receipts_follow_profile -- --ignored --nocapture
cargo test --release --locked --features qualification --test coverage_gate_zip_members \
  -- --ignored --nocapture --test-threads=1
cargo test --locked --lib zip_member
```

In a local-rule probe, stock 1.4.3 matched each exact Office header rule only against its corresponding package type.
The matching Office rule won when a whole-package hash also matched.
In a local-rule daemon comparison, both engines found the generic ZIP rule in all three packages when no envelope rule was loaded.
The envelope rule won when both the plain ZIP rule and the envelope rule were loaded.
Stock raw type recognition can enter ZIP context and scan a local member. [Stock raw dispatch](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L3317-L3335)
Barnacle records the source dispatch and the embedded local-header check on separate objects. [Source dispatch](../src/objects.rs) · [Local header check](../src/objects/archive/zip.rs)
Stock applies a file limit when collecting raw ZIP matches, separately from the child scan limits. [Stock type matcher](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/matcher-ac.c#L1628-L1658)
Barnacle records observed candidate selection for both built-in and configured ZIP recognition.
When the collection cap omits one or more eligible configured hits, the source records one `Incomplete` observation.
Stock stops the current matcher window when an ignore type matches and continues with subsequent windows.
Barnacle records `Incomplete` for eligible built-in ZIP markers hidden in every applicable window.
A marker visible in a later window keeps its ordinary candidate and dispatch receipts.
The clean gate rejects an incomplete candidate receipt.
The [paired cutoff matrix](../tests/coverage_gate_zip_descriptors.rs) covers both positions relative to a cutoff, replay, and a competing envelope rule.
All eight pairs passed on the pinned runtime at `ced3836`.
[Stock type matcher](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/matcher-ac.c#L2059-L2074) · [Stock scan windows](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/matcher.c#L1281-L1339)
Stock's `cli_unzip_single` passes no central header to the local parser.
When the data descriptor flag is set, stock checks local metadata and returns without extracting a child.
Barnacle records `Unrecognized` after the raw parser verifies the local magic, filename bounds, and supported plain flags.
Stock and Barnacle check the 32-bit suffix bound before evaluating metadata.
Oversized suffixes and uncertain descriptor headers keep incomplete evidence.
This receipt covers the no-child decision. The directory member receipt covers the extracted payload checksum.
[Stock ZIP handler](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/unzip.c) · [Barnacle local ZIP handler](../src/objects/archive/zip.rs)

Before the checksum change, the [descriptor matrix](../tests/coverage_gate_zip_descriptors.rs) passed all 18 comparisons on both pinned feeds.
An ordinary ZIP directory extracted the descriptor member. The raw local path only checked its header.
The raw metadata rule also won in a streaming Word package when earlier stages missed.
The controls verify envelope precedence, recursion denial, and disabled archive parsing.
Barnacle returned 12 exact findings and six expected incomplete replies.
The expanded 20-case comparison adds a markerless directory member on each feed.
All 20 comparisons passed at `ced3836`. The native receipt check covers the same markerless layout.

```sh
cargo test --locked --lib raw_zip_descriptor_receipts_distinguish_metadata_and_admission
cargo test --release --locked --features qualification --test coverage_gate_zip_descriptors \
  -- --ignored --nocapture --test-threads=1
```

The [pinned Office header matrix](../tests/coverage_gate_office_headers.rs) checks the exact types and the later generic ZIP pass on both signed feeds.
It compares rule order, member and envelope hashes, missing headers, a disabled archive parser, and `MaxFiles 1`.
All 44 comparisons passed with 26 exact findings and 18 expected incomplete replies.
The native DOCX checks verify header attribution and distinguish disabled or denied dispatches from entered embedded objects.
The [native queue check](../src/objects/tests.rs) verifies cap omissions for built-in and configured ZIP matches.
The source records incomplete candidate evidence even when traversal reports no limit.
The [file-type comparisons](../tests/file_magic_profile/patterns.rs) cover stock queue ordering and duplicate matches.

```sh
cargo test --locked --lib ooxml_
cargo test --locked --lib zip_candidate_receipts
cargo test --release --locked --features qualification --test coverage_gate_office_headers \
  -- --ignored --nocapture --test-threads=1
```

### Container metadata applicability

The [stock matcher](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/matcher.c) evaluates exact and wildcard rules in reverse load order.
For legacy ZIP metadata, a nonzero CRC constrains the match against the active header.
The pinned [CDB loader](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/readdb.c) leaves the reserved CRC field unset.
A valid data descriptor can carry the CRC when the local ZIP header leaves that field zero.
The central directory still carries the CRC. The central and local receipts identify which evaluation ran.
A finding during the central evaluation can stop the scan before the corresponding local evaluation.

The [signed CRC matrix](../tests/coverage_gate_zip_header_crc.rs) passed all 16 comparisons on both pinned feeds.
It checks stored members, deflated members with data descriptors, competing envelope hashes, and an unrelated CRC.
It also checks disabled archive parsing, a file cap, and the unused CDB CRC field.
Barnacle returned 12 exact findings and four expected incomplete replies.
The [native control](../src/objects/tests.rs) checks that the central match stops the scan before local metadata evaluation.
A root allowlist entry suppresses the finding and records an exclusion for both headers.

```sh
cargo test --locked --lib zip_descriptor_crc_stops_at_the_central_metadata_receipt
cargo test --release --locked --features qualification --test coverage_gate_zip_header_crc \
  -- --ignored --nocapture --test-threads=1
```

The tagged stock source has 15 metadata matcher calls across these routes.

| Stock route | Barnacle route and metadata status |
| --- | --- |
| [ZIP central and local headers](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/unzip.c), including raw embedded ZIP | [ZIP handler](../src/objects/archive/zip.rs) evaluates applicable exact rules. OOXML uses the ZIP parser with its active Office type. |
| [RAR, EGG, and ARJ listings](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c) | [Archive dispatch](../src/objects/archive.rs) can visit EGG and ARJ members. Their metadata calls are unimplemented. The pinned Debian package excludes UnRAR. |
| [7z entries](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/7z_iface.c), [CAB and CHM entries](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/libmspack.c) | [Archive dispatch](../src/objects/archive.rs) can extract these types. The metadata calls are unimplemented. Embedded routes can also reach 7z and CAB. |
| [TAR members](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/untar.c), [CPIO members](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/cpio.c) | [Archive dispatch](../src/objects/archive.rs) handles both TAR modes and four CPIO types. The metadata calls are unimplemented. |
| [ISO files](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/iso9660.c), [InstallShield files](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/ishield.c) | [Embedded dispatch](../src/objects/embedded.rs) can reach ISO and InstallShield contents. The metadata calls are unimplemented. |
| [Mail fileblob](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/blob.c) | [Mailbox traversal](../src/objects.rs) scans saved messages and attachments. Stock's metadata call before fileblob content scanning is unimplemented. |

Stock scans the previous TAR member before it evaluates metadata for the next member.
For nonempty CPIO entries, stock passes the sanitized name to the matcher before checking the entry type.
These paths evaluate metadata at different points from the ZIP directory pass. [TAR scanner](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/untar.c) · [CPIO scanner](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/cpio.c)

The [archive inventory test](../tests/coverage_gate_zip_header_crc.rs) verifies the exact archive digests before counting container rule types.
Each archive-only profile contains 121 exact ZIP and 14 exact RAR CDB records before ignores.
Both profiles contain zero wildcard CDB records and zero legacy metadata records.
These archives have no container metadata rule for an active type outside ZIP and RAR.
The pinned Debian build lacks the UnRAR handler. Exact ZIP rules can still apply on embedded ZIP objects.

Neither archive-only profile contains a `.pwdb` member. The inventory checks names for this condition.
Stock initializes its built-in password rules if it loaded no password table.
The pinned configuration enables the archive password module. An encrypted ZIP entry can affect the first finding even in an archive-only profile.
Barnacle records an omitted encrypted member before continuing traversal.
For official generations, child and envelope findings reached after that omission return incomplete replies.
Encrypted ZIP extraction and alert behavior still need qualification.
[Pinned engine modules](compatibility/engine-modules.txt) · [Stock database loader](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/readdb.c) · [Stock ZIP handler](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/unzip.c)

The [mixed ZIP matrix](../tests/coverage_gate_zip_members.rs) passed all eight comparisons on the two signed feeds.
The earlier candidate published a child finding after skipping the protected entry.
The updated candidate withheld the later child and envelope findings on both feeds.
The header finding and the envelope finding with archive parsing disabled still matched stock.

Barnacle rejects wildcard container rules during database loading.
On a profile with such rules, a nested archive or mail object can reach one of the missing metadata evaluations.
Qualifying that profile requires accounting for those calls before publishing later competing findings.

## Legacy Office

Stock dispatches DOC, XLS, and PPT files through `CL_TYPE_MSOLE2` when it identifies the compound format.
The before-raw `cli_scanole2` handler requires `ScanOLE2` and the OLE2 dynamic module.
It calls `cli_ole2_extract` and, when applicable, `cli_ole2_scan_tempdir`.
That function coordinates document summary metadata, native attachments, macro analysis, image analysis, and recursive scans.

| Stock OLE stage | Barnacle implementation and observed evidence | Remaining qualification |
| --- | --- | --- |
| Compound-directory inventory and stream admission. `cli_ole2_extract`. | [OLE inventory](../src/objects/ole/directory.rs), [OLE input handling](../src/objects/ole/input.rs), and [`ole::visit`](../src/objects/ole.rs). [OLE comparisons](../tests/object_ole.rs) cover ordinary streams and limits. | Qualify inventory and stream enumeration, supported container versions, admission, and parser errors. |
| Ordinary stream matching and native attachments. `cli_ole2_tempdir_scan_embedded_ole10` and recursive scans. | [OLE payload and storage walk](../src/objects/ole.rs) and [temporary layout](../src/objects/ole/temporary.rs). [Mixed Office controls](object-handling.md#reference-handlers) compare selected native attachments and traversal order. | Demonstrate applicable attachment and stream coverage with bounded child scans. Account for native handler omissions. |
| MSO compressed streams. The stock on-the-fly handler can select `scan_mso_stream`. [Stock stream dispatch](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/ole2_extract.c#L1549-L1563) | Barnacle accounts for MSO decoding separately from ordinary stream matching. | Qualify compressed-stream boundary cases and combined limit outcomes. |
| Legacy document metadata. [Stock summary dispatch](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L2328-L2333) | Stock requires the JSON metadata flag and an active property context. The same pinned policy also excludes this stage for legacy Office. | Qualify collection before admitting a profile that enables it. |
| Word and Excel macro processing. [Stock stream eligibility](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/ole2_extract.c#L1187-L1193), [workbook survey](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/ole2_extract.c#L1250-L1259), and [macro dispatch](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L2339-L2368). | The [OLE handler](../src/objects/ole.rs) records whether the inventory can exclude VBA dispatch. The [workbook survey](../src/objects/ole/office.rs) records whether BIFF inspection reached the exact declared stream boundary. | Qualify VBA, WordBasic, and XLM extraction, normalized matching, and alert policy wherever applicable. |
| Excel workbook and image passes, and PowerPoint embedded object handling. `cli_ole2_tempdir_scan_for_xlm_and_images` and OLE extraction. | [Workbook and drawing traversal](../src/objects/ole/drawing.rs), [temporary workbook traversal](../src/objects/ole/temporary.rs), and [PowerPoint handling](../src/objects/ole/powerpoint.rs). [XLS](../tests/object_ole_xls.rs) and [PPT](../tests/object_ole_ppt.rs) comparisons cover selected ordinary cases. | Establish coverage of applicable workbook, formula, image, and embedded object stages. Track unresolved layout and limit behavior. |
| Compound-document security and encrypted content. `cli_ole2_extract` and the applicable alert policy. | [OLE handler](../src/objects/ole.rs) preserves incomplete outcomes for unsupported content. [Compatibility matrix](compatibility-matrix.md#object-handling-coverage) records additional encryption gaps. | Qualify content handling and security policy. Keep uncertain or unsupported outcomes incomplete. |
| Recursive raw scans and final matching. `cli_magic_scan_dir`, `scanraw`, and `cli_magic_scan`. | [Temporary storage traversal](../src/objects/ole/temporary.rs) and [common matcher](../src/daemon/engine.rs). The ordinary DOC, XLS, and PPT envelope tests cover fixed local whole-file hashes. | Account for all applicable storage passes and descendants. Verify exact finding precedence and incomplete versus clean behavior. |

Legacy Office has separate workbook, native attachment, and PowerPoint comparisons.
The macro and encryption gaps remain open.
Stock clamd enables the scan flag only with `GenerateMetadataJson yes`.
The [pinned options](compatibility/clamd-options.txt) disable the flag, and Barnacle's configuration tests cover rejection of the enabled value.
[Stock daemon configuration](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/clamd/server-th.c#L1286-L1287)
The stock on-the-fly handler passes ordinary streams to the common scanner. [Stock stream scanner](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/ole2_extract.c#L1549-L1563)
Stock opens native Package attachments in a separate pass. [Stock Package scanner](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L1784-L1829)
Stock copies each requested block only when the entire read succeeds.
A short copy can qualify only for one root Package in a verified version 3 compound document.
The outer length must match the complete stream. The inner length must exceed the remaining bytes.
[Barnacle](../src/objects/ole.rs) reads the complete 8,192-byte blocks, checks the unused tail and verifies the stream ends there.
Stock [returns before mapping an empty copy](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L5124-L5136).
A nonempty copy needs exactly one admitted attachment and its own ordered evidence.
Unless the attachment wins, the [gate](../src/daemon/engine/precedence/documents.rs) also requires the entire raw stream to reach its matcher.
Unverified short copies still record an omission. A limit, read failure or missing visit prevents qualification.
This evidence applies only to immediate findings.
[Stock copy loop](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/vba_extract.c#L1694-L1713) · [Stock copy buffer size](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/CMakeLists.txt#L950)
Barnacle records an incomplete inventory if the budget prevents the directory walk or the property limit ends it early.
It can still use the partial inventory to preserve finding order.
Tagged parser failures also leave an incomplete receipt on the attempted stream or Package payload.

A local-rule comparison used one inert MSO text stream with separate hashes for the decoded text and its wrapper.
Stock selected the decoded text rule. The earlier Barnacle revision selected the wrapper rule.
A second control gave the scan exactly enough room for the decoded text.
Stock found the text. The earlier Barnacle revision reached the scan size limit on the wrapper.

Barnacle now checks MSO output against the decoded child budget.
Each nonempty decoded block checks `MaxScanSize`, then `MaxFileSize`, then `MaxFiles`.
Barnacle retains earlier output blocks when the next block exceeds a limit and records `Incomplete`.
Recursion is checked at decoded child admission. Retained output of five bytes or less bypasses that admission check.
[Stock MSO handler](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/ole2_extract.c#L1459-L1515) · [Stock limit order](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/others.c#L1125-L1178) · [Stock child admission](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c#L5124-L5156)

Stock can scan retained output after an unfinished decode. A declared length mismatch only logs a warning.
Barnacle records an omission when it cannot prove the wrapper completed.
The official finding gate withholds child and envelope findings after that omission.
[Barnacle MSO decoder](../src/objects/ole/mso.rs)

The [pinned MSO matrix](../tests/coverage_gate_ole_mso.rs) covers decoded and wrapper hashes, envelope precedence, parser disablement, and scan-size limits.
Before the omission change, all 18 comparisons passed with 12 exact findings and six expected incomplete replies.
The expanded 36-case comparison adds child and envelope controls for length declarations and combined limit controls on both feeds.
All 36 comparisons passed at `ced3836`. Local tests check both internal findings and the public response.
The native checks verify multi-block decoding, decoded limit order, and small-output admission under a recursion limit.

```sh
cargo test --locked --test coverage_gate_ole_mso
cargo test --release --locked --features qualification --test coverage_gate_ole_mso \
  -- --ignored --nocapture --test-threads=1
```

The [pinned OLE matrix](../tests/coverage_gate_ole_payloads.rs) compares ordinary raw streams, Package attachments, and PowerPoint attachments on both signed feeds.
It covers competing envelope hashes, unrelated streams, disabled OLE parsing, and exact and one-byte-short scan budgets.
At `ced3836`, all 38 comparisons passed with 22 exact findings and 16 expected incomplete replies.
The current 38 comparisons produced four exact findings and 34 incomplete replies.
The separate Package copy matrix passed all six pairs on the pinned feeds.
The partial preflight matched the saved report byte for byte.
The ignored directory `revision-ole-package-copy/` contains the original six pairs and preflight results.
The separate [short Package test](../src/daemon/engine/tests/document_precedence.rs) passed 36 comparisons across both feeds.
It checks six attachment sizes with competing rules for the retained blocks, raw stream and document.
Six additional policy checks use receipts from local hash matches.
Each signed profile accepts a finding in the retained attachment.
It also accepts a raw stream finding after an empty copy or a completed attachment scan.
The local scans still return incomplete. Direct public findings for these paths remain unverified on signed feeds alone.
The local controls cover a complete attachment, a short first block, and a retained block before a short tail.
The [legacy Office stage matrix](../tests/coverage_gate_legacy_stages.rs) passed all 28 comparisons on the two signed feeds.
It checks the presentation stream and an ordinary arithmetic workbook's embedded image.
It also checks an unrelated rule, disabled OLE parsing, and child precedence over the container hash.
Barnacle reported six exact findings on direct inputs and 22 incomplete replies with the current publication policy.
The native controls check parent receipts for child admission, short declared lengths, partial inventories, and early raw-pass limits.
The Office selection controls compare a macro-free PPT, a Package attachment, an ordinary XLS, and compound text streams.
An ordinary PPT or Package can enable a stock VBA pass based on its inventory alone.
A partial inventory or unsupported name normalization leaves VBA eligibility unresolved.
A complete workbook survey accounts for headers and declared spans. Child receipts account for admitted stream bytes separately.
The gate requires a separate disposition for macro analysis and downstream workbook processing.

```sh
cargo test --locked --test coverage_gate_ole_payloads
cargo test --release --locked --bin barnacle signed_short_package_ -- --ignored --nocapture --test-threads=1
cargo test --locked --bin barnacle document_metadata_collection_cannot_be_enabled
cargo test --locked --lib traversal_evidence_records_ole_budget_omission
cargo test --release --locked --features qualification --test coverage_gate_ole_payloads \
  --test coverage_gate_legacy_stages \
  -- --ignored --nocapture --test-threads=1
```

## Nested dispatch scope

The root type does not determine all applicable stages.
Stock reclassifies and scans recovered data through the common scanner.
The Barnacle traversal observes each distinct encountered type, but this is not a complete inventory of expected children.

| Nested type family | Applicable handling to qualify |
| --- | --- |
| Generic data and text | Raw and typed matching, file type recognition, and applicable script, XML, HTML, or text normalization. |
| PDFs, package documents, compound files, RTF, HWP, and OneNote | Their applicable document stages, recursively extracted children, and normalization. |
| Archives, compressed streams, and installers | Member and object discovery, decoding, metadata, extraction, limit handling, and recursive scans. |
| Executables and embedded program resources | Applicable executable classification, raw matching, section or import metadata, resources, unpacking, certificate handling, and hooks. |
| Images, multimedia, and disk objects | Applicable media parsing, image matching, embedded data, partition parsing, and child scans. |

Use the [object coverage matrix](compatibility-matrix.md#object-handling-coverage) and [handler inventory](coverage-gates.md#stage-inventory) for the precise supported types.
Every encountered type must fall inside the approved qualification scope.
An unrecognized type or unresolved native stage must not produce a clean verdict.

## Clean-verdict qualification requirements

Track applicability and outcome for every required stage.
A qualified scan needs an explicit disposition for each stage and nested object.
Every approved receipt pattern enumerates the runtime stage inventory for each encountered type.
The gate checks expected `Returned` and `Unrecognized` counts and requires a reason for each excluded stage.
The disposition must distinguish completed work, policy exclusions, omissions, limits, cancellation, and unsupported behavior.
The effective profile defines verified policy exclusions.
An unsupported or unverified outcome remains incomplete.

Record the approved generation, profile, stage inventory, per-format evidence, and all nested type dispositions.
Compare stock and candidate using fixed ordinary public controls and harmless local positive and negative signatures.
Verify extracted-content matching separately from whole-file matching.
Include relevant option variations, exact winning names, error outcomes, and limit behavior.
Do not use internal matcher misses as a substitute for completion evidence.

Until those requirements pass, PDF, modern Office, and legacy Office remain unqualified for clean verdicts.
