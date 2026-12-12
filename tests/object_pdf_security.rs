//! Compare qpdf standard-security attachments with pinned Debian clamd.
#[path = "../examples/compat_oracle/daemon.rs"]
mod client;
#[path = "common/packed_aes.rs"]
mod packed_aes;
#[allow(dead_code)]
#[path = "bytecode_reference/scalar.rs"]
mod scalar;
use client::{Daemon, stream_frame, unix_request};
use packed_aes::physical_stream;
use std::{fs, io, path::Path};

const NOTE: &[u8] = b"Quarterly statement from accounting.";
const DISPATCH: &[u8] = b"Dispatch note for seven boxes of stationery.\n";
const INVENTORY_LABEL: &[u8] =
    b"<< /Type /EmbeddedFile /Description (Archive inventory label) >>\n";
const LARGE_PACKED: &[u8] = include_bytes!("fixtures/pdf/open/r6-packed-large-carrier.pdf");
const FILES: &[(&str, &[u8])] = &[
    ("plain", include_bytes!("fixtures/pdf/open/ordinary.pdf")),
    ("r4", include_bytes!("fixtures/pdf/open/r4.pdf")),
    ("r5", include_bytes!("fixtures/pdf/open/r5.pdf")),
    ("r6", include_bytes!("fixtures/pdf/open/r6.pdf")),
    ("r2-rc4", include_bytes!("fixtures/pdf/open/r2-rc4.pdf")),
    ("r3-rc4", include_bytes!("fixtures/pdf/open/r3-rc4.pdf")),
    ("r4-rc4", include_bytes!("fixtures/pdf/open/r4-rc4.pdf")),
    (
        "r4-clear-metadata",
        include_bytes!("fixtures/pdf/open/r4-clear-metadata.pdf"),
    ),
    (
        "r6-clear-metadata",
        include_bytes!("fixtures/pdf/open/r6-clear-metadata.pdf"),
    ),
    (
        "r6-flate-hex",
        include_bytes!("fixtures/pdf/open/r6-flate-hex.pdf"),
    ),
];

fn shipment_table() -> String {
    use std::fmt::Write;
    let mut text = String::from("Shipment,BoxCount,Receipt\n");
    let mut state = 1_285_u32;
    for row in 0..13_000 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        writeln!(text, "{row},{},{state:08X}", 1 + state % 100).unwrap();
    }
    text
}

fn hash(data: &[u8], name: &str) -> io::Result<String> {
    Ok(format!(
        "{}:{}:Pdf.{name}\n",
        barnacle::hash_reader(data)?.md5_hex(),
        data.len()
    ))
}

fn aes_scan(
    file: &[u8],
    target: &[u8],
    files: usize,
    bytes: u64,
    enabled: bool,
) -> io::Result<(barnacle::objects::TraversalResult, Vec<Vec<u8>>)> {
    use barnacle::bytecode::Program;
    use barnacle::objects::{Options, PdfHooks, ScanRules, Verdict, scan_with_file_magic_result};
    let scratch = tempfile::tempdir()?;
    // Break only on an unencrypted PRE phase.
    let hook = scalar::pdf_hook(scalar::PdfProbe {
        phase: 4,
        flags: 0,
        first_offset: None,
        first_size: 0,
        first_byte: b'%',
        stop_pdf: true,
    });
    let hook = Program::compile(hook.as_bytes(), u64::from(barnacle::PINNED_FLEVEL))?.unwrap();
    let hooks = PdfHooks {
        programs: &[(None, hook)],
        debug: false,
        timeout: std::time::Duration::from_secs(1),
    };
    let mut visited = Vec::new();
    let result = scan_with_file_magic_result(
        file,
        &Options {
            max_scan_size: file.len() as u64 + bytes,
            max_files: files,
            alert_exceeds_max: true,
            ..Options::default()
        },
        scratch.path(),
        ScanRules {
            early_raw: false,
            pdf_hooks: enabled.then_some(hooks),
            pe_hooks: None,
            section_hashes: None,
            import_hashes: None,
            certificates: None,
            metadata: None,
            phishing: None,
            allowlist: None,
            root_hashes: None,
        },
        None,
        |obj, _| {
            if !obj.normalized && obj.parents.len() == 1 {
                visited.push(obj.bytes.to_vec());
            }
            Ok(if obj.bytes == target {
                Verdict::Found("AES.Control".into())
            } else {
                Verdict::Miss
            })
        },
        || Ok(()),
    )?;
    Ok((result, visited))
}

#[test]
fn stored_aes_precedence_requires_the_complete_physical_prefix() -> io::Result<()> {
    use StageOutcome::{Returned, Stopped, Unrecognized};
    use barnacle::objects::{Stage, StageOutcome, StageScope, Verdict};
    let file = include_bytes!("fixtures/pdf/open/stored.pdf");
    let receipt = physical_stream(file, b"\n5 0 obj\n");
    let page = physical_stream(file, b"\n7 0 obj\n");
    assert_eq!((receipt.len(), page.len()), (64, 48));
    for (profile, enabled, target, files, bytes, proof) in [
        ("return", true, NOTE, 3, 112, Some(Returned)),
        ("return without hooks", false, NOTE, 3, 112, Some(Returned)),
        ("attachment", true, receipt, 2, 64, Some(Stopped)),
        ("page", true, page, 3, 112, Some(Stopped)),
        ("attachment byte denied", true, receipt, 3, 63, None),
        ("page byte denied", true, page, 3, 111, None),
        ("page file denied", true, page, 2, 112, None),
    ] {
        let (result, visited) = aes_scan(file, target, files, bytes, enabled)?;
        assert!(result.stage_evidence.receipts_accounted(), "{profile}");
        let count = |stage, outcome| {
            result
                .stage_evidence
                .count(StageScope::Object("CL_TYPE_PDF"), stage, outcome)
        };
        assert_eq!(count(Stage::PdfSecurity, Returned), 1, "{profile}");
        assert_eq!(count(Stage::PdfCrossReference, Returned), 1, "{profile}");
        for stage in [Stage::PdfHookPre, Stage::PdfHookParsed] {
            assert_eq!(count(stage, Returned), u64::from(enabled), "{profile}");
        }
        assert_eq!(result.limit_reached, proof.is_none(), "{profile}");
        for outcome in [Returned, Stopped] {
            assert_eq!(
                count(Stage::PdfPrecedence, outcome),
                u64::from(proof == Some(outcome)),
                "{profile}"
            );
        }
        let Some(proof) = proof else {
            assert!(result.deferred_finding, "{profile}");
            assert_eq!(
                count(Stage::PdfStream, StageOutcome::Incomplete),
                1,
                "{profile}"
            );
            continue;
        };
        let returned = proof == Returned;
        let maps = if target == receipt { 1 } else { 2 };
        assert_eq!(visited, [receipt, page][..maps], "{profile}");
        let completed = (maps - usize::from(!returned)) as u64;
        assert_eq!(count(Stage::PdfStream, Returned), completed, "{profile}");
        assert_eq!(
            count(Stage::PdfStream, Stopped),
            u64::from(!returned),
            "{profile}"
        );
        assert_eq!(result.finished, returned, "{profile}");
        assert_eq!(
            result.verdict,
            if returned {
                Verdict::Miss
            } else {
                Verdict::Found("AES.Control".into())
            },
            "{profile}"
        );
        assert_eq!(
            count(Stage::PdfText, Unrecognized),
            u64::from(returned),
            "{profile}"
        );
        assert_eq!(
            count(Stage::PdfHookPostDump, Returned),
            u64::from(enabled) * completed,
            "{profile}"
        );
        assert_eq!(
            count(Stage::PdfHookEnd, Returned),
            u64::from(enabled && returned),
            "{profile}"
        );
    }
    Ok(())
}

const STORED_PACKED: &[u8] = include_bytes!("fixtures/pdf/open/r6-stored-packed.pdf");

fn stored_maps(file: &[u8]) -> [&[u8]; 4] {
    [
        physical_stream(file, b"\n2 0 obj\n"),
        physical_stream(file, b"\n7 0 obj\n"),
        // Stock's header-relative EOL probe trims one byte from the page.
        &physical_stream(file, b"\n8 0 obj\n")[..47],
        physical_stream(file, b"\n10 0 obj\n"),
    ]
}

#[test]
fn stored_packed_aes_stops_follow_the_physical_maps() -> io::Result<()> {
    use barnacle::objects::Verdict;
    let maps = stored_maps(STORED_PACKED);
    assert_eq!(maps.map(<[u8]>::len), [272, 64, 47, 45]);
    // Stock scans the 44 xref bytes and the LF before endstream.
    assert!(maps[3].ends_with(b"\n"));
    for hooks in [true, false] {
        for stop in 0..=maps.len() {
            let target = maps.get(stop).copied().unwrap_or(NOTE);
            let prefix = &maps[..(stop + 1).min(maps.len())];
            let bytes = prefix.iter().map(|map| map.len() as u64).sum();
            let (result, visits) = aes_scan(STORED_PACKED, target, prefix.len() + 1, bytes, hooks)?;
            assert_eq!(visits, prefix);
            assert!(!result.handler_omission && !result.limit_reached);
            assert!(result.stage_evidence.receipts_accounted());
            assert_eq!(result.finished, stop == maps.len());
            assert_eq!(
                result.verdict,
                if result.finished {
                    Verdict::Miss
                } else {
                    Verdict::Found("AES.Control".into())
                }
            );
            assert_packed_order(&result, stop, hooks, false);
        }
    }
    Ok(())
}

#[test]
fn stored_packed_aes_limits_withhold_precedence() -> io::Result<()> {
    use barnacle::objects::{Limit, Stage, Verdict};
    let maps = stored_maps(STORED_PACKED);
    let [carrier, receipt, page, xref] = maps;
    // When a map is one byte over budget, a smaller, later map can still fit.
    let retained = [
        &[receipt, page, xref][..],
        &[carrier, page],
        &[carrier, receipt, xref],
        &[carrier, receipt, page],
    ];
    let mut through = 0;
    for (index, &target) in maps.iter().enumerate() {
        through += target.len() as u64;
        for (files, bytes, limit, visited) in [
            (index + 1, 65536, Limit::MaxFiles, &maps[..index]),
            (5, through - 1, Limit::MaxScanSize, retained[index]),
        ] {
            let (result, visits) = aes_scan(STORED_PACKED, target, files, bytes, true)?;
            assert_eq!(visits, visited, "map {index} {limit:?}");
            assert!(result.limit_reached);
            assert_eq!(result.verdict, Verdict::Found(limit.signature()));
            assert!(
                result
                    .stage_evidence
                    .entries()
                    .all(|e| e.stage != Stage::PdfPrecedence)
            );
        }
    }
    Ok(())
}

#[test]
fn stored_packed_aes_requires_a_matching_directory_and_spaced_carrier() -> io::Result<()> {
    use barnacle::objects::{
        Stage,
        StageOutcome::{Incomplete, Returned, Stopped},
        StageScope, Verdict,
    };
    let rows = stored_maps(STORED_PACKED)[3];
    let start = memchr::memmem::find(STORED_PACKED, rows).unwrap();
    // /W [1 2 1] stores a two-byte offset or carrier number, followed by the index.
    let mut wrong_index = STORED_PACKED.to_vec();
    wrong_index[start + 3 * 4 + 3] += 1;
    let mut wrong_offset = STORED_PACKED.to_vec();
    wrong_offset[start + 7 * 4 + 2] += 1;
    let mut wrong_first = STORED_PACKED.to_vec();
    let first = memchr::memmem::find(STORED_PACKED, b"/First 20").unwrap();
    wrong_first[first + b"/First 2".len()] = b'1';
    assert_eq!(stored_maps(&wrong_first), stored_maps(STORED_PACKED));
    for (label, file) in [
        ("packed index", wrong_index),
        ("physical offset", wrong_offset),
        ("directory start", wrong_first),
        ("compact", packed_aes::compact(STORED_PACKED)),
    ] {
        let maps = stored_maps(&file);
        for (target, expected, verdict) in [
            (maps[1], &maps[..2], Verdict::Found("AES.Control".into())),
            (NOTE, &maps[..], Verdict::Miss),
        ] {
            let (result, visits) = aes_scan(&file, target, 5, 65536, true)?;
            assert_eq!(visits, expected, "{label}");
            assert_eq!(result.verdict, verdict, "{label}");
            let scope = StageScope::Object("CL_TYPE_PDF");
            let count = |stage, outcome| result.stage_evidence.count(scope, stage, outcome);
            assert_eq!(count(Stage::PdfSecurity, Returned), 1, "{label}");
            assert_eq!(
                count(Stage::PdfEncryptedDirectory, Incomplete),
                1,
                "{label}"
            );
            assert_eq!(count(Stage::PdfCrossReference, Incomplete), 1, "{label}");
            assert_eq!(count(Stage::PdfPrecedence, Stopped), 0, "{label}");
            assert_eq!(count(Stage::PdfPrecedence, Returned), 0, "{label}");
        }
    }
    Ok(())
}

#[test]
fn packed_aes_stops_follow_the_physical_maps() -> io::Result<()> {
    use barnacle::objects::{
        Stage,
        StageOutcome::{Returned, Stopped, Unrecognized},
        StageScope, Verdict,
    };
    use packed_aes::{CARRIER, PAGE, R6};
    let rows = packed_aes::predictor_rows()?;
    let maps = [CARRIER, NOTE, PAGE, &rows];
    let scope = StageScope::Object("CL_TYPE_PDF");
    for stop in 0..=maps.len() {
        let target = maps.get(stop).copied().unwrap_or(b"quarterly report");
        let prefix = &maps[..(stop + 1).min(maps.len())];
        let bytes = prefix.iter().map(|map| map.len() as u64).sum();
        let (result, visited) = aes_scan(R6, target, prefix.len() + 1, bytes, true)?;
        assert!(result.stage_evidence.receipts_accounted());
        assert_eq!(visited, prefix);
        let count = |stage, outcome| result.stage_evidence.count(scope, stage, outcome);
        let done = stop == maps.len();
        assert_eq!(result.finished, done);
        assert_eq!(
            result.verdict,
            if done {
                Verdict::Miss
            } else {
                Verdict::Found("AES.Control".into())
            }
        );
        for stage in [
            Stage::PdfSecurity,
            Stage::PdfEncryptedDirectory,
            Stage::PdfCrossReference,
            Stage::PdfHookPre,
            Stage::PdfHookParsed,
        ] {
            assert_eq!(count(stage, Returned), 1, "{stage:?} at {stop}");
        }
        assert_eq!(count(Stage::PdfPhysicalObject, Unrecognized), 2);
        assert_eq!(count(Stage::PdfPackedDirectory, Unrecognized), 1);
        assert!(
            result
                .stage_evidence
                .entries()
                .all(|entry| entry.stage != Stage::PdfPackedContents)
        );
        assert_eq!(count(Stage::PdfStream, Returned), stop as u64);
        assert_eq!(count(Stage::PdfStream, Stopped), u64::from(!done));
        assert_eq!(count(Stage::PdfHookPostDump, Returned), stop as u64);
        assert_eq!(count(Stage::PdfText, Returned), 0);
        assert_eq!(
            count(Stage::PdfPackedMembers, Unrecognized),
            u64::from(done)
        );
        assert_eq!(count(Stage::PdfHookEnd, Returned), u64::from(done));
        assert_eq!(count(Stage::PdfPrecedence, Returned), u64::from(done));
        assert_eq!(count(Stage::PdfPrecedence, Stopped), u64::from(!done));
    }
    Ok(())
}

const PAGE_TEXT: &[u8] = b"quarterly report";

fn assert_packed_order(
    result: &barnacle::objects::TraversalResult,
    stop: usize,
    hooks: bool,
    compact: bool,
) {
    use barnacle::objects::{
        ReceiptStage::*,
        ReceiptStep::{Call, Child},
        ReceiptTerminal,
        StageOutcome::{Returned, Stopped, Unrecognized},
    };
    let (patterns, order) = result.stage_evidence.ordered_receipts().unwrap();
    let mut steps = order
        .last()
        .unwrap()
        .steps
        .iter()
        .copied()
        .skip_while(|step| !matches!(step, Call(PdfHookPre | PdfSecurity, _)));
    if hooks {
        assert_eq!(steps.next(), Some(Call(PdfHookPre, Returned)));
    }
    for expected in [
        Call(PdfSecurity, Returned),
        Call(PdfInventory, Returned),
        Call(PdfEncryptedDirectory, Returned),
        Call(PdfCrossReference, Returned),
    ] {
        assert_eq!(steps.next(), Some(expected));
    }
    if hooks {
        assert_eq!(steps.next(), Some(Call(PdfHookParsed, Returned)));
    }
    for _ in 0..2 {
        assert_eq!(steps.next(), Some(Call(PdfPhysicalObject, Unrecognized)));
    }
    let directory = if compact { Returned } else { Unrecognized };
    assert_eq!(steps.next(), Some(Call(PdfPackedDirectory, directory)));
    let maps: &[_] = if compact {
        &[PdfStream, PdfStream, PdfStream, PdfText, PdfStream]
    } else {
        &[PdfStream; 4]
    };
    for (index, &stage) in maps.iter().enumerate() {
        let page = compact && index == 2;
        if compact && stage == PdfStream {
            let contents = if page { Returned } else { Unrecognized };
            assert_eq!(steps.next(), Some(Call(PdfPackedContents, contents)));
        }
        let Some(Child(id)) = steps.next() else {
            panic!("missing child {index}")
        };
        let pattern = &patterns[order[id as usize].pattern_index as usize].pattern;
        if index == stop {
            assert_eq!(pattern.terminal, ReceiptTerminal::Stopped);
            assert_eq!(steps.next(), Some(Call(stage, Stopped)));
            assert_eq!(steps.next(), Some(Call(PdfPhysicalObject, Stopped)));
            break;
        }
        assert_eq!(pattern.terminal, ReceiptTerminal::Returned);
        assert_eq!(steps.next(), Some(Call(stage, Returned)));
        if hooks && stage == PdfStream {
            assert_eq!(steps.next(), Some(Call(PdfHookPostDump, Returned)));
        }
        // The page stays open through its text child.
        if !page {
            assert_eq!(steps.next(), Some(Call(PdfPhysicalObject, Returned)));
        }
    }
    let outcome = if stop == maps.len() {
        assert_eq!(steps.next(), Some(Call(PdfPackedMembers, directory)));
        if hooks {
            assert_eq!(steps.next(), Some(Call(PdfHookEnd, Returned)));
        }
        Returned
    } else {
        Stopped
    };
    assert_eq!(steps.next(), Some(Call(PdfPrecedence, outcome)));
    assert_eq!(steps.next(), Some(Call(AfterRawDispatch, outcome)));
    assert_eq!(steps.next(), None);
}

#[test]
fn compact_aes_stops_follow_the_page_text_and_physical_order() -> io::Result<()> {
    use barnacle::objects::Verdict;
    use packed_aes::{CARRIER, PAGE, R6};
    for (file, hooks) in [
        (
            include_bytes!("fixtures/pdf/open/r4-packed.pdf").as_slice(),
            true,
        ),
        (include_bytes!("fixtures/pdf/open/r5-packed.pdf"), true),
        (R6, true),
        (R6, false),
    ] {
        let file = packed_aes::compact(file);
        let rows = packed_aes::predictor_rows_for(&file)?;
        let maps = [CARRIER, NOTE, PAGE, PAGE_TEXT, &rows];
        for stop in 0..=maps.len() {
            let target = maps.get(stop).copied().unwrap_or(b"absent");
            let prefix = &maps[..(stop + 1).min(maps.len())];
            let bytes = prefix.iter().map(|map| map.len() as u64).sum();
            let (result, visits) = aes_scan(&file, target, prefix.len() + 1, bytes, hooks)?;
            assert_eq!(visits, prefix);
            assert!(!result.handler_omission && !result.limit_reached);
            assert_eq!(result.finished, stop == maps.len());
            assert_eq!(
                result.verdict,
                if result.finished {
                    Verdict::Miss
                } else {
                    Verdict::Found("AES.Control".into())
                }
            );
            assert_packed_order(&result, stop, hooks, true);
        }
    }
    Ok(())
}

#[test]
fn compact_aes_limits_withhold_text_and_later_stops() -> io::Result<()> {
    use barnacle::objects::{
        Limit, Stage,
        StageOutcome::{Returned, Stopped},
        StageScope, Verdict,
    };
    use packed_aes::{CARRIER, PAGE, R6};
    let file = packed_aes::compact(R6);
    let rows = packed_aes::predictor_rows()?;
    let maps = [CARRIER, NOTE, PAGE, PAGE_TEXT, &rows];
    for index in [0, 3, 4] {
        let through = maps[..=index]
            .iter()
            .map(|map| map.len() as u64)
            .sum::<u64>();
        for (files, bytes, limit) in [
            (index + 1, 65536, Limit::MaxFiles),
            (6, through - 1, Limit::MaxScanSize),
        ] {
            let (result, visits) = aes_scan(&file, maps[index], files, bytes, true)?;
            assert!(result.limit_reached);
            assert_eq!(result.verdict, Verdict::Found(limit.signature()));
            // A denied carrier dump still leaves the smaller, later maps eligible.
            if index == 0 && limit == Limit::MaxScanSize {
                assert_eq!(visits, maps[1..]);
            } else {
                assert_eq!(visits, maps[..index]);
            }
            for outcome in [Returned, Stopped] {
                assert_eq!(
                    result.stage_evidence.count(
                        StageScope::Object("CL_TYPE_PDF"),
                        Stage::PdfPrecedence,
                        outcome
                    ),
                    0
                );
            }
        }
    }
    Ok(())
}

#[test]
fn packed_aes_rejects_mismatched_directory_and_physical_rows() -> io::Result<()> {
    use barnacle::objects::{
        Stage,
        StageOutcome::{Incomplete, Returned, Stopped},
        StageScope, Verdict,
    };
    use packed_aes::{CARRIER, PAGE, R6};
    use std::io::Write;
    let scope = StageScope::Object("CL_TYPE_PDF");
    let xref = memchr::memmem::find(R6, b"<< /Type /XRef /Length ").unwrap();
    let length = xref + b"<< /Type /XRef /Length ".len();
    let stream = physical_stream(R6, b"\n10 0 obj\n")
        .strip_suffix(b"\n")
        .unwrap();
    let start = xref + memchr::memmem::find(&R6[xref..], stream).unwrap();
    let declared = stream.len().to_string();
    let header = R6[length..start].strip_prefix(declared.as_bytes()).unwrap();
    // Predictor 12 stores differences. Adjust the following row so only the
    // selected packed member index or physical offset disagrees.
    for (id, column) in [(3, 4), (7, 3)] {
        let mut rows = packed_aes::predictor_rows()?;
        let at = id * 5 + column;
        rows[at] = rows[at].wrapping_add(1);
        rows[at + 5] = rows[at + 5].wrapping_sub(1);
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&rows)?;
        let encoded = encoder.finish()?;
        let mut file = R6[..length].to_vec();
        write!(file, "{}", encoded.len())?;
        file.extend_from_slice(header);
        file.extend_from_slice(&encoded);
        file.extend_from_slice(&R6[start + stream.len()..]);
        let compact = packed_aes::compact(&file);
        for (input, maps) in [
            (&file, &[CARRIER, NOTE, PAGE, rows.as_slice()][..]),
            (&compact, &[CARRIER, NOTE, PAGE, PAGE_TEXT, rows.as_slice()]),
        ] {
            for target in [NOTE, PAGE_TEXT, b"absent"] {
                let stop = maps.iter().position(|&map| map == target);
                let expected = stop.map_or(maps, |index| &maps[..=index]);
                let verdict = stop.map_or(Verdict::Miss, |_| Verdict::Found("AES.Control".into()));
                let (result, visited) = aes_scan(input, target, 8, 65536, true)?;
                assert_eq!(visited, expected, "row {id}");
                assert_eq!(result.verdict, verdict, "row {id}");
                let count = |stage, outcome| result.stage_evidence.count(scope, stage, outcome);
                assert_eq!(count(Stage::PdfSecurity, Returned), 1);
                assert_eq!(count(Stage::PdfEncryptedDirectory, Incomplete), 1);
                assert_eq!(count(Stage::PdfCrossReference, Incomplete), 1);
                assert!(
                    result
                        .stage_evidence
                        .entries()
                        .all(|entry| entry.stage != Stage::PdfPackedContents)
                );
                assert_eq!(count(Stage::PdfPrecedence, Stopped), 0);
                assert_eq!(count(Stage::PdfPrecedence, Returned), 0);
            }
        }
    }
    Ok(())
}

#[test]
fn packed_aes_requires_a_complete_supported_layout() -> io::Result<()> {
    use barnacle::objects::{
        Stage,
        StageOutcome::{Incomplete, Returned, Stopped},
        StageScope,
    };
    use packed_aes::R6;
    let scope = StageScope::Object("CL_TYPE_PDF");
    let two = include_bytes!("fixtures/pdf/open/r6-two-packed.pdf");
    for (profile, file, proved) in [
        (
            "R4",
            include_bytes!("fixtures/pdf/open/r4-packed.pdf").as_slice(),
            true,
        ),
        (
            "R5",
            include_bytes!("fixtures/pdf/open/r5-packed.pdf"),
            true,
        ),
        (
            "restricted",
            include_bytes!("fixtures/pdf/open/r6-restricted-packed.pdf"),
            true,
        ),
        ("two", two, true),
        (
            "RC4",
            include_bytes!("fixtures/pdf/open/r3-packed.pdf"),
            false,
        ),
        (
            "stored metadata before carrier",
            include_bytes!("fixtures/pdf/open/r4-stored-packed.pdf"),
            false,
        ),
        (
            "classic",
            include_bytes!("fixtures/pdf/open/r6-packed-classic.pdf"),
            false,
        ),
    ] {
        for target in [NOTE, b"absent"] {
            let (result, visited) = aes_scan(file, target, 8, 65536, true)?;
            let count = |stage, outcome| result.stage_evidence.count(scope, stage, outcome);
            assert_eq!(
                count(Stage::PdfEncryptedDirectory, Incomplete),
                u64::from(!proved),
                "{profile}"
            );
            assert_eq!(
                count(Stage::PdfCrossReference, Incomplete),
                u64::from(!proved),
                "{profile}"
            );
            assert_eq!(
                count(Stage::PdfPrecedence, Returned),
                u64::from(proved && target != NOTE),
                "{profile}"
            );
            assert_eq!(
                count(Stage::PdfPrecedence, Stopped),
                u64::from(proved && target == NOTE),
                "{profile}"
            );
            if file == two {
                assert_eq!(&visited[1..3], &[DISPATCH, NOTE]);
            }
        }
    }
    for (files, bytes) in [
        (1, 65536),
        (2, 65536),
        (5, packed_aes::CARRIER.len() as u64 - 1),
    ] {
        let (result, _) = aes_scan(R6, NOTE, files, bytes, true)?;
        assert!(result.limit_reached);
        for outcome in [Stopped, Returned] {
            assert_eq!(
                result
                    .stage_evidence
                    .count(scope, Stage::PdfPrecedence, outcome),
                0
            );
        }
    }
    Ok(())
}

fn check_packed(
    check: impl Fn(&[u8], &str, &str, &str, &str) -> io::Result<()>,
    note: &str,
) -> io::Result<()> {
    use packed_aes::R6;
    for bytes in [
        include_bytes!("fixtures/pdf/open/r3-packed.pdf").as_slice(),
        include_bytes!("fixtures/pdf/open/r4-packed.pdf").as_slice(),
        include_bytes!("fixtures/pdf/open/r5-packed.pdf").as_slice(),
        R6,
        include_bytes!("fixtures/pdf/open/r6-restricted-packed.pdf").as_slice(),
    ] {
        check(bytes, note, "", "", "Note")?;
        for (short, want) in [(0, "Note"), (1, "Heuristics.Limits.Exceeded.MaxScanSize")] {
            check(
                bytes,
                note,
                "",
                &format!(
                    "MaxScanSize {}\nAlertExceedsMax yes",
                    bytes.len() + NOTE.len() - short
                ),
                want,
            )?;
        }
    }
    for limit in ["MaxFiles", "MaxRecursion"] {
        check(
            R6,
            note,
            "",
            &format!("{limit} 1\nAlertExceedsMax yes"),
            &format!("Heuristics.Limits.Exceeded.{limit}"),
        )?;
    }
    check(R6, note, "", "ScanPDF no", "Miss")?;

    let carrier_rule = hash(packed_aes::CARRIER, "Carrier")?;
    let competing = carrier_rule + note;
    check(R6, &competing, "", "", "Carrier")?;
    check(R6, &(competing + &hash(R6, "Outer")?), "", "", "Outer")?;

    let xref = physical_stream(R6, b"\n10 0 obj\n");
    let stored_xref = xref.strip_suffix(b"\n").unwrap();
    let predictor_rows = packed_aes::predictor_rows()?;
    let xref_rule = hash(&predictor_rows, "Xref")?;
    let packed_xref = hash(stored_xref, "CompressedXref")? + &hash(xref, "PhysicalXref")?;
    check(R6, &packed_xref, "", "", "Miss")?;
    check(R6, &(packed_xref + &xref_rule), "", "", "Xref")?;
    let page = hash(packed_aes::PAGE, "Page")?;
    check(R6, &(xref_rule + &page), "", "", "Page")?;

    let text = hash(b"quarterly report", "Text")?;
    check(R6, &text, "", "", "Miss")?;
    let compact = packed_aes::compact(R6);
    check(&compact, &text, "", "", "Text")?;
    check(&compact, &(text + &page), "", "", "Page")?;

    let classic = include_bytes!("fixtures/pdf/open/r6-packed-classic.pdf");
    let member_rule = hash(INVENTORY_LABEL, "Member")?;
    let carrier = [b"10 0 ".as_slice(), INVENTORY_LABEL].concat();
    check(classic, &member_rule, "", "", "Member")?;
    check(
        classic,
        &(member_rule.clone() + &hash(&carrier, "ClassicCarrier")?),
        "",
        "",
        "ClassicCarrier",
    )?;
    check(
        classic,
        &member_rule,
        "",
        "MaxFiles 5\nAlertExceedsMax yes",
        "Heuristics.Limits.Exceeded.MaxFiles",
    )?;
    check(classic, &member_rule, "", "MaxFiles 6", "Member")?;

    for (space, expected) in [
        (141, "Member"),
        (140, "Heuristics.Limits.Exceeded.MaxScanSize"),
    ] {
        check(
            LARGE_PACKED,
            &member_rule,
            "",
            &format!(
                "MaxScanSize {}\nAlertExceedsMax yes",
                LARGE_PACKED.len() + space
            ),
            expected,
        )?;
    }

    let two = include_bytes!("fixtures/pdf/open/r6-two-packed.pdf");
    check(
        two,
        &(hash(DISPATCH, "Dispatch")? + note),
        "",
        "",
        "Dispatch",
    )?;
    check(two, note, "", "", "Note")?;

    let stored = STORED_PACKED;
    check(stored, note, "", "", "Miss")?;
    let carrier = physical_stream(stored, b"\n2 0 obj\n");
    let receipt = physical_stream(stored, b"\n7 0 obj\n");
    assert_eq!((carrier.len(), receipt.len()), (272, 64));
    let stored_receipt = hash(receipt, "StoredReceipt")?;
    check(stored, &stored_receipt, "", "", "StoredReceipt")?;
    check(
        stored,
        &(stored_receipt + &hash(carrier, "StoredCarrier")?),
        "",
        "",
        "StoredCarrier",
    )?;
    let page = physical_stream(stored, b"\n8 0 obj\n");
    assert_eq!(page.len(), 48);
    check(
        stored,
        &(hash(&page[..47], "StoredPage")? + &hash(page, "DeclaredPage")?),
        "",
        "",
        "StoredPage",
    )?;
    let xref = physical_stream(stored, b"\n10 0 obj\n");
    assert_eq!(xref.len(), 45);
    check(stored, &hash(xref, "StoredXref")?, "", "", "StoredXref")?;

    let r4_stored = include_bytes!("fixtures/pdf/open/r4-stored-packed.pdf");
    let receipt = physical_stream(r4_stored, b"\n9 0 obj\n");
    let page = physical_stream(r4_stored, b"\n8 0 obj\n");
    assert_eq!((receipt.len(), page.len()), (80, 96));
    check(
        r4_stored,
        &hash(receipt, "StoredReceipt")?,
        "",
        "",
        "StoredReceipt",
    )?;
    check(r4_stored, &hash(page, "StoredPage")?, "", "", "StoredPage")?;
    Ok(())
}

fn check(exe: &Path, stock: bool) -> io::Result<()> {
    let root = tempfile::tempdir_in("/tmp")?;
    let db = root.path().join("db");
    fs::create_dir(&db)?;
    let check = |bytes: &[u8],
                 rules: &str,
                 logical: &str,
                 extra: &str,
                 want: &str|
     -> io::Result<()> {
        fs::write(db.join("stock.hdb"), rules)?;
        if !logical.is_empty() {
            fs::write(db.join("context.ldb"), logical)?;
        }
        let config = root.path().join("conf");
        let sock = root.path().join("s");
        fs::write(
            &config,
            format!(
                "Foreground yes\nDisableCache yes\nDatabaseDirectory {}\nLocalSocket {}\n{extra}\n",
                db.display(),
                sock.display()
            ),
        )?;
        let daemon = Daemon::start(exe, &config, &sock)?;
        let reply = unix_request(&sock, &stream_frame(bytes)?)?;
        drop(daemon);
        if !logical.is_empty() {
            fs::remove_file(db.join("context.ldb"))?;
        }
        let expected = if want == "Miss" {
            if stock {
                "stream: OK\0".into()
            } else {
                "stream: Incomplete scan: unsupported detection coverage. ERROR\0".into()
            }
        } else if want.starts_with("Heuristics.") {
            format!("stream: {want} FOUND\0")
        } else {
            format!("stream: Pdf.{want}.UNOFFICIAL FOUND\0")
        };
        assert_eq!(reply, expected, "{extra}, {want}, {} bytes", bytes.len());
        Ok(())
    };
    let note = hash(NOTE, "Note")?;
    check_packed(check, &note)?;
    let unrelated = hash(b"Unrelated stationery", "Other")?;
    let sig = NOTE.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let parent = format!("Pdf.Parent;Engine:81-255,Target:0,Container:CL_TYPE_PDF;0;{sig}\n");
    for &(_, bytes) in FILES {
        check(bytes, &note, "", "", "Note")?;
        check(
            bytes,
            &(note.clone() + &hash(bytes, "Outer")?),
            "",
            "",
            "Outer",
        )?;
        if stock {
            check(bytes, &unrelated, &parent, "", "Parent")?;
        }
        check(bytes, &note, "", "ScanPDF no", "Miss")?;
        check(
            bytes,
            &note,
            "",
            "MaxRecursion 1\nAlertExceedsMax yes",
            "Heuristics.Limits.Exceeded.MaxRecursion",
        )?;
        check(
            bytes,
            &note,
            "",
            "MaxFiles 1\nAlertExceedsMax yes",
            "Heuristics.Limits.Exceeded.MaxFiles",
        )?;
        check(
            bytes,
            &note,
            "",
            &format!(
                "MaxScanSize {}\nAlertExceedsMax yes",
                bytes.len() + NOTE.len()
            ),
            "Note",
        )?;
        check(
            bytes,
            &note,
            "",
            &format!(
                "MaxScanSize {}\nAlertExceedsMax yes",
                bytes.len() + NOTE.len() - 1
            ),
            "Heuristics.Limits.Exceeded.MaxScanSize",
        )?;
    }
    let original = include_bytes!("fixtures/pdf/open/r6.pdf");
    let mut renamed = original.to_vec();
    for offset in memchr::memmem::find_iter(original, b"/StdCF") {
        renamed[offset..offset + 6].copy_from_slice(b"/AltCF");
    }
    check(&renamed, &note, "", "", "Note")?;
    let eff = include_bytes!("fixtures/pdf/open/r6-explicit-eff.pdf");
    let receipt = hash(
        b"November warehouse delivery receipt, six notebooks.\n",
        "Receipt",
    )?;
    check(eff, &receipt, "", "", "Receipt")?;
    check(eff, &(receipt + &hash(eff, "Outer")?), "", "", "Outer")?;
    let stored_mime = include_bytes!("fixtures/pdf/open/r6-stored-mime.pdf");
    let physical = physical_stream(stored_mime, b"\n5 0 obj\n");
    let declared = physical.strip_suffix(b"\n").unwrap();
    assert_eq!((physical.len(), declared.len()), (81, 80));
    let declared_rule = hash(declared, "DeclaredLength")?;
    check(stored_mime, &declared_rule, "", "", "Miss")?;
    check(
        stored_mime,
        &(declared_rule + &hash(physical, "PhysicalStream")?),
        "",
        "",
        "PhysicalStream",
    )?;
    let explicit = include_bytes!("fixtures/pdf/open/r6-identity.pdf");
    let with_eol = [NOTE, b"\n"].concat();
    let identity = hash(&with_eol, "Identity")?;
    check(explicit, &note, "", "", "Miss")?;
    check(explicit, &(identity.clone() + &note), "", "", "Identity")?;
    for (adjustment, expected) in [
        (0, "Identity"),
        (1, "Heuristics.Limits.Exceeded.MaxScanSize"),
    ] {
        check(
            explicit,
            &identity,
            "",
            &format!(
                "MaxScanSize {}\nAlertExceedsMax yes",
                explicit.len() + with_eol.len() - adjustment
            ),
            expected,
        )?;
    }
    check(
        explicit,
        &identity,
        "",
        &format!(
            "MaxScanSize {}\nMaxRecursion 1\nAlertExceedsMax yes",
            explicit.len() + 1
        ),
        "Heuristics.Limits.Exceeded.MaxScanSize",
    )?;
    let named = include_bytes!("fixtures/pdf/open/r6-explicit-name.pdf");
    let physical = physical_stream(named, b"\n7 0 obj\n");
    let page = physical.strip_suffix(b"\n").unwrap();
    assert_eq!((physical.len(), page.len()), (97, 96));
    let with_eol = hash(physical, "PageWithEol")?;
    check(named, &with_eol, "", "", "Miss")?;
    check(
        named,
        &(with_eol + &hash(page, "PageBytes")?),
        "",
        "",
        "PageBytes",
    )?;
    let two = include_bytes!("fixtures/pdf/open/two.pdf");
    check(
        two,
        &(note.clone() + &hash(DISPATCH, "Dispatch")?),
        "",
        "",
        "Dispatch",
    )?;
    check(two, &note, "", "", "Note")?;
    let stored = include_bytes!("fixtures/pdf/open/stored.pdf");
    let at = memchr::memmem::find(stored, b"stream\n").unwrap() + 7;
    let cipher = &stored[at..at + 64];
    let stored_rule = hash(cipher, "Stored")?;
    check(stored, &note, "", "", "Miss")?;
    check(stored, &(stored_rule.clone() + &note), "", "", "Stored")?;
    check(
        stored,
        &stored_rule,
        "",
        &format!("MaxScanSize {}\nAlertExceedsMax yes", stored.len() + 64),
        "Stored",
    )?;
    check(
        stored,
        &stored_rule,
        "",
        &format!("MaxScanSize {}\nAlertExceedsMax yes", stored.len() + 63),
        "Heuristics.Limits.Exceeded.MaxScanSize",
    )?;
    let manifest = include_bytes!("fixtures/pdf/open/manifest.pdf");
    let table = b"shipment,quantity\n1024,12\n1025,16\n";
    let start = memchr::memmem::find(manifest, b"stream\n").unwrap() + 7;
    let size = memchr::memmem::find(&manifest[start..], b"endstream").unwrap() / 16 * 16;
    let cipher_rule = hash(&manifest[start..start + size], "ManifestCipher")?;
    check(manifest, &hash(table, "Table")?, "", "", "Miss")?;
    check(
        manifest,
        &(hash(table, "Table")? + &cipher_rule),
        "",
        "",
        "ManifestCipher",
    )?;
    let mime = include_bytes!("fixtures/pdf/open/mime.pdf");
    check(mime, &note, "", "", "Note")?;
    check(mime, &(hash(mime, "Outer")? + &note), "", "", "Outer")?;
    let shipments = include_bytes!("fixtures/pdf/open/shipments.pdf");
    let table = shipment_table();
    let rows = hash(table.as_bytes(), "Shipments")?;
    check(shipments, &rows, "", "", "Shipments")?;
    check(
        shipments,
        &(rows.clone() + &hash(shipments, "Outer")?),
        "",
        "",
        "Outer",
    )?;
    check(
        shipments,
        &rows,
        "",
        &format!(
            "MaxScanSize {}\nAlertExceedsMax yes",
            shipments.len() + table.len()
        ),
        "Shipments",
    )?;
    check(
        shipments,
        &rows,
        "",
        &format!(
            "MaxScanSize {}\nAlertExceedsMax yes",
            shipments.len() + table.len() - 1
        ),
        "Heuristics.Limits.Exceeded.MaxScanSize",
    )?;
    check(
        shipments,
        &rows,
        "",
        "MaxFiles 1\nAlertExceedsMax yes",
        "Heuristics.Limits.Exceeded.MaxFiles",
    )?;
    let restricted = include_bytes!("fixtures/pdf/open/restricted.pdf");
    check(restricted, &note, "", "", "Note")?;
    check(
        restricted,
        &(note.clone() + &hash(restricted, "Outer")?),
        "",
        "",
        "Outer",
    )?;
    for (adjustment, expected) in [(0, "Note"), (1, "Heuristics.Limits.Exceeded.MaxScanSize")] {
        check(
            restricted,
            &note,
            "",
            &format!(
                "MaxScanSize {}\nAlertExceedsMax yes",
                restricted.len() + NOTE.len() - adjustment
            ),
            expected,
        )?;
    }
    // Stock flags an attachment only when its type precedes the filter list.
    // LZW alone is not dumped, so the later spelling hides the attachment.
    check(
        include_bytes!("fixtures/pdf/open/lzw.pdf"),
        &note,
        "",
        "",
        "Note",
    )?;
    check(
        include_bytes!("fixtures/pdf/open/lzw-late.pdf"),
        &note,
        "",
        "",
        "Miss",
    )?;
    // Only the final filter output counts against the scan budget.
    let hex_lzw = include_bytes!("fixtures/pdf/open/hex-lzw.pdf");
    for (short, want) in [(0, "Note"), (1, "Heuristics.Limits.Exceeded.MaxScanSize")] {
        check(
            hex_lzw,
            &note,
            "",
            &format!(
                "MaxScanSize {}\nAlertExceedsMax yes",
                hex_lzw.len() + NOTE.len() - short
            ),
            want,
        )?;
    }
    // Encrypted LZW chains decode from the decrypted stream. A DCT image keeps its ciphertext.
    for bytes in [
        include_bytes!("fixtures/pdf/open/r3-hex-lzw.pdf").as_slice(),
        include_bytes!("fixtures/pdf/open/r4-hex-lzw.pdf"),
        include_bytes!("fixtures/pdf/open/r6-hex-lzw.pdf"),
    ] {
        check(bytes, &note, "", "", "Note")?;
        for (short, want) in [(0, "Note"), (1, "Heuristics.Limits.Exceeded.MaxScanSize")] {
            check(
                bytes,
                &note,
                "",
                &format!(
                    "MaxScanSize {}\nAlertExceedsMax yes",
                    bytes.len() + NOTE.len() - short
                ),
                want,
            )?;
        }
        let image = physical_stream(bytes, b"\n7 0 obj\n");
        let image = hash(image.strip_suffix(b"\n").unwrap_or(image), "Image")?;
        check(bytes, &image, "", "", "Image")?;
    }
    let lzw_only = include_bytes!("fixtures/pdf/open/r6-lzw.pdf");
    check(lzw_only, &note, "", "", "Miss")?;
    let image = physical_stream(lzw_only, b"\n7 0 obj\n");
    let image = hash(image.strip_suffix(b"\n").unwrap_or(image), "Image")?;
    check(lzw_only, &image, "", "", "Image")?;

    let locked = include_bytes!("fixtures/pdf/open/locked.pdf");
    check(locked, &note, "", "", "Miss")?;
    check(locked, &(note + &hash(locked, "Outer")?), "", "", "Outer")?;
    // Flate fails on each locked stream, so stock scans its ciphertext in physical order.
    let receipt = hash(physical_stream(locked, b"\n5 0 obj\n"), "LockedReceipt")?;
    let page = hash(physical_stream(locked, b"\n7 0 obj\n"), "LockedPage")?;
    check(locked, &(page.clone() + &receipt), "", "", "LockedReceipt")?;
    let limit = |name: &str, value: usize| format!("{name} {value}\nAlertExceedsMax yes");
    let exceeded = |name: &str| format!("Heuristics.Limits.Exceeded.{name}");
    for (rules, files, scan_bytes, want) in [
        (&receipt, 2, 64, "LockedReceipt"),
        (&page, 3, 128, "LockedPage"),
    ] {
        check(locked, rules, "", &limit("MaxFiles", files), want)?;
        check(
            locked,
            rules,
            "",
            &limit("MaxFiles", files - 1),
            &exceeded("MaxFiles"),
        )?;
        let size = locked.len() + scan_bytes;
        check(locked, rules, "", &limit("MaxScanSize", size), want)?;
        check(
            locked,
            rules,
            "",
            &limit("MaxScanSize", size - 1),
            &exceeded("MaxScanSize"),
        )?;
    }
    check(
        locked,
        &page,
        "",
        &limit("MaxRecursion", 1),
        &exceeded("MaxRecursion"),
    )?;
    check(locked, &page, "", &limit("MaxRecursion", 2), "LockedPage")?;
    Ok(())
}
#[test]
fn openable_pdf_streams() -> io::Result<()> {
    check(Path::new(env!("CARGO_BIN_EXE_barnacle")), false)
}

fn compare_encrypted_alert(exe: &Path, stock: bool) -> io::Result<()> {
    const LOCKED: &[u8] = include_bytes!("fixtures/pdf/open/locked.pdf");
    const DETECTION: &str = "Heuristics.Encrypted.PDF";
    let root = tempfile::tempdir_in("/tmp")?;
    let db = root.path().join("db");
    fs::create_dir(&db)?;
    let unrelated = hash(b"Unrelated stationery", "Other")?;
    let child = hash(physical_stream(LOCKED, b"\n5 0 obj\n"), "Ciphertext")?;
    let outer = hash(LOCKED, "Outer")? + &child;
    let config = root.path().join("clamd.conf");
    let socket = root.path().join("sock");
    let deferred = "AlertEncryptedDoc yes";
    let immediate = "AlertEncryptedDoc yes\nHeuristicScanPrecedence yes";
    let miss = if stock {
        "OK"
    } else {
        "Incomplete scan: unsupported detection coverage. ERROR"
    };
    for (options, rules, expected) in [
        ("AlertEncryptedDoc no", &unrelated, miss),
        (deferred, &unrelated, DETECTION),
        (deferred, &child, "Pdf.Ciphertext.UNOFFICIAL"),
        (immediate, &child, DETECTION),
        (
            "AlertEncryptedDoc yes\nHeuristicAlerts no\nHeuristicScanPrecedence yes",
            &child,
            DETECTION,
        ),
        (immediate, &outer, "Pdf.Outer.UNOFFICIAL"),
        ("AlertEncryptedDoc yes\nScanPDF no", &unrelated, miss),
        (
            "AlertEncryptedDoc yes\nScanPDF no",
            &outer,
            "Pdf.Outer.UNOFFICIAL",
        ),
        (
            "AlertEncryptedDoc yes\nMaxRecursion 1",
            &unrelated,
            DETECTION,
        ),
        (
            "AlertEncryptedDoc yes\nAlertExceedsMax yes\nMaxFiles 1\nHeuristicScanPrecedence yes",
            &unrelated,
            DETECTION,
        ),
        (
            "AlertEncryptedDoc yes\nAlertExceedsMax yes\nMaxFileSize 128",
            &unrelated,
            "Heuristics.Limits.Exceeded.MaxFileSize",
        ),
        (
            "AlertEncryptedDoc yes\nAlertExceedsMax yes\nMaxFiles 1",
            &unrelated,
            "DeferredPair",
        ),
    ] {
        fs::write(db.join("local.hdb"), rules)?;
        fs::write(
            &config,
            format!(
                "Foreground yes\nDisableCache yes\nDatabaseDirectory {}\nLocalSocket {}\n{options}\n",
                db.display(),
                socket.display()
            ),
        )?;
        let _daemon = Daemon::start(exe, &config, &socket)?;
        let response = unix_request(&socket, &stream_frame(LOCKED)?)?;
        if expected == "DeferredPair" {
            if stock {
                assert!(
                    matches!(
                        response.as_str(),
                        "stream: Heuristics.Encrypted.PDF FOUND\0"
                            | "stream: Heuristics.Limits.Exceeded.MaxFiles FOUND\0"
                    ),
                    "{response:?}"
                );
            } else {
                assert_eq!(response, format!("stream: {miss}\0"));
            }
            continue;
        }
        let suffix = if expected == miss { "" } else { " FOUND" };
        assert_eq!(
            response,
            format!("stream: {expected}{suffix}\0"),
            "{options}"
        );
        if options == deferred && rules == &unrelated {
            for (label, bytes) in FILES.iter().copied().chain([
                (
                    "restricted",
                    include_bytes!("fixtures/pdf/open/restricted.pdf").as_slice(),
                ),
                (
                    "packed restricted",
                    include_bytes!("fixtures/pdf/open/r6-restricted-packed.pdf").as_slice(),
                ),
            ]) {
                let response = unix_request(&socket, &stream_frame(bytes)?)?;
                assert_eq!(response, format!("stream: {miss}\0"), "{label}");
            }
        }
    }
    Ok(())
}

#[test]
fn encrypted_pdf_alert() -> io::Result<()> {
    compare_encrypted_alert(Path::new(env!("CARGO_BIN_EXE_barnacle")), false)
}

#[test]
#[ignore = "requires pinned Debian clamd"]
fn stock_encrypted_pdf_alert() -> io::Result<()> {
    let package = std::process::Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare_encrypted_alert(Path::new("/usr/sbin/clamd"), true)
}
#[test]
fn decrypted_attachment_metadata() -> io::Result<()> {
    use barnacle::objects::{Options, Verdict, scan};
    let tmp = tempfile::tempdir()?;
    for &(_, bytes) in FILES {
        let mut count = 0;
        scan(
            bytes,
            &Options::default(),
            tmp.path(),
            |object, _| {
                if object.bytes == NOTE && !object.normalized {
                    assert_eq!(
                        object.parents.last().map(|p| p.file_type),
                        Some("CL_TYPE_PDF")
                    );
                    assert_eq!(object.layer.file_type, "CL_TYPE_TEXT_ASCII");
                    assert!(object.layer.name.is_none());
                    count += 1;
                }
                Ok(Verdict::Miss)
            },
            || Ok(()),
        )?;
        assert_eq!(count, 1);
    }
    Ok(())
}
#[test]
#[ignore = "requires pinned Debian clamd"]
fn stock_openable_pdf_streams() -> io::Result<()> {
    check(Path::new("/usr/sbin/clamd"), true)
}

#[test]
fn denied_large_attachment_counts_without_creating_scratch() -> io::Result<()> {
    use barnacle::objects::{Options, Verdict, scan};
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("missing");
    let bytes = include_bytes!("fixtures/pdf/open/shipments.pdf");
    let denied = Options {
        max_files: 1,
        alert_exceeds_max: true,
        ..Options::default()
    };
    let result = scan(
        bytes,
        &denied,
        &missing,
        |_, _| Ok(Verdict::Miss),
        || Ok(()),
    )?;
    assert_eq!(
        result,
        Verdict::Found("Heuristics.Limits.Exceeded.MaxFiles".into())
    );
    let denied_size = Options {
        max_scan_size: (bytes.len() + shipment_table().len() - 1) as u64,
        alert_exceeds_max: true,
        ..Options::default()
    };
    let result = scan(
        bytes,
        &denied_size,
        &missing,
        |_, _| Ok(Verdict::Miss),
        || Ok(()),
    )?;
    assert_eq!(
        result,
        Verdict::Found("Heuristics.Limits.Exceeded.MaxScanSize".into())
    );
    let error = scan(
        bytes,
        &Options::default(),
        &missing,
        |_, _| Ok(Verdict::Miss),
        || Ok(()),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    Ok(())
}

#[test]
fn excluded_packed_carrier_keeps_eligible_member_without_scratch() -> io::Result<()> {
    use barnacle::objects::{Options, Verdict, scan};
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("missing");
    for (space, expected) in [
        (141, "InventoryLabel"),
        (140, "Heuristics.Limits.Exceeded.MaxScanSize"),
    ] {
        let options = Options {
            max_scan_size: (LARGE_PACKED.len() + space) as u64,
            alert_exceeds_max: true,
            ..Options::default()
        };
        let result = scan(
            LARGE_PACKED,
            &options,
            &missing,
            |object, _| {
                if object.bytes == INVENTORY_LABEL && !object.normalized {
                    assert_eq!(
                        object.parents.last().map(|p| p.file_type),
                        Some("CL_TYPE_PDF")
                    );
                    return Ok(Verdict::Found("InventoryLabel".into()));
                }
                Ok(Verdict::Miss)
            },
            || Ok(()),
        )?;
        assert_eq!(result, Verdict::Found(expected.into()));
    }
    assert!(!missing.exists());
    Ok(())
}
