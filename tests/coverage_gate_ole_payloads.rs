//! Compare ordinary OLE streams and extracted text attachments.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;
#[path = "common/ole_package.rs"]
mod ole_package;
#[path = "common/zip.rs"]
mod zip;

use barnacle::objects::{
    Limit, Object, Options, ReceiptStage, ScanInput, ScanRules, Stage, StageOutcome, StageScope,
    TraversalResult, Verdict, scan_with_document_evidence, scan_with_file_magic_result,
};
use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use flate2::{Compression, write::ZlibEncoder};
use ole_package::{compound, package_document, package_document_with_size};
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::os::unix::fs::PermissionsExt;

const PACKAGE_NOTE: &[u8; 46] = b"Ordinary second note inside compound storage.\n";
const PPT_NOTE: &[u8; 46] = b"A harmless first attachment in a presentation.";
const STREAM_NOTE: &[u8; 46] = b"Ordinary stream record from the supply office.";
const UNRELATED: &[u8] = b"Please send the meeting agenda on Friday.";
const PACKAGE: &str = "PackageAttachment";
const POWERPOINT: &str = "PowerPointAttachment";
const STREAM: &str = "RawStream";
const SCAN_SIZE: &str = "Heuristics.Limits.Exceeded.MaxScanSize";
const PACKAGE_BLOCK: usize = 8192;

fn long_package_note() -> Vec<u8> {
    PACKAGE_NOTE.repeat((2 * PACKAGE_BLOCK).div_ceil(PACKAGE_NOTE.len()) + 1)
}

fn powerpoint_stream() -> io::Result<Vec<u8>> {
    // Use the single compressed text attachment from stock_powerpoint_container.
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(PPT_NOTE)?;
    let compressed = encoder.finish()?;
    let mut stream = 0x0010u16.to_le_bytes().to_vec();
    stream.extend(0x1011u16.to_le_bytes());
    stream.extend((4 + compressed.len() as u32).to_le_bytes());
    stream.extend((PPT_NOTE.len() as u32).to_le_bytes());
    stream.extend(compressed);
    Ok(stream)
}

fn powerpoint_document() -> io::Result<Vec<u8>> {
    compound(&[("/PowerPoint Document", &powerpoint_stream()?)])
}

fn document_rules() -> ScanRules<'static> {
    ScanRules {
        early_raw: false,
        pdf_hooks: None,
        pe_hooks: None,
        section_hashes: None,
        import_hashes: None,
        certificates: None,
        metadata: None,
        phishing: None,
        allowlist: None,
        root_hashes: None,
    }
}

fn scan_document(
    document: &[u8],
    options: &Options,
    mut matcher: impl FnMut(Object<'_>) -> Verdict,
) -> io::Result<TraversalResult> {
    let directory = tempfile::tempdir()?;
    scan_with_file_magic_result(
        document,
        options,
        directory.path(),
        document_rules(),
        None,
        |object, _| Ok(matcher(object)),
        || Ok(()),
    )
}

fn assert_receipts(
    result: &TraversalResult,
    stage: Stage,
    receipt_stage: ReceiptStage,
    expected: &[(StageOutcome, u64)],
    label: &str,
) {
    let scope = StageScope::Object("CL_TYPE_MSOLE2");
    let evidence = &result.stage_evidence;
    assert!(evidence.receipts_accounted(), "{label}");
    let root = evidence.receipts().find(|r| r.pattern.root).unwrap();
    assert_eq!(root.pattern.initial_type, "CL_TYPE_MSOLE2", "{label}");
    let expected: Vec<_> = expected
        .iter()
        .map(|&(outcome, count)| (scope, outcome, count))
        .collect();
    let observations: Vec<_> = root
        .pattern
        .observations
        .iter()
        .filter(|entry| entry.stage == receipt_stage)
        .map(|entry| (entry.scope, entry.outcome, entry.count))
        .collect();
    assert_eq!(observations, expected, "{label}: {receipt_stage:?}");
    let aggregate: Vec<_> = evidence
        .entries()
        .filter(|entry| entry.stage == stage)
        .map(|entry| (entry.scope, entry.outcome, entry.count))
        .collect();
    assert_eq!(aggregate, expected, "{label}: {stage:?}");
}

fn assert_precedence(result: &TraversalResult, stopped: bool, label: &str) {
    assert_receipts(
        result,
        Stage::OlePrecedence,
        ReceiptStage::OlePrecedence,
        stopped.then_some((StageOutcome::Stopped, 1)).as_slice(),
        label,
    );
}

#[test]
fn ole_payloads_reach_distinct_extraction_stages() -> io::Result<()> {
    for (document, note, stage, receipt_stage) in [
        (
            package_document(PACKAGE_NOTE)?,
            PACKAGE_NOTE,
            Stage::OleNativePayload,
            ReceiptStage::OleNativePayload,
        ),
        (
            powerpoint_document()?,
            PPT_NOTE,
            Stage::OlePowerPoint,
            ReceiptStage::OlePowerPoint,
        ),
    ] {
        let result = scan_document(&document, &Options::default(), |object| {
            if !object.normalized && object.bytes == note {
                assert_eq!(object.parents.len(), 1);
                assert_eq!(object.parents[0].file_type, "CL_TYPE_MSOLE2");
                return Verdict::Found("attachment".into());
            }
            Verdict::Miss
        })?;
        assert_eq!(result.verdict, Verdict::Found("attachment".into()));
        assert_precedence(&result, true, "attachment");
        assert_receipts(
            &result,
            stage,
            receipt_stage,
            &[(StageOutcome::Stopped, 1)],
            "attachment finding",
        );
    }
    Ok(())
}

#[test]
fn ole_powerpoint_requires_one_complete_record() -> io::Result<()> {
    let stream = powerpoint_stream()?;
    let mut wrong_size = stream.clone();
    wrong_size[8..12].copy_from_slice(&0u32.to_le_bytes());
    let mut partial = stream.clone();
    partial.pop();
    let length = u32::try_from(partial.len() - 8).unwrap();
    partial[4..8].copy_from_slice(&length.to_le_bytes());
    for (label, bytes) in [
        ("two records", stream.repeat(2)),
        ("wrong size", wrong_size),
        ("partial trailer", partial),
    ] {
        let document = compound(&[("/PowerPoint Document", &bytes)])?;
        let result = scan_document(&document, &Options::default(), |object| {
            if object.bytes == PPT_NOTE {
                return Verdict::Found("attachment".into());
            }
            Verdict::Miss
        })?;
        assert_eq!(
            result.verdict,
            Verdict::Found("attachment".into()),
            "{label}"
        );
        assert_precedence(&result, false, label);
    }
    Ok(())
}

#[test]
fn ole_package_prefix_requires_complete_earlier_walks_and_unique_storage_order() -> io::Result<()> {
    let mut native = Vec::new();
    cfb::CompoundFile::open(Cursor::new(package_document(PACKAGE_NOTE)?))?
        .open_stream("/\x01Ole10Native")?
        .read_to_end(&mut native)?;
    for (label, sibling, winner, proven) in [
        ("single chain", false, PACKAGE_NOTE, true),
        ("sibling folders", true, PACKAGE_NOTE, false),
        ("scratch winner", false, STREAM_NOTE, false),
    ] {
        let mut document =
            cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(Vec::new()))?;
        document.create_storage_all("/ObjectPool/item")?;
        document
            .create_stream("/ObjectPool/item/\x01Ole10Native")?
            .write_all(&native)?;
        document.create_stream("/Notes")?.write_all(STREAM_NOTE)?;
        if sibling {
            document.create_storage("/Other")?;
        }
        let document = document.into_inner().into_inner();
        let result = scan_document(&document, &Options::default(), |object| {
            if object.bytes == winner {
                return Verdict::Found("note".into());
            }
            Verdict::Miss
        })?;
        assert_eq!(result.verdict, Verdict::Found("note".into()), "{label}");
        if winner == PACKAGE_NOTE {
            assert_receipts(
                &result,
                Stage::OleStream,
                ReceiptStage::OleStream,
                &[(StageOutcome::Returned, 3)],
                label,
            );
        }
        assert_precedence(&result, proven, label);
    }
    Ok(())
}

#[test]
fn ole_root_package_precedes_the_office_pass() -> io::Result<()> {
    let mut document = cfb::CompoundFile::open(Cursor::new(package_document(PACKAGE_NOTE)?))?;
    document
        .create_stream("/_VBA_PROJECT")?
        .write_all(UNRELATED)?;
    let document = document.into_inner().into_inner();
    let result = scan_document(&document, &Options::default(), |object| {
        if object.bytes == PACKAGE_NOTE {
            return Verdict::Found("package".into());
        }
        Verdict::Miss
    })?;
    assert_eq!(result.verdict, Verdict::Found("package".into()));
    assert_receipts(
        &result,
        Stage::OleOfficeKind,
        ReceiptStage::OleOfficeKind,
        &[],
        "root",
    );
    assert_precedence(&result, true, "root");
    Ok(())
}

fn large_stream_documents() -> io::Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let notes = STREAM_NOTE.repeat(12_000);
    let make = |version| -> io::Result<Vec<u8>> {
        let mut document =
            cfb::CompoundFile::create_with_version(version, Cursor::new(Vec::new()))?;
        document.create_stream("/Notes")?.write_all(&notes)?;
        Ok(document.into_inner().into_inner())
    };
    Ok((make(cfb::Version::V3)?, make(cfb::Version::V4)?, notes))
}

#[test]
fn ole_large_stream_qualifies_only_version_three() -> io::Result<()> {
    let (v3, v4, notes) = large_stream_documents()?;
    for (label, document, proven) in [("v3", v3, true), ("v4", v4, false)] {
        let result = scan_document(&document, &Options::default(), |object| {
            if object.bytes == notes {
                return Verdict::Found("note".into());
            }
            Verdict::Miss
        })?;
        assert_eq!(result.verdict, Verdict::Found("note".into()), "{label}");
        assert_receipts(
            &result,
            Stage::OleStream,
            ReceiptStage::OleStream,
            &[(StageOutcome::Stopped, 1)],
            label,
        );
        assert_precedence(&result, proven, label);
    }
    Ok(())
}

#[test]
fn ole_unresolved_encryption_withholds_stream_evidence() -> io::Result<()> {
    // The mini stream starts at the fixed encryption probe in this v3 document.
    let mut note = STREAM_NOTE.to_vec();
    note[20..24].copy_from_slice(&0x660eu32.to_le_bytes());
    let document = compound(&[("/Notes", &note)])?;
    assert_eq!(document.get(2048..2048 + note.len()), Some(note.as_slice()));
    for finding in [false, true] {
        let result = scan_document(&document, &Options::default(), |object| {
            if finding && object.bytes == note {
                return Verdict::Found("note".into());
            }
            Verdict::Miss
        })?;
        let expected = if finding {
            Verdict::Found("note".into())
        } else {
            Verdict::Miss
        };
        assert_eq!(result.verdict, expected);
        assert_precedence(&result, false, "possible encryption");
    }
    Ok(())
}

#[test]
fn ole_return_requires_complete_plain_root_streams() -> io::Result<()> {
    let mut nested =
        cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(Vec::new()))?;
    nested.create_storage("/Office")?;
    nested
        .create_stream("/Office/Notes")?
        .write_all(STREAM_NOTE)?;
    let (_, v4, _) = large_stream_documents()?;
    for (label, document, count) in [
        ("one stream", compound(&[("/Notes", STREAM_NOTE)])?, 1),
        ("dir alone", compound(&[("/dir", STREAM_NOTE)])?, 1),
        (
            "two streams",
            compound(&[("/Notes", STREAM_NOTE), ("/Agenda", UNRELATED)])?,
            2,
        ),
        (
            "tiny sibling",
            compound(&[("/Notes", STREAM_NOTE), ("/Small", b"Note")])?,
            0,
        ),
        ("storage", nested.into_inner().into_inner(), 0),
        ("version 4", v4, 0),
        ("PowerPoint", powerpoint_document()?, 0),
        ("Book", compound(&[("/Book", &[0; 8])])?, 0),
        (
            "MSO",
            compound(&[("/Notes", &powerpoint_stream()?[8..])])?,
            0,
        ),
    ] {
        let result = scan_document(&document, &Options::default(), |_| Verdict::Miss)?;
        assert_eq!(result.verdict, Verdict::Miss, "{label}");
        if count > 0 {
            assert_receipts(
                &result,
                Stage::OleStream,
                ReceiptStage::OleStream,
                &[(StageOutcome::Returned, count)],
                label,
            );
        }
        assert_receipts(
            &result,
            Stage::OlePrecedence,
            ReceiptStage::OlePrecedence,
            (count > 0)
                .then_some((StageOutcome::Returned, 1))
                .as_slice(),
            label,
        );
    }
    Ok(())
}

#[test]
fn ole_raw_stream_receipts_distinguish_admission_and_inventory_limits() -> io::Result<()> {
    use StageOutcome::{Incomplete, Returned, Stopped, Unrecognized};

    let single = compound(&[("/Notes", STREAM_NOTE)])?;
    let two = compound(&[("/Notes", STREAM_NOTE), ("/Agenda", UNRELATED)])?;
    let short = compound(&[("/Small", b"notes"), ("/Empty", b"")])?;
    let budget = (single.len() + STREAM_NOTE.len()) as u64;
    let default = Options {
        scan_html: false,
        alert_exceeds_max: true,
        ..Options::default()
    };
    let exact = Options {
        max_scan_size: budget,
        ..default.clone()
    };
    for (label, document, options, finding, limit, inventory, streams, child_count) in [
        (
            "exact budget",
            &single,
            exact.clone(),
            false,
            None,
            Some(Returned),
            &[(Returned, 1)][..],
            1,
        ),
        (
            "exact budget with match",
            &single,
            exact,
            true,
            None,
            Some(Returned),
            &[(Stopped, 1)],
            1,
        ),
        (
            "one byte short",
            &single,
            Options {
                max_scan_size: budget - 1,
                ..default.clone()
            },
            false,
            Some(Limit::MaxScanSize),
            Some(Returned),
            &[(Incomplete, 1)],
            0,
        ),
        (
            "OLE disabled",
            &single,
            Options {
                scan_ole2: false,
                ..default.clone()
            },
            false,
            None,
            None,
            &[],
            0,
        ),
        (
            "tiny and empty streams",
            &short,
            default.clone(),
            false,
            None,
            Some(Returned),
            &[(Unrecognized, 2)],
            0,
        ),
        (
            "partial inventory",
            &two,
            Options {
                max_files: 1,
                ..default.clone()
            },
            false,
            Some(Limit::MaxFiles),
            Some(Incomplete),
            &[(Incomplete, 1)],
            0,
        ),
        (
            "directory pass stops after one child",
            &two,
            Options {
                max_files: 2,
                ..default
            },
            false,
            Some(Limit::MaxFiles),
            Some(Returned),
            &[(Returned, 1), (Incomplete, 1)],
            1,
        ),
    ] {
        let mut children = 0;
        let result = scan_document(document, &options, |object| {
            if !object.parents.is_empty() {
                assert_eq!(object.parents.len(), 1, "{label}");
                assert_eq!(object.parents[0].file_type, "CL_TYPE_MSOLE2", "{label}");
                assert!(
                    object.bytes == STREAM_NOTE || object.bytes == UNRELATED,
                    "{label}"
                );
                children += 1;
                if finding {
                    return Verdict::Found("stream".into());
                }
            }
            Verdict::Miss
        })?;
        let verdict = match limit {
            Some(limit) => Verdict::Found(limit.signature()),
            None if finding => Verdict::Found("stream".into()),
            None => Verdict::Miss,
        };
        assert_eq!(result.verdict, verdict, "{label}");
        assert_eq!(result.limit_reached, limit.is_some(), "{label}");
        assert_eq!(children, child_count, "{label}");
        if streams == [(Returned, 1)] {
            assert_receipts(
                &result,
                Stage::OlePrecedence,
                ReceiptStage::OlePrecedence,
                &[(Returned, 1)],
                label,
            );
        } else {
            assert_precedence(&result, finding, label);
        }
        assert_receipts(
            &result,
            Stage::OleInventory,
            ReceiptStage::OleInventory,
            inventory.map(|outcome| (outcome, 1)).as_slice(),
            label,
        );
        assert_receipts(
            &result,
            Stage::OleStream,
            ReceiptStage::OleStream,
            streams,
            label,
        );
    }
    Ok(())
}

#[test]
fn ole_office_receipts_distinguish_selection_and_workbook_survey() -> io::Result<()> {
    use StageOutcome::{Incomplete, Returned, Unrecognized};
    const PPT: &[u8] = include_bytes!("fixtures/legacy-office/inventory.ppt");
    const XLS: &[u8] = include_bytes!("fixtures/xls/arithmetic.xls");

    let note = compound(&[("/Notes", STREAM_NOTE)])?;
    let unicode_note = compound(&[("/Résumé", STREAM_NOTE)])?;
    let msi = compound(&[("/\u{4840}\u{3871}", STREAM_NOTE)])?;
    let package = package_document(PACKAGE_NOTE)?;
    let named_note = compound(&[("/Book", b"Note!")])?;
    let limited = compound(&[("/Notes", STREAM_NOTE), ("/Agenda", UNRELATED)])?;
    let defaults = Options::default();
    let no_budget = Options {
        max_scan_size: XLS.len() as u64,
        ..defaults.clone()
    };
    let max_files = Options {
        max_files: 1,
        ..defaults.clone()
    };
    let disabled = Options {
        scan_ole2: false,
        ..defaults.clone()
    };
    for (label, document, options, vba, workbook) in [
        (
            "plain compound",
            note.as_slice(),
            &defaults,
            Some(Unrecognized),
            None,
        ),
        (
            "non-ASCII stream name",
            &unicode_note,
            &defaults,
            Some(Unrecognized),
            None,
        ),
        ("MSI name", &msi, &defaults, Some(Unrecognized), None),
        ("macro-free PPT", PPT, &defaults, Some(Returned), None),
        ("plain Package", &package, &defaults, Some(Returned), None),
        (
            "arithmetic XLS",
            XLS,
            &defaults,
            Some(Unrecognized),
            Some(Returned),
        ),
        (
            "note in Book stream",
            &named_note,
            &defaults,
            Some(Unrecognized),
            Some(Incomplete),
        ),
        (
            "scan budget before inventory",
            XLS,
            &no_budget,
            Some(Incomplete),
            None,
        ),
        (
            "partial directory",
            &limited,
            &max_files,
            Some(Incomplete),
            None,
        ),
        ("OLE disabled", XLS, &disabled, None, None),
    ] {
        let result = scan_document(document, options, |_| Verdict::Miss)?;
        for (stage, receipt, outcome) in [
            (
                Stage::OleVbaEligibility,
                ReceiptStage::OleVbaEligibility,
                vba,
            ),
            (
                Stage::OleWorkbookSurvey,
                ReceiptStage::OleWorkbookSurvey,
                workbook,
            ),
        ] {
            assert_receipts(
                &result,
                stage,
                receipt,
                outcome.map(|outcome| (outcome, 1)).as_slice(),
                label,
            );
        }
    }
    Ok(())
}

#[test]
fn ole_project_requires_a_complete_plain_text_header_and_supported_companions() -> io::Result<()> {
    use ReceiptStage::{OleOfficeKind, OleVbaProject};
    use StageOutcome::{Incomplete, Unrecognized};
    use barnacle::objects::ReceiptStep::Call;
    let project = "/_VBA_PROJECT";
    let document = compound(&[(project, &STREAM_NOTE[..34])])?;
    let result = scan_document(&document, &Options::default(), |_| Verdict::Miss)?;
    assert_eq!(result.verdict, Verdict::Miss);
    let (_, order) = result.stage_evidence.ordered_receipts().unwrap();
    assert!(order.last().unwrap().steps.windows(2).any(|pair| matches!(
        pair,
        [
            Call(OleVbaProject, Unrecognized),
            Call(OleOfficeKind, Unrecognized)
        ]
    )));
    assert_receipts(
        &result,
        Stage::OlePrecedence,
        ReceiptStage::OlePrecedence,
        &[(StageOutcome::Returned, 1)],
        "plain project",
    );

    for (label, document) in [
        ("short header", compound(&[(project, &STREAM_NOTE[..33])])?),
        ("binary", compound(&[(project, &[0; 46])])?),
        (
            "short header with notes",
            compound(&[(project, &STREAM_NOTE[..33]), ("/Notes", UNRELATED)])?,
        ),
        (
            "short header with directory",
            compound(&[(project, &STREAM_NOTE[..33]), ("/dir", DIRECTORY_NOTE)])?,
        ),
        (
            "short directory",
            compound(&[(project, STREAM_NOTE), ("/dir", b"note")])?,
        ),
        (
            "directory before binary header",
            compound(&[("/dir", DIRECTORY_NOTE), (project, &[0; 46])])?,
        ),
        (
            "binary header with directory and notes",
            compound(&[
                (project, &[0; 46]),
                ("/dir", DIRECTORY_NOTE),
                ("/Notes", UNRELATED),
            ])?,
        ),
    ] {
        let result = scan_document(&document, &Options::default(), |_| Verdict::Miss)?;
        assert_eq!(result.verdict, Verdict::Incomplete, "{label}");
        assert_receipts(
            &result,
            Stage::OleVbaProject,
            OleVbaProject,
            &[(Incomplete, 1)],
            label,
        );
        assert_precedence(&result, false, label);
    }
    Ok(())
}

const DIRECTORY_NOTE: &[u8] = b"ordinary page text";

#[test]
fn ole_directory_requires_rejected_readers_and_both_raw_visits() -> io::Result<()> {
    use ReceiptStage::{
        OleOfficeKind, OleStream, OleVbaDirectory, OleVbaEligibility, OleVbaProject,
    };
    use StageOutcome::{Returned, Unrecognized};
    use barnacle::objects::ReceiptStep::{Call, Child};

    let word = [0; 0x120];
    for (name, header, reader) in [
        (
            "/WordDocument",
            word.as_slice(),
            &[Call(OleOfficeKind, Returned)][..],
        ),
        (
            "/_VBA_PROJECT",
            STREAM_NOTE.as_slice(),
            &[
                Call(OleVbaProject, Unrecognized),
                Call(OleOfficeKind, Unrecognized),
            ],
        ),
    ] {
        for note in [DIRECTORY_NOTE, b"map room 10", UNRELATED] {
            let main = (name, header);
            let dir = ("/dir", note);
            for streams in [[main, dir], [dir, main]] {
                let document = compound(&streams)?;
                let mut files = Vec::new();
                let result = scan_document(&document, &Options::default(), |object| {
                    if object.parents.len() == 1 && !object.normalized {
                        assert!(object.layer.name.is_some());
                        files.push(object.bytes.to_vec());
                    }
                    Verdict::Miss
                })?;
                assert_eq!(result.verdict, Verdict::Miss);
                assert_eq!(files.len(), 2);
                assert!(files.iter().any(|b| b == header));
                assert!(files.iter().any(|b| b == note));
                let (_, order) = result.stage_evidence.ordered_receipts().unwrap();
                let steps = order.last().unwrap().steps.as_slice();
                let eligibility = steps
                    .iter()
                    .position(|&s| s == Call(OleVbaEligibility, Returned))
                    .unwrap();
                let after_reader = steps[eligibility + 1..].strip_prefix(reader).unwrap();
                assert!(
                    matches!(
                        after_reader,
                        [
                            Call(OleVbaDirectory, Unrecognized),
                            Call(OleOfficeKind, Unrecognized),
                            Child(_),
                            Call(OleStream, Returned),
                            Child(_),
                            Call(OleStream, Returned),
                            ..
                        ]
                    ),
                    "{name}: {steps:?}"
                );
                assert_receipts(
                    &result,
                    Stage::OlePrecedence,
                    ReceiptStage::OlePrecedence,
                    &[(Returned, 1)],
                    name,
                );
            }
        }
    }
    Ok(())
}

#[test]
fn ole_directory_withholds_unresolved_readers() -> io::Result<()> {
    let check = |label: &str, main: (&str, &[u8]), directory: &[u8]| -> io::Result<()> {
        let document = compound(&[main, ("/dir", directory)])?;
        let result = scan_document(&document, &Options::default(), |_| Verdict::Miss)?;
        assert_eq!(result.verdict, Verdict::Incomplete, "{label}");
        assert_receipts(
            &result,
            Stage::OleVbaDirectory,
            ReceiptStage::OleVbaDirectory,
            &[(StageOutcome::Incomplete, 1)],
            label,
        );
        assert_receipts(
            &result,
            Stage::OleStream,
            ReceiptStage::OleStream,
            &[],
            label,
        );
        assert_precedence(&result, false, label);
        Ok(())
    };
    let word = [0; 0x120];
    let long_note = STREAM_NOTE.repeat(30);
    let binary_suffix = [DIRECTORY_NOTE, &[0]].concat();
    for (label, directory) in [
        ("other ASCII", b"Quarterly notes".as_slice()),
        ("binary", &[0; 18]),
        ("unchecked suffix", &binary_suffix),
        ("input window boundary", &[b'A'; 4096]),
        ("output window boundary", &long_note),
    ] {
        check(label, ("/WordDocument", &word), directory)?;
        check(label, ("/_VBA_PROJECT", STREAM_NOTE), directory)?;
    }
    check("short stream", ("/WordDocument", &word), b"note")?;
    check(
        "short Word header",
        ("/WordDocument", &word[..0x11f]),
        DIRECTORY_NOTE,
    )
}

#[test]
fn ole_workbook_stop_requires_every_survey_to_return() -> io::Result<()> {
    let workbook = ole_package::ordinary_workbook();
    let partial = &workbook[..workbook.len() - 1];
    for (label, document, proven) in [
        ("ordinary Book", compound(&[("/Book", &workbook)])?, true),
        (
            "two surveys",
            compound(&[("/Book", &workbook), ("/Workbook", &workbook)])?,
            true,
        ),
        (
            "incomplete sibling",
            compound(&[("/Book", &workbook), ("/Workbook", partial)])?,
            false,
        ),
        (
            "tiny sibling",
            compound(&[("/Book", &workbook), ("/Small", b"Note")])?,
            false,
        ),
    ] {
        let result = scan_document(&document, &Options::default(), |object| {
            if object.bytes == workbook {
                return Verdict::Found("workbook".into());
            }
            Verdict::Miss
        })?;
        assert_eq!(result.verdict, Verdict::Found("workbook".into()), "{label}");
        assert_precedence(&result, proven, label);
        assert_receipts(
            &result,
            Stage::OleTemporaryPass,
            ReceiptStage::OleTemporaryPass,
            &[],
            label,
        );
    }
    Ok(())
}

#[test]
fn ole_sole_temporary_raw_stop_follows_office_processing() -> io::Result<()> {
    use ReceiptStage::{BeforeRawDispatch, OlePrecedence, OleStream, OleTemporaryPass};
    use StageOutcome::Stopped;
    use barnacle::objects::ReceiptStep::{Call, Child};
    for (label, document) in [
        ("Word", compound(&[("/WordDocument", &[0; 0x120])])?),
        (
            "plain project",
            compound(&[("/_VBA_PROJECT", STREAM_NOTE)])?,
        ),
        ("Package", package_document(PACKAGE_NOTE)?),
    ] {
        let result = scan_document(&document, &Options::default(), |object| {
            if object.parents.len() == 1 && object.layer.name.is_some() {
                return Verdict::Found("raw".into());
            }
            Verdict::Miss
        })?;
        assert_eq!(result.verdict, Verdict::Found("raw".into()), "{label}");
        let (_, order) = result.stage_evidence.ordered_receipts().unwrap();
        assert!(
            matches!(
                order.last().unwrap().steps.as_slice(),
                [
                    ..,
                    Child(_),
                    Call(OleStream, Stopped),
                    Call(OlePrecedence, Stopped),
                    Call(OleTemporaryPass, Stopped),
                    Call(BeforeRawDispatch, Stopped)
                ]
            ),
            "{label}"
        );
    }
    Ok(())
}

const JPEG: &[u8] = include_bytes!("fixtures/images/blue.jpg");
const REPORT: &[u8] = b"-- BIFF content extracted and disassembled from CL_TYPE_MSXL .xls file because a XLM macro was found in the document\n";

fn check_picture_order(document: &[u8], report: &[u8]) -> io::Result<()> {
    use ReceiptStage::{
        OleOfficeKind, OlePrecedence, OleWorkbookImage, OleWorkbookPass, OleWorkbookReport,
    };
    use StageOutcome::{Returned, Stopped};
    use barnacle::objects::ReceiptStep::{Call, Child};

    // Stock checks the generic report against the budget without charging a file or its bytes.
    let options = Options {
        max_files: 2,
        max_scan_size: (document.len() + JPEG.len().max(report.len())) as u64,
        ..Options::default()
    };
    for winner in [Some("report"), Some("picture"), None] {
        let mut visits = Vec::new();
        let result = scan_document(document, &options, |object| {
            if object.parents.len() == 1 && !object.normalized {
                let name = if visits.is_empty() {
                    assert_eq!(object.layer.file_type, "CL_TYPE_ANY");
                    assert_eq!(object.bytes, report);
                    "report"
                } else {
                    assert_eq!(object.bytes, JPEG);
                    "picture"
                };
                visits.push(name);
                if winner == Some(name) {
                    return Verdict::Found(name.into());
                }
            }
            Verdict::Miss
        })?;
        let report_stop = winner == Some("report");
        if report_stop {
            assert_eq!(visits, ["report"]);
        } else {
            assert_eq!(visits, ["report", "picture"]);
        }
        assert_eq!(
            result.verdict,
            winner.map_or(Verdict::Miss, |name| Verdict::Found(name.into()))
        );
        assert!(!result.limit_reached);
        assert!(result.stage_evidence.receipts_accounted());
        let (_, order) = result.stage_evidence.ordered_receipts().unwrap();
        let mut steps = order.last().unwrap().steps.iter().copied();
        assert!(steps.any(|s| s == Call(OleOfficeKind, Returned)));
        assert!(matches!(steps.next(), Some(Child(_))));
        let report_outcome = if report_stop { Stopped } else { Returned };
        assert_eq!(steps.next(), Some(Call(OleWorkbookReport, report_outcome)));
        let outcome = if winner.is_some() { Stopped } else { Returned };
        if !report_stop {
            assert!(matches!(steps.next(), Some(Child(_))));
            assert_eq!(steps.next(), Some(Call(OleWorkbookImage, outcome)));
        }
        assert_eq!(steps.next(), Some(Call(OleWorkbookPass, outcome)));
        assert_eq!(steps.next(), Some(Call(OlePrecedence, outcome)));
        assert_receipts(
            &result,
            Stage::OleWorkbookSurvey,
            ReceiptStage::OleWorkbookSurvey,
            &[(Returned, 1)],
            "complete worksheet directory",
        );
    }
    Ok(())
}

#[test]
fn ole_workbook_picture_follows_the_complete_report() -> io::Result<()> {
    check_picture_order(&ole_package::workbook_with_picture(JPEG)?, REPORT)
}

#[test]
fn ole_workbook_picture_visits_require_a_complete_store_and_budget() -> io::Result<()> {
    use StageOutcome::{Incomplete, Returned};

    let workbook = ole_package::picture_workbook(&[JPEG, JPEG]);
    let document = compound(&[("/Workbook", &workbook)])?;
    for winner in [1, 2] {
        let mut visits = 0;
        let result = scan_document(&document, &Options::default(), |object| {
            if object.bytes == JPEG {
                visits += 1;
                if visits == winner {
                    return Verdict::Found("picture".into());
                }
            }
            Verdict::Miss
        })?;
        assert_eq!(visits, winner);
        assert_eq!(result.verdict, Verdict::Found("picture".into()));
        assert_precedence(&result, true, "immediate image stop");
    }
    for (max_files, max_scan_size, count, limited) in [
        (1, 0, 0, true),
        (3, (document.len() + REPORT.len() - 1) as u64, 0, true),
        (2, 0, 1, true),
        (3, (document.len() + JPEG.len() * 2 - 1) as u64, 1, true),
        (3, 0, 2, false),
    ] {
        let options = Options {
            max_files,
            max_scan_size,
            ..Options::default()
        };
        let mut visits = 0;
        let result = scan_document(&document, &options, |object| {
            visits += usize::from(object.bytes == JPEG);
            Verdict::Miss
        })?;
        assert_eq!(visits, count);
        assert_eq!(result.limit_reached, limited);
        assert_receipts(
            &result,
            Stage::OlePrecedence,
            ReceiptStage::OlePrecedence,
            (!limited).then_some((StageOutcome::Returned, 1)).as_slice(),
            "image visits",
        );
    }
    let mut unmatched = workbook.clone();
    unmatched[24..28].fill(0);
    let mut wrong_count = workbook.clone();
    // The store declares one picture but contains two.
    wrong_count[45] = 0x1f;
    let mut padded = workbook.clone();
    padded.extend([0; 1024]);
    for (label, raw) in [
        ("padded workbook", padded.as_slice()),
        ("unmatched worksheet", unmatched.as_slice()),
        ("store count", wrong_count.as_slice()),
        ("missing EOF", &workbook[..workbook.len() - 4]),
    ] {
        let document = compound(&[("/Workbook", raw)])?;
        let result = scan_document(&document, &Options::default(), |object| {
            if object.bytes == JPEG {
                return Verdict::Found("picture".into());
            }
            Verdict::Miss
        })?;
        assert_eq!(result.verdict, Verdict::Found("picture".into()), "{label}");
        assert_precedence(&result, false, label);
    }

    // A report stop requires a verified BIFF survey. It precedes the picture store check.
    for (label, raw, survey, proved) in [
        ("unmatched worksheet", unmatched.as_slice(), Returned, false),
        (
            "truncated EOF",
            &workbook[..workbook.len() - 1],
            Incomplete,
            false,
        ),
        ("store count", wrong_count.as_slice(), Returned, true),
    ] {
        let document = compound(&[("/Workbook", raw)])?;
        let result = scan_document(&document, &Options::default(), |object| {
            assert_ne!(object.bytes, JPEG);
            if object.bytes == REPORT {
                return Verdict::Found("report".into());
            }
            Verdict::Miss
        })?;
        assert_eq!(result.verdict, Verdict::Found("report".into()), "{label}");
        assert_precedence(&result, proved, label);
        assert_receipts(
            &result,
            Stage::OleWorkbookSurvey,
            ReceiptStage::OleWorkbookSurvey,
            &[(survey, 1)],
            label,
        );
        assert_receipts(
            &result,
            Stage::OleWorkbookReport,
            ReceiptStage::OleWorkbookReport,
            proved.then_some((StageOutcome::Stopped, 1)).as_slice(),
            label,
        );
    }
    Ok(())
}

#[test]
fn ole_workbook_denied_report_cannot_qualify_a_picture() -> io::Result<()> {
    let workbook = ole_package::picture_sheets(JPEG, 32);
    let document = compound(&[("/Workbook", &workbook)])?;
    let exact = (document.len() + REPORT.len() + 4096) as u64;
    for (label, max_files, max_scan_size, expected) in [
        ("no file slot", 1, exact, Verdict::Miss),
        (
            "report exceeds budget",
            2,
            exact - 1,
            Verdict::Found("picture".into()),
        ),
    ] {
        let options = Options {
            max_files,
            max_scan_size,
            ..Options::default()
        };
        let result = scan_document(&document, &options, |object| {
            assert!(!object.bytes.starts_with(REPORT));
            if object.bytes == JPEG {
                return Verdict::Found("picture".into());
            }
            Verdict::Miss
        })?;
        assert_eq!(result.verdict, expected, "{label}");
        assert!(result.limit_reached);
        assert_receipts(
            &result,
            Stage::OleWorkbookReport,
            ReceiptStage::OleWorkbookReport,
            &[],
            label,
        );
        assert_precedence(&result, false, label);
    }
    Ok(())
}

#[test]
fn ole_workbook_picture_follows_flushed_report_blocks() -> io::Result<()> {
    // The global records contribute 133 bytes and each empty worksheet adds 152.
    let bof = "0809     16   BOF : Beginning of File\n";
    let eof = "000a      0   EOF : End of File\n";
    let sheet =
        "0085      9   BOUNDSHEET : Sheet Information - worksheet or dialog sheet, visible\n";
    let drawing = "00eb    309   MSODRAWINGGROUP : Microsoft Office Drawing Group\n";
    for (count, flushed) in [
        (2, 0),
        (26, 0),
        (27, 4096),
        (32, 4096),
        (53, 4096),
        (54, 8192),
        (64, 8192),
    ] {
        let workbook = ole_package::picture_sheets(JPEG, count);
        let document = compound(&[("/Workbook", &workbook)])?;
        let lines = [
            bof,
            &sheet.repeat(count),
            drawing,
            eof,
            &[bof, eof].concat().repeat(count),
        ]
        .concat();
        let report = [REPORT, &lines.as_bytes()[..flushed]].concat();
        check_picture_order(&document, &report)?;
    }
    Ok(())
}

#[test]
fn ole_workbook_returns_require_complete_biff_records() -> io::Result<()> {
    let globals = ole_package::ordinary_workbook();
    // BIFF5 uses an eight-byte BOF and a single-byte worksheet name.
    let mut biff5 = vec![9, 8, 8, 0, 0, 5, 5, 0, 0, 0, 0, 0, 10, 0, 0, 0];
    let mut sheet = biff5.clone();
    sheet[6] = 0x10;
    biff5.splice(12..12, [0x85, 0, 8, 0, 28, 0, 0, 0, 0, 0, 1, b'A']);
    biff5.extend(sheet);
    for (stream, workbook) in [
        ("/Book", &biff5),
        ("/Workbook", &biff5),
        ("/Book", &globals),
        ("/Workbook", &globals),
    ] {
        let document = compound(&[(stream, workbook), ("/Notes", STREAM_NOTE)])?;
        let result = scan_document(&document, &Options::default(), |_| Verdict::Miss)?;
        assert_eq!(result.verdict, Verdict::Miss);
        assert_receipts(
            &result,
            Stage::OleTemporaryWorkbook,
            ReceiptStage::OleTemporaryWorkbook,
            &[],
            stream,
        );
        for (stage, receipt, count) in [
            (Stage::OleWorkbookSurvey, ReceiptStage::OleWorkbookSurvey, 1),
            (Stage::OleOfficeKind, ReceiptStage::OleOfficeKind, 2),
            (Stage::OleStream, ReceiptStage::OleStream, 2),
            (Stage::OlePrecedence, ReceiptStage::OlePrecedence, 1),
        ] {
            assert_receipts(
                &result,
                stage,
                receipt,
                &[(StageOutcome::Returned, count)],
                stream,
            );
        }
    }
    let mut unmatched = globals.clone();
    unmatched[24..28].copy_from_slice(&38u32.to_le_bytes());
    // Both directory entries point at the same worksheet after the extra record.
    let mut duplicate = globals.clone();
    duplicate[24..28].copy_from_slice(&50u32.to_le_bytes());
    let mut second = duplicate[20..33].to_vec();
    second[12] = b'B';
    duplicate.splice(33..33, second);
    for (label, bytes) in [
        ("unmatched worksheet offset", unmatched.as_slice()),
        ("duplicate worksheet offset", duplicate.as_slice()),
        ("missing EOF", &globals[..globals.len() - 4]),
        ("short record", &globals[..globals.len() - 1]),
        ("missing globals", &globals[37..]),
        ("missing worksheet", &globals[..37]),
    ] {
        let document = compound(&[("/Book", bytes)])?;
        let result = scan_document(&document, &Options::default(), |_| Verdict::Miss)?;
        assert_eq!(result.verdict, Verdict::Miss);
        assert_precedence(&result, false, label);
    }
    Ok(())
}

#[test]
fn modern_word_alias_returns_after_all_raw_streams() -> io::Result<()> {
    use StageOutcome::{Returned, Stopped, Unrecognized};
    for year in [1997, 2000, 2002, 2003, 2007] {
        let word = ole_package::modern_word(year);
        let document = compound(&[("/WordDocument", &word), ("/Notes", STREAM_NOTE)])?;
        for stop in [false, true] {
            let mut visits = Vec::new();
            let result = scan_document(&document, &Options::default(), |object| {
                if object.parents.len() == 1 && !object.normalized {
                    visits.push(object.bytes.to_vec());
                    // The filesystem can enumerate either stream first.
                    if stop && visits.len() == 2 {
                        return Verdict::Found("second".into());
                    }
                }
                Verdict::Miss
            })?;
            assert_eq!(visits.len(), 2);
            assert!(visits.contains(&word));
            assert!(visits.iter().any(|b| b == STREAM_NOTE));
            let (verdict, terminal) = if stop {
                (Verdict::Found("second".into()), Stopped)
            } else {
                (Verdict::Miss, Returned)
            };
            assert_eq!(result.verdict, verdict, "Word {year}");
            assert_receipts(
                &result,
                Stage::OleWordBasic,
                ReceiptStage::OleWordBasic,
                &[(Unrecognized, 1)],
                "modern Word",
            );
            assert_receipts(
                &result,
                Stage::OlePrecedence,
                ReceiptStage::OlePrecedence,
                &[(terminal, 1)],
                "modern Word and note",
            );
        }
    }
    Ok(())
}

#[test]
fn modern_word_alias_requires_a_complete_supported_header() -> io::Result<()> {
    let check = |label: &str, word: &[u8]| -> io::Result<()> {
        let document = compound(&[("/WordDocument", word), ("/Notes", STREAM_NOTE)])?;
        let result = scan_document(&document, &Options::default(), |_| Verdict::Miss)?;
        assert_eq!(result.verdict, Verdict::Incomplete, "{label}");
        assert_receipts(
            &result,
            Stage::OleWordBasic,
            ReceiptStage::OleWordBasic,
            &[],
            label,
        );
        assert_precedence(&result, false, label);
        Ok(())
    };
    let word = ole_package::modern_word(2003);
    check("truncated header", &word[..0x11f])?;
    check("truncated extension", &word[..word.len() - 1])?;
    for (label, at, value) in [
        ("encrypted", 11, 1),
        ("obfuscated", 11, 128),
        ("legacy version", 2, 0x65),
        ("word count", 0x20, 13),
        ("long count", 0x3e, 21),
        ("table count", 0x98, 1),
        ("extension count", 0x5ba, 1),
        ("extension version", 0x5bc, 0),
    ] {
        let mut malformed = word.clone();
        malformed[at] = value;
        check(label, &malformed)?;
    }
    Ok(())
}

#[test]
fn modern_word_alias_checks_the_stream_end_and_both_additions() -> io::Result<()> {
    use StageOutcome::{Returned, Unrecognized};
    let mut word = ole_package::modern_word(2003);
    let eof = word.len() as u32;
    for (label, offset, length, verdict, proved) in [
        ("inside stream", eof - 1, 2u32, Verdict::Incomplete, false),
        ("at EOF", eof, 2, Verdict::Miss, true),
        ("last end", u32::MAX - 1, 1, Verdict::Miss, true),
        ("wrapped end", u32::MAX - 1, 2, Verdict::Miss, false),
        ("wrapped seek", u32::MAX, 1, Verdict::Miss, false),
        ("ordinary zero length", 0, 0, Verdict::Miss, true),
    ] {
        word[0x118..0x11c].copy_from_slice(&offset.to_le_bytes());
        word[0x11c..0x120].copy_from_slice(&length.to_le_bytes());
        let document = compound(&[("/WordDocument", &word)])?;
        let result = scan_document(&document, &Options::default(), |_| Verdict::Miss)?;
        assert_eq!(result.verdict, verdict, "{label}");
        assert_receipts(
            &result,
            Stage::OleWordBasic,
            ReceiptStage::OleWordBasic,
            (proved && length != 0)
                .then_some((Unrecognized, 1))
                .as_slice(),
            label,
        );
        assert_receipts(
            &result,
            Stage::OlePrecedence,
            ReceiptStage::OlePrecedence,
            proved.then_some((Returned, 1)).as_slice(),
            label,
        );
    }
    Ok(())
}

#[test]
fn ole_missing_wordbasic_section_has_no_precedence_proof() -> io::Result<()> {
    // The section starts at EOF. The fixture contains only the header.
    let mut word = [0; 0x120];
    word[0x118..0x11c].copy_from_slice(&0x120u32.to_le_bytes());
    word[0x11c..].copy_from_slice(&1u32.to_le_bytes());
    let document = compound(&[("/WordDocument", &word)])?;
    let result = scan_document(&document, &Options::default(), |_| Verdict::Miss)?;
    assert_eq!(result.verdict, Verdict::Incomplete);
    assert_receipts(
        &result,
        Stage::OleOfficeKind,
        ReceiptStage::OleOfficeKind,
        &[(StageOutcome::Incomplete, 1)],
        "missing WordBasic section",
    );
    assert_precedence(&result, false, "missing WordBasic section");
    Ok(())
}

#[test]
fn ole_temporary_workbooks_require_complete_surveys_and_all_raw_streams() -> io::Result<()> {
    use ReceiptStage::*;
    use StageOutcome::{Returned, Unrecognized};
    use barnacle::objects::ReceiptStep::{Call, Child};

    let workbook = ole_package::ordinary_workbook();
    let book = ("/Book", workbook.as_slice());
    let excel = ("/Workbook", workbook.as_slice());
    let word = ("/WordDocument", &[0; 0x120][..]);
    let fib = ole_package::modern_word(2003);
    let modern = ("/WordDocument", fib.as_slice());
    let project = ("/_VBA_PROJECT", STREAM_NOTE.as_slice());
    let notes = ("/Notes", UNRELATED);
    let dir = ("/dir", DIRECTORY_NOTE);
    for streams in [
        &[word, excel, ("/Notes", STREAM_NOTE)][..],
        &[book, project],
        &[project, notes],
        &[project, dir, notes],
        &[project, word, dir],
        &[word, dir, book, notes, project, excel],
        &[dir, modern, notes, project, excel],
    ] {
        let reversed: Vec<_> = streams.iter().rev().copied().collect();
        for entries in [streams, &reversed] {
            let document = compound(entries)?;
            let mut raw = Vec::new();
            let mut names = std::collections::HashSet::new();
            let result = scan_document(&document, &Options::default(), |object| {
                if object.parents.len() == 1 && !object.normalized {
                    assert!(names.insert(object.layer.name.as_deref().unwrap().to_vec()));
                    raw.push(object.bytes.to_vec());
                }
                Verdict::Miss
            })?;
            assert_eq!(result.verdict, Verdict::Miss);
            let mut expected: Vec<_> = streams.iter().map(|&(_, data)| data).collect();
            raw.sort_unstable();
            expected.sort_unstable();
            assert_eq!(raw, expected);
            let (_, order) = result.stage_evidence.ordered_receipts().unwrap();
            let mut steps = order.last().unwrap().steps.iter().copied();
            assert!(steps.any(|s| s == Call(OleVbaEligibility, Returned)));
            let mut surveys = 0;
            // Survey workbooks first and check the directory last, regardless of insertion order.
            for (name, _) in [book, excel, project, word, notes, dir] {
                if !streams.iter().any(|&(path, _)| path == name) {
                    continue;
                }
                let outcome = match name {
                    "/Workbook" | "/Book" => {
                        assert_eq!(steps.next(), Some(Call(OleWorkbookSurvey, Returned)));
                        assert_eq!(steps.next(), Some(Call(OleTemporaryWorkbook, Returned)));
                        surveys += 1;
                        Returned
                    }
                    "/_VBA_PROJECT" => {
                        assert_eq!(steps.next(), Some(Call(OleVbaProject, Unrecognized)));
                        Unrecognized
                    }
                    "/WordDocument" if streams.contains(&modern) => {
                        assert_eq!(steps.next(), Some(Call(OleWordBasic, Unrecognized)));
                        Unrecognized
                    }
                    "/dir" => {
                        assert_eq!(steps.next(), Some(Call(OleVbaDirectory, Unrecognized)));
                        Unrecognized
                    }
                    _ => Returned,
                };
                assert_eq!(steps.next(), Some(Call(OleOfficeKind, outcome)), "{name}");
            }
            for _ in streams {
                assert!(matches!(steps.next(), Some(Child(_))));
                assert_eq!(steps.next(), Some(Call(OleStream, Returned)));
            }
            assert_eq!(steps.next(), Some(Call(OleTemporaryPass, Returned)));
            assert_eq!(steps.next(), Some(Call(OlePrecedence, Returned)));
            assert_receipts(
                &result,
                Stage::OleTemporaryWorkbook,
                OleTemporaryWorkbook,
                (surveys > 0).then_some((Returned, surveys)).as_slice(),
                "temporary workbook",
            );
        }
    }
    Ok(())
}

#[test]
fn ole_temporary_workbooks_exclude_unverified_layouts() -> io::Result<()> {
    let workbook = ole_package::ordinary_workbook();
    let book = ("/Workbook", workbook.as_slice());
    let word = ("/WordDocument", &[0; 0x120][..]);
    let mut native = Vec::new();
    cfb::CompoundFile::open(Cursor::new(package_document(PACKAGE_NOTE)?))?
        .open_stream("/\x01Ole10Native")?
        .read_to_end(&mut native)?;
    let mut nested = cfb::CompoundFile::open(Cursor::new(compound(&[word, book])?))?;
    nested.create_storage("/Office")?;
    let mut possible_encryption = [0; 0x120];
    possible_encryption[20..24].copy_from_slice(&0x660eu32.to_le_bytes());
    let encrypted = compound(&[("/WordDocument", &possible_encryption), book])?;
    assert_eq!(encrypted[2048..2048 + 0x120], possible_encryption);
    for (label, document) in [
        (
            "Package",
            compound(&[word, book, ("/\x01Ole10Native", &native)])?,
        ),
        (
            "PowerPoint",
            compound(&[word, book, ("/PowerPoint Document", &powerpoint_stream()?)])?,
        ),
        (
            "HWP",
            compound(&[word, book, ("/FileHeader", b"HWP Document File")])?,
        ),
        ("storage", nested.into_inner().into_inner()),
        ("possible encryption", encrypted),
        (
            "picture",
            compound(&[word, ("/Workbook", &ole_package::picture_workbook(&[JPEG]))])?,
        ),
        (
            "partial survey",
            compound(&[word, ("/Book", &workbook[..workbook.len() - 1])])?,
        ),
    ] {
        let result = scan_document(&document, &Options::default(), |_| Verdict::Miss)?;
        assert_precedence(&result, false, label);
        assert_receipts(
            &result,
            Stage::OleTemporaryWorkbook,
            ReceiptStage::OleTemporaryWorkbook,
            &[],
            label,
        );
    }

    // The survey reads every record, but the worksheet starts at byte 37.
    let mut unmatched = workbook.clone();
    unmatched[24..28].copy_from_slice(&38u32.to_le_bytes());
    let document = compound(&[word, ("/Workbook", &unmatched), ("/Notes", STREAM_NOTE)])?;
    let result = scan_document(&document, &Options::default(), |_| Verdict::Miss)?;
    let label = "unmatched worksheet offset";
    assert_receipts(
        &result,
        Stage::OleWorkbookSurvey,
        ReceiptStage::OleWorkbookSurvey,
        &[(StageOutcome::Returned, 1)],
        label,
    );
    assert_receipts(
        &result,
        Stage::OleTemporaryWorkbook,
        ReceiptStage::OleTemporaryWorkbook,
        &[],
        label,
    );
    assert_precedence(&result, false, label);

    // A successful survey cannot account for another unfinished reader.
    for (name, bytes) in [
        ("/Book", &workbook[..workbook.len() - 1]),
        ("/_VBA_PROJECT", &STREAM_NOTE[..33]),
        ("/dir", b"Quarterly notes"),
    ] {
        let document = compound(&[word, book, (name, bytes)])?;
        let result = scan_document(&document, &Options::default(), |_| Verdict::Miss)?;
        assert_precedence(&result, false, name);
    }
    Ok(())
}

#[test]
fn ole_temporary_returns_account_for_every_hashed_file() -> io::Result<()> {
    let word = [0; 0x120];
    let mut native = Vec::new();
    cfb::CompoundFile::open(Cursor::new(package_document(PACKAGE_NOTE)?))?
        .open_stream("/\x01Ole10Native")?
        .read_to_end(&mut native)?;
    for (label, document, count) in [
        ("Word", compound(&[("/WordDocument", &word)])?, 1),
        (
            "Word and notes",
            compound(&[
                ("/WordDocument", &word),
                ("/Notes", STREAM_NOTE),
                ("/Agenda", UNRELATED),
            ])?,
            3,
        ),
        (
            "Package and notes",
            compound(&[("/Notes", STREAM_NOTE), ("/\x01Ole10Native", &native)])?,
            2,
        ),
    ] {
        let mut files = std::collections::HashSet::new();
        let result = scan_document(&document, &Options::default(), |object| {
            if object.parents.len() == 1 && !object.normalized && object.bytes != PACKAGE_NOTE {
                let name = match object.bytes {
                    b if b == word => "126ea3fd0ff7f18c9c5eec0c07398c49_1",
                    b if b == native => "e74f5f7bbf0b77708bc591157d708d3d_1",
                    b if b == STREAM_NOTE => "4358b5009c67d0e31d7fbf1663fcd3bf_1",
                    UNRELATED => "d0dbdfd8edf8dd1608405055c26adc94_1",
                    _ => panic!("unexpected stream"),
                };
                assert_eq!(
                    object.layer.name.as_deref(),
                    Some(name.as_bytes()),
                    "{label}"
                );
                assert!(files.insert(name), "{label}");
            }
            Verdict::Miss
        })?;
        assert_eq!(result.verdict, Verdict::Miss);
        assert_eq!(files.len() as u64, count);
        assert_receipts(
            &result,
            Stage::OleStream,
            ReceiptStage::OleStream,
            &[(StageOutcome::Returned, count)],
            label,
        );
        assert_receipts(
            &result,
            Stage::OleTemporaryPass,
            ReceiptStage::OleTemporaryPass,
            (count > 1)
                .then_some((StageOutcome::Returned, 1))
                .as_slice(),
            label,
        );
        assert_receipts(
            &result,
            Stage::OlePrecedence,
            ReceiptStage::OlePrecedence,
            &[(StageOutcome::Returned, 1)],
            label,
        );
    }
    Ok(())
}

#[test]
fn ole_temporary_stop_requires_all_other_raw_streams_to_return() -> io::Result<()> {
    use ReceiptStage::{BeforeRawDispatch, OlePrecedence, OleStream, OleTemporaryPass};
    use StageOutcome::{Returned, Stopped};
    use barnacle::objects::ReceiptStep::{Call, Child};
    let word = [0; 0x120];
    let modern = ole_package::modern_word(2003);
    let workbook = ole_package::ordinary_workbook();
    let mut native = Vec::new();
    cfb::CompoundFile::open(Cursor::new(package_document(PACKAGE_NOTE)?))?
        .open_stream("/\x01Ole10Native")?
        .read_to_end(&mut native)?;
    for (label, path, data, sibling, attachments) in [
        (
            "Word",
            "/WordDocument",
            word.as_slice(),
            ("/Notes", STREAM_NOTE.as_slice()),
            0,
        ),
        (
            "modern Word",
            "/WordDocument",
            &modern,
            ("/Notes", STREAM_NOTE),
            0,
        ),
        (
            "Word and dir",
            "/WordDocument",
            word.as_slice(),
            ("/dir", DIRECTORY_NOTE),
            0,
        ),
        (
            "project and dir",
            "/_VBA_PROJECT",
            STREAM_NOTE,
            ("/dir", b"map room 10"),
            0,
        ),
        (
            "Word and Book",
            "/WordDocument",
            &word,
            ("/Book", &workbook),
            0,
        ),
        (
            "project and Workbook",
            "/_VBA_PROJECT",
            STREAM_NOTE,
            ("/Workbook", &workbook),
            0,
        ),
        (
            "Package",
            "/\x01Ole10Native",
            native.as_slice(),
            ("/Notes", STREAM_NOTE),
            1,
        ),
    ] {
        let document = compound(&[(path, data), sibling])?;
        let exact =
            (document.len() + data.len() + sibling.1.len() + attachments * PACKAGE_NOTE.len())
                as u64;
        for (nth, max_scan_size, max_files, proven) in [
            (1, 0, 0, false),
            (2, 0, 0, true),
            (2, exact, 0, false),
            (2, 0, 3 + attachments, false),
        ] {
            let options = Options {
                max_scan_size,
                max_files,
                ..Options::default()
            };
            let mut visits = 0;
            let result = scan_document(&document, &options, |object| {
                if object.parents.len() == 1 && !object.normalized {
                    visits += 1;
                    if visits == attachments + nth {
                        return Verdict::Found("note".into());
                    }
                }
                Verdict::Miss
            })?;
            assert_eq!(result.verdict, Verdict::Found("note".into()), "{label}");
            assert_eq!(visits, attachments + nth, "{label}");
            assert_precedence(&result, proven, label);
            if proven {
                let (_, order) = result.stage_evidence.ordered_receipts().unwrap();
                assert!(
                    matches!(
                        order.last().unwrap().steps.as_slice(),
                        [
                            ..,
                            Child(_),
                            Call(OleStream, Returned),
                            Child(_),
                            Call(OleStream, Stopped),
                            Call(OlePrecedence, Stopped),
                            Call(OleTemporaryPass, Stopped),
                            Call(BeforeRawDispatch, Stopped)
                        ]
                    ),
                    "{label}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn denied_replay_skips_nested_document_digest() -> io::Result<()> {
    let doc = compound(&[("/WordDocument", &[0; 0x120]), ("/Notes", STREAM_NOTE)])?;
    let archive = zip::zip(&[("report.doc", &doc)], true, false, false)?;
    let directory = tempfile::tempdir()?;
    let stopped = std::cell::Cell::new(false);
    let mut requested = false;
    let result = scan_with_document_evidence(
        ScanInput {
            bytes: &archive,
            options: &Options::default(),
            temporary_directory: directory.path(),
            rules: document_rules(),
            file_magic: None,
        },
        || {
            requested = true;
            false
        },
        |object, _| {
            if object.parents.len() == 2 && !object.normalized {
                stopped.set(true);
                return Ok(Verdict::Found("note".into()));
            }
            Ok(Verdict::Miss)
        },
        || {
            // Hashing even the first chunk after the match would exceed the deadline.
            if stopped.get() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(())
        },
    )?;
    assert!(requested);
    assert_eq!(result.verdict, Verdict::Found("note".into()));
    assert!(!result.stage_evidence.office_order_verified());
    assert_eq!(
        result.stage_evidence.count(
            StageScope::Object("CL_TYPE_MSOLE2"),
            Stage::OlePrecedence,
            StageOutcome::Stopped,
        ),
        0
    );
    Ok(())
}

#[test]
fn ole_temporary_replay_requires_the_original_stream_and_signature() -> io::Result<()> {
    use StageOutcome::{Returned, Stopped};
    use barnacle::objects::ReceiptStep::{Call, Child};
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Case {
        SameStop,
        SameSignatureOnSibling,
        OtherSignatureOnSibling,
        IncompleteSibling,
        ChangedSignature,
        MissingStop,
        FileBudget,
        ByteBudget,
        Interrupted,
    }
    let word = [0; 0x120];
    let modern = ole_package::modern_word(2003);
    let workbook = ole_package::ordinary_workbook();
    let notes = ("/Notes", STREAM_NOTE.as_slice());
    let mut native = Vec::new();
    cfb::CompoundFile::open(Cursor::new(package_document(PACKAGE_NOTE)?))?
        .open_stream("/\x01Ole10Native")?
        .read_to_end(&mut native)?;
    let directory = tempfile::tempdir()?;
    for (path, data, sibling, attachments) in [
        ("/WordDocument", word.as_slice(), notes, 0),
        ("/WordDocument", &modern, ("/Workbook", &workbook), 0),
        ("/_VBA_PROJECT", STREAM_NOTE, ("/Workbook", &workbook), 0),
        ("/\x01Ole10Native", native.as_slice(), notes, 1),
    ] {
        let document = compound(&[(path, data), sibling, ("/Agenda", UNRELATED)])?;
        let exact = document.len()
            + data.len()
            + sibling.1.len()
            + UNRELATED.len()
            + attachments * PACKAGE_NOTE.len();
        for (case, first_sibling_agrees) in [
            (Case::SameStop, false),
            (Case::SameStop, true),
            (Case::SameSignatureOnSibling, false),
            (Case::SameSignatureOnSibling, true),
            (Case::OtherSignatureOnSibling, false),
            (Case::OtherSignatureOnSibling, true),
            (Case::IncompleteSibling, true),
            (Case::ChangedSignature, false),
            (Case::ChangedSignature, true),
            (Case::MissingStop, false),
            (Case::MissingStop, true),
            (Case::FileBudget, false),
            (Case::ByteBudget, false),
            (Case::Interrupted, false),
            (Case::Interrupted, true),
        ] {
            let label = format!(
                "{path} {} {case:?} first_sibling_agrees={first_sibling_agrees}",
                sibling.0
            );
            let mut options = Options::default();
            match case {
                Case::FileBudget => options.max_files = 4 + attachments,
                Case::ByteBudget => options.max_scan_size = exact as u64,
                _ => (),
            }
            let mut visits = Vec::new();
            let mut payloads = 0;
            let cancelled = std::cell::Cell::new(false);
            let result = scan_with_document_evidence(
                ScanInput {
                    bytes: &document,
                    options: &options,
                    temporary_directory: directory.path(),
                    rules: document_rules(),
                    file_magic: None,
                },
                || true,
                |object, _| {
                    if object.parents.len() != 1 || object.normalized {
                        return Ok(Verdict::Miss);
                    }
                    if object.bytes == PACKAGE_NOTE {
                        payloads += 1;
                        return Ok(Verdict::Miss);
                    }
                    // Pick the first hashed name seen on this filesystem.
                    let name = object.layer.name.as_deref().unwrap();
                    visits.push(name.to_vec());
                    assert!(visits.len() <= 4, "{label}");
                    let found = || Verdict::Found("note".into());
                    if visits.len() == 1 {
                        return Ok(found());
                    }
                    if name == visits[0] {
                        return Ok(match case {
                            Case::ChangedSignature => Verdict::Found("changed".into()),
                            Case::MissingStop => Verdict::Miss,
                            _ => found(),
                        });
                    }
                    if visits.len() == 2 && first_sibling_agrees {
                        cancelled.set(case == Case::Interrupted);
                        return Ok(found());
                    }
                    Ok(match case {
                        Case::SameSignatureOnSibling if visits.len() == 3 => found(),
                        Case::OtherSignatureOnSibling => Verdict::Found("competing".into()),
                        Case::IncompleteSibling => Verdict::Incomplete,
                        Case::Interrupted => return Err(io::ErrorKind::Interrupted.into()),
                        _ => Verdict::Miss,
                    })
                },
                || {
                    if cancelled.get() {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    Ok(())
                },
            );
            let limited = matches!(case, Case::FileBudget | Case::ByteBudget);
            assert_eq!(
                payloads,
                attachments * if limited { 1 } else { 2 },
                "{label}"
            );
            let expected = match case {
                Case::FileBudget | Case::ByteBudget => 1,
                Case::Interrupted => 2,
                Case::IncompleteSibling => 3,
                Case::OtherSignatureOnSibling => 2 + usize::from(first_sibling_agrees),
                _ => 4,
            };
            assert_eq!(visits.len(), expected, "{label}");
            let unique: std::collections::HashSet<_> = visits.iter().take(3).collect();
            assert_eq!(unique.len(), expected.min(3), "{label}");
            if expected == 4 {
                assert_eq!(visits[0], visits[3], "{label}");
            }
            if case == Case::Interrupted {
                assert!(
                    matches!(result, Err(e) if e.kind() == io::ErrorKind::Interrupted),
                    "{label}"
                );
                continue;
            }
            let result = result?;
            let verified = matches!(case, Case::SameStop | Case::SameSignatureOnSibling);
            assert_eq!(result.verdict, Verdict::Found("note".into()), "{label}");
            assert_eq!(
                result.stage_evidence.office_order_verified(),
                verified,
                "{label}"
            );
            assert_precedence(&result, verified, &label);
            let (_, order) = result.stage_evidence.ordered_receipts().unwrap();
            if verified {
                let streams: Vec<_> = order
                    .last()
                    .unwrap()
                    .steps
                    .windows(2)
                    .filter_map(|pair| match pair {
                        [Child(id), Call(ReceiptStage::OleStream, outcome)] => {
                            Some((*outcome, order[usize::from(*id)].office_agreement))
                        }
                        _ => None,
                    })
                    .collect();
                let sibling_stop = |agrees| {
                    if agrees {
                        (Stopped, true)
                    } else {
                        (Returned, false)
                    }
                };
                assert_eq!(
                    streams,
                    [
                        sibling_stop(first_sibling_agrees),
                        sibling_stop(case == Case::SameSignatureOnSibling),
                        (Stopped, false),
                    ],
                    "{label}"
                );
            } else {
                assert!(!order.iter().any(|r| r.office_agreement), "{label}");
            }
            assert_receipts(
                &result,
                Stage::OleStream,
                ReceiptStage::OleStream,
                match (case, first_sibling_agrees) {
                    (Case::SameStop, false) => &[(Returned, 2), (Stopped, 1)],
                    (Case::SameStop, true) | (Case::SameSignatureOnSibling, false) => {
                        &[(Returned, 1), (Stopped, 2)]
                    }
                    (Case::SameSignatureOnSibling, true) => &[(Stopped, 3)],
                    _ => &[(Stopped, 1)],
                },
                &label,
            );
        }
    }
    Ok(())
}

#[test]
fn ole_temporary_returns_withhold_uncertain_passes() -> io::Result<()> {
    let word = [0; 0x120];
    let ordinary = compound(&[("/WordDocument", &word), ("/Notes", STREAM_NOTE)])?;
    let exact = (ordinary.len() + word.len() + STREAM_NOTE.len()) as u64;
    for (label, document, max_scan_size, max_files) in [
        (
            "short Word header",
            compound(&[("/WordDocument", UNRELATED)])?,
            0,
            0,
        ),
        (
            "duplicate normalized name",
            compound(&[
                ("/WordDocument", &word),
                ("/\x02Notes", STREAM_NOTE),
                ("/_2_notes", UNRELATED),
            ])?,
            0,
            0,
        ),
        (
            "MSO",
            compound(&[
                ("/WordDocument", &word),
                ("/Notes", &powerpoint_stream()?[8..]),
            ])?,
            0,
            0,
        ),
        ("no spare bytes", ordinary.clone(), exact, 0),
        ("no spare file slot", ordinary, 0, 3),
    ] {
        let options = Options {
            max_scan_size,
            max_files,
            ..Options::default()
        };
        let result = scan_document(&document, &options, |_| Verdict::Miss)?;
        assert_eq!(result.verdict, Verdict::Miss, "{label}");
        assert_precedence(&result, false, label);
    }
    Ok(())
}

#[test]
fn ole_package_return_requires_exact_header_and_full_raw_pass() -> io::Result<()> {
    let package = package_document(PACKAGE_NOTE)?;
    let mut native = Vec::new();
    cfb::CompoundFile::open(Cursor::new(&package))?
        .open_stream("/\x01Ole10Native")?
        .read_to_end(&mut native)?;
    let mut short_header = native.clone();
    short_header[..4].copy_from_slice(&0u32.to_le_bytes());
    let budget = (package.len() + PACKAGE_NOTE.len() + native.len()) as u64;
    let mut children = Vec::new();
    let result = scan_document(&package, &Options::default(), |object| {
        if !object.parents.is_empty() && !object.normalized {
            children.push((object.layer.name.clone(), object.bytes.to_vec()));
        }
        Verdict::Miss
    })?;
    assert_eq!(result.verdict, Verdict::Miss);
    let name = b"e74f5f7bbf0b77708bc591157d708d3d_1"
        .to_vec()
        .into_boxed_slice();
    assert_eq!(
        children,
        [(None, PACKAGE_NOTE.to_vec()), (Some(name), native.clone())]
    );
    for (stage, receipt) in [
        (Stage::OleNativePayload, ReceiptStage::OleNativePayload),
        (Stage::OleOfficeKind, ReceiptStage::OleOfficeKind),
        (Stage::OleStream, ReceiptStage::OleStream),
        (Stage::OlePrecedence, ReceiptStage::OlePrecedence),
    ] {
        assert_receipts(
            &result,
            stage,
            receipt,
            &[(StageOutcome::Returned, 1)],
            "Package",
        );
    }

    for (label, document, max_scan_size) in [
        (
            "outer size",
            compound(&[("/\x01Ole10Native", &short_header)])?,
            0,
        ),
        (
            "inner size",
            package_document_with_size(PACKAGE_NOTE, PACKAGE_NOTE.len() as u32 - 1)?,
            0,
        ),
        (
            "extra stream",
            compound(&[("/\x01Ole10Native", &native), ("/Small", b"Note")])?,
            0,
        ),
        ("raw budget", package, budget - 1),
    ] {
        let options = Options {
            max_scan_size,
            ..Options::default()
        };
        let result = scan_document(&document, &options, |_| Verdict::Miss)?;
        assert_eq!(result.verdict, Verdict::Miss, "{label}");
        assert_eq!(result.limit_reached, max_scan_size != 0, "{label}");
        assert_precedence(&result, false, label);
    }
    Ok(())
}

#[test]
fn ole_package_receipts_distinguish_admission_and_short_payloads() -> io::Result<()> {
    use StageOutcome::{Incomplete, Returned, Stopped, Unrecognized};

    let package = package_document(PACKAGE_NOTE)?;
    let tiny = package_document(b"notes")?;
    let empty = package_document(b"")?;
    let budget = (package.len() + PACKAGE_NOTE.len()) as u64;
    for (label, document, max_scan_size, outcome, payload_count, child_count) in [
        (
            "complete payload with raw fallback",
            &package,
            0,
            Returned,
            1,
            2,
        ),
        ("exact budget with match", &package, budget, Stopped, 1, 1),
        ("one byte short", &package, budget - 1, Incomplete, 0, 0),
        (
            "tiny payload with raw fallback",
            &tiny,
            0,
            Unrecognized,
            0,
            1,
        ),
        (
            "empty payload with raw fallback",
            &empty,
            0,
            Unrecognized,
            0,
            1,
        ),
    ] {
        let options = Options {
            max_scan_size,
            scan_html: false,
            alert_exceeds_max: true,
            ..Options::default()
        };
        let mut children = 0;
        let mut payloads = 0;
        let result = scan_document(document, &options, |object| {
            if !object.parents.is_empty() {
                assert_eq!(object.parents.len(), 1, "{label}");
                assert_eq!(object.parents[0].file_type, "CL_TYPE_MSOLE2", "{label}");
                children += 1;
                if object.bytes == PACKAGE_NOTE {
                    payloads += 1;
                    if outcome == Stopped {
                        return Verdict::Found("package".into());
                    }
                }
            }
            Verdict::Miss
        })?;
        let verdict = match outcome {
            Stopped => Verdict::Found("package".into()),
            Incomplete => Verdict::Found(Limit::MaxScanSize.signature()),
            _ => Verdict::Miss,
        };
        assert_eq!(result.verdict, verdict, "{label}");
        assert_eq!(result.limit_reached, outcome == Incomplete, "{label}");
        if outcome == Returned {
            assert_receipts(
                &result,
                Stage::OlePrecedence,
                ReceiptStage::OlePrecedence,
                &[(Returned, 1)],
                label,
            );
        } else {
            assert_precedence(&result, outcome == Stopped, label);
        }
        assert_eq!(
            (payloads, children),
            (payload_count, child_count),
            "{label}"
        );
        assert_receipts(
            &result,
            Stage::OleNativePayload,
            ReceiptStage::OleNativePayload,
            &[(outcome, 1)],
            label,
        );
    }
    Ok(())
}

fn short_package(note: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let document = package_document_with_size(note, note.len() as u32 + 1)?;
    let mut native = Vec::new();
    cfb::CompoundFile::open(Cursor::new(&document))?
        .open_stream("/\x01Ole10Native")?
        .read_to_end(&mut native)?;
    Ok((document, native))
}

#[test]
fn ole_package_short_copy_retains_only_full_blocks() -> io::Result<()> {
    use ReceiptStage::{
        OleNativePayload, OleOfficeKind, OlePackageShortCopy, OlePrecedence, OleStream,
    };
    use StageOutcome::{Returned, Stopped, Unrecognized};
    use barnacle::objects::ReceiptStep::{Call, Child};
    let long = long_package_note();
    for (available, blocks) in [
        (0, 0),
        (PACKAGE_NOTE.len(), 0),
        (PACKAGE_BLOCK - 1, 0),
        (PACKAGE_BLOCK, 1),
        (PACKAGE_BLOCK + 1, 1),
        (2 * PACKAGE_BLOCK - 1, 1),
        (2 * PACKAGE_BLOCK, 2),
        (2 * PACKAGE_BLOCK + 1, 2),
        (long.len(), 2),
    ] {
        let (document, native) = short_package(&long[..available])?;
        let retained = &long[..blocks * PACKAGE_BLOCK];
        let copy = if blocks == 0 { Unrecognized } else { Returned };
        for (name, target) in [
            ("return", None),
            ("raw", Some(native.as_slice())),
            ("retained", Some(retained)),
        ] {
            let payload_stop = target == Some(retained);
            if payload_stop && retained.is_empty() {
                continue;
            }
            let payload = if payload_stop { Stopped } else { copy };
            let outcome = if target.is_some() { Stopped } else { Returned };
            let mut expected = Vec::new();
            if blocks != 0 {
                expected.push((None, retained));
            }
            if !payload_stop {
                expected.push((
                    Some(b"e74f5f7bbf0b77708bc591157d708d3d_1".as_slice()),
                    native.as_slice(),
                ));
            }
            let options = Options {
                scan_html: false,
                max_files: 1 + expected.len(),
                max_scan_size: (document.len()
                    + expected.iter().map(|(_, b)| b.len()).sum::<usize>())
                    as u64,
                ..Options::default()
            };
            let label = format!("{name} with {available} bytes");
            let mut children = expected.into_iter();
            let result = scan_document(&document, &options, |object| {
                if object.parents.is_empty() || object.normalized {
                    return Verdict::Miss;
                }
                assert_eq!(object.parents.len(), 1);
                assert_eq!(object.parents[0].file_type, "CL_TYPE_MSOLE2");
                let (filename, bytes) = children.next().expect("unexpected Package child");
                assert_eq!(object.layer.name.as_deref(), filename, "{label}");
                assert!(object.bytes == bytes, "{label}");
                if Some(object.bytes) == target {
                    return Verdict::Found(name.into());
                }
                Verdict::Miss
            })?;
            assert!(children.next().is_none(), "{label}");
            assert_eq!(
                result.verdict,
                target.map_or(Verdict::Miss, |_| Verdict::Found(name.into())),
                "{label}"
            );
            assert!(!result.handler_omission && !result.limit_reached, "{label}");
            assert_eq!(result.finished, target.is_none(), "{label}");
            for (stage, receipt, outcome) in [
                (Stage::OlePackageShortCopy, OlePackageShortCopy, copy),
                (Stage::OleNativePayload, OleNativePayload, payload),
                (Stage::OlePrecedence, OlePrecedence, outcome),
            ] {
                assert_receipts(&result, stage, receipt, &[(outcome, 1)], &label);
            }
            assert_receipts(
                &result,
                Stage::OleStream,
                OleStream,
                (!payload_stop).then_some((outcome, 1)).as_slice(),
                &label,
            );
            let (_, order) = result.stage_evidence.ordered_receipts().unwrap();
            let steps = order.last().unwrap().steps.as_slice();
            let at = steps
                .iter()
                .position(|&s| s == Call(OlePackageShortCopy, copy))
                .unwrap();
            let mut rest = &steps[at + 1..];
            if blocks != 0 {
                let [Child(_), tail @ ..] = rest else {
                    panic!("{label}: {steps:?}")
                };
                rest = tail;
            }
            let rest = rest
                .strip_prefix(&[Call(OleNativePayload, payload)])
                .unwrap();
            if payload_stop {
                assert_eq!(rest.first(), Some(&Call(OlePrecedence, Stopped)), "{label}");
            } else {
                assert!(
                    matches!(rest, [
                    Call(OleOfficeKind, Returned),
                    Child(_),
                    Call(OleStream, raw),
                    Call(OlePrecedence, proof),
                    ..
                ] if *raw == outcome && *proof == outcome),
                    "{label}: {steps:?}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn ole_package_short_copy_respects_payload_and_raw_limits() -> io::Result<()> {
    use StageOutcome::{Incomplete, Returned};
    let note = long_package_note();
    let (document, native) = short_package(&note[..PACKAGE_BLOCK + 1])?;
    let payload_budget = document.len() + PACKAGE_BLOCK;
    for (label, max_scan_size, max_files, reason, payload) in [
        (
            "payload bytes",
            payload_budget - 1,
            0,
            Limit::MaxScanSize,
            Incomplete,
        ),
        (
            "raw bytes",
            payload_budget + native.len() - 1,
            0,
            Limit::MaxScanSize,
            Returned,
        ),
        ("payload slot", 0, 1, Limit::MaxFiles, Incomplete),
        ("raw slot", 0, 2, Limit::MaxFiles, Returned),
    ] {
        let options = Options {
            max_scan_size: max_scan_size as u64,
            max_files,
            scan_html: false,
            alert_exceeds_max: true,
            ..Options::default()
        };
        let mut visits = 0;
        let result = scan_document(&document, &options, |object| {
            if !object.parents.is_empty() && !object.normalized {
                assert!(object.bytes == &note[..PACKAGE_BLOCK], "{label}");
                visits += 1;
            }
            Verdict::Miss
        })?;
        assert_eq!(visits, usize::from(payload == Returned), "{label}");
        assert!(result.limit_reached, "{label}");
        assert_eq!(result.handler_omission, payload == Incomplete, "{label}");
        assert_receipts(
            &result,
            Stage::OlePackageShortCopy,
            ReceiptStage::OlePackageShortCopy,
            (payload == Returned).then_some((Returned, 1)).as_slice(),
            label,
        );
        assert_eq!(
            result.verdict,
            Verdict::Found(reason.signature()),
            "{label}"
        );
        assert_receipts(
            &result,
            Stage::OleNativePayload,
            ReceiptStage::OleNativePayload,
            &[(payload, 1)],
            label,
        );
        assert_precedence(&result, false, label);
    }
    Ok(())
}

#[test]
fn ole_package_short_copy_cancellation_precedes_the_raw_stream() -> io::Result<()> {
    let note = long_package_note();
    let (document, _) = short_package(&note)?;
    let directory = tempfile::tempdir()?;
    let visited = std::cell::Cell::new(false);
    let result = scan_with_file_magic_result(
        &document,
        &Options {
            scan_html: false,
            ..Options::default()
        },
        directory.path(),
        document_rules(),
        None,
        |object, _| {
            if !object.parents.is_empty() && !object.normalized {
                assert!(!visited.replace(true));
                assert!(object.bytes == &note[..2 * PACKAGE_BLOCK]);
            }
            Ok(Verdict::Miss)
        },
        || {
            if visited.get() {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(())
            }
        },
    );
    assert!(visited.get());
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Interrupted));
    Ok(())
}

#[test]
fn ole_package_short_copy_requires_a_single_verified_frame() -> io::Result<()> {
    let (_, native) = short_package(PACKAGE_NOTE)?;
    let path = "/\x01Ole10Native";
    let mut unframed = (PACKAGE_NOTE.len() as u32 + 1).to_le_bytes().to_vec();
    unframed.extend_from_slice(PACKAGE_NOTE);
    let mut wrong_outer = native.clone();
    wrong_outer[..4].copy_from_slice(&0u32.to_le_bytes());
    let mut v4 = cfb::CompoundFile::create_with_version(cfb::Version::V4, Cursor::new(Vec::new()))?;
    v4.create_stream(path)?.write_all(&native)?;
    for (label, document, raw) in [
        ("unframed", compound(&[(path, &unframed)])?, &unframed),
        (
            "outer size",
            compound(&[(path, &wrong_outer)])?,
            &wrong_outer,
        ),
        (
            "extra stream",
            compound(&[(path, &native), ("/Notes", STREAM_NOTE)])?,
            &native,
        ),
        ("version four", v4.into_inner().into_inner(), &native),
    ] {
        let mut visits = 0;
        let result = scan_document(&document, &Options::default(), |object| {
            if object.parents.len() == 1 && !object.normalized {
                assert!(object.layer.name.is_some(), "{label}");
                visits += usize::from(object.bytes == raw);
            }
            Verdict::Miss
        })?;
        assert_eq!(visits, 1, "{label}");
        assert_eq!(result.verdict, Verdict::Miss, "{label}");
        assert!(result.handler_omission, "{label}");
        assert_receipts(
            &result,
            Stage::OlePackageShortCopy,
            ReceiptStage::OlePackageShortCopy,
            &[],
            label,
        );
        assert_precedence(&result, false, label);
        assert_receipts(
            &result,
            Stage::OleNativePayload,
            ReceiptStage::OleNativePayload,
            &[(StageOutcome::Incomplete, 1)],
            label,
        );
    }
    Ok(())
}

fn rule(bytes: &[u8], name: &str) -> io::Result<String> {
    Ok(format!(
        "{}:{}:CoverageGate.OlePayload.{name}\n",
        barnacle::hash_reader(bytes)?.md5_hex(),
        bytes.len()
    ))
}

fn expected_reply(name: Option<&str>) -> String {
    match name {
        None => MISS.to_owned(),
        Some(SCAN_SIZE) => format!("stream: {SCAN_SIZE} FOUND\0"),
        Some(name) => format!("stream: CoverageGate.OlePayload.{name}.UNOFFICIAL FOUND\0"),
    }
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_ole_large_stream_versions_match_stock() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let (v3, v4, notes) = large_stream_documents()?;
    let rules = rule(&notes, STREAM)? + &rule(&v3, "V3Envelope")? + &rule(&v4, "V4Envelope")?;
    for (generation, db, version) in verified_generations(root.path())? {
        fs::write(db.join("ole-versions.hdb"), &rules)?;
        let replies = paired_scan(root.path(), &db, version, generation, "", &[&v3, &v4])?;
        assert_eq!(
            replies,
            [
                (expected_reply(Some(STREAM)), INCOMPLETE.to_owned()),
                (expected_reply(Some("V4Envelope")), INCOMPLETE.to_owned()),
            ],
            "{generation}"
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_ole_payload_stages_match_stock() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let package = package_document(PACKAGE_NOTE)?;
    let powerpoint = powerpoint_document()?;
    let raw = compound(&[("/Notes", STREAM_NOTE)])?;
    let unrelated = compound(&[("/Notes", UNRELATED)])?;
    let children_rules =
        rule(PACKAGE_NOTE, PACKAGE)? + &rule(PPT_NOTE, POWERPOINT)? + &rule(STREAM_NOTE, STREAM)?;
    let competing = children_rules.clone()
        + &rule(&package, "PackageEnvelope")?
        + &rule(&powerpoint, "PowerPointEnvelope")?
        + &rule(&raw, "RawEnvelope")?;
    let documents: &[(&str, &[u8], Option<&str>)] = &[
        ("Package document", &package, Some(PACKAGE)),
        ("PowerPoint document", &powerpoint, Some(POWERPOINT)),
        ("ordinary compound stream", &raw, Some(STREAM)),
    ];
    assert_eq!(package.len(), powerpoint.len());
    assert_eq!(package.len(), raw.len());
    let budget = package.len() + PACKAGE_NOTE.len();
    let mut pairs = 0;
    let mut exact = 0;
    let mut incomplete = 0;
    let mut mismatches = Vec::new();
    for (generation, db, version) in verified_generations(root.path())? {
        let mut compare = |profile: &str,
                           rules: &str,
                           options: &str,
                           cases: &[(&str, &[u8], Option<&str>)]|
         -> io::Result<()> {
            let context = format!("{generation} {profile}");
            fs::write(db.join("ole-payloads.hdb"), rules)?;
            let inputs: Vec<_> = cases.iter().map(|(_, input, _)| *input).collect();
            let replies = paired_scan(root.path(), &db, version, &context, options, &inputs)?;
            assert_eq!(replies.len(), cases.len(), "{context}");
            for ((label, input, name), (stock, candidate)) in cases.iter().zip(replies) {
                let expected_stock = expected_reply(*name);
                let expected_candidate = if *input == PACKAGE_NOTE || *input == PPT_NOTE {
                    &expected_stock
                } else {
                    INCOMPLETE
                };
                pairs += 1;
                if stock != expected_stock || candidate != expected_candidate {
                    mismatches.push(format!(
                        "{context} {label}: expected {expected_stock:?} / {expected_candidate:?}, observed {stock:?} / {candidate:?}"
                    ));
                } else if candidate == INCOMPLETE {
                    incomplete += 1;
                } else {
                    exact += 1;
                }
                eprintln!("{context} {label}: stock {stock:?}, candidate {candidate:?}");
            }
            Ok(())
        };
        let children = [
            (
                "direct Package note",
                PACKAGE_NOTE.as_slice(),
                Some(PACKAGE),
            ),
            (
                "direct PowerPoint note",
                PPT_NOTE.as_slice(),
                Some(POWERPOINT),
            ),
            ("unrelated note", UNRELATED, None),
            ("unrelated compound stream", unrelated.as_slice(), None),
            documents[0],
            documents[1],
            documents[2],
        ];
        let disabled = [
            ("Package document", package.as_slice(), None),
            ("PowerPoint document", powerpoint.as_slice(), None),
            ("ordinary compound stream", raw.as_slice(), None),
        ];
        let short = [
            ("Package document", package.as_slice(), Some(SCAN_SIZE)),
            (
                "PowerPoint document",
                powerpoint.as_slice(),
                Some(SCAN_SIZE),
            ),
            ("ordinary compound stream", raw.as_slice(), Some(SCAN_SIZE)),
        ];
        compare("children-only", &children_rules, "", &children)?;
        compare("children-compete-with-envelopes", &competing, "", documents)?;
        compare(
            "ole-parser-disabled",
            &children_rules,
            "ScanOLE2 no\n",
            &disabled,
        )?;
        compare(
            "exact-scan-budget",
            &children_rules,
            &format!("MaxScanSize {budget}\nAlertExceedsMax yes\n"),
            documents,
        )?;
        compare(
            "short-scan-budget",
            &children_rules,
            &format!("MaxScanSize {}\nAlertExceedsMax yes\n", budget - 1),
            &short,
        )?;
    }
    eprintln!(
        "OLE payload matrix: {pairs} paired observations, {exact} exact findings, {incomplete} incomplete results, {} reply mismatches",
        mismatches.len()
    );
    assert!(mismatches.is_empty(), "Reply mismatches: {mismatches:?}");
    assert_eq!((pairs, exact, incomplete), (38, 4, 34));
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_ole_short_package_copy_matches_stock() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let complete = package_document(PACKAGE_NOTE)?;
    let short = package_document_with_size(PACKAGE_NOTE, PACKAGE_NOTE.len() as u32 + 1)?;
    let long = long_package_note();
    let tail = package_document_with_size(&long, long.len() as u32 + 1)?;
    let rules = rule(PACKAGE_NOTE, PACKAGE)?
        + &rule(&complete, "CompletePackageEnvelope")?
        + &rule(&short, "ShortPackageEnvelope")?
        + &rule(&tail, "ShortTailEnvelope")?
        + &rule(&long[..2 * PACKAGE_BLOCK], "RetainedPackage")?;
    let cases = [
        ("complete Package", complete.as_slice(), PACKAGE),
        (
            "short first block",
            short.as_slice(),
            "ShortPackageEnvelope",
        ),
        ("short tail", tail.as_slice(), "RetainedPackage"),
    ];
    let inputs: Vec<_> = cases.iter().map(|(_, input, _)| *input).collect();
    for (generation, db, version) in verified_generations(root.path())? {
        let context = format!("{generation} ole-short-package-copy");
        fs::write(db.join("ole-short-package.hdb"), &rules)?;
        let replies = paired_scan(root.path(), &db, version, &context, "", &inputs)?;
        assert_eq!(replies.len(), cases.len(), "{context}");
        for ((label, _, name), (stock, candidate)) in cases.iter().zip(replies) {
            let expected_stock = expected_reply(Some(name));
            eprintln!("{context} {label}: stock {stock:?}, candidate {candidate:?}");
            assert_eq!(stock, expected_stock, "{context} {label}");
            assert_eq!(candidate, INCOMPLETE, "{context} {label}");
        }
    }
    Ok(())
}
