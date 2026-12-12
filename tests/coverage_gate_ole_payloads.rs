//! Compare ordinary OLE streams and extracted text attachments.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;
#[path = "common/ole_package.rs"]
mod ole_package;

use barnacle::objects::{
    Limit, Object, Options, ReceiptStage, ScanRules, Stage, StageOutcome, StageScope,
    TraversalResult, Verdict, scan_with_file_magic_result,
};
use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use flate2::{Compression, write::ZlibEncoder};
use ole_package::{compound, package_document, package_document_with_size};
use std::fs;
use std::io::{self, Write};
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

fn powerpoint_document() -> io::Result<Vec<u8>> {
    // Use the single compressed text attachment from stock_powerpoint_container.
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(PPT_NOTE)?;
    let compressed = encoder.finish()?;
    let mut stream = 0x0010u16.to_le_bytes().to_vec();
    stream.extend(0x1011u16.to_le_bytes());
    stream.extend((4 + compressed.len() as u32).to_le_bytes());
    stream.extend((PPT_NOTE.len() as u32).to_le_bytes());
    stream.extend(compressed);
    compound(&[("/PowerPoint Document", &stream)])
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
        },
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
            Some(Incomplete),
            None,
        ),
        ("macro-free PPT", PPT, &defaults, Some(Incomplete), None),
        ("plain Package", &package, &defaults, Some(Incomplete), None),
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

#[test]
fn ole_package_short_copy_retains_only_full_blocks() -> io::Result<()> {
    let long = long_package_note();
    let short_size = PACKAGE_NOTE.len() as u32 + 1;
    let mut unframed = short_size.to_le_bytes().to_vec();
    unframed.extend_from_slice(PACKAGE_NOTE);
    for (label, document, note, retained) in [
        (
            "short first block",
            package_document_with_size(PACKAGE_NOTE, short_size)?,
            PACKAGE_NOTE.as_slice(),
            None,
        ),
        (
            "short unframed block",
            compound(&[("/\x01Ole10Native", &unframed)])?,
            PACKAGE_NOTE.as_slice(),
            None,
        ),
        (
            "short tail",
            package_document_with_size(&long, long.len() as u32 + 1)?,
            long.as_slice(),
            Some(&long[..2 * PACKAGE_BLOCK]),
        ),
    ] {
        let options = Options {
            scan_html: false,
            ..Options::default()
        };
        let mut raw = 0;
        let mut extracted = 0;
        let result = scan_document(&document, &options, |object| {
            if object.parents.is_empty() {
                return Verdict::Miss;
            }
            assert_eq!(object.parents.len(), 1, "{label}");
            assert_eq!(object.parents[0].file_type, "CL_TYPE_MSOLE2", "{label}");
            if Some(object.bytes) == retained {
                extracted += 1;
                return Verdict::Found("Local.RetainedPackage".into());
            }
            assert!(
                object.bytes.len() > note.len() && object.bytes.ends_with(note),
                "{label}"
            );
            raw += 1;
            Verdict::Miss
        })?;
        assert_eq!(extracted, usize::from(retained.is_some()), "{label}");
        assert_eq!(raw, usize::from(retained.is_none()), "{label}");
        let verdict = retained.map_or(Verdict::Miss, |_| {
            Verdict::Found("Local.RetainedPackage".into())
        });
        assert_eq!(result.verdict, verdict, "{label}");
        assert!(result.handler_omission, "{label}");
        assert!(!result.limit_reached, "{label}");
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
            for ((label, _, name), (stock, candidate)) in cases.iter().zip(replies) {
                let expected_stock = expected_reply(*name);
                let expected_candidate = match name {
                    None | Some(SCAN_SIZE) => INCOMPLETE,
                    Some(_) => &expected_stock,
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
    assert_eq!((pairs, exact, incomplete), (38, 22, 16));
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
        ("complete Package", complete.as_slice(), PACKAGE, false),
        (
            "short first block",
            short.as_slice(),
            "ShortPackageEnvelope",
            true,
        ),
        ("short tail", tail.as_slice(), "RetainedPackage", true),
    ];
    let inputs: Vec<_> = cases.iter().map(|(_, input, _, _)| *input).collect();
    for (generation, db, version) in verified_generations(root.path())? {
        let context = format!("{generation} ole-short-package-copy");
        fs::write(db.join("ole-short-package.hdb"), &rules)?;
        let replies = paired_scan(root.path(), &db, version, &context, "", &inputs)?;
        assert_eq!(replies.len(), cases.len(), "{context}");
        for ((label, _, name, omitted), (stock, candidate)) in cases.iter().zip(replies) {
            let expected_stock = expected_reply(Some(name));
            let expected_candidate = if *omitted {
                INCOMPLETE
            } else {
                &expected_stock
            };
            eprintln!("{context} {label}: stock {stock:?}, candidate {candidate:?}");
            assert_eq!(stock, expected_stock, "{context} {label}");
            assert_eq!(candidate, expected_candidate, "{context} {label}");
        }
    }
    Ok(())
}
