//! Compare ordinary MSO streams in compound files on both pinned feeds.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;
#[path = "common/ole_mso.rs"]
mod ole_mso;

use barnacle::objects::{
    Limit, Options, ReceiptStage, ScanRules, Stage, StageOutcome, StageScope, Verdict,
    scan_with_file_magic_result,
};
use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use ole_mso::{compound, mso, mso_with_size};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;

const BLOCK: usize = 8192;
const PLAIN: &[u8] = b"The supply cabinet is beside the front desk.";
const SMALL_NOTE: &[u8] = b"Simple receipt note.\n";
const CHILD: &str = "stream: CoverageGate.OleMso.Note.UNOFFICIAL FOUND\0";
const SMALL_CHILD: &str = "stream: CoverageGate.OleMso.SmallNote.UNOFFICIAL FOUND\0";
const WRAPPER: &str = "stream: CoverageGate.OleMso.Wrapper.UNOFFICIAL FOUND\0";
const ENVELOPE: &str = "stream: CoverageGate.OleMso.Envelope.UNOFFICIAL FOUND\0";
const SCAN_SIZE: &str = "stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND\0";
const FILE_SIZE: &str = "stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\0";
const FILES: &str = "stream: Heuristics.Limits.Exceeded.MaxFiles FOUND\0";
const RECURSION: &str = "stream: Heuristics.Limits.Exceeded.MaxRecursion FOUND\0";

fn office_note() -> Vec<u8> {
    b"Stationery inventory updated by the office.\n".repeat(220)
}

#[test]
fn ole_mso_receipts_distinguish_decoded_admission() -> io::Result<()> {
    use StageOutcome::{Incomplete, Returned, Stopped, Unrecognized};

    let note = office_note();
    assert!(note.len() > BLOCK && note.len() < 2 * BLOCK);
    let wrapper = mso(&note)?;
    let document = compound(&wrapper)?;
    let budget = document.len() + note.len();
    let small_wrapper = mso(SMALL_NOTE)?;
    let small_document = compound(&small_wrapper)?;
    assert!(small_wrapper.len() > SMALL_NOTE.len());
    let large = (note.as_slice(), wrapper.as_slice(), document.as_slice());
    let small = (
        SMALL_NOTE,
        small_wrapper.as_slice(),
        small_document.as_slice(),
    );
    let tiny_note: &[u8] = b"notes";
    let tiny_wrapper = mso(tiny_note)?;
    let tiny_document = compound(&tiny_wrapper)?;
    let tiny = (tiny_note, tiny_wrapper.as_slice(), tiny_document.as_slice());
    let directory = tempfile::tempdir()?;
    let scope = StageScope::Object("CL_TYPE_MSOLE2");
    for (label, (note, wrapper, document), max_scan_size, scan_ole2, outcome, child_size) in [
        (
            "complete decode",
            large,
            budget,
            true,
            Some(Returned),
            Some(note.len()),
        ),
        (
            "decoded finding",
            large,
            budget,
            true,
            Some(Stopped),
            Some(note.len()),
        ),
        (
            "one byte short",
            large,
            budget - 1,
            true,
            Some(Incomplete),
            Some(BLOCK),
        ),
        (
            "first block denied",
            large,
            document.len() + BLOCK - 1,
            true,
            Some(Incomplete),
            None,
        ),
        ("OLE parser disabled", large, budget, false, None, None),
        (
            "decoded budget smaller than the wrapper",
            small,
            small_document.len() + SMALL_NOTE.len(),
            true,
            Some(Stopped),
            Some(SMALL_NOTE.len()),
        ),
        (
            "decoded text below child scan threshold",
            tiny,
            tiny_document.len() + tiny_note.len(),
            true,
            Some(Unrecognized),
            None,
        ),
    ] {
        let options = Options {
            max_scan_size: max_scan_size as u64,
            scan_ole2,
            scan_html: false,
            alert_exceeds_max: true,
            ..Options::default()
        };
        let mut children = 0;
        let result = scan_with_file_magic_result(
            document,
            &options,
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
            |object, _| {
                if !object.parents.is_empty() {
                    children += 1;
                    assert_eq!(object.parents.len(), 1, "{label}");
                    assert_eq!(object.parents[0].file_type, "CL_TYPE_MSOLE2", "{label}");
                    assert_ne!(object.bytes, wrapper, "raw wrapper evaluated: {label}");
                    assert_eq!(object.bytes, &note[..child_size.expect(label)], "{label}");
                    if outcome == Some(Stopped) {
                        return Ok(Verdict::Found("decoded note".into()));
                    }
                }
                Ok(Verdict::Miss)
            },
            || Ok(()),
        )?;
        let verdict = match outcome {
            Some(Stopped) => Verdict::Found("decoded note".into()),
            Some(Incomplete) => Verdict::Found(Limit::MaxScanSize.signature()),
            _ => Verdict::Miss,
        };
        assert_eq!(result.verdict, verdict, "{label}");
        assert_eq!(result.limit_reached, outcome == Some(Incomplete), "{label}");
        assert_eq!(
            result.handler_omission,
            outcome == Some(Incomplete),
            "{label}"
        );
        assert_eq!(children, u64::from(child_size.is_some()), "{label}");
        let evidence = &result.stage_evidence;
        assert!(evidence.receipts_accounted(), "{label}");
        let root = evidence
            .receipts()
            .find(|receipt| receipt.pattern.root)
            .unwrap();
        assert_eq!(root.pattern.initial_type, "CL_TYPE_MSOLE2", "{label}");
        assert_eq!(root.count, 1, "{label}");
        let expected = outcome.map(|outcome| (scope, outcome, 1));
        let observations: Vec<_> = root
            .pattern
            .observations
            .iter()
            .filter(|entry| entry.stage == ReceiptStage::OleMso)
            .map(|entry| (entry.scope, entry.outcome, entry.count))
            .collect();
        assert_eq!(observations, expected.as_slice(), "{label}");
        let aggregate: Vec<_> = evidence
            .entries()
            .filter(|entry| entry.stage == Stage::OleMso)
            .map(|entry| (entry.scope, entry.outcome, entry.count))
            .collect();
        assert_eq!(aggregate, expected.as_slice(), "{label}");
    }
    Ok(())
}

fn rule(bytes: &[u8], name: &str) -> io::Result<String> {
    Ok(format!(
        "{}:{}:CoverageGate.OleMso.{name}\n",
        barnacle::hash_reader(bytes)?.md5_hex(),
        bytes.len()
    ))
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_ole_mso_matches_stock() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let note = office_note();
    let wrapper = mso(&note)?;
    let document = compound(&wrapper)?;
    let plain = compound(PLAIN)?;
    let small_wrapper = mso(SMALL_NOTE)?;
    let small_document = compound(&small_wrapper)?;
    let small_child = rule(SMALL_NOTE, "SmallNote")?;
    let small_budget = small_document.len() + SMALL_NOTE.len();
    let other_wrapper = mso(&b"The office confirmed the supplies arrived.\n".repeat(220))?;
    let other_document = compound(&other_wrapper)?;
    let plain_wrapped_document = compound(&mso(PLAIN)?)?;
    let uncertain_child = compound(&mso_with_size(&note, note.len() as u32 + 1)?)?;
    let uncertain_envelope = compound(&mso_with_size(PLAIN, PLAIN.len() as u32 + 1)?)?;
    let tiny_document = compound(&mso(b"notes")?)?;
    let child = rule(&note, "Note")?;
    let competing = child.clone()
        + &rule(&wrapper, "FirstWrapper")?
        + &rule(&document, "Envelope")?
        + &rule(&other_wrapper, "Wrapper")?;
    let budget = document.len() + note.len();
    assert!(wrapper.len() < document.len() && document.len() < BLOCK);
    let first_block_short = document.len() + BLOCK - 1;
    let compound_size = document.len();
    let mut pairs = 0;
    let mut mismatches = Vec::new();
    for (generation, db, version) in verified_generations(root.path())? {
        let mut compare = |profile: &str,
                           rules: &str,
                           options: &str,
                           cases: &[(&str, &[u8], &str, &str)]|
         -> io::Result<()> {
            let context = format!("{generation} {profile}");
            fs::write(db.join("ole-mso.hdb"), rules)?;
            let inputs: Vec<_> = cases.iter().map(|(_, bytes, _, _)| *bytes).collect();
            let options = format!("ScanHTML no\n{options}");
            let replies = paired_scan(root.path(), &db, version, &context, &options, &inputs)?;
            assert_eq!(replies.len(), cases.len(), "{context}");
            for ((label, _, want_stock, want_candidate), (stock, candidate)) in
                cases.iter().zip(replies)
            {
                pairs += 1;
                if stock != *want_stock || candidate != *want_candidate {
                    mismatches.push(format!(
                        "{context} {label}: expected {want_stock:?} / {want_candidate:?}, observed {stock:?} / {candidate:?}"
                    ));
                }
                eprintln!("{context} {label}: stock {stock:?}, candidate {candidate:?}");
            }
            Ok(())
        };

        compare(
            "decoded-child-only",
            &child,
            "",
            &[
                ("compound with MSO", &document, CHILD, INCOMPLETE),
                ("plain compound", &plain, MISS, INCOMPLETE),
            ],
        )?;
        compare(
            "competing-hashes",
            &competing,
            "",
            &[
                (
                    "decoded child competes with wrapper and envelope",
                    &document,
                    CHILD,
                    INCOMPLETE,
                ),
                (
                    "compound with only a wrapper hash",
                    &other_document,
                    MISS,
                    INCOMPLETE,
                ),
                ("direct wrapper", &other_wrapper, WRAPPER, WRAPPER),
            ],
        )?;
        let wrapper_proof = child.clone()
            + &rule(&document, "Envelope")?
            + &rule(&uncertain_child, "Envelope")?
            + &rule(&plain_wrapped_document, "Envelope")?
            + &rule(&uncertain_envelope, "Envelope")?;
        compare(
            "wrapper-completion-evidence",
            &wrapper_proof,
            "",
            &[
                (
                    "complete child before envelope",
                    &document,
                    CHILD,
                    INCOMPLETE,
                ),
                (
                    "uncertain child before envelope",
                    &uncertain_child,
                    CHILD,
                    INCOMPLETE,
                ),
                (
                    "envelope after complete child",
                    &plain_wrapped_document,
                    ENVELOPE,
                    INCOMPLETE,
                ),
                (
                    "envelope after uncertain child",
                    &uncertain_envelope,
                    ENVELOPE,
                    INCOMPLETE,
                ),
            ],
        )?;
        compare(
            "ole-parser-disabled",
            &competing,
            "ScanOLE2 no\n",
            &[("compound with MSO", &document, ENVELOPE, INCOMPLETE)],
        )?;
        compare(
            "exact-decoded-budget",
            &child,
            &format!("MaxScanSize {budget}\nAlertExceedsMax yes\n"),
            &[("compound with MSO", &document, CHILD, INCOMPLETE)],
        )?;
        compare(
            "short-decoded-budget",
            &child,
            &format!("MaxScanSize {}\nAlertExceedsMax yes\n", budget - 1),
            &[("compound with MSO", &document, SCAN_SIZE, INCOMPLETE)],
        )?;
        compare(
            "decoded scan size before file size and child limits",
            &child,
            &format!(
                "MaxScanSize {first_block_short}\nMaxFileSize {compound_size}\n\
                 MaxFiles 1\nMaxRecursion 1\nAlertExceedsMax yes\n"
            ),
            &[(
                "first decoded block denied",
                &document,
                SCAN_SIZE,
                INCOMPLETE,
            )],
        )?;
        compare(
            "decoded file size before child limits",
            &child,
            &format!(
                "MaxFileSize {compound_size}\nMaxFiles 1\nMaxRecursion 1\nAlertExceedsMax yes\n"
            ),
            &[(
                "first decoded block denied",
                &document,
                FILE_SIZE,
                INCOMPLETE,
            )],
        )?;
        compare(
            "file count before child recursion",
            &child,
            "MaxFiles 1\nMaxRecursion 1\nAlertExceedsMax yes\n",
            &[("first decoded block denied", &document, FILES, INCOMPLETE)],
        )?;
        compare(
            "recursion at decoded child admission",
            &child,
            "MaxRecursion 1\nAlertExceedsMax yes\n",
            &[
                ("decoded child denied", &document, RECURSION, INCOMPLETE),
                (
                    "tiny decoded stream excluded",
                    &tiny_document,
                    MISS,
                    INCOMPLETE,
                ),
            ],
        )?;
        compare(
            "decoded-budget-smaller-than-wrapper",
            &small_child,
            &format!("MaxScanSize {small_budget}\nAlertExceedsMax yes\n"),
            &[(
                "small compound with MSO",
                &small_document,
                SMALL_CHILD,
                INCOMPLETE,
            )],
        )?;
    }

    eprintln!("OLE MSO matrix: {pairs} paired observations");
    assert!(mismatches.is_empty(), "Reply mismatches: {mismatches:?}");
    assert_eq!(pairs, 36);
    Ok(())
}
