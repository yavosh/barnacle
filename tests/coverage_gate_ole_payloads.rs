//! Compare extracted text attachments from ordinary OLE Package and PowerPoint controls.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;

use barnacle::objects::{
    Options, ReceiptStage, ScanRules, Stage, StageOutcome, StageScope, Verdict,
    scan_with_file_magic_result,
};
use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use flate2::{Compression, write::ZlibEncoder};
use std::fs;
use std::io::{self, Cursor, Write};
use std::os::unix::fs::PermissionsExt;

const PACKAGE_NOTE: &[u8; 46] = b"Ordinary second note inside compound storage.\n";
const PPT_NOTE: &[u8; 46] = b"A harmless first attachment in a presentation.";
const UNRELATED: &[u8] = b"Please send the meeting agenda on Friday.";
const PACKAGE: &str = "PackageAttachment";
const POWERPOINT: &str = "PowerPointAttachment";
const SCAN_SIZE: &str = "Heuristics.Limits.Exceeded.MaxScanSize";

fn compound(stream: &str, content: &[u8]) -> io::Result<Vec<u8>> {
    let mut document =
        cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(Vec::new()))?;
    document.create_stream(stream)?.write_all(content)?;
    Ok(document.into_inner().into_inner())
}

fn package_document() -> io::Result<Vec<u8>> {
    // Use the ordinary text-file Package layout from object_ole.rs.
    let mut native = b"\x02\0note.txt\0note.txt\0\0\0\0\0\0\0\0\0note.txt\0".to_vec();
    native.extend((PACKAGE_NOTE.len() as u32).to_le_bytes());
    native.extend(PACKAGE_NOTE);
    let mut stream = (native.len() as u32).to_le_bytes().to_vec();
    stream.extend(native);
    compound("/\x01Ole10Native", &stream)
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
    compound("/PowerPoint Document", &stream)
}

#[test]
fn ole_payloads_reach_distinct_extraction_stages() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    for (document, note, stage, receipt_stage) in [
        (
            package_document()?,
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
        let result = scan_with_file_magic_result(
            &document,
            &Options::default(),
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
                if !object.normalized && object.bytes == note {
                    assert_eq!(object.parents.len(), 1);
                    assert_eq!(object.parents[0].file_type, "CL_TYPE_MSOLE2");
                    return Ok(Verdict::Found("attachment".into()));
                }
                Ok(Verdict::Miss)
            },
            || Ok(()),
        )?;
        assert_eq!(result.verdict, Verdict::Found("attachment".into()));
        assert!(result.stage_evidence.receipts_accounted());
        let scope = StageScope::Object("CL_TYPE_MSOLE2");
        let root = result
            .stage_evidence
            .receipts()
            .find(|r| r.pattern.root)
            .unwrap();
        let observations = root
            .pattern
            .observations
            .iter()
            .filter(|entry| entry.scope == scope && entry.stage == receipt_stage)
            .map(|entry| (entry.outcome, entry.count))
            .collect::<Vec<_>>();
        assert_eq!(observations, [(StageOutcome::Stopped, 1)]);
        assert_eq!(
            result
                .stage_evidence
                .count(scope, stage, StageOutcome::Stopped),
            1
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
    let package = package_document()?;
    let powerpoint = powerpoint_document()?;
    let attachments = rule(PACKAGE_NOTE, PACKAGE)? + &rule(PPT_NOTE, POWERPOINT)?;
    let competing = attachments.clone()
        + &rule(&package, "PackageEnvelope")?
        + &rule(&powerpoint, "PowerPointEnvelope")?;
    let documents: &[(&str, &[u8], Option<&str>)] = &[
        ("Package document", &package, Some(PACKAGE)),
        ("PowerPoint document", &powerpoint, Some(POWERPOINT)),
    ];
    assert_eq!(package.len(), powerpoint.len());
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
            documents[0],
            documents[1],
        ];
        let disabled = [
            ("Package document", package.as_slice(), None),
            ("PowerPoint document", powerpoint.as_slice(), None),
        ];
        let short = [
            ("Package document", package.as_slice(), Some(SCAN_SIZE)),
            (
                "PowerPoint document",
                powerpoint.as_slice(),
                Some(SCAN_SIZE),
            ),
        ];
        compare("attachments-only", &attachments, "", &children)?;
        compare(
            "attachments-compete-with-envelopes",
            &competing,
            "",
            documents,
        )?;
        compare(
            "ole-parser-disabled",
            &attachments,
            "ScanOLE2 no\n",
            &disabled,
        )?;
        compare(
            "exact-scan-budget",
            &attachments,
            &format!("MaxScanSize {budget}\nAlertExceedsMax yes\n"),
            documents,
        )?;
        compare(
            "short-scan-budget",
            &attachments,
            &format!("MaxScanSize {}\nAlertExceedsMax yes\n", budget - 1),
            &short,
        )?;
    }
    eprintln!(
        "OLE payload matrix: {pairs} paired observations, {exact} exact findings, {incomplete} incomplete results, {} reply mismatches",
        mismatches.len()
    );
    assert!(mismatches.is_empty(), "Reply mismatches: {mismatches:?}");
    assert_eq!((pairs, exact, incomplete), (26, 16, 10));
    Ok(())
}
