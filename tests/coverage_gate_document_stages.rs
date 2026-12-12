//! Compare parser-produced benign document matches under the pinned coverage gate.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;

const PDF: &[u8] = include_bytes!("fixtures/pdf/open/ordinary.pdf");
const NOTE: &[u8] = b"Quarterly statement from accounting.";
const DOCX: &[u8] = include_bytes!("fixtures/ooxml/report.docx");
const PPTX: &[u8] = include_bytes!("fixtures/ooxml/report.pptx");
const XLSX: &[u8] = include_bytes!("fixtures/ooxml/report.xlsx");
const XLS: &[u8] = include_bytes!("fixtures/xls/dots.xls");
const IMAGE: &[u8] = include_bytes!("fixtures/xls/dots.png");
const BIFF_REPORT: &[u8] = b"-- BIFF content extracted and disassembled from CL_TYPE_MSXL .xls file because a XLM macro was found in the document\n";

// Benign package members and the normalized stylesheet from object_office_packages.rs.
// These local control hashes describe known ordinary document content, not official signatures.
const PARTS: &str = concat!(
    "6f8e0cdd2d9acee8886fe702cf9d6a81:2666:CoverageGate.DocumentStage.WordXml\n",
    "7a96fd2466d74ee0c38efce77a99865e:1698:CoverageGate.DocumentStage.SlideXml\n",
    "1c614885aaa8b0a9b2d1e53a8b3a7faf:599:CoverageGate.DocumentStage.SheetXml\n",
);
const STYLE: &str = "0a40ed6b0ea24f8929625d19592243fa:879:CoverageGate.DocumentStage.Styles\n";
const FILES: &str = "Heuristics.Limits.Exceeded.MaxFiles";
const SCAN_SIZE: &str = "Heuristics.Limits.Exceeded.MaxScanSize";

// The last field pins whether the candidate published the stock finding.
type Case<'a> = (&'a str, &'a [u8], Option<&'a str>, bool);

fn hash(bytes: &[u8], name: &str) -> io::Result<String> {
    Ok(format!(
        "{}:{}:CoverageGate.DocumentStage.{name}\n",
        barnacle::hash_reader(bytes)?.md5_hex(),
        bytes.len()
    ))
}

fn expected_reply(name: Option<&str>) -> String {
    match name {
        None => MISS.to_owned(),
        Some(name @ (FILES | SCAN_SIZE)) => format!("stream: {name} FOUND\0"),
        Some(name) => format!("stream: CoverageGate.DocumentStage.{name}.UNOFFICIAL FOUND\0"),
    }
}

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and one of BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn verified_archive_document_stages_match_stock() -> io::Result<()> {
    // Pin the first measured full-feed profiles, not just the local-only reference winners.
    // Both generations selected SheetXml instead of Styles in the all-stage XLSX comparison.
    // The initial run recorded these two applicability gaps, with no candidate reply mismatches.
    // Local-only comparisons: object_pdf_security.rs, object_office_packages.rs, object_ole_xls.rs.
    // Legacy DOC and PPT still lack an established parser-produced child control.
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let children = hash(NOTE, "PdfAttachment")? + &hash(IMAGE, "InventoryImage")?;
    let envelopes = hash(PDF, "PdfEnvelope")?
        + &hash(DOCX, "WordEnvelope")?
        + &hash(PPTX, "SlideEnvelope")?
        + &hash(XLSX, "SheetEnvelope")?
        + &hash(XLS, "XlsEnvelope")?;
    let competing = children.clone() + &envelopes;
    let all_stages = competing.clone() + PARTS + STYLE + &hash(BIFF_REPORT, "BiffReport")?;
    let mut pairs = 0;
    let mut exact = 0;
    let mut incomplete = 0;
    let mut gaps = Vec::new();
    let mut mismatches = Vec::new();
    for (generation, db, version) in verified_generations(root.path())? {
        let mut compare = |profile: &str,
                           rules: &str,
                           options: &str,
                           cases: &[Case<'_>]|
         -> io::Result<()> {
            let context = format!("{generation} {profile}");
            fs::write(db.join("document-stages.hdb"), rules)?;
            let inputs: Vec<_> = cases.iter().map(|(_, bytes, _, _)| *bytes).collect();
            let results = paired_scan(root.path(), &db, version, &context, options, &inputs)?;
            assert_eq!(results.len(), cases.len());
            for ((label, _, name, publish), (stock, candidate)) in cases.iter().zip(results) {
                pairs += 1;
                let expected = expected_reply(*name);
                if stock != expected {
                    gaps.push(format!(
                        "{context} {label}: expected stock {expected:?}, observed {stock:?}"
                    ));
                }
                let expected_candidate = if *publish {
                    expected.as_str()
                } else {
                    INCOMPLETE
                };
                if candidate != expected_candidate {
                    mismatches.push(format!(
                        "{context} {label}: expected candidate {expected_candidate:?}, observed {candidate:?}"
                    ));
                } else if *publish {
                    exact += 1;
                } else {
                    incomplete += 1;
                }
                eprintln!("{context} {label}: stock {stock:?}, candidate {candidate:?}");
            }
            Ok(())
        };

        compare(
            "children-only",
            &children,
            "",
            &[
                ("direct note", NOTE, Some("PdfAttachment"), true),
                (
                    "direct inventory image",
                    IMAGE,
                    Some("InventoryImage"),
                    true,
                ),
                ("PDF attachment", PDF, Some("PdfAttachment"), true),
                ("DOCX image", DOCX, Some("InventoryImage"), true),
                ("PPTX image", PPTX, Some("InventoryImage"), true),
                ("XLSX image", XLSX, Some("InventoryImage"), true),
                ("XLS picture", XLS, Some("InventoryImage"), true),
            ],
        )?;
        compare(
            "ooxml-directory-file-cap",
            &children,
            "MaxFiles 1\nAlertExceedsMax yes\n",
            &[
                ("DOCX", DOCX, Some(FILES), false),
                ("PPTX", PPTX, Some(FILES), false),
                ("XLSX", XLSX, Some(FILES), false),
            ],
        )?;
        compare(
            "children-compete-with-envelopes",
            &competing,
            "",
            &[
                ("PDF envelope wins", PDF, Some("PdfEnvelope"), true),
                ("DOCX image wins", DOCX, Some("InventoryImage"), true),
                ("PPTX image wins", PPTX, Some("InventoryImage"), true),
                ("XLSX image wins", XLSX, Some("InventoryImage"), true),
                ("XLS picture wins", XLS, Some("InventoryImage"), true),
            ],
        )?;
        compare(
            "all-stages-compete",
            &all_stages,
            "",
            &[
                ("PDF envelope wins", PDF, Some("PdfEnvelope"), true),
                ("DOCX XML wins", DOCX, Some("WordXml"), true),
                ("PPTX XML wins", PPTX, Some("SlideXml"), true),
                (
                    "XLSX full-feed sheet XML wins",
                    XLSX,
                    Some("SheetXml"),
                    true,
                ),
                ("XLS report wins", XLS, Some("BiffReport"), true),
            ],
        )?;
        // These fixed documents contain only the known benign children, not mixed document formats.
        // Disable the corresponding parser for each document with no matching envelope rule.
        compare(
            "parsers-disabled",
            &children,
            "ScanArchive no\nScanPDF no\nScanOLE2 no\n",
            &[
                ("PDF", PDF, None, false),
                ("DOCX", DOCX, None, false),
                ("PPTX", PPTX, None, false),
                ("XLSX", XLSX, None, false),
                ("XLS", XLS, None, false),
            ],
        )?;
        compare(
            "competing-stages-html-disabled",
            &all_stages,
            "ScanHTML no\n",
            &[("XLSX same sheet XML wins", XLSX, Some("SheetXml"), true)],
        )?;
        // Existing local reference tests cover these exact child scan-size boundaries.
        // Both exact budgets published their child finding. Both short budgets stayed incomplete.
        for (label, document, child_size, finding) in [
            ("PDF", PDF, NOTE.len(), "PdfAttachment"),
            ("XLS", XLS, IMAGE.len(), "InventoryImage"),
        ] {
            for (short, expected, publish) in [(0, finding, true), (1, SCAN_SIZE, false)] {
                compare(
                    &format!("{label}-budget-short-{short}"),
                    &children,
                    &format!(
                        "MaxScanSize {}\nAlertExceedsMax yes\n",
                        document.len() + child_size - short
                    ),
                    &[(label, document, Some(expected), publish)],
                )?;
            }
        }
    }
    eprintln!(
        "Document stage matrix: {pairs} paired observations, {exact} exact findings, {incomplete} incomplete results, {} stock applicability gaps, {} reply mismatches",
        gaps.len(),
        mismatches.len()
    );
    assert!(
        gaps.is_empty() && mismatches.is_empty(),
        "Stock applicability gaps: {gaps:?}; reply mismatches: {mismatches:?}"
    );
    assert_eq!((pairs, exact, incomplete), (60, 40, 20));
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and one of BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn verified_archive_xlsx_styles_only_remains_incomplete() -> io::Result<()> {
    // The isolated style rule did not match stock in either verified full-feed generation.
    // This pins that observation; it does not qualify the normalization stage.
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let mut pairs = 0;
    for (generation, db, version) in verified_generations(root.path())? {
        fs::write(db.join("styles.hdb"), STYLE)?;
        for (profile, options) in [
            ("styles-only-html-enabled", "ScanHTML yes\n"),
            ("styles-only-html-disabled", "ScanHTML no\n"),
        ] {
            let context = format!("{generation} {profile}");
            let results = paired_scan(root.path(), &db, version, &context, options, &[XLSX])?;
            assert_eq!(results.len(), 1);
            for (stock, candidate) in results {
                pairs += 1;
                eprintln!("{context}: stock {stock:?}, candidate {candidate:?}");
                assert_eq!(stock, MISS, "{context}");
                assert_eq!(candidate, INCOMPLETE, "{context}");
            }
        }
    }
    eprintln!(
        "Styles-only matrix: {pairs} paired observations, all stock OK and candidate incomplete"
    );
    assert_eq!(pairs, 4);
    Ok(())
}
