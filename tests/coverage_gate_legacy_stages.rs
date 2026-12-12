//! Compare child matches in macro-free PPT and XLS controls.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use std::fs;
use std::io::{self, Cursor, Read};
use std::os::unix::fs::PermissionsExt;

// The ordinary PPT was generated with Apache POI HSLF. See fixtures/legacy-office/README.md.
// The existing DOC did not open with the standard CFB reader and is not used in this test.
const PPT: &[u8] = include_bytes!("fixtures/legacy-office/inventory.ppt");
const XLS: &[u8] = include_bytes!("fixtures/xls/arithmetic.xls");
const DOTS: &[u8] = include_bytes!("fixtures/xls/dots.png");
const WORKBOOK_IMAGE: &str = "CoverageGate.Legacy.WorkbookImage";
const NOTE: &[u8] = b"Ordinary inventory note unrelated to the slide stream.";
const SLIDE: &str = "CoverageGate.Legacy.SlideStream";
const UNRELATED: &str = "CoverageGate.Legacy.UnrelatedNote";
const DEPTH: &str = "Heuristics.Limits.Exceeded.MaxRecursion";

fn stream(document: &[u8], path: &str) -> io::Result<Vec<u8>> {
    let mut compound = cfb::CompoundFile::open(Cursor::new(document))?;
    let mut content = Vec::new();
    compound.open_stream(path)?.read_to_end(&mut content)?;
    assert!(content.len() > 5);
    assert_ne!(content, document);
    Ok(content)
}

#[test]
fn legacy_slide_stream_readable() -> io::Result<()> {
    let slide = stream(PPT, "/PowerPoint Document")?;
    assert_eq!(slide.len(), 3_716);
    Ok(())
}

fn rule(bytes: &[u8], name: &str) -> io::Result<String> {
    Ok(format!(
        "{}:{}:{name}\n",
        barnacle::hash_reader(bytes)?.md5_hex(),
        bytes.len()
    ))
}

fn expected_reply(name: Option<&str>) -> String {
    match name {
        None => MISS.to_owned(),
        Some(DEPTH) => format!("stream: {DEPTH} FOUND\0"),
        Some(name) => format!("stream: {name}.UNOFFICIAL FOUND\0"),
    }
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_legacy_raw_stream_stages_match_stock() -> io::Result<()> {
    // Read the existing ordinary compound stream. Do not generate or modify the presentation.
    // The presentation exercises raw child matching.
    let slide = stream(PPT, "/PowerPoint Document")?;
    let slide_rule = rule(&slide, SLIDE)?;
    let workbook_rule = rule(DOTS, WORKBOOK_IMAGE)?;
    let competing_workbook =
        workbook_rule.clone() + &rule(XLS, "CoverageGate.Legacy.WorkbookEnvelope")?;
    let unrelated = rule(NOTE, UNRELATED)?;
    let competing = slide_rule.clone() + &rule(PPT, "CoverageGate.Legacy.SlideEnvelope")?;
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let mut pairs = 0;
    let mut exact = 0;
    let mut incomplete = 0;
    let mut gaps = Vec::new();
    let mut mismatches = Vec::new();
    for (generation, db, version) in verified_generations(root.path())? {
        let mut compare = |profile: &str,
                           rules: &str,
                           options: &str,
                           cases: &[(&str, &[u8], Option<&str>, bool)]|
         -> io::Result<()> {
            let profile = format!("{generation} {profile}");
            fs::write(db.join("legacy-stages.hdb"), rules)?;
            let inputs: Vec<_> = cases.iter().map(|(_, bytes, _, _)| *bytes).collect();
            let results = paired_scan(root.path(), &db, version, &profile, options, &inputs)?;
            assert_eq!(results.len(), cases.len());
            for ((label, _, name, publish), (stock, candidate)) in cases.iter().zip(results) {
                let context = format!("{profile} {label}");
                let expected = expected_reply(*name);
                pairs += 1;
                if stock != expected {
                    gaps.push(format!(
                        "{context}: expected stock {expected:?}, observed {stock:?}"
                    ));
                }
                // Pin the observed publication result under both verified generations.
                let expected_candidate = if *publish {
                    expected.as_str()
                } else {
                    INCOMPLETE
                };
                if candidate != expected_candidate {
                    mismatches.push(format!(
                        "{context}: expected candidate {expected_candidate:?}, observed {candidate:?}"
                    ));
                } else if candidate == INCOMPLETE {
                    incomplete += 1;
                } else {
                    exact += 1;
                }
                eprintln!("{context}: stock {stock:?}, candidate {candidate:?}");
            }
            Ok(())
        };
        compare(
            "slide-child-only",
            &slide_rule,
            "",
            &[
                ("direct slide stream", &slide, Some(SLIDE), true),
                ("PPT slide stream", PPT, Some(SLIDE), false),
                ("unrelated note", NOTE, None, false),
            ],
        )?;
        compare(
            "unrelated-rule-only",
            &unrelated,
            "",
            &[
                ("direct note", NOTE, Some(UNRELATED), true),
                ("PPT", PPT, None, false),
            ],
        )?;
        compare(
            "child-competes-with-envelope",
            &competing,
            "",
            &[("PPT", PPT, Some(SLIDE), false)],
        )?;
        compare(
            "ole-parser-disabled",
            &slide_rule,
            "ScanOLE2 no\n",
            &[("PPT", PPT, None, false)],
        )?;
        compare(
            "workbook-child-only",
            &workbook_rule,
            "",
            &[
                ("direct workbook image", DOTS, Some(WORKBOOK_IMAGE), true),
                ("arithmetic XLS", XLS, Some(WORKBOOK_IMAGE), false),
                ("unrelated PPT", PPT, None, false),
            ],
        )?;
        compare(
            "workbook-child-competes-with-envelope",
            &competing_workbook,
            "GenerateMetadataJson no\n",
            &[("arithmetic XLS", XLS, Some(WORKBOOK_IMAGE), false)],
        )?;
        compare(
            "workbook-parser-disabled",
            &workbook_rule,
            "ScanOLE2 no\n",
            &[("arithmetic XLS", XLS, None, false)],
        )?;
        compare(
            "workbook-unrelated-rule",
            &unrelated,
            "",
            &[("arithmetic XLS", XLS, None, false)],
        )?;
        // The existing ordinary OLE comparisons establish this recursion limit policy.
        compare(
            "recursion-limit",
            &slide_rule,
            "MaxRecursion 1\nAlertExceedsMax yes\n",
            &[("PPT", PPT, Some(DEPTH), false)],
        )?;
    }
    eprintln!(
        "Legacy raw-stream matrix: {pairs} paired observations, {exact} exact findings, {incomplete} incomplete results, {} stock applicability gaps, {} reply mismatches",
        gaps.len(),
        mismatches.len()
    );
    assert_eq!((pairs, exact, incomplete), (28, 6, 22));
    assert!(
        gaps.is_empty() && mismatches.is_empty(),
        "Stock applicability gaps: {gaps:?}; reply mismatches: {mismatches:?}"
    );
    Ok(())
}
