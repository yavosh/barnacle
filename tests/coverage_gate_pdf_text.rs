//! Compare normalized PDF page text and decoded stream controls on both pinned feeds.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;
#[path = "common/pdf_artwork.rs"]
mod pdf_artwork;
#[path = "common/pdf_page.rs"]
mod pdf_page;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use pdf_artwork::{ARTWORK, artwork_page};
use pdf_page::{ORDINARY_PAGE_CONTENT, ORDINARY_PAGE_TEXT, document, flate_page};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;

const TEXT: &str = "stream: CoverageGate.PdfPage.Text.UNOFFICIAL FOUND\0";
const STREAM: &str = "stream: CoverageGate.PdfPage.Stream.UNOFFICIAL FOUND\0";
const SCAN_SIZE: &str = "stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND\0";

fn rule(bytes: &[u8], name: &str) -> io::Result<String> {
    Ok(format!(
        "{}:{}:CoverageGate.PdfPage.{name}\n",
        barnacle::hash_reader(bytes)?.md5_hex(),
        bytes.len()
    ))
}

fn revised_font_page() -> io::Result<Vec<u8>> {
    use std::io::Write;

    let mut page = flate_page(ORDINARY_PAGE_CONTENT)?;
    let prior = page.windows(7).position(|w| w == b"xref\n0 ").unwrap();
    let object = page.len();
    page.extend_from_slice(
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
    );
    let xref = page.len();
    writeln!(
        page,
        "xref\n5 1\n{object:010} 00000 n \ntrailer\n<< /Size 6 /Root 1 0 R /Prev {prior} >>\nstartxref\n{xref}\n%%EOF"
    )?;
    Ok(page)
}

#[test]
fn pdf_physical_receipts_account_for_inventory_and_admission() -> io::Result<()> {
    use barnacle::objects::{
        Options, ReceiptStage, ScanRules, StageOutcome, StageScope, Verdict,
        scan_with_file_magic_result,
    };

    let image = artwork_page(true)?;
    let attachment = artwork_page(false)?;
    let revision = revised_font_page()?;
    let destination = document(&[
        b"<< /Type /Catalog /Pages 2 0 R /OpenAction [3 0 R /Fit] >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Resources << >> >>",
    ])?;
    let scratch = tempfile::tempdir()?;
    let scope = StageScope::Object("CL_TYPE_PDF");
    for (profile, file, object_count, max_files, visits_artwork, rule, expected) in [
        ("image exclusion", &image, 6, 0, false, None, [1, 5, 0, 0]),
        (
            "ordinary attachment",
            &attachment,
            7,
            0,
            true,
            None,
            [2, 5, 0, 0],
        ),
        (
            "attachment at limit",
            &attachment,
            7,
            4,
            true,
            Some(ARTWORK),
            [1, 5, 1, 0],
        ),
        (
            "attachment denied",
            &attachment,
            7,
            3,
            false,
            None,
            [1, 5, 0, 1],
        ),
        (
            "page text and attachment denied",
            &attachment,
            7,
            2,
            false,
            None,
            [0, 5, 0, 2],
        ),
        (
            "resolved page destination",
            &destination,
            3,
            0,
            false,
            None,
            [1, 2, 0, 0],
        ),
        (
            "repeated font identity",
            &revision,
            6,
            0,
            false,
            None,
            [1, 5, 0, 0],
        ),
    ] {
        let mut found_artwork = false;
        let result = scan_with_file_magic_result(
            file,
            &Options {
                scan_html: false,
                max_files,
                ..Options::default()
            },
            scratch.path(),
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
                found_artwork |= object.bytes == ARTWORK;
                Ok(rule
                    .filter(|&bytes| bytes == object.bytes)
                    .map_or(Verdict::Miss, |_| Verdict::Found("Artwork".into())))
            },
            || Ok(()),
        )?;
        assert_eq!(found_artwork, visits_artwork, "{profile}");
        assert_eq!(
            result.verdict,
            rule.map_or(Verdict::Miss, |_| Verdict::Found("Artwork".into())),
            "{profile}"
        );
        assert_eq!(result.limit_reached, expected[3] != 0, "{profile}");
        assert!(result.stage_evidence.receipts_accounted(), "{profile}");
        let root = result
            .stage_evidence
            .receipts()
            .find(|r| r.pattern.root)
            .unwrap();
        let inventory = if profile == "repeated font identity" {
            StageOutcome::Incomplete
        } else {
            StageOutcome::Returned
        };
        assert_eq!(
            root.pattern
                .observations
                .iter()
                .filter(|entry| {
                    entry.scope == scope && entry.stage == ReceiptStage::PdfInventory
                })
                .map(|entry| (entry.outcome, entry.count))
                .collect::<Vec<_>>(),
            [(inventory, 1)],
            "{profile}"
        );
        let observations =
            root.pattern.observations.iter().filter(|entry| {
                entry.scope == scope && entry.stage == ReceiptStage::PdfPhysicalObject
            });
        let mut actual = [0; 4];
        for observation in observations {
            let slot = match observation.outcome {
                StageOutcome::Returned => 0,
                StageOutcome::Unrecognized => 1,
                StageOutcome::Stopped => 2,
                StageOutcome::Incomplete => 3,
            };
            actual[slot] += observation.count;
        }
        assert_eq!(actual.iter().sum::<u64>(), object_count, "{profile}");
        assert_eq!(actual, expected, "{profile}");
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_pdf_physical_selection_matches_stock() -> io::Result<()> {
    const ATTACHMENT: &str = "stream: CoverageGate.PdfPage.Attachment.UNOFFICIAL FOUND\0";
    const FILE_LIMIT: &str = "stream: Heuristics.Limits.Exceeded.MaxFiles FOUND\0";
    const OPTIONS: &str = "Bytecode no\nScanHTML no\n";
    let image = artwork_page(true)?;
    let attachment = artwork_page(false)?;
    let attachment_rule = rule(ARTWORK, "Attachment")?;
    let competing_rules = attachment_rule.clone() + &rule(ORDINARY_PAGE_CONTENT, "Stream")?;
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let profiles = [
        (
            "child selection",
            &attachment_rule,
            OPTIONS.to_owned(),
            &[
                ("image", &image, MISS, INCOMPLETE),
                ("attachment", &attachment, ATTACHMENT, ATTACHMENT),
            ][..],
        ),
        (
            "competing page and attachment",
            &competing_rules,
            OPTIONS.to_owned(),
            &[("attachment", &attachment, STREAM, STREAM)],
        ),
        (
            "exact file count",
            &attachment_rule,
            format!("{OPTIONS}MaxFiles 4\nAlertExceedsMax yes\n"),
            &[("attachment", &attachment, ATTACHMENT, ATTACHMENT)],
        ),
        (
            "one fewer slot",
            &attachment_rule,
            format!("{OPTIONS}MaxFiles 3\nAlertExceedsMax yes\n"),
            &[("attachment", &attachment, FILE_LIMIT, INCOMPLETE)],
        ),
    ];
    let mut pairs = 0;
    for (generation, db, version) in verified_generations(root.path())? {
        for (profile, rules, options, cases) in &profiles {
            let context = format!("{generation} {profile}");
            fs::write(db.join("physical-object.hdb"), rules)?;
            let inputs: Vec<_> = cases
                .iter()
                .map(|(_, file, _, _)| file.as_slice())
                .collect();
            let results = paired_scan(root.path(), &db, version, &context, options, &inputs)?;
            assert_eq!(results.len(), cases.len());
            for ((label, _, stock_expected, candidate_expected), (stock, candidate)) in
                cases.iter().zip(results)
            {
                pairs += 1;
                eprintln!("{context} {label}: stock {stock:?}, candidate {candidate:?}");
                assert_eq!(stock, *stock_expected, "{context} {label}");
                assert_eq!(candidate, *candidate_expected, "{context} {label}");
            }
        }
    }
    assert_eq!(pairs, 10);
    eprintln!("PDF physical-object matrix: {pairs} paired observations");
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and one of BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn verified_archive_pdf_page_text_matches_stock() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let page = flate_page(ORDINARY_PAGE_CONTENT)?;
    let text_rule = rule(ORDINARY_PAGE_TEXT, "Text")?;
    let competing_rules = text_rule.clone() + &rule(ORDINARY_PAGE_CONTENT, "Stream")?;
    let stream_budget = page.len() + ORDINARY_PAGE_CONTENT.len();
    let boundary = page.len() + ORDINARY_PAGE_CONTENT.len() + ORDINARY_PAGE_TEXT.len();
    let exact = format!("MaxScanSize {boundary}\nAlertExceedsMax yes\n");
    let short = format!("MaxScanSize {}\nAlertExceedsMax yes\n", boundary - 1);
    let mut gaps = Vec::new();
    let mut mismatches = Vec::new();
    let mut pairs = 0;
    let mut exact_findings = 0;
    let mut incomplete = 0;
    for (generation, db, version) in verified_generations(root.path())? {
        let mut compare = |profile: &str,
                           rules: &str,
                           options: &str,
                           cases: &[(&str, &[u8], &str, &str)]|
         -> io::Result<()> {
            let context = format!("{generation} {profile}");
            fs::write(db.join("page-text.hdb"), rules)?;
            let inputs: Vec<_> = cases.iter().map(|(_, bytes, _, _)| *bytes).collect();
            let results = paired_scan(root.path(), &db, version, &context, options, &inputs)?;
            assert_eq!(results.len(), cases.len());
            for ((label, _, stock_expected, candidate_expected), (stock, candidate)) in
                cases.iter().zip(results)
            {
                pairs += 1;
                if stock != *stock_expected {
                    gaps.push(format!(
                        "{context} {label}: expected stock {stock_expected:?}, observed {stock:?}"
                    ));
                }
                if candidate != *candidate_expected {
                    mismatches.push(format!(
                        "{context} {label}: expected candidate {candidate_expected:?}, observed {candidate:?}"
                    ));
                } else if candidate == INCOMPLETE {
                    incomplete += 1;
                } else {
                    exact_findings += 1;
                }
                eprintln!("{context} {label}: stock {stock:?}, candidate {candidate:?}");
            }
            Ok(())
        };

        compare(
            "normalized-only",
            &text_rule,
            "ScanPDF yes\n",
            &[
                ("direct normalized text", ORDINARY_PAGE_TEXT, TEXT, TEXT),
                (
                    "direct decoded stream",
                    ORDINARY_PAGE_CONTENT,
                    MISS,
                    INCOMPLETE,
                ),
                ("ordinary page", &page, TEXT, TEXT),
            ],
        )?;
        // The local reference scans the decoded page stream before the normalized text.
        compare(
            "competing-stream",
            &competing_rules,
            "ScanPDF yes\n",
            &[
                (
                    "direct decoded stream",
                    ORDINARY_PAGE_CONTENT,
                    STREAM,
                    STREAM,
                ),
                ("ordinary page", &page, STREAM, STREAM),
            ],
        )?;
        compare(
            "parser-disabled",
            &competing_rules,
            "ScanPDF no\n",
            &[("ordinary page", &page, MISS, INCOMPLETE)],
        )?;
        compare(
            "decoded-stream-budget-exact",
            &competing_rules,
            &format!("MaxScanSize {stream_budget}\nAlertExceedsMax yes\n"),
            &[("ordinary page", &page, STREAM, STREAM)],
        )?;
        compare(
            "decoded-stream-budget-short",
            &competing_rules,
            &format!("MaxScanSize {}\nAlertExceedsMax yes\n", stream_budget - 1),
            &[("ordinary page", &page, SCAN_SIZE, INCOMPLETE)],
        )?;
        // The local page-text reference charges the root, decoded stream, and normalized text.
        // The full-feed measurements must demonstrate that the same boundary applies here.
        compare(
            "normalized-budget-exact",
            &text_rule,
            &exact,
            &[("ordinary page", &page, TEXT, INCOMPLETE)],
        )?;
        compare(
            "normalized-budget-short",
            &text_rule,
            &short,
            &[("ordinary page", &page, SCAN_SIZE, INCOMPLETE)],
        )?;
        compare(
            "normalized-budget-heuristic-precedence",
            &text_rule,
            &format!("{exact}HeuristicScanPrecedence yes\n"),
            &[("ordinary page", &page, SCAN_SIZE, INCOMPLETE)],
        )?;
        compare(
            "normalized-budget-html-disabled",
            &text_rule,
            &format!("{exact}ScanHTML no\n"),
            &[("ordinary page", &page, TEXT, TEXT)],
        )?;
    }
    eprintln!(
        "PDF text matrix: {pairs} paired observations, {exact_findings} exact findings, {incomplete} incomplete results, {} stock applicability gaps, {} reply mismatches",
        gaps.len(),
        mismatches.len()
    );
    assert!(
        gaps.is_empty() && mismatches.is_empty(),
        "Stock applicability gaps: {gaps:?}, reply mismatches: {mismatches:?}"
    );
    assert_eq!((pairs, exact_findings, incomplete), (24, 12, 12));
    Ok(())
}
