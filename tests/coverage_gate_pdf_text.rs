//! Compare normalized PDF page text and decoded stream controls on both pinned feeds.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;
#[path = "common/pdf_page.rs"]
mod pdf_page;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use pdf_page::{ORDINARY_PAGE_CONTENT, ORDINARY_PAGE_TEXT, flate_page};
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
