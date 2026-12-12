//! Compare text and regex limit boundaries under the verified coverage gate profiles.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use md5::{Digest, Md5};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;

const HTML: &[u8] = b"<html><p>HELLO<b>Planet</b></p></html>";
const SCRIPT: &[u8] = b"DocUMent     Key";
const REGEX: &[u8] = b"ledger credit";
const CLEAN: &[u8] = b"ordinary office receipt";

const HTML_FOUND: &str = "stream: CoverageGate.HtmlView.UNOFFICIAL FOUND\0";
const SCRIPT_FOUND: &str = "stream: CoverageGate.NormalizedHash.UNOFFICIAL FOUND\0";
const REGEX_FOUND: &str = "stream: CoverageGate.LedgerRegex.UNOFFICIAL FOUND\0";

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and one of BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn verified_archive_text_limits_match_stock() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let root = root.path();
    let normalized = b"document key";
    let digest: String = Md5::digest(normalized)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let html_options =
        |html: usize, no_tags: usize| format!("MaxHTMLNormalize {html}\nMaxHTMLNoTags {no_tags}\n");
    // Each reduced limit changes one option from a profile where each positive matches.
    // The PCRE pattern has a single fixed-length alternation, not a costly backtracking loop.
    let all = [
        ("HTML", HTML, HTML_FOUND),
        ("script", SCRIPT, SCRIPT_FOUND),
        ("regex", REGEX, REGEX_FOUND),
        ("ordinary miss", CLEAN, MISS),
    ];
    let profiles = [
        ("baseline", String::new(), all.as_slice()),
        (
            "html-exact",
            html_options(HTML.len(), HTML.len()),
            &[("HTML", HTML, HTML_FOUND)],
        ),
        (
            "html-normalize-below",
            html_options(HTML.len() - 1, HTML.len()),
            &[("HTML", HTML, MISS)],
        ),
        (
            "html-no-tags-below",
            html_options(HTML.len(), HTML.len() - 1),
            &[("HTML", HTML, MISS)],
        ),
        (
            "script-exact",
            format!("MaxScriptNormalize {}\n", SCRIPT.len()),
            &[("script", SCRIPT, SCRIPT_FOUND)],
        ),
        (
            "script-below",
            format!("MaxScriptNormalize {}\n", SCRIPT.len() - 1),
            &[("script", SCRIPT, MISS)],
        ),
        (
            "pcre-size-exact",
            format!("PCREMaxFileSize {}\n", REGEX.len()),
            &[("regex", REGEX, REGEX_FOUND)],
        ),
        (
            "pcre-size-below",
            format!("PCREMaxFileSize {}\n", REGEX.len() - 1),
            &[("regex", REGEX, MISS)],
        ),
        (
            "pcre-match-limit",
            "PCREMatchLimit 1\n".into(),
            &[("regex", REGEX, MISS)],
        ),
        (
            "pcre-depth-limit",
            "PCRERecMatchLimit 1\n".into(),
            &[("regex", REGEX, MISS)],
        ),
    ];

    let mut gaps = Vec::new();
    let mut mismatches = Vec::new();
    let mut pairs = 0;
    let mut incomplete = 0;
    for (generation, db, version) in verified_generations(root)? {
        fs::write(
            db.join("view.ndb"),
            "CoverageGate.HtmlView:3:*:68656c6c6f20706c616e6574\n\
             CoverageGate.NormalizeProbe:7:EOF-8:526f62696e\n",
        )?;
        fs::write(
            db.join("normalized.hdb"),
            format!(
                "{digest}:{}:CoverageGate.NormalizedHash\n",
                normalized.len()
            ),
        )?;
        fs::write(
            db.join("ledger.ldb"),
            "CoverageGate.LedgerRegex;Engine:81-255,Target:0;1;6c6564676572;0/ledger (credit|debit)/\n",
        )?;
        for (profile, options, cases) in &profiles {
            let context = format!("{generation} {profile}");
            let inputs: Vec<_> = cases.iter().map(|(_, bytes, _)| *bytes).collect();
            let results = paired_scan(root, &db, version, &context, options, &inputs)?;
            for ((label, _, expected), (stock, candidate)) in cases.iter().zip(results) {
                pairs += 1;
                if stock != *expected {
                    gaps.push(format!(
                        "{context} {label}: expected stock {expected:?}, observed {stock:?}"
                    ));
                }
                if candidate == INCOMPLETE {
                    incomplete += 1;
                } else if candidate == MISS || candidate != stock {
                    mismatches.push(format!(
                        "{context} {label}: stock {stock:?}, candidate {candidate:?}"
                    ));
                }
                eprintln!("{context} {label}: stock {stock:?}, candidate {candidate:?}");
            }
        }
    }
    eprintln!(
        "Text limit matrix: {pairs} paired observations, {incomplete} incomplete results, {} stock applicability gaps, {} reply mismatches",
        gaps.len(),
        mismatches.len()
    );
    assert!(
        gaps.is_empty() && mismatches.is_empty(),
        "Stock applicability gaps: {gaps:?}; reply mismatches: {mismatches:?}"
    );
    Ok(())
}
