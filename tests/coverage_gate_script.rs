//! Compare benign script normalization controls on both pinned feeds.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;

const SOURCE: &[u8] = b"DocUMent     Key";
const NORMALIZED: &[u8] = b"document key";
const UNRELATED: &[u8] = b"ordinary office receipt";

const VIEW: &str = "stream: CoverageGate.Script.Normalized.UNOFFICIAL FOUND\0";
const RAW: &str = "stream: CoverageGate.Script.Raw.UNOFFICIAL FOUND\0";
const SCAN_SIZE: &str = "stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND\0";

fn rule(bytes: &[u8], name: &str) -> io::Result<String> {
    Ok(format!(
        "{}:{}:CoverageGate.Script.{name}\n",
        barnacle::hash_reader(bytes)?.md5_hex(),
        bytes.len()
    ))
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_script_normalization_matches_stock() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let normalized = rule(NORMALIZED, "Normalized")?;
    let competing = normalized.clone() + &rule(SOURCE, "Raw")?;
    let budget = SOURCE.len() + NORMALIZED.len();
    let profiles = [
        (
            "normalized-only",
            &normalized,
            String::new(),
            &[(SOURCE, VIEW, VIEW), (UNRELATED, MISS, INCOMPLETE)][..],
        ),
        (
            "competing-raw",
            &competing,
            String::new(),
            &[(SOURCE, RAW, RAW)],
        ),
        (
            "html-disabled",
            &normalized,
            "ScanHTML no\n".into(),
            &[(SOURCE, MISS, INCOMPLETE)],
        ),
        (
            "exact-normalize-cap",
            &normalized,
            format!("MaxScriptNormalize {}\n", SOURCE.len()),
            &[(SOURCE, VIEW, VIEW)],
        ),
        (
            "short-normalize-cap",
            &normalized,
            format!("MaxScriptNormalize {}\n", SOURCE.len() - 1),
            &[(SOURCE, MISS, INCOMPLETE)],
        ),
        (
            "exact-scan-budget",
            &normalized,
            format!("MaxScanSize {budget}\nAlertExceedsMax yes\n"),
            &[(SOURCE, VIEW, VIEW)],
        ),
        (
            "short-scan-budget",
            &normalized,
            format!("MaxScanSize {}\nAlertExceedsMax yes\n", budget - 1),
            &[(SOURCE, SCAN_SIZE, INCOMPLETE)],
        ),
    ];

    let mut pairs = 0;
    let mut mismatches = Vec::new();
    for (generation, db, version) in verified_generations(root.path())? {
        // The text-limit control uses this unmatched ASCII rule to request a mapped view.
        fs::write(
            db.join("normalize-probe.ndb"),
            "CoverageGate.NormalizeProbe:7:EOF-8:526f62696e\n",
        )?;
        for (profile, rules, options, cases) in &profiles {
            let context = format!("{generation} {profile}");
            fs::write(db.join("script-normalization.hdb"), rules)?;
            let inputs: Vec<_> = cases.iter().map(|(bytes, _, _)| *bytes).collect();
            let replies = paired_scan(root.path(), &db, version, &context, options, &inputs)?;
            assert_eq!(replies.len(), cases.len(), "{context}");
            for (i, ((_, expected_stock, expected_candidate), (stock, candidate))) in
                cases.iter().zip(replies).enumerate()
            {
                pairs += 1;
                if stock != *expected_stock || candidate != *expected_candidate {
                    mismatches.push(format!(
                        "{context} #{i}: expected {expected_stock:?} / {expected_candidate:?}, observed {stock:?} / {candidate:?}"
                    ));
                }
                eprintln!("{context} #{i}: stock {stock:?}, candidate {candidate:?}");
            }
        }
    }
    eprintln!("Script normalization matrix: {pairs} paired observations");
    assert!(mismatches.is_empty(), "Reply mismatches: {mismatches:?}");
    assert_eq!(pairs, 16);
    Ok(())
}
