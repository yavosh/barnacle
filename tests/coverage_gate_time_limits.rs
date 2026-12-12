//! Compare time budgets on bounded, ordinary controls under the verified coverage gate.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;
#[allow(dead_code)]
#[path = "bytecode_reference/scalar.rs"]
mod scalar;
#[path = "common/zip.rs"]
mod zip;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;

const FINAL_NOTE: &[u8] = b"ordinary quarterly inventory summary";
const FINAL_FOUND: &str = "stream: CoverageGate.InventorySummary.UNOFFICIAL FOUND\0";
const TIME_ALERT: &str = "stream: Heuristics.Limits.Exceeded.MaxScanTime FOUND\0";
const RECEIPT: &[u8] = b"receipt";
const CLEAN: &[u8] = b"office catalog notes";

fn catalog() -> io::Result<Vec<u8>> {
    // Match the finite 512-page ZIP control in examples/object_reference.rs.
    // A separate final note provides a positive control for the generous scan budget.
    let page = b"Report with ordinary text and spaces.\n".repeat(100);
    let names: Vec<_> = (0..512).map(|i| format!("page-{i}.txt")).collect();
    let entries: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let data = if i == names.len() - 1 {
                FINAL_NOTE
            } else {
                page.as_slice()
            };
            (name.as_str(), data)
        })
        .collect();
    zip::zip(&entries, false, false, false)
}

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and one of BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn verified_archive_time_limits_match_stock() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let root = root.path();
    let archive = catalog()?;
    let bytecode_found = format!("stream: {} FOUND\0", scalar::NAME);
    let mut gaps = Vec::new();
    let mut mismatches = Vec::new();
    let mut pairs = 0;
    let mut incomplete = 0;
    for (generation, db, version) in verified_generations(root)? {
        fs::write(
            db.join("summary.hdb"),
            format!(
                "{}:{}:CoverageGate.InventorySummary\n",
                barnacle::hash_reader(FINAL_NOTE)?.md5_hex(),
                FINAL_NOTE.len()
            ),
        )?;
        let mut compare =
            |profile: &str, options: &str, cases: &[(&str, &[u8], &str)]| -> io::Result<()> {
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
                Ok(())
            };

        compare(
            "scan-generous",
            "MaxScanTime 5000\nAlertExceedsMax no\n",
            &[
                ("catalog", &archive, FINAL_FOUND),
                ("ordinary miss", CLEAN, MISS),
            ],
        )?;
        for (profile, options, expected) in [
            ("scan-short", "MaxScanTime 1\nAlertExceedsMax no\n", MISS),
            (
                "scan-short-alert",
                "MaxScanTime 1\nAlertExceedsMax yes\n",
                TIME_ALERT,
            ),
        ] {
            compare(profile, options, &[("catalog", &archive, expected)])?;
        }

        // Reuse only the existing local, harmless bounded counter programs.
        // The same long program must finish with the generous budget and miss with 1 ms.
        fs::write(db.join("receipt.cbc"), scalar::counted_loop(3_000_000))?;
        compare(
            "bytecode-generous",
            "BytecodeUnsigned yes\nBytecodeTimeout 2000\n",
            &[("receipt", RECEIPT, &bytecode_found)],
        )?;
        compare(
            "bytecode-short-long-loop",
            "BytecodeUnsigned yes\nBytecodeTimeout 1\n",
            &[("receipt", RECEIPT, MISS)],
        )?;
        fs::write(db.join("receipt.cbc"), scalar::counted_loop(8))?;
        compare(
            "bytecode-short-small-loop",
            "BytecodeUnsigned yes\nBytecodeTimeout 1\n",
            &[("receipt", RECEIPT, &bytecode_found)],
        )?;
    }
    eprintln!(
        "Time limit matrix: {pairs} paired observations, {incomplete} incomplete results, {} stock applicability gaps, {} reply mismatches",
        gaps.len(),
        mismatches.len()
    );
    // Machine timing can vary. If stock does not demonstrate the expected budget effect,
    // this run is not qualification evidence even when the candidate stays incomplete.
    assert!(
        gaps.is_empty() && mismatches.is_empty(),
        "Stock applicability gaps: {gaps:?}; reply mismatches: {mismatches:?}"
    );
    Ok(())
}
