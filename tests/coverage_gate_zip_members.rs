//! Compare ordinary stored and deflated ZIP members on both pinned feeds.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;
#[path = "common/zip.rs"]
mod zip;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;

const NOTE: &[u8] = b"stationery delivery confirmed on Friday";
const SCHEDULE: &[u8] = b"the next staff meeting begins at two";
const UNRELATED: &[u8] = b"the office opens at nine every Monday";
const TINY: &[u8] = b"notes";

const MEMBER: &str = "stream: CoverageGate.ZipMember.Note.UNOFFICIAL FOUND\0";
const SCHEDULE_FOUND: &str = "stream: CoverageGate.ZipMember.Schedule.UNOFFICIAL FOUND\0";
const SCAN_SIZE: &str = "stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND\0";
const SCAN_OPTIONS: &str = "ScanHTML no\nAlertExceedsMax yes\n";

fn rule(bytes: &[u8], name: &str) -> io::Result<String> {
    Ok(format!(
        "{}:{}:CoverageGate.ZipMember.{name}\n",
        barnacle::hash_reader(bytes)?.md5_hex(),
        bytes.len()
    ))
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_zip_member_admission_matches_stock() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let archive = |bytes, deflate| zip::zip(&[("note.txt", bytes)], deflate, false, false);
    let stored = archive(NOTE, false)?;
    let deflated = archive(NOTE, true)?;
    let unrelated_stored = archive(UNRELATED, false)?;
    let unrelated_deflated = archive(UNRELATED, true)?;
    let tiny_stored = archive(TINY, false)?;
    let tiny_deflated = archive(TINY, true)?;
    let ordered = |first, second, deflate| {
        zip::zip(
            &[("first.txt", first), ("second.txt", second)],
            deflate,
            false,
            false,
        )
    };
    let note_first_stored = ordered(NOTE, SCHEDULE, false)?;
    let note_first_deflated = ordered(NOTE, SCHEDULE, true)?;
    let schedule_first_stored = ordered(SCHEDULE, NOTE, false)?;
    let schedule_first_deflated = ordered(SCHEDULE, NOTE, true)?;
    let child = rule(NOTE, "Note")?;
    let competing = child.clone()
        + &rule(SCHEDULE, "Schedule")?
        + &rule(&stored, "Envelope")?
        + &rule(&deflated, "Envelope")?
        + &rule(TINY, "Tiny")?;

    let mut pairs = 0;
    let mut mismatches = Vec::new();
    for (generation, db, version) in verified_generations(root.path())? {
        let mut compare = |profile: &str, options: &str, cases: &[(&str, &[u8], &str, &str)]| {
            let context = format!("{generation} {profile}");
            let inputs: Vec<_> = cases.iter().map(|(_, bytes, _, _)| *bytes).collect();
            let replies = paired_scan(root.path(), &db, version, &context, options, &inputs)?;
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
            Ok::<_, io::Error>(())
        };

        let hdb = db.join("zip-members.hdb");
        fs::write(&hdb, &competing)?;
        compare(
            "competing-child-and-envelope",
            SCAN_OPTIONS,
            &[
                ("stored note", &stored, MEMBER, MEMBER),
                ("deflated note", &deflated, MEMBER, MEMBER),
                ("unrelated stored note", &unrelated_stored, MISS, INCOMPLETE),
                (
                    "unrelated deflated note",
                    &unrelated_deflated,
                    MISS,
                    INCOMPLETE,
                ),
                ("tiny stored note", &tiny_stored, MISS, INCOMPLETE),
                ("tiny deflated note", &tiny_deflated, MISS, INCOMPLETE),
                ("stored note first", &note_first_stored, MEMBER, MEMBER),
                ("deflated note first", &note_first_deflated, MEMBER, MEMBER),
                (
                    "stored schedule first",
                    &schedule_first_stored,
                    SCHEDULE_FOUND,
                    SCHEDULE_FOUND,
                ),
                (
                    "deflated schedule first",
                    &schedule_first_deflated,
                    SCHEDULE_FOUND,
                    SCHEDULE_FOUND,
                ),
            ],
        )?;

        fs::write(&hdb, &child)?;
        for (method, bytes) in [("stored", &stored), ("deflated", &deflated)] {
            let budget = bytes.len() + NOTE.len();
            compare(
                "exact-scan-budget",
                &format!("{SCAN_OPTIONS}MaxScanSize {budget}\n"),
                &[(method, bytes, MEMBER, MEMBER)],
            )?;
            compare(
                "short-scan-budget",
                &format!("{SCAN_OPTIONS}MaxScanSize {}\n", budget - 1),
                &[(method, bytes, SCAN_SIZE, INCOMPLETE)],
            )?;
        }
    }
    eprintln!("ZIP member matrix: {pairs} paired observations");
    assert!(mismatches.is_empty(), "Reply mismatches: {mismatches:?}");
    assert_eq!(pairs, 28);
    Ok(())
}
