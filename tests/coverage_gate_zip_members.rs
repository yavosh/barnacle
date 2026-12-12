//! Compare ordinary ZIP members across supported compression methods on both pinned feeds.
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
const LEDGER_ZIP: &[u8] = include_bytes!("fixtures/zip/ledger-deflate64.zip");

const METHODS: [(&str, u16); 4] = [
    ("stored", 0),
    ("Deflate", 8),
    ("Deflate64", 9),
    ("BZIP2", 12),
];

const LEDGER: &str = "stream: CoverageGate.ZipMember.Ledger.UNOFFICIAL FOUND\0";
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

struct MemberCases {
    method: &'static str,
    note: Vec<u8>,
    streamed_note: Vec<u8>,
    unrelated: Vec<u8>,
    tiny: Vec<u8>,
    note_first: Vec<u8>,
    schedule_first: Vec<u8>,
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_zip_member_admission_matches_stock() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let mut archives = Vec::new();
    let child = rule(NOTE, "Note")?;
    let mut competing = child.clone() + &rule(SCHEDULE, "Schedule")? + &rule(TINY, "Tiny")?;
    for (name, method) in METHODS {
        let single = |bytes| zip::zip_with_method(&[("note.txt", bytes)], method, false, false);
        let ordered = |first, second| {
            zip::zip_with_method(
                &[("first.txt", first), ("second.txt", second)],
                method,
                false,
                false,
            )
        };
        let note = single(NOTE)?;
        let streamed_note = zip::zip_with_method(&[("note.txt", NOTE)], method, true, false)?;
        competing.push_str(&rule(&note, "Envelope")?);
        competing.push_str(&rule(&streamed_note, "Envelope")?);
        archives.push(MemberCases {
            method: name,
            note,
            streamed_note,
            unrelated: single(UNRELATED)?,
            tiny: single(TINY)?,
            note_first: ordered(NOTE, SCHEDULE)?,
            schedule_first: ordered(SCHEDULE, NOTE)?,
        });
    }
    // Match the source text of the ordinary 7-Zip Deflate64 ledger.
    let mut ledger = String::new();
    for _ in 0..2 {
        for row in 0..1500 {
            use std::fmt::Write as _;
            writeln!(ledger, "Report {row:04}: Unit {:08}", row * 65537 % 948283).unwrap();
        }
    }
    competing.push_str(&rule(ledger.as_bytes(), "Ledger")?);
    let nested_ledger = zip::zip(&[("ledger.zip", LEDGER_ZIP)], true, true, false)?;
    competing.push_str(&rule(LEDGER_ZIP, "Envelope")?);
    competing.push_str(&rule(&nested_ledger, "Envelope")?);

    let mut pairs = 0;
    let mut mismatches = Vec::new();
    for (generation, db, version) in verified_generations(root.path())? {
        let mut compare = |profile: &str, options: &str, cases: &[(String, &[u8], &str, &str)]| {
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
        let mut cases: Vec<(_, &[u8], _, _)> = Vec::new();
        for archive in &archives {
            for (label, bytes, stock, candidate) in [
                ("note", &archive.note, MEMBER, MEMBER),
                ("descriptor note", &archive.streamed_note, MEMBER, MEMBER),
                ("unrelated note", &archive.unrelated, MISS, INCOMPLETE),
                ("tiny note", &archive.tiny, MISS, INCOMPLETE),
                ("note first", &archive.note_first, MEMBER, MEMBER),
                (
                    "schedule first",
                    &archive.schedule_first,
                    SCHEDULE_FOUND,
                    SCHEDULE_FOUND,
                ),
            ] {
                cases.push((
                    format!("{} {label}", archive.method),
                    bytes,
                    stock,
                    candidate,
                ));
            }
        }
        cases.push(("7-Zip Deflate64 ledger".into(), LEDGER_ZIP, LEDGER, LEDGER));
        cases.push((
            "nested Deflate64 ledger".into(),
            &nested_ledger,
            LEDGER,
            LEDGER,
        ));
        compare("competing-child-and-envelope", SCAN_OPTIONS, &cases)?;

        fs::write(&hdb, &child)?;
        for archive in &archives {
            let bytes = &archive.note;
            let budget = bytes.len() + NOTE.len();
            compare(
                "exact-scan-budget",
                &format!("{SCAN_OPTIONS}MaxScanSize {budget}\n"),
                &[(archive.method.into(), bytes, MEMBER, MEMBER)],
            )?;
            compare(
                "short-scan-budget",
                &format!("{SCAN_OPTIONS}MaxScanSize {}\n", budget - 1),
                &[(archive.method.into(), bytes, SCAN_SIZE, INCOMPLETE)],
            )?;
        }
    }
    eprintln!("ZIP member matrix: {pairs} paired observations");
    assert!(mismatches.is_empty(), "Reply mismatches: {mismatches:?}");
    assert_eq!(pairs, 68);
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_encrypted_zip_omission_blocks_later_findings() -> io::Result<()> {
    const ARCHIVE: &[u8] = include_bytes!("fixtures/zip/mixed-encryption.zip");
    const PLAIN: &[u8] = b"Quarterly statement from accounting.";
    const ENCRYPTED: &str = "stream: CoverageGate.ZipMember.EncryptedHeader.UNOFFICIAL FOUND\0";
    const RECEIPT: &str = "stream: CoverageGate.ZipMember.Receipt.UNOFFICIAL FOUND\0";
    const ENVELOPE: &str = "stream: CoverageGate.ZipMember.Envelope.UNOFFICIAL FOUND\0";
    const HEADER_RULE: &str =
        "CoverageGate.ZipMember.EncryptedHeader:CL_TYPE_ZIP:*:^packing-note[.]txt$:*:*:1:1:*:*\n";

    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let child = rule(PLAIN, "Receipt")?;
    let outer = rule(ARCHIVE, "Envelope")?;
    let competing_hashes = child.clone() + &outer;
    let mut pairs = 0;
    for (generation, db, version) in verified_generations(root.path())? {
        let hashes = db.join("zip-encryption.hdb");
        let headers = db.join("zip-encryption.cdb");
        for (label, rules, options, header, want_stock, want_candidate) in [
            (
                "later child",
                competing_hashes.as_str(),
                "",
                false,
                RECEIPT,
                INCOMPLETE,
            ),
            (
                "archive hash",
                outer.as_str(),
                "",
                false,
                ENVELOPE,
                INCOMPLETE,
            ),
            (
                "earlier encrypted metadata",
                child.as_str(),
                "",
                true,
                ENCRYPTED,
                ENCRYPTED,
            ),
            (
                "parser disabled",
                competing_hashes.as_str(),
                "ScanArchive no\n",
                false,
                ENVELOPE,
                ENVELOPE,
            ),
        ] {
            fs::write(&hashes, rules)?;
            if header {
                fs::write(&headers, HEADER_RULE)?;
            }
            let profile = format!("{generation} {label}");
            let results = paired_scan(root.path(), &db, version, &profile, options, &[ARCHIVE])?;
            assert_eq!(results.len(), 1);
            let (stock, candidate) = &results[0];
            eprintln!("{profile}: stock {stock:?}, candidate {candidate:?}");
            assert_eq!(
                (stock.as_str(), candidate.as_str()),
                (want_stock, want_candidate),
                "{profile}"
            );
            if header {
                fs::remove_file(&headers)?;
            }
            pairs += 1;
        }
    }
    assert_eq!(pairs, 8);
    Ok(())
}
