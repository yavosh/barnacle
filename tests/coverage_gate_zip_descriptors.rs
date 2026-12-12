//! Compare raw ZIP metadata and member dispatch for ordinary data descriptors.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;
#[path = "common/zip.rs"]
mod zip;
#[path = "common/zip_descriptors.rs"]
mod zip_descriptors;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use zip_descriptors::{
    NOTE, receipt_archive, receipt_archive_without_marker, streaming_word_package, with_attachment,
};

const CHILD: &str = "stream: CoverageGate.ZipDescriptor.Child.UNOFFICIAL FOUND\0";
const HEADER: &str = "stream: CoverageGate.ZipDescriptor.Header.UNOFFICIAL FOUND\0";
const WORD_HEADER: &str = "stream: CoverageGate.ZipDescriptor.WordHeader.UNOFFICIAL FOUND\0";
const ENVELOPE: &str = "stream: CoverageGate.ZipDescriptor.Envelope.UNOFFICIAL FOUND\0";
const RECURSION: &str = "stream: Heuristics.Limits.Exceeded.MaxRecursion FOUND\0";

const REPORT_HEADERS: &str = concat!(
    "CoverageGate.ZipDescriptor.Header:CL_TYPE_ZIP:*:^receipt[.]txt$:0:0:0:0:*:*\n",
    "CoverageGate.ZipDescriptor.WordHeader:CL_TYPE_ZIP:*:^word/document[.]xml$:0:0:0:0:*:*\n",
);

fn rule(bytes: &[u8], name: &str) -> io::Result<String> {
    Ok(format!(
        "{}:{}:CoverageGate.ZipDescriptor.{name}\n",
        barnacle::hash_reader(bytes)?.md5_hex(),
        bytes.len()
    ))
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_zip_descriptors_follow_raw_and_directory_paths() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let streamed = receipt_archive(true)?;
    let without_marker = receipt_archive_without_marker()?;
    let raw_streamed = with_attachment(&streamed);
    let raw_regular = with_attachment(&receipt_archive(false)?);
    let word = streaming_word_package()?;
    let child = rule(NOTE, "Child")?;
    let competing = child.clone() + &rule(&raw_streamed, "Envelope")?;
    let mut count = 0;
    for (generation, db, version) in verified_generations(root.path())? {
        let hashes = db.join("zip-descriptors.hdb");
        let headers = db.join("zip-descriptors.cdb");
        let mut compare = |label: &str, options: &str, cases: &[(&str, &[u8], &str, &str)]| {
            let profile = format!("{generation} {label}");
            let inputs: Vec<_> = cases.iter().map(|(_, input, _, _)| *input).collect();
            let results = paired_scan(root.path(), &db, version, &profile, options, &inputs)?;
            assert_eq!(results.len(), cases.len(), "{profile}");
            for ((label, _, want_stock, want_candidate), (stock, candidate)) in
                cases.iter().zip(results)
            {
                eprintln!("{profile} {label}: stock {stock:?}, candidate {candidate:?}");
                assert_eq!(
                    (stock.as_str(), candidate.as_str()),
                    (*want_stock, *want_candidate),
                    "{profile} {label}"
                );
                count += 1;
            }
            Ok::<_, io::Error>(())
        };
        fs::write(&hashes, &child)?;
        compare(
            "child only",
            "ScanHTML no\n",
            &[
                ("descriptor ZIP", &streamed, CHILD, CHILD),
                (
                    "descriptor ZIP without marker",
                    &without_marker,
                    CHILD,
                    CHILD,
                ),
                ("raw descriptor", &raw_streamed, MISS, INCOMPLETE),
                ("raw regular header", &raw_regular, CHILD, CHILD),
            ],
        )?;
        fs::write(&headers, REPORT_HEADERS)?;
        compare(
            "local metadata before descriptor exclusion",
            "ScanHTML no\n",
            &[
                ("raw descriptor", &raw_streamed, HEADER, HEADER),
                ("normal directory", &streamed, CHILD, CHILD),
                ("streaming Word package", &word, WORD_HEADER, WORD_HEADER),
            ],
        )?;
        fs::write(&hashes, &competing)?;
        compare(
            "envelope precedes raw metadata",
            "ScanHTML no\n",
            &[("raw descriptor", &raw_streamed, ENVELOPE, ENVELOPE)],
        )?;
        fs::write(&hashes, &child)?;
        compare(
            "archive parsing disabled",
            "ScanArchive no\nScanHTML no\n",
            &[("raw descriptor", &raw_streamed, MISS, INCOMPLETE)],
        )?;
        compare(
            "raw view denied by recursion limit",
            "MaxRecursion 1\nAlertExceedsMax yes\nScanHTML no\n",
            &[("raw descriptor", &raw_streamed, RECURSION, INCOMPLETE)],
        )?;
    }
    assert_eq!(count, 20);
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_raw_zip_cutoff_and_window_replay() -> io::Result<()> {
    const WINDOW: usize = 128 * 1024;
    const POLICY_OFFSET: usize = 2048;
    const POLICY_TEXT: &[u8] = b"End of office appendix index";
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let appendix = receipt_archive(false)?;
    let report = |title: &[u8], zip_offset: usize| {
        let mut bytes =
            vec![b' '; (zip_offset + appendix.len()).max(POLICY_OFFSET + POLICY_TEXT.len())];
        bytes[..title.len()].copy_from_slice(title);
        bytes[POLICY_OFFSET..POLICY_OFFSET + POLICY_TEXT.len()].copy_from_slice(POLICY_TEXT);
        bytes[zip_offset..zip_offset + appendix.len()].copy_from_slice(&appendix);
        bytes
    };
    let early = report(b"Office report with a ZIP appendix", 1536);
    let late = report(b"Office report with a ZIP appendix", 4096);
    let replayed = report(b"Office report with a ZIP appendix", WINDOW - 4);
    let competing = report(b"Office report with an envelope rule", WINDOW - 4);
    let rules = rule(NOTE, "Child")? + &rule(&competing, "Envelope")?;
    let policy_hex: String = POLICY_TEXT
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let ignore =
        format!("1:{POLICY_OFFSET}:{policy_hex}:Appendix index:CL_TYPE_ANY:CL_TYPE_IGNORED\n");
    let expected = [
        ("before cutoff", early.as_slice(), CHILD, CHILD),
        ("after cutoff", late.as_slice(), MISS, INCOMPLETE),
        ("next window", replayed.as_slice(), CHILD, CHILD),
        (
            "competing envelope rule",
            competing.as_slice(),
            ENVELOPE,
            ENVELOPE,
        ),
    ];
    let inputs: Vec<_> = expected.iter().map(|(_, input, _, _)| *input).collect();
    for (generation, db, version) in verified_generations(root.path())? {
        fs::write(db.join("zip-cutoff.hdb"), &rules)?;
        fs::write(db.join("zip-cutoff.ftm"), &ignore)?;
        let profile = format!("{generation} raw ZIP cutoff and replay");
        let replies = paired_scan(
            root.path(),
            &db,
            version,
            &profile,
            "ScanHTML no\n",
            &inputs,
        )?;
        assert_eq!(replies.len(), expected.len(), "{profile}");
        for ((label, _, stock_expected, candidate_expected), (stock, candidate)) in
            expected.iter().zip(replies)
        {
            eprintln!("{profile} {label}: stock {stock:?}, candidate {candidate:?}");
            assert_eq!(
                (stock.as_str(), candidate.as_str()),
                (*stock_expected, *candidate_expected),
                "{profile} {label}"
            );
        }
    }
    Ok(())
}
