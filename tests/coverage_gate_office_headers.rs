//! Compare OOXML header rules on both pinned feeds.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;

const DOCX: &[u8] = include_bytes!("fixtures/ooxml/report.docx");
const XLSX: &[u8] = include_bytes!("fixtures/ooxml/report.xlsx");
const PPTX: &[u8] = include_bytes!("fixtures/ooxml/report.pptx");
const CORE: &str = "^docProps/core[.]xml$";

const WORD_FIRST: &str = "stream: CoverageGate.OfficeHeader.WordFirst.UNOFFICIAL FOUND\0";
const WORD_LAST: &str = "stream: CoverageGate.OfficeHeader.WordLast.UNOFFICIAL FOUND\0";
const SHEET: &str = "stream: CoverageGate.OfficeHeader.Sheet.UNOFFICIAL FOUND\0";
const SLIDE: &str = "stream: CoverageGate.OfficeHeader.Slide.UNOFFICIAL FOUND\0";
const GENERIC: &str = "stream: CoverageGate.OfficeHeader.GenericZip.UNOFFICIAL FOUND\0";
const ENVELOPE: &str = "stream: CoverageGate.OfficeHeader.Envelope.UNOFFICIAL FOUND\0";
const MAX_FILES: &str = "stream: Heuristics.Limits.Exceeded.MaxFiles FOUND\0";

// Whole-file hashes of the ordinary XML members used by the document-stage controls.
const MEMBER_RULES: &str = concat!(
    "6f8e0cdd2d9acee8886fe702cf9d6a81:2666:CoverageGate.OfficeHeader.WordMember\n",
    "1c614885aaa8b0a9b2d1e53a8b3a7faf:599:CoverageGate.OfficeHeader.SheetMember\n",
    "7a96fd2466d74ee0c38efce77a99865e:1698:CoverageGate.OfficeHeader.SlideMember\n",
);

fn header_rule(name: &str, file_type: &str, pattern: &str) -> String {
    format!("CoverageGate.OfficeHeader.{name}:{file_type}:*:{pattern}:*:*:0:*:*:*\n")
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_office_header_rules_match_stock() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let word = header_rule("WordFirst", "CL_TYPE_OOXML_WORD", CORE);
    let typed = word.clone()
        + &header_rule("Sheet", "CL_TYPE_OOXML_XL", CORE)
        + &header_rule("Slide", "CL_TYPE_OOXML_PPT", CORE)
        + &header_rule("WordLast", "CL_TYPE_OOXML_WORD", CORE);
    let filtered = word + &header_rule("Absent", "CL_TYPE_OOXML_XL", "^docProps/absent[.]xml$");
    let generic = header_rule("GenericZip", "CL_TYPE_ZIP", CORE);
    let generic_miss = header_rule("MissingZip", "CL_TYPE_ZIP", "^docProps/absent[.]xml$");
    let all_headers = typed + &generic;
    let mut envelopes = String::new();
    for package in [DOCX, XLSX, PPTX] {
        envelopes.push_str(&format!(
            "{}:{}:CoverageGate.OfficeHeader.Envelope\n",
            barnacle::hash_reader(package)?.md5_hex(),
            package.len()
        ));
    }
    let competing_hashes = envelopes.clone() + MEMBER_RULES;
    let envelope_cases = [
        ("Word", DOCX, ENVELOPE, INCOMPLETE),
        ("Excel", XLSX, ENVELOPE, INCOMPLETE),
        ("PowerPoint", PPTX, ENVELOPE, INCOMPLETE),
    ];

    let mut pairs = 0;
    let mut mismatches = Vec::new();
    for (generation, db, version) in verified_generations(root.path())? {
        let mut compare = |profile: &str,
                           headers: &str,
                           hashes: &str,
                           options: &str,
                           cases: &[(&str, &[u8], &str, &str)]|
         -> io::Result<()> {
            let context = format!("{generation} {profile}");
            fs::write(db.join("office-headers.cdb"), headers)?;
            let hdb = db.join("office-hashes.hdb");
            if !hashes.is_empty() {
                fs::write(&hdb, hashes)?;
            }
            let inputs: Vec<_> = cases.iter().map(|(_, bytes, _, _)| *bytes).collect();
            let replies = paired_scan(root.path(), &db, version, &context, options, &inputs)?;
            if !hashes.is_empty() {
                fs::remove_file(&hdb)?;
            }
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
            Ok(())
        };

        // Stock tries matching CDB rules from the same file in reverse load order.
        compare(
            "typed-headers-compete-with-hashes",
            &all_headers,
            &competing_hashes,
            "",
            &[
                ("last Word header", DOCX, WORD_LAST, INCOMPLETE),
                ("Excel header", XLSX, SHEET, INCOMPLETE),
                ("PowerPoint header", PPTX, SLIDE, INCOMPLETE),
                (
                    "plain office note",
                    b"ordinary inventory note",
                    MISS,
                    INCOMPLETE,
                ),
            ],
        )?;
        compare(
            "typed-header-and-misses",
            &filtered,
            "",
            "",
            &[
                ("single Word header", DOCX, WORD_FIRST, INCOMPLETE),
                ("missing Excel member name", XLSX, MISS, INCOMPLETE),
                (
                    "PowerPoint with only Word and Excel rules",
                    PPTX,
                    MISS,
                    INCOMPLETE,
                ),
            ],
        )?;
        compare(
            "generic-zip-rule-with-envelopes",
            &generic,
            &envelopes,
            "",
            &envelope_cases,
        )?;
        compare(
            "generic-zip-rule-only",
            &generic,
            "",
            "",
            &[
                ("Word", DOCX, GENERIC, INCOMPLETE),
                ("Excel", XLSX, GENERIC, INCOMPLETE),
                ("PowerPoint", PPTX, GENERIC, INCOMPLETE),
            ],
        )?;
        compare(
            "missing-generic-zip-member-name",
            &generic_miss,
            "",
            "",
            &[
                ("Word", DOCX, MISS, INCOMPLETE),
                ("Excel", XLSX, MISS, INCOMPLETE),
                ("PowerPoint", PPTX, MISS, INCOMPLETE),
            ],
        )?;
        compare(
            "archive-parser-disabled",
            &all_headers,
            &competing_hashes,
            "ScanArchive no\n",
            &envelope_cases,
        )?;
        compare(
            "archive-file-cap",
            &all_headers,
            "",
            "MaxFiles 1\nAlertExceedsMax yes\n",
            &[
                ("Word", DOCX, MAX_FILES, INCOMPLETE),
                ("Excel", XLSX, MAX_FILES, INCOMPLETE),
                ("PowerPoint", PPTX, MAX_FILES, INCOMPLETE),
            ],
        )?;
    }

    eprintln!("OOXML header matrix: {pairs} paired observations");
    assert!(mismatches.is_empty(), "Reply mismatches: {mismatches:?}");
    assert_eq!(pairs, 44);
    Ok(())
}
