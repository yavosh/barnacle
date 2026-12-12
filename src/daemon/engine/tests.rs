use super::*;
use barnacle::body::ObjectContext;
use md5::{Digest, Md5};
use sha2::Sha256;

#[path = "../../../tests/common/cud.rs"]
mod cud_fixture;
mod document_precedence;
#[path = "../../../tests/common/ole_mso.rs"]
mod ole_mso;
#[path = "../../../tests/common/ole_package.rs"]
mod ole_package;
#[path = "../../../tests/common/pdf_page.rs"]
mod pdf_page;
#[path = "../../../tests/common/pe.rs"]
pub(super) mod pe;
#[path = "../../../tests/common/pe_import.rs"]
mod pe_import;
#[path = "../../../examples/compat_oracle/daemon.rs"]
mod stock;
#[path = "../../../tests/common/zip.rs"]
mod zip;

struct Fixture {
    root: tempfile::TempDir,
    config: Config,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("db");
        fs::create_dir(&dir).unwrap();
        let config = Config {
            database_directory: dir,
            temporary_directory: root.path().to_owned(),
            ..Config::default()
        };
        Self { root, config }
    }

    fn write(&self, name: &str, value: impl AsRef<[u8]>) {
        fs::write(self.config.database_directory.join(name), value).unwrap();
    }
}

fn rule(payload: &[u8], name: &str) -> String {
    let digest: String = Md5::digest(payload)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{digest}:{}:{name}\n", payload.len())
}

#[test]
fn scan_time_expiry_does_not_return_skipped() {
    let bytes = b"warehouse receipt";
    for alert_exceeds_max in [false, true] {
        for allowlist in [false, true] {
            let mut f = Fixture::new();
            f.config.max_scan_time = Duration::from_millis(1);
            f.config.objects.alert_exceeds_max = alert_exceeds_max;
            f.write("receipt.ndb", "Receipt:0:*:72656365697074\n");
            if allowlist {
                f.write("local.fp", rule(b"unrelated note", "Unrelated"));
            }
            let generation = Generation::load(&f.config).unwrap();
            let result = generation.scan_prepared(
                bytes.len() as u64,
                None,
                || Ok(()),
                |_| {},
                |visit| {
                    // Wait after the scan deadline is set and before traversal starts.
                    std::thread::sleep(Duration::from_millis(2));
                    visit(bytes)
                },
            );
            if !alert_exceeds_max || allowlist {
                assert!(matches!(result, Ok(ScanResult::Incomplete)));
            } else {
                assert!(matches!(
                    result,
                    Ok(ScanResult::Found(hit)) if hit.name == Limit::MaxScanTime.signature()
                ));
            }
        }
    }
}

#[test]
fn scan_time_policy_preserves_cancellation_errors() {
    let bytes = b"warehouse receipt";
    let mut f = Fixture::new();
    f.config.max_scan_time = Duration::from_millis(1);
    f.config.objects.alert_exceeds_max = true;
    f.write("receipt.ndb", "Receipt:0:*:72656365697074\n");
    f.write("local.fp", rule(b"unrelated note", "Unrelated"));
    let generation = Generation::load(&f.config).unwrap();
    for kind in [io::ErrorKind::TimedOut, io::ErrorKind::Interrupted] {
        let mut checks = 0;
        let result = generation.scan_prepared(
            bytes.len() as u64,
            None,
            || {
                checks += 1;
                if checks == 1 {
                    Ok(())
                } else {
                    Err(kind.into())
                }
            },
            |_| {},
            |visit| {
                // Cancellation must propagate even if the scan deadline has expired.
                std::thread::sleep(Duration::from_millis(2));
                visit(bytes)
            },
        );
        assert!(matches!(result, Err(error) if error.kind() == kind));
        assert!(checks > 1);
    }
}

fn unqualified_observation(result: &TraversalResult) -> bool {
    result.deferred_finding
        || result.limit_reached
        || result.skipped_object
        || result.handler_omission
        || result.consumed_stop
        || !result.stage_evidence.receipts_accounted()
        || result
            .stage_evidence
            .entries()
            .any(|entry| entry.outcome == objects::StageOutcome::Incomplete)
        || result.encountered_types.iter().any(|&kind| {
            matches!(
                kind,
                "CL_TYPE_PDF"
                    | "CL_TYPE_XDP"
                    | "CL_TYPE_XML_WORD"
                    | "CL_TYPE_XML_XL"
                    | "CL_TYPE_XML_HWP"
                    | "CL_TYPE_MSOLE2"
                    | "CL_TYPE_HWPOLE2"
                    | "CL_TYPE_OOXML_WORD"
                    | "CL_TYPE_OOXML_XL"
                    | "CL_TYPE_OOXML_PPT"
                    | "CL_TYPE_OOXML_HWP"
            )
        })
}

// Keep exact matcher qualification separate from archive-generation publication policy.
fn qualified_finding(db: &Generation, payload: &[u8]) -> io::Result<Option<String>> {
    let mut observed = None;
    let public = db.scan_checked_observed(
        payload,
        || Ok(()),
        |result| {
            let internal = match &result.verdict {
                Verdict::Found(name) => Ok(Some(name.clone())),
                Verdict::Miss if result.limit_reached => {
                    Err("traversal limit prevented a complete miss")
                }
                Verdict::Miss if result.skipped_object => {
                    Err("skipped object prevented a complete miss")
                }
                Verdict::Miss if result.handler_omission => {
                    Err("handler omission prevented a complete miss")
                }
                Verdict::Miss if !result.finished => Err("traversal stopped before finalization"),
                Verdict::Miss => Ok(None),
                Verdict::Incomplete => Err("incomplete traversal"),
                Verdict::Handlers { .. } => Err("unresolved handler rules"),
                Verdict::Skipped => Err("skipped traversal"),
            };
            observed = Some((internal, unqualified_observation(result)));
        },
    )?;
    let (internal, unqualified) =
        observed.ok_or_else(|| io::Error::other("verified control did not reach traversal"))?;
    let public = match public {
        ScanResult::Found(hit) => Some(hit.name),
        ScanResult::Incomplete => None,
        ScanResult::Clean => panic!("verified control unexpectedly qualified"),
        ScanResult::Skipped => panic!("verified control skipped"),
    };
    let expected_public = if unqualified {
        None
    } else {
        internal.as_ref().ok().and_then(|name| name.as_deref())
    };
    assert_eq!(public.as_deref(), expected_public);
    internal.map_err(|reason| io::Error::other(format!("unqualified verified control: {reason}")))
}

#[test]
fn archive_coverage_policy_preserves_confirmed_findings_and_fails_closed() -> io::Result<()> {
    let mut f = Fixture::new();
    f.config.detect_pua = true;
    f.config.objects.heuristic_scan_precedence = false;
    f.config.objects.alert_exceeds_max = true;
    f.config.objects.max_files = 1;
    let receipt = b"warehouse receipt";
    let review = b"ordinary review note";
    let ignored = b"OggS harmless notes";
    f.write("receipt.hdb", rule(receipt, "Receipt"));
    f.write(
        "review.ndb",
        "PUA.Local.Review:0:*:6f7264696e61727920726576696577206e6f7465\n",
    );
    let mut db = Generation::load(&f.config)?;
    let archive = zip::zip(&[("note.txt", b"harmless note")], false, false, false)?;
    assert!(
        matches!(db.scan_checked(review.as_slice(), || Ok(()))?, ScanResult::Found(hit) if hit.name == "PUA.Local.Review.UNOFFICIAL")
    );
    assert!(matches!(
        db.scan_checked(ignored.as_slice(), || Ok(()))?,
        ScanResult::Skipped
    ));
    assert!(
        matches!(db.scan_checked(archive.as_slice(), || Ok(()))?, ScanResult::Found(hit) if hit.name == Limit::MaxFiles.signature())
    );

    // Simulate the stricter archive publication policy without using an official fixture.
    db.has_archive = true;
    for bytes in [
        review.as_slice(),
        ignored.as_slice(),
        archive.as_slice(),
        b"unmatched text",
    ] {
        assert!(matches!(
            db.scan_checked(bytes, || Ok(()))?,
            ScanResult::Incomplete
        ));
    }
    assert!(
        matches!(db.scan_checked(receipt.as_slice(), || Ok(()))?, ScanResult::Found(hit) if hit.name == "Receipt.UNOFFICIAL")
    );
    assert!(matches!(
        db.scan_checked(b"tiny".as_slice(), || Ok(()))?,
        ScanResult::Skipped
    ));
    assert_eq!(
        qualified_finding(&db, receipt)?.as_deref(),
        Some("Receipt.UNOFFICIAL")
    );
    assert_eq!(qualified_finding(&db, b"unmatched text")?, None);
    assert!(qualified_finding(&db, ignored).is_err());
    assert!(qualified_finding(&db, b"tiny").is_err());

    f.config.objects.alert_exceeds_max = false;
    let mut db = Generation::load(&f.config)?;
    db.has_archive = true;
    assert!(qualified_finding(&db, archive.as_slice()).is_err());
    Ok(())
}

#[test]
fn archive_traversal_evidence_records_earlier_skips_and_stops() -> io::Result<()> {
    let f = Fixture::new();
    let note = b"ordinary expense note";
    let receipt = b"office stationery receipt";
    let tiny = b"notes";
    f.write("receipt.hdb", rule(receipt, "Receipt"));
    let mut db = Generation::load(&f.config)?;
    let plain = zip::zip(&[("note.txt", note)], true, false, false)?;
    let skipped_miss = zip::zip(
        &[("tiny.txt", tiny), ("note.txt", note)],
        true,
        false,
        false,
    )?;
    let found = zip::zip(
        &[("note.txt", note), ("receipt.txt", receipt)],
        true,
        false,
        false,
    )?;
    let skipped_found = zip::zip(
        &[("tiny.txt", tiny), ("receipt.txt", receipt)],
        true,
        false,
        false,
    )?;
    let early_found = zip::zip(
        &[("receipt.txt", receipt), ("tiny.txt", tiny)],
        true,
        false,
        false,
    )?;
    for official in [false, true] {
        // Simulate archive publication policy using only harmless local rules.
        db.has_archive = official;
        for (bytes, expected_skip, expected_finished) in [
            (plain.as_slice(), false, true),
            (skipped_miss.as_slice(), true, true),
            (found.as_slice(), false, false),
            (skipped_found.as_slice(), true, false),
            (early_found.as_slice(), false, false),
        ] {
            let result = db.scan_checked_observed(
                bytes,
                || Ok(()),
                |result| {
                    assert_eq!(result.skipped_object, expected_skip);
                    assert_eq!(result.finished, expected_finished);
                    assert!(!result.limit_reached);
                    assert!(!result.deferred_finding);
                    if expected_finished {
                        assert_eq!(result.verdict, Verdict::Miss);
                    } else {
                        assert_eq!(result.verdict, Verdict::Found("Receipt.UNOFFICIAL".into()));
                    }
                },
            )?;
            if expected_finished || (official && expected_skip) {
                assert!(matches!(result, ScanResult::Incomplete));
            } else {
                assert!(
                    matches!(result, ScanResult::Found(hit) if hit.name == "Receipt.UNOFFICIAL")
                );
            }
        }
    }
    Ok(())
}

#[test]
fn archive_finding_requires_the_applicable_before_raw_stage() -> io::Result<()> {
    let fixture = Fixture::new();
    let note = b"warehouse receipt";
    fixture.write("receipt.hdb", rule(note, "Receipt"));
    let ordinary = Generation::load(&fixture.config)?;
    fixture.write("receipt.sdb", "SelfReceipt:0:*:50617065722e:213\n");
    let mut early = Generation::reload(&fixture.config)?;
    early.has_archive = true;
    let result = early.scan_checked_observed(
        note.as_slice(),
        || Ok(()),
        |result| {
            assert_eq!(result.verdict, Verdict::Found("Receipt.UNOFFICIAL".into()));
            // The early raw winner lacks the dispatch required by the ordinary profile.
            assert!(!precedence::permits_finding(&ordinary, result));
        },
    )?;
    assert!(matches!(result, ScanResult::Found(hit) if hit.name == "Receipt.UNOFFICIAL"));
    Ok(())
}

#[test]
fn archive_finding_requires_catalog_and_member_evidence() -> io::Result<()> {
    let fixture = Fixture::new();
    let note = b"warehouse receipt";
    let mut archive = zip::zip(&[("note.txt", note)], false, false, false)?;
    let directory = archive
        .windows(4)
        .position(|bytes| bytes == b"PK\x01\x02")
        .unwrap();
    let uncatalogued = &archive[..directory];
    fixture.write(
        "receipt.hdb",
        rule(note, "Receipt") + &rule(uncatalogued, "Envelope"),
    );
    let mut db = Generation::load(&fixture.config)?;
    db.has_archive = true;
    assert!(
        matches!(db.scan_checked(archive.as_slice(), || Ok(()))?, ScanResult::Found(hit)
            if hit.name == "Receipt.UNOFFICIAL")
    );
    let result = db.scan_checked_observed(
        uncatalogued,
        || Ok(()),
        |result| assert_eq!(result.verdict, Verdict::Found("Envelope.UNOFFICIAL".into())),
    )?;
    assert!(matches!(result, ScanResult::Incomplete));

    // Keep the note intact and change the local checksum.
    archive[14] ^= 1;
    let result = db.scan_checked_observed(
        archive.as_slice(),
        || Ok(()),
        |result| assert_eq!(result.verdict, Verdict::Found("Receipt.UNOFFICIAL".into())),
    )?;
    assert!(matches!(result, ScanResult::Incomplete));
    Ok(())
}

#[test]
fn archive_finding_requires_raw_type_preparation_for_profile() -> io::Result<()> {
    let fixture = Fixture::new();
    let note = b"warehouse receipt";
    fixture.write("receipt.hdb", rule(note, "Receipt"));
    let mut builtin = Generation::load(&fixture.config)?;
    builtin.has_archive = true;
    fixture.write(
        "type.ftm",
        "1:0:46696c65:Invoice:CL_TYPE_TEXT_ASCII:CL_TYPE_IGNORED\n",
    );
    let mut custom = Generation::reload(&fixture.config)?;
    custom.has_archive = true;
    let archive = zip::zip(
        &[("ledger.txt", b"ordinary note"), ("receipt.txt", note)],
        true,
        false,
        false,
    )?;
    for (db, other) in [(&builtin, &custom), (&custom, &builtin)] {
        let result = db.scan_checked_observed(
            archive.as_slice(),
            || Ok(()),
            |result| {
                assert_eq!(result.verdict, Verdict::Found("Receipt.UNOFFICIAL".into()));
                assert!(!precedence::permits_finding(other, result));
            },
        )?;
        assert!(matches!(result, ScanResult::Found(hit) if hit.name == "Receipt.UNOFFICIAL"));
    }
    Ok(())
}

#[test]
fn archive_finding_requires_evidence_for_earlier_document_siblings() -> io::Result<()> {
    let fixture = Fixture::new();
    let note = b"warehouse receipt";
    let documents: &[(&str, &[u8])] = &[
        (
            "CL_TYPE_OOXML_WORD",
            include_bytes!("../../../tests/fixtures/ooxml/report.docx"),
        ),
        (
            "CL_TYPE_XML_WORD",
            br#"<?xml version="1.0"?><wordDocument><binData>b3JkaW5hcnkgWE1MIGF0dGFjaG1lbnQ=
</binData></wordDocument>"#,
        ),
        (
            "CL_TYPE_XML_XL",
            br#"<?xml version="1.0"?><Workbook><Worksheet/></Workbook>"#,
        ),
        (
            "CL_TYPE_XML_HWP",
            b"\xef\xbb\xbf<?xml version=\"1.0\"?><HWPML><TAIL/></HWPML>",
        ),
        (
            "CL_TYPE_XDP",
            br#"<xdp:xdp xmlns:xdp="http://ns.adobe.com/xdp/"></xdp:xdp>"#,
        ),
    ];
    fixture.write("receipt.hdb", rule(note, "Receipt"));
    let mut db = Generation::load(&fixture.config)?;
    db.has_archive = true;

    for &(kind, document) in documents {
        for document_first in [false, true] {
            let mut entries = [("note.txt", note.as_slice()), ("report", document)];
            if document_first {
                entries.reverse();
            }
            let archive = zip::zip(&entries, true, false, false)?;
            let result = db.scan_checked_observed(
                archive.as_slice(),
                || Ok(()),
                |result| {
                    assert_eq!(
                        result.verdict,
                        Verdict::Found("Receipt.UNOFFICIAL".into()),
                        "{kind}"
                    );
                    assert_eq!(
                        result.encountered_types.contains(&kind),
                        document_first,
                        "{kind}"
                    );
                    assert!(!result.limit_reached);
                    assert!(!result.skipped_object);
                    assert!(!result.handler_omission);
                },
            )?;
            if document_first {
                assert!(matches!(result, ScanResult::Incomplete), "{kind}");
            } else {
                assert!(
                    matches!(result, ScanResult::Found(hit) if hit.name == "Receipt.UNOFFICIAL"),
                    "{kind}"
                );
            }
        }
    }

    fixture.write(
        "attachment.hdb",
        rule(b"ordinary XML attachment", "Attachment"),
    );
    let mut db = Generation::reload(&fixture.config)?;
    db.has_archive = true;
    let result = db.scan_checked_observed(
        documents[1].1,
        || Ok(()),
        |result| {
            assert_eq!(
                result.verdict,
                Verdict::Found("Attachment.UNOFFICIAL".into())
            )
        },
    )?;
    assert!(matches!(result, ScanResult::Incomplete));
    Ok(())
}

#[test]
fn ordinary_document_traversal_does_not_qualify_clean_verdicts() -> io::Result<()> {
    let f = Fixture::new();
    f.write("receipt.hdb", rule(b"warehouse receipt", "Receipt"));
    let mut db = Generation::load(&f.config)?;
    db.has_archive = true;
    let documents: &[(&[u8], &str)] = &[
        (
            include_bytes!("../../../tests/fixtures/pdf/open/ordinary.pdf"),
            "CL_TYPE_PDF",
        ),
        (
            include_bytes!("../../../tests/fixtures/ooxml/report.docx"),
            "CL_TYPE_OOXML_WORD",
        ),
        (
            include_bytes!("../../../tests/fixtures/ooxml/report.xlsx"),
            "CL_TYPE_OOXML_XL",
        ),
        (
            include_bytes!("../../../tests/fixtures/ooxml/report.pptx"),
            "CL_TYPE_OOXML_PPT",
        ),
        (
            include_bytes!("../../../tests/fixtures/xls/arithmetic.xls"),
            "CL_TYPE_MSOLE2",
        ),
        (
            include_bytes!("../../../tests/fixtures/legacy-office/inventory.doc"),
            "CL_TYPE_MSOLE2",
        ),
        (
            include_bytes!("../../../tests/fixtures/legacy-office/inventory.ppt"),
            "CL_TYPE_MSOLE2",
        ),
    ];
    for (bytes, expected_type) in documents {
        let mut observed = false;
        let result = db.scan_checked_observed(
            *bytes,
            || Ok(()),
            |result| {
                observed = true;
                assert_eq!(result.root_type, Some(*expected_type));
                assert!(result.encountered_types.contains(expected_type));
                assert!(!matches!(result.verdict, Verdict::Found(_)));
            },
        )?;
        assert!(observed);
        assert!(matches!(result, ScanResult::Incomplete));
    }
    Ok(())
}

#[test]
fn archive_publication_requires_no_recorded_handler_omission() -> io::Result<()> {
    let bytes = include_bytes!("../../../tests/fixtures/xls/ledger-summary.xls");
    let mut f = Fixture::new();
    f.config.objects.max_scan_size = bytes.len() as u64;
    f.write("receipt.hdb", rule(bytes, "Receipt"));
    let mut db = Generation::load(&f.config)?;
    for official in [false, true] {
        db.has_archive = official;
        let mut observed = false;
        let result = db.scan_checked_observed(
            bytes.as_slice(),
            || Ok(()),
            |result| {
                observed = true;
                assert!(result.handler_omission);
                assert_eq!(result.verdict, Verdict::Found("Receipt.UNOFFICIAL".into()));
            },
        )?;
        assert!(observed);
        if official {
            assert!(matches!(result, ScanResult::Incomplete));
        } else {
            assert!(matches!(result, ScanResult::Found(hit) if hit.name == "Receipt.UNOFFICIAL"));
        }
    }
    Ok(())
}

#[test]
fn archive_publication_requires_complete_mso_wrapper_evidence() -> io::Result<()> {
    let note = b"The stationery order includes blue folders.";
    let document = ole_mso::compound(&ole_mso::mso(note)?)?;
    let uncertain = ole_mso::compound(&ole_mso::mso_with_size(note, note.len() as u32 + 1)?)?;
    let fixture = Fixture::new();
    let envelopes = rule(&document, "Envelope") + &rule(&uncertain, "Envelope");

    for (rules, winner) in [
        (envelopes.clone() + &rule(note, "Child"), "Child.UNOFFICIAL"),
        (envelopes, "Envelope.UNOFFICIAL"),
    ] {
        fixture.write("receipt.hdb", rules);
        let mut generation = Generation::load(&fixture.config)?;
        for official in [false, true] {
            generation.has_archive = official;
            for (input, omitted) in [(document.as_slice(), false), (uncertain.as_slice(), true)] {
                let result = generation.scan_checked_observed(
                    input,
                    || Ok(()),
                    |result| {
                        assert_eq!(result.handler_omission, omitted);
                        assert!(!result.limit_reached);
                        assert_eq!(result.verdict, Verdict::Found(winner.into()));
                    },
                )?;
                if official {
                    assert!(matches!(result, ScanResult::Incomplete));
                } else {
                    assert!(matches!(result, ScanResult::Found(hit) if hit.name == winner));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn archive_publication_requires_verified_package_copy_and_profile() -> io::Result<()> {
    use objects::{Stage, StageOutcome, StageScope};
    let note = b"The stationery order includes blue folders.";
    let complete = ole_package::package_document(note)?;
    let short = ole_package::package_document_with_size(note, note.len() as u32 + 1)?;
    let mut unframed = (note.len() as u32 + 1).to_le_bytes().to_vec();
    unframed.extend_from_slice(note);
    let unknown = ole_package::compound(&[("/\x01Ole10Native", &unframed)])?;
    let mut longer_note = note.repeat(200);
    longer_note.truncate(8193);
    let retained = ole_package::package_document_with_size(&longer_note, 8194)?;
    let fixture = Fixture::new();
    fixture.write(
        "receipt.hdb",
        rule(note, "Package")
            + &rule(&longer_note[..8192], "Retained")
            + &rule(&short, "Envelope")
            + &rule(&retained, "Envelope")
            + &rule(&unknown, "Envelope"),
    );
    let mut generation = Generation::load(&fixture.config)?;
    for official in [false, true] {
        generation.has_archive = official;
        for (input, omitted, copy, winner) in [
            (complete.as_slice(), false, None, "Package.UNOFFICIAL"),
            (
                short.as_slice(),
                false,
                Some(StageOutcome::Unrecognized),
                "Envelope.UNOFFICIAL",
            ),
            (
                retained.as_slice(),
                false,
                Some(StageOutcome::Returned),
                "Retained.UNOFFICIAL",
            ),
            (unknown.as_slice(), true, None, "Envelope.UNOFFICIAL"),
        ] {
            let result = generation.scan_checked_observed(
                input,
                || Ok(()),
                |result| {
                    assert_eq!(result.handler_omission, omitted);
                    let copies = result
                        .stage_evidence
                        .entries()
                        .filter(|entry| entry.stage == Stage::OlePackageShortCopy)
                        .map(|entry| (entry.scope, entry.outcome, entry.count))
                        .collect::<Vec<_>>();
                    assert_eq!(
                        copies,
                        copy.map(|outcome| (StageScope::Object("CL_TYPE_MSOLE2"), outcome, 1))
                            .as_slice()
                    );
                    assert!(!result.limit_reached);
                    assert_eq!(result.verdict, Verdict::Found(winner.into()));
                },
            )?;
            if official {
                assert!(matches!(result, ScanResult::Incomplete));
            } else {
                assert!(matches!(result, ScanResult::Found(hit) if hit.name == winner));
            }
        }
    }
    Ok(())
}

#[test]
fn active_generation_selects_normalized_text_views() {
    let f = Fixture::new();
    let receipt = b"WAREHOUSE blue FOLDERS. ".repeat(6000);
    f.write(
        "receipt.hdb",
        rule(&receipt.to_ascii_lowercase(), "Receipt"),
    );
    let hash_only = Generation::load(&f.config).unwrap();
    f.write(
        "receipt.ndb",
        "Ignored:7:EOF-6:666f6c646572\nFuture:0:*:666f6c646572:255\nMail:4:*:666f6c646572\n",
    );
    f.write("receipt.ign2", "Ignored\n");
    f.write("optional.ndu", "Optional:7:*:666f6c646572\n");
    let filtered = Generation::load(&f.config).unwrap();
    f.write("receipt.ndb", "Generic:0:*:77617265686f757365\n");
    let generic = Generation::load(&f.config).unwrap();
    f.write("receipt.ndb", "Mapped:7:EOF-6:616273656e74\n");
    let mapped = Generation::load(&f.config).unwrap();

    for skipped in [hash_only, filtered] {
        assert!(!skipped.objects.scan_normalized_script);
        assert!(!skipped.objects.map_normalized_script);
        assert!(skipped.scan(receipt.as_slice()).unwrap().is_none());
    }
    assert!(generic.objects.scan_normalized_script);
    assert!(!generic.objects.map_normalized_script);
    assert_eq!(
        generic.scan(receipt.as_slice()).unwrap().unwrap().name,
        "Generic.UNOFFICIAL"
    );
    assert!(mapped.objects.scan_normalized_script);
    assert!(mapped.objects.map_normalized_script);
    assert_eq!(
        mapped.scan(receipt.as_slice()).unwrap().unwrap().name,
        "Receipt.UNOFFICIAL"
    );
}

#[test]
fn reload_preserves_old_generation_and_applies_ignores_and_limits() {
    let mut f = Fixture::new();
    let bytes = b"raw binary payload";
    f.write("fixture.hdb", rule(bytes, "First"));
    let old = Generation::load(&f.config).unwrap();
    assert_eq!(old.version(), "ClamAV 1.4.3");
    assert_eq!(
        old.scan(&bytes[..]).unwrap().unwrap().name,
        "First.UNOFFICIAL"
    );
    assert!(!old.changed(&f.config).unwrap());
    f.write("fixture.ign2", "First\n");
    f.write("freshclam.dat", "metadata");
    assert!(old.changed(&f.config).unwrap());
    assert_eq!(
        old.scan(&bytes[..]).unwrap().unwrap().name,
        "First.UNOFFICIAL"
    );
    let new = Generation::load(&f.config).unwrap();
    assert!(new.scan(&bytes[..]).unwrap().is_none());
    assert!(new.scan(&b"unknown content"[..]).unwrap().is_none());
    fs::remove_file(f.config.database_directory.join("fixture.ign2")).unwrap();
    f.config.objects.max_file_size = bytes.len() as u64 - 1;
    assert!(
        Generation::load(&f.config)
            .unwrap()
            .scan(&bytes[..])
            .unwrap()
            .is_none()
    );
    f.config.objects.max_file_size = bytes.len() as u64;
    assert!(
        Generation::load(&f.config)
            .unwrap()
            .scan(&bytes[..])
            .unwrap()
            .is_some()
    );
    assert_eq!(f.root.path().read_dir().unwrap().count(), 1);
}

#[test]
fn hash_sources_preserve_originals_and_previous_generations() {
    let f = Fixture::new();
    let image = pe::benign_pe();
    let mut section_only = image.clone();
    section_only[64] = 42;
    let whole = rule(&image, "Whole");
    let digest = hash_reader(&image[512..]).unwrap().md5_hex();
    let section = format!("512:{digest}:IgnoredSection\n512:{digest}:SectionBefore\n");
    let ignores = "IgnoredSection\n";
    f.write("local.hdb", &whole);
    f.write("local.mdb", &section);
    f.write("local.ign2", ignores);
    let previous = Generation::load(&f.config).unwrap();
    let check_originals = |section: &str| {
        for (name, contents) in [
            ("local.hdb", whole.as_str()),
            ("local.mdb", section),
            ("local.ign2", ignores),
        ] {
            assert_eq!(
                fs::read_to_string(f.config.database_directory.join(name)).unwrap(),
                contents
            );
        }
    };
    let check_findings = |generation: &Generation, section_name: &str| {
        assert_eq!(
            generation.scan(image.as_slice()).unwrap().unwrap().name,
            "Whole.UNOFFICIAL"
        );
        assert_eq!(
            generation
                .scan(section_only.as_slice())
                .unwrap()
                .unwrap()
                .name,
            section_name
        );
    };
    check_originals(&section);
    assert!(!previous.changed(&f.config).unwrap());
    check_findings(&previous, "SectionBefore.UNOFFICIAL");

    let malformed = format!("{section}malformed\n");
    f.write("local.mdb", &malformed);
    let error = Generation::reload(&f.config).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("local.mdb:3:"));
    check_originals(&malformed);
    check_findings(&previous, "SectionBefore.UNOFFICIAL");

    let repaired = format!("512:{digest}:IgnoredSection\n512:{digest}:SectionAfter\n");
    f.write("local.mdb", &repaired);
    let active = Generation::reload(&f.config).unwrap();
    check_originals(&repaired);
    check_findings(&active, "SectionAfter.UNOFFICIAL");
    check_findings(&previous, "SectionBefore.UNOFFICIAL");
}

#[test]
fn body_only_generation_hashes_for_extended_logs() {
    let mut fixture = Fixture::new();
    fixture.write("local.ndb", "Marker:0:*:616263646566\n");
    let scan = |config: &Config| {
        Generation::load(config)
            .unwrap()
            .scan(&b"abcdef"[..])
            .unwrap()
            .unwrap()
    };
    assert!(scan(&fixture.config).hashes.is_none());
    fixture.config.extended_detection_info = true;
    let digests = scan(&fixture.config).hashes.unwrap();
    assert_eq!(digests.md5_hex(), "e80b5017098950fc58aad83c8c14978e");
    assert_eq!(digests.size, 6);
}

#[test]
fn invalid_body_record_identifies_the_source_and_preserves_the_loaded_rules() {
    let fixture = Fixture::new();
    let good = "Before:0:*:4261726e61636c65\n";
    fixture.write("local.ndb", good);
    let previous = Generation::load(&fixture.config).unwrap();
    fixture.write("local.ndb", format!("{good}Broken:0:*:GGGG\n"));
    let error = Generation::load(&fixture.config).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("local.ndb:2:"));
    assert_eq!(
        previous.scan(&b"Barnacle"[..]).unwrap().unwrap().name,
        "Before.UNOFFICIAL"
    );
}

#[test]
fn competing_and_unsupported_results_remain_incomplete() {
    let f = Fixture::new();
    let raw = b"abcdef";
    let ignored = b"OggS harmless bytes";
    let archive = b"\x1f\x8b\x08 fake gzip fixture";
    f.write(
        "local.hdb",
        [
            rule(raw, "Local"),
            rule(ignored, "Ogg"),
            rule(archive, "Outer"),
            rule(b"short", "Tiny"),
        ]
        .concat(),
    );
    let db = Generation::load(&f.config).unwrap();
    assert_eq!(db.scan(&raw[..]).unwrap().unwrap().name, "Local.UNOFFICIAL");
    assert!(db.scan(&ignored[..]).unwrap().is_none());
    assert!(db.scan(&archive[..]).unwrap().is_none());
    assert!(db.scan(&b"short"[..]).unwrap().is_none());
    f.write("suppress.fp", rule(raw, "Suppressed"));
    assert!(
        Generation::load(&f.config)
            .unwrap()
            .scan(&raw[..])
            .unwrap()
            .is_none()
    );
    f.write("suppress.fp", "invalid allowlist record");
    assert!(Generation::load(&f.config).is_err());
    f.write("suppress.fp", rule(raw, "Suppressed"));
    f.write("extra.ldb", "different matcher");
    assert!(db.changed(&f.config).unwrap());
    assert!(Generation::load(&f.config).is_err());
}

#[test]
fn startup_validates_crb_even_when_certificate_checks_are_disabled() {
    let mut f = Fixture::new();
    f.config.objects.check_pe_certificates = false;
    f.write("local.crb", "# certificate records\nmalformed\n");
    let error = Generation::load(&f.config).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("local.crb:2:"));
    f.write("local.crb", "# no active certificates\n");
    let original = Generation::load(&f.config).unwrap();
    f.write("replacement.crb", "malformed\n");
    let disabled = Generation::reload(&f.config).unwrap();
    assert!(disabled.certificates.is_none());
    f.config.objects.check_pe_certificates = true;
    let error = Generation::reload(&f.config).err().unwrap();
    assert!(error.to_string().contains("replacement.crb:1:"));
    assert!(original.certificates.is_some());
}

#[test]
fn disabled_phishing_ndb_names_skip_validation() {
    let mut f = Fixture::new();
    f.write(
        "local.ndb",
        "HTML.Phishing.Bad\nEmail.Phishing.Bad\nOrdinary:0:*:526563656970742e\n",
    );
    assert!(Generation::load(&f.config).is_err());
    f.config.phishing_signatures = false;
    assert_eq!(Generation::load(&f.config).unwrap().body.rule_count(), 1);
}

#[test]
fn active_sdb_records_select_early_raw_per_generation() {
    let f = Fixture::new();
    f.write("receipt.ndb", "Receipt:0:*:526563656970742e\n");
    f.write("receipt.sdb", "SelfReceipt:0:*:50617065722e:214\n");
    let future = Generation::load(&f.config).unwrap();
    assert!(!future.early_raw);
    f.write("receipt.sdb", "SelfReceipt:0:*:50617065722e:213\n");
    let active = Generation::reload(&f.config).unwrap();
    assert!(active.early_raw);
    assert!(!future.early_raw);
    f.write("receipt.ign2", "SelfReceipt\n");
    let ignored = Generation::reload(&f.config).unwrap();
    assert!(!ignored.early_raw);
    assert!(active.early_raw);
}

#[test]
fn official_only_skips_external_file_types() {
    let mut f = Fixture::new();
    f.write("daily.cvd", "archive selection only");
    f.write(
        "local.ftm",
        "0:0:52:Receipt:CL_TYPE_ANY:CL_TYPE_TEXT_ASCII\n",
    );
    let paths = |config: &Config| {
        sources(config)
            .unwrap()
            .into_iter()
            .map(|s| s.path.file_name().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(paths(&f.config), ["daily.cvd", "local.ftm"]);
    f.config.official_database_only = true;
    assert_eq!(paths(&f.config), ["daily.cvd"]);
}

#[test]
fn archives_fail_closed_before_activation() {
    let f = Fixture::new();
    for (name, _, _) in cvd::PINNED {
        f.write(name, b"tampered archive");
    }
    assert!(
        Generation::load(&f.config)
            .err()
            .unwrap()
            .to_string()
            .contains("archive size outside the supported range")
    );
    let local = Fixture::new();
    local.write("daily.cld", b"unverified replacement");
    assert!(Generation::load(&local.config).is_err());
}

#[test]
fn dynamic_config_is_pinned_to_its_generation() {
    let fixture = Fixture::new();
    fixture.write("daily.cfg", "ARCHIVE:0x3ffffffd\n");
    let first = Generation::load(&fixture.config).unwrap();
    assert!(!first.objects.scan_zip);

    fixture.write("local.cfg", "ARCHIVE:0x3fffffff\nDOCUMENT:0x7fb\n");
    let second = Generation::reload(&fixture.config).unwrap();
    assert!(second.objects.scan_zip);
    assert!(!second.objects.scan_pdf);
    assert!(!first.objects.scan_zip);
    assert!(first.objects.scan_pdf);

    fixture.write("local.cfg", "DOCUMENT:malformed\n");
    assert!(Generation::reload(&fixture.config).is_err());
    assert!(!second.objects.scan_pdf);
}

#[test]
#[ignore = "set BARNACLE_CVD_DIR to the verified FreshClam snapshot"]
fn verified_daily_retains_dynamic_config() -> io::Result<()> {
    let snapshot = PathBuf::from(std::env::var_os("BARNACLE_CVD_DIR").unwrap());
    let unpacked = tempfile::tempdir()?;
    let mut paths = Vec::new();
    cvd::extract(
        &snapshot.join("daily.cvd"),
        unpacked.path(),
        &mut paths,
        None,
        false,
    )?;
    let config_path = unpacked.path().join("daily.cfg");
    assert!(
        paths
            .iter()
            .any(|(path, official)| *official && path == &config_path)
    );
    let mut config = dconf::DynamicConfig::default();
    config.load(&config_path)?;
    let settings = config.validate()?;
    assert!(settings.zip && settings.pdf);
    Ok(())
}

#[test]
#[ignore = "set BARNACLE_CVD_DIR to the verified FreshClam snapshot"]
fn verified_archives_load_enabled_pua() {
    let snapshot = PathBuf::from(std::env::var_os("BARNACLE_CVD_DIR").unwrap());
    let mut fixture = Fixture::new();
    for (name, _, _) in cvd::PINNED {
        std::os::unix::fs::symlink(
            snapshot.join(name),
            fixture.config.database_directory.join(name),
        )
        .unwrap();
    }
    fixture.config.bytecode = false;
    fixture.config.detect_pua = true;
    let generation = Generation::load(&fixture.config).unwrap();
    assert!(!generation.allowlist.is_empty());
    assert!(generation.body.rule_count() > 101_744);
    assert!(generation.logical.rule_count() > 312_303);
    assert!(generation.objects.scan_zip);
    assert!(generation.objects.scan_pdf);
    assert!(matches!(
        generation
            .scan_checked(b"receipt with official PUA enabled".as_slice(), || Ok(()))
            .unwrap(),
        ScanResult::Incomplete
    ));
}

const MIXED_BYTES: &[u8] = b"local mixed generation";
const MIXED_LOGICAL: &[u8] = b"local logical snapshot receipt";

fn link_verified_archive(f: &Fixture, path: &Path, name: &str, length: u64, expected: &str) {
    let mut file = File::open(path).unwrap().take(length + 1);
    let mut digest = Sha256::new();
    let mut total = 0;
    let mut block = [0; 64 * 1024];
    loop {
        let count = file.read(&mut block).unwrap();
        if count == 0 {
            break;
        }
        digest.update(&block[..count]);
        total += count as u64;
    }
    let actual: String = digest
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(total, length, "{name}");
    assert_eq!(actual, expected, "{name}");
    std::os::unix::fs::symlink(path, f.config.database_directory.join(name)).unwrap();
}

fn verified_fixture() -> Fixture {
    let snapshot = PathBuf::from(std::env::var_os("BARNACLE_CVD_DIR").unwrap());
    let snapshot = snapshot.canonicalize().unwrap();
    let f = Fixture::new();
    for (name, length, expected) in cvd::PINNED {
        link_verified_archive(&f, &snapshot.join(name), name, length, expected);
    }
    f
}

fn mixed_fixture(oversized: &[u8]) -> Fixture {
    let mut f = verified_fixture();
    f.write("local.hdb", rule(MIXED_BYTES, "Mixed"));
    f.write("local.pdb", "H:example.com\n");
    f.write("local.fp", rule(oversized, "Receipt"));
    f.config.objects.max_scan_size = 1024;
    f.config.objects.alert_exceeds_max = true;
    f.write(
        "local.ndb",
        "MixedBody:0:*:6c6f63616c206d697865642067656e65726174696f6e\n",
    );
    f.write(
        "local.ldb",
        concat!(
            "MixedLogical;Target:0;0;6c6f63616c206c6f676963616c20736e617073686f742072656365697074\n",
            "MixedOtherLogical;Target:0;0;736e617073686f742072656365697074\n",
            "MixedNestedLogical;Engine:81-255,Target:0,Container:CL_TYPE_GZ;0&1=2;6e6573746564206c6f676963616c206c6564676572;72656365697074\n",
            "MixedNormalizedLogical;Engine:81-255,Target:7;0;6e6f726d616c697a6564206c6f676963616c206c6564676572\n",
        ),
    );
    f
}

fn mixed_logical_cases() -> Vec<(Vec<u8>, Option<&'static str>)> {
    let mut cases = vec![
        (MIXED_LOGICAL.to_vec(), Some("MixedLogical.UNOFFICIAL")),
        (
            b"local mixed generation, local logical snapshot receipt".to_vec(),
            Some("MixedBody.UNOFFICIAL"),
        ),
        (
            b"NORMALIZED  LOGICAL LEDGER".to_vec(),
            Some("MixedNormalizedLogical.UNOFFICIAL"),
        ),
    ];
    for (payload, name) in [
        (
            b"nested logical ledger receipt receipt".as_slice(),
            Some("MixedNestedLogical.UNOFFICIAL"),
        ),
        (b"nested logical ledger receipt".as_slice(), None),
    ] {
        cases.push((payload.to_vec(), None));
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(payload).unwrap();
        cases.push((gzip.finish().unwrap(), name));
    }
    cases
}

fn catalog_pdf(escaped: bool) -> String {
    let key = if escaped { "Ty#70e" } else { "Type" };
    let mut pdf = format!("%PDF-1.5\n1 0 obj\n<< /{key} /Catalog >>\nendobj\n");
    let xref = pdf.len();
    pdf.push_str(&format!(
        "xref\n0 2\n0000000000 65535 f \n0000000009 00000 n \ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
    ));
    pdf
}

#[test]
#[ignore = "set BARNACLE_CVD_DIR to the verified FreshClam snapshot"]
fn verified_archives_coexist_with_local_sources() {
    let oversized = b"warehouse receipt\n".repeat(96);
    let mut f = mixed_fixture(&oversized);
    let bytes = MIXED_BYTES;
    let mut unlisted = oversized.clone();
    unlisted[0] = b'W';
    let db = Generation::load(&f.config).unwrap();
    assert!(matches!(
        db.scan_checked(oversized.as_slice(), || Ok(())).unwrap(),
        ScanResult::Skipped
    ));
    let limit = db.scan(unlisted.as_slice()).unwrap().unwrap();
    assert_eq!(limit.name, Limit::MaxScanSize.signature());
    assert!(db.version().starts_with("ClamAV 1.4.3/28187/"));
    let local = hash_reader(bytes)
        .unwrap()
        .lookup(|a, d, s| db.index.lookup(a, d, s))
        .unwrap();
    assert_eq!(local.as_deref(), Some("Mixed.UNOFFICIAL"));
    // Stock loads 101,744 body signatures from these official archives at flevel 213.
    assert_eq!(db.body.rule_count(), 101_745);
    // The pinned daily.msb includes a SHA-256 section rule for a test signature.
    let digest_hex = "f9b304ced34fcce3ab75c6dc58ad59e4d62177ffed35494f79f09bc4e8986c16";
    let mut digest = [0; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest_hex[2 * i..2 * i + 2], 16).unwrap();
    }
    assert_eq!(
        db.section_hashes
            .as_ref()
            .unwrap()
            .lookup(barnacle::Algorithm::Sha256, &digest, Some(45_056))
            .unwrap()
            .as_deref(),
        Some("Eicar-Test-Signature")
    );
    assert_eq!(
        db.body
            .first_match(bytes, &ObjectContext::raw(bytes))
            .unwrap(),
        Some("MixedBody.UNOFFICIAL")
    );
    // The pinned archives add 80 indexed CBC prefilters to 312,303 logical records.
    assert_eq!(db.logical.rule_count(), 312_387);
    assert_eq!(db.logical.pdf_hooks().unwrap().programs.len(), 2);
    assert_eq!(db.logical.pe_hooks().unwrap().programs.len(), 2);
    assert_eq!(db.logical.pe_hooks().unwrap().unpackers.len(), 6);
    assert_eq!(db.logical.icon_rule_count(), 222);
    // Stock loads 133 container rules after applying the two pinned ignores.
    assert_eq!(db.metadata.rule_count(), 133);
    assert!(db.file_magic.is_some());
    assert!(db.phishing.is_some());
    assert!(db.certificates.is_some());
    let logical_control = MIXED_LOGICAL;
    assert_eq!(
        db.logical
            .first_match_checked(
                logical_control,
                &ObjectContext::raw(logical_control),
                barnacle::body::LogicalObject {
                    parents: &[],
                    recursion_level: 0,
                    file_size: logical_control.len(),
                    unmapped_script: false,
                    script_source: None,
                },
                || Ok(()),
            )
            .unwrap(),
        Some("MixedLogical.UNOFFICIAL")
    );
    assert!(db.has_archive);
    assert!(db.needs_hashes);
    assert_eq!(
        qualified_finding(&db, logical_control).unwrap().as_deref(),
        Some("MixedLogical.UNOFFICIAL")
    );
    for (case, (payload, expected)) in mixed_logical_cases().into_iter().enumerate() {
        let actual = qualified_finding(&db, payload.as_slice()).unwrap();
        assert_eq!(actual.as_deref(), expected, "logical fixture {case}");
    }
    let mail = concat!(
        "From: sender@example.net\nTo: recipient@example.org\nSubject: Receipt\n",
        "MIME-Version: 1.0\nContent-Type: text/html; charset=us-ascii\n\n",
        "<html><a href=\"https://receipt.example.net/\">https://accounts.example.com/</a></html>\n"
    );
    assert_eq!(
        qualified_finding(&db, mail.as_bytes()).unwrap().as_deref(),
        Some("Heuristics.Phishing.Email.SpoofedDomain")
    );
    let mut cryptff = b"\xb6\xb9\xac\xae\xfe\xff\xff\xff\0\0\0\0\0\0\0\0".to_vec();
    cryptff.extend(bytes.iter().map(|byte| !byte));
    assert!(matches!(
        db.scan_checked(cryptff.as_slice(), || Ok(())).unwrap(),
        ScanResult::Found(hit) if hit.name == "MixedBody.UNOFFICIAL"
    ));
    for escaped in [false, true] {
        let pdf = catalog_pdf(escaped);
        assert_eq!(
            qualified_finding(&db, pdf.as_bytes()).unwrap().as_deref(),
            escaped.then_some("Heuristics.PDF.ObfuscatedNameObject")
        );
    }
    drop(db);
    f.config.bytecode = false;
    f.config.extended_detection_info = true;
    let disabled = Generation::load(&f.config).unwrap();
    assert!(matches!(
        disabled
            .scan_checked(oversized.as_slice(), || Ok(()))
            .unwrap(),
        ScanResult::Skipped
    ));
    let limit = disabled.scan(unlisted.as_slice()).unwrap().unwrap();
    assert_eq!(limit.name, Limit::MaxScanSize.signature());
    let hashes = limit.hashes.unwrap();
    assert_eq!(hashes.size, unlisted.len() as u64);
    assert_eq!(
        hashes.md5_hex(),
        hash_reader(unlisted.as_slice()).unwrap().md5_hex()
    );
    assert_eq!(disabled.logical.rule_count(), 312_307);
    assert!(disabled.logical.pdf_hooks().is_none());
    assert!(disabled.logical.pe_hooks().is_none());
    drop(disabled);
    // Disabling execution must not bypass authentication of the required archive.
    fs::remove_file(f.config.database_directory.join("bytecode.cvd")).unwrap();
    f.write("bytecode.cvd", "unverified archive");
    assert!(Generation::load(&f.config).is_err());
}

const PINNED_VERSION: &str = "ClamAV 1.4.3/28187/Wed Nov 18 06:28:39 2026";

fn start_verified_stock(
    f: &Fixture,
    options: &str,
    version: &str,
) -> io::Result<(stock::Daemon, PathBuf)> {
    let package = std::process::Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    let socket = f.root.path().join("socket");
    let config = f.root.path().join("clamd.conf");
    fs::write(
        &config,
        format!(
            "Foreground yes\nDatabaseDirectory {}\nLocalSocket {}\nTemporaryDirectory {}\nSelfCheck 0\nDetectPUA no\n{options}",
            f.config.database_directory.display(),
            socket.display(),
            f.config.temporary_directory.display(),
        ),
    )?;
    let daemon = stock::Daemon::start(Path::new("/usr/sbin/clamd"), &config, &socket)?;
    assert_eq!(
        stock::unix_request(&socket, b"zVERSION\0")?,
        format!("{version}\0")
    );
    Ok((daemon, socket))
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1 and BARNACLE_CVD_DIR"]
fn stock_verified_archive_logical_controls() -> io::Result<()> {
    let f = mixed_fixture(&b"warehouse receipt\n".repeat(96));
    let (_daemon, socket) = start_verified_stock(
        &f,
        &format!(
            "MaxScanSize {}\nAlertExceedsMax yes\nBytecode yes\nDisableCache no\n",
            f.config.objects.max_scan_size
        ),
        PINNED_VERSION,
    )?;
    for (case, (payload, expected)) in mixed_logical_cases().into_iter().enumerate() {
        let reply = stock::unix_request(&socket, &stock::stream_frame(&payload)?)?;
        let expected = match expected {
            Some(name) => format!("stream: {name} FOUND\0"),
            None => "stream: OK\0".into(),
        };
        assert_eq!(reply, expected, "logical fixture {case}");
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1 and BARNACLE_CVD_DIR"]
fn stock_verified_archive_heuristic_precedence() -> io::Result<()> {
    const ALERT: &str = "Heuristics.PDF.ObfuscatedNameObject";
    const RECEIPT: &str = "Profile.Receipt.UNOFFICIAL";
    let receipt = b"ordinary quarterly stationery receipt";
    let ordinary = catalog_pdf(false);
    let escaped = catalog_pdf(true);
    let nested = zip::zip(&[("catalog.pdf", escaped.as_bytes())], true, false, false)?;
    let siblings = zip::zip(
        &[
            ("catalog.pdf", escaped.as_bytes()),
            ("receipt.txt", receipt),
        ],
        true,
        false,
        false,
    )?;
    let mut f = verified_fixture();
    f.write("receipt.hdb", rule(receipt, "Profile.Receipt"));
    f.config.disable_cache = true;
    let yes_no = |enabled| if enabled { "yes" } else { "no" };
    for (bytecode, alerts, immediate) in [
        (true, true, false),
        (false, true, false),
        (true, true, true),
        (true, false, false),
    ] {
        let options = format!(
            "DisableCache yes\nBytecode {}\nBytecodeUnsigned no\nBytecodeMode ForceInterpreter\nHeuristicAlerts {}\nHeuristicScanPrecedence {}\n",
            yes_no(bytecode),
            yes_no(alerts),
            yes_no(immediate)
        );
        let cases = [
            ("ordinary", ordinary.as_bytes(), None),
            ("escaped", escaped.as_bytes(), alerts.then_some(ALERT)),
            ("nested", nested.as_slice(), alerts.then_some(ALERT)),
            (
                "siblings",
                siblings.as_slice(),
                Some(if alerts && immediate { ALERT } else { RECEIPT }),
            ),
            ("receipt", receipt.as_slice(), Some(RECEIPT)),
        ];
        {
            let (_daemon, socket) = start_verified_stock(&f, &options, PINNED_VERSION)?;
            for (label, payload, expected) in cases {
                let expected = expected.map_or_else(
                    || "stream: OK\0".to_owned(),
                    |name| format!("stream: {name} FOUND\0"),
                );
                assert_eq!(
                    stock::unix_request(&socket, &stock::stream_frame(payload)?)?,
                    expected,
                    "stock {label}: {options}"
                );
            }
        }
        f.config.bytecode = bytecode;
        f.config.objects.heuristic_alerts = alerts;
        f.config.objects.heuristic_scan_precedence = immediate;
        let db = Generation::load(&f.config)?;
        assert!(db.has_archive);
        for (label, payload, expected) in cases {
            let actual = qualified_finding(&db, payload)?;
            assert_eq!(actual.as_deref(), expected, "Barnacle {label}: {options}");
        }
    }
    Ok(())
}

const LATER_VERSION: &str = "ClamAV 1.4.3/28197/Mon Nov 30 06:27:54 2026";

enum LaterDaily {
    Cvd(PathBuf),
    Cld(PathBuf),
}

fn select_later_daily(cvd: Option<PathBuf>, cld: Option<PathBuf>) -> io::Result<LaterDaily> {
    let (path, cld) = match (cvd, cld) {
        (Some(path), None) => (path, false),
        (None, Some(path)) => (path, true),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "set exactly one of BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD",
            ));
        }
    };
    let path = path.canonicalize()?;
    if !path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "later daily archive is not a file",
        ));
    }
    Ok(if cld {
        LaterDaily::Cld(path)
    } else {
        LaterDaily::Cvd(path)
    })
}

fn later_daily_from_env() -> io::Result<LaterDaily> {
    select_later_daily(
        std::env::var_os("BARNACLE_LATER_DAILY_CVD").map(PathBuf::from),
        std::env::var_os("BARNACLE_LATER_DAILY_CLD").map(PathBuf::from),
    )
}

fn verified_fixture_with_daily(later: Option<&LaterDaily>) -> io::Result<Fixture> {
    let f = verified_fixture();
    if let Some(later) = later {
        fs::remove_file(f.config.database_directory.join("daily.cvd"))?;
        // These are independently pinned representations of the later daily generation.
        let (path, name, length, digest) = match later {
            LaterDaily::Cvd(path) => (
                path,
                "daily.cvd",
                23_445_922,
                "10cace362f256252e103cf9f32ad2733fb6bdd8aaaa5ea3ae8d9a341c8a771a8",
            ),
            LaterDaily::Cld(path) => (
                path,
                "daily.cld",
                86_212_608,
                "616426628a8d10596e32fd3a392a1b70b8e5923fd3848636f221269664bb1084",
            ),
        };
        link_verified_archive(&f, path, name, length, digest);
        println!("later daily archive: {name}, {length} bytes, SHA-256 {digest}");
    }
    Ok(f)
}

#[test]
fn later_daily_requires_one_existing_representation() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let choice = root.path().join("choice");
    fs::write(&choice, b"ordinary path selection control")?;
    let canonical = choice.canonicalize()?;
    assert!(
        matches!(select_later_daily(Some(choice.clone()), None)?, LaterDaily::Cvd(path) if path == canonical)
    );
    assert!(
        matches!(select_later_daily(None, Some(choice.clone()))?, LaterDaily::Cld(path) if path == canonical)
    );
    for (cvd, cld) in [
        (None, None),
        (Some(choice.clone()), Some(choice.clone())),
        (Some(root.path().to_owned()), None),
    ] {
        assert!(
            matches!(select_later_daily(cvd, cld), Err(error) if error.kind() == io::ErrorKind::InvalidInput)
        );
    }
    assert!(
        matches!(select_later_daily(None, Some(root.path().join("missing"))), Err(error) if error.kind() == io::ErrorKind::NotFound)
    );
    Ok(())
}

fn compare_verified_controls(
    f: &Fixture,
    version: &str,
    options: &str,
    cases: &[(&[u8], Option<&str>)],
) -> io::Result<()> {
    {
        let (_daemon, socket) = start_verified_stock(f, options, version)?;
        for (payload, expected) in cases {
            let reply = expected.map_or_else(
                || "stream: OK\0".to_owned(),
                |name| format!("stream: {name} FOUND\0"),
            );
            assert_eq!(
                stock::unix_request(&socket, &stock::stream_frame(payload)?)?,
                reply,
                "stock {version}"
            );
        }
    }
    let db = Generation::load(&f.config)?;
    assert_eq!(db.version(), version);
    assert!(db.has_archive);
    for (payload, expected) in cases {
        let actual = qualified_finding(&db, payload)?;
        assert_eq!(actual.as_deref(), *expected, "Barnacle {version}");
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn stock_url_hashes_across_generations() -> io::Result<()> {
    const HASH: &str = "Heuristics.Phishing.URL.Blocked";
    const BODY: &str = "Profile.Receipt.UNOFFICIAL";
    let later = later_daily_from_env()?;
    let digest = |value: &[u8]| -> String {
        Sha256::digest(value)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let mail = |path: &str, body: &str| {
        format!(
            "From: sender@example.net\nTo: reader@example.org\nSubject: Receipt\nMIME-Version: 1.0\nContent-Type: text/html\n\n<html><a href=\"https://example.net/{path}\">Receipt</a>{body}</html>\n"
        )
    };
    let positive = mail("invoice", "");
    let competing = mail("invoice", "Stock receipt marker");
    let allowed = mail("help", "");
    let negative = mail("calendar", "");
    let invoice_hash = digest(b"example.net/invoice");
    let help_hash = digest(b"example.net/help");
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.write(
            "receipt.pdb",
            format!("S1:F:{invoice_hash}\nS1:F:{help_hash}\n"),
        );
        f.write("local.gdb", format!("S:W:{help_hash}\n"));
        f.write(
            "receipt.ndb",
            "Profile.Receipt:0:*:53746f636b2072656365697074206d61726b6572\n",
        );
        f.config.disable_cache = true;
        let options = "DisableCache yes\nBytecode yes\nBytecodeUnsigned no\nHeuristicScanPrecedence no\nPhishingScanURLs yes\n";
        let cases = [
            (positive.as_bytes(), Some(HASH)),
            (competing.as_bytes(), Some(BODY)),
            (allowed.as_bytes(), None),
            (negative.as_bytes(), None),
        ];
        compare_verified_controls(&f, version, options, &cases)?;
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn stock_legacy_metadata_across_generations() -> io::Result<()> {
    const METADATA: &str = "Profile.LegacyMetadata.UNOFFICIAL";
    const BODY: &str = "Profile.LegacyBody.UNOFFICIAL";
    let later = later_daily_from_env()?;
    let receipt = b"ordinary warehouse stationery receipt";
    let other = b"ordinary library stationery receipt";
    let archive = zip::zip(&[("receipt.txt", receipt)], false, false, false)?;
    let other_name = zip::zip(&[("note.txt", receipt)], false, false, false)?;
    let other_content = zip::zip(&[("receipt.txt", other)], false, false, false)?;
    let mut crc = flate2::Crc::new();
    crc.update(receipt);
    let crc = crc.sum();
    let pattern: String = receipt.iter().map(|b| format!("{b:02x}")).collect();
    let cases: &[(&[u8], Option<&str>)] = &[
        (&archive, Some(METADATA)),
        (receipt, Some(BODY)),
        (&other_name, Some(BODY)),
        (&other_content, None),
    ];
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.write(
            "receipt.zmd",
            format!("Profile.LegacyMetadata:0:^receipt[.]txt$:*:*:{crc:08x}:*:1:*\n"),
        );
        f.write("receipt.db", format!("Profile.LegacyBody={pattern}\n"));
        f.config.disable_cache = true;
        compare_verified_controls(
            &f,
            version,
            "DisableCache yes\nBytecode yes\nBytecodeUnsigned no\nHeuristicScanPrecedence no\n",
            cases,
        )?;
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn stock_self_protection_across_generations() -> io::Result<()> {
    const RAW: &str = "Profile.SdbRaw.UNOFFICIAL";
    const METADATA: &str = "Profile.SdbMetadata.UNOFFICIAL";
    let later = later_daily_from_env()?;
    let receipt = b"ordinary self protection stationery receipt";
    let archive = zip::zip(&[("receipt.txt", receipt)], false, false, false)?;
    let child = zip::zip(&[("notes.txt", receipt)], true, false, false)?;
    let marker: String = receipt.iter().map(|b| format!("{b:02x}")).collect();
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        for early in [false, true] {
            let mut f = verified_fixture_with_daily(daily)?;
            let level = if early { 213 } else { 214 };
            f.write(
                "receipt.sdb",
                format!("Profile.SdbControl:0:*:53656c662072656365697074206e6f7465:{level}\n"),
            );
            f.write("receipt.ndb", format!("Profile.SdbRaw:0:*:{marker}\n"));
            f.write(
                "receipt.cdb",
                "Profile.SdbMetadata:CL_TYPE_ZIP:*:^receipt[.]txt$:*:*:*:*:*:*\n",
            );
            f.config.disable_cache = true;
            let cases: &[(&[u8], Option<&str>)] = &[
                (&archive, Some(if early { RAW } else { METADATA })),
                (&child, Some(RAW)),
                (receipt, Some(RAW)),
            ];
            compare_verified_controls(
                &f,
                version,
                "DisableCache yes\nBytecode yes\nBytecodeUnsigned no\nHeuristicScanPrecedence no\n",
                cases,
            )?;
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn stock_import_hashes_across_generations() -> io::Result<()> {
    const IMPORT: &str = "Profile.Import.UNOFFICIAL";
    const WHOLE: &str = "Profile.ImportWhole.UNOFFICIAL";
    let later = later_daily_from_env()?;
    let receipt = pe_import::imported_pe(&[("KERNEL32.dll", &["GetACP"])], false);
    let other = pe_import::imported_pe(&[("KERNEL32.dll", &["GetOEMCP"])], false);
    let mut whole = receipt.clone();
    whole[64..72].copy_from_slice(b"NoteHash");
    let archive = zip::zip(&[("receipt.exe", &receipt)], true, false, false)?;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.write("receipt.imp", rule(b"kernel32.getacp", "Profile.Import"));
        f.write("receipt.hdb", rule(&whole, "Profile.ImportWhole"));
        f.config.disable_cache = true;
        let cases: &[(&[u8], Option<&str>)] = &[
            (&receipt, Some(IMPORT)),
            (&archive, Some(IMPORT)),
            (&whole, Some(WHOLE)),
            (&other, None),
        ];
        compare_verified_controls(
            &f,
            version,
            "DisableCache yes\nBytecode yes\nBytecodeUnsigned no\nHeuristicScanPrecedence no\n",
            cases,
        )?;
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn stock_openioc_hashes_across_generations() -> io::Result<()> {
    const WHOLE: &str = "Profile.IocWhole.UNOFFICIAL";
    let later = later_daily_from_env()?;
    let receipt = b"Ordinary warehouse stationery purchase receipt";
    let exact = b"Ordinary library stationery purchase receipt";
    let other = b"Ordinary stationery order form";
    let digest = |bytes: &[u8]| -> String {
        Md5::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let expected = format!("receipt.ioc.{}.UNOFFICIAL", digest(receipt));
    let item = |bytes: &[u8]| {
        format!(
            "<IndicatorItem condition=\"is\"><Context document=\"FileItem\" search=\"FileItem/Md5sum\"/><Content type=\"md5\">{}</Content></IndicatorItem>",
            digest(bytes)
        )
    };
    let ioc = format!(
        "<ioc><definition><Indicator operator=\"OR\">{}{}</Indicator></definition></ioc>",
        item(receipt),
        item(exact)
    );
    let archive = zip::zip(&[("receipt.txt", receipt)], true, false, false)?;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.write("receipt.ioc", &ioc);
        f.write("receipt.hdb", rule(exact, "Profile.IocWhole"));
        f.config.disable_cache = true;
        let cases: &[(&[u8], Option<&str>)] = &[
            (receipt, Some(&expected)),
            (&archive, Some(&expected)),
            (exact, Some(WHOLE)),
            (other, None),
        ];
        compare_verified_controls(
            &f,
            version,
            "DisableCache yes\nBytecode yes\nBytecodeUnsigned no\nHeuristicScanPrecedence no\n",
            cases,
        )?;
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn stock_yara_literals_across_generations() -> io::Result<()> {
    const YARA: &str = "YARA.ProfileStationery.UNOFFICIAL";
    const FOLDED: &str = "YARA.ProfileReceiptCase.UNOFFICIAL";
    const BINARY: &str = "YARA.ProfileReceiptBinary.UNOFFICIAL";
    const WHOLE: &str = "Profile.YaraWhole.UNOFFICIAL";
    let later = later_daily_from_env()?;
    let receipt = b"Warehouse stationery receipt: paper clips";
    let exact = b"Library stationery receipt: paper clips";
    let other = b"Warehouse stationery receipt: pencils";
    let binary = b"Receipt item total:\x00\x2a\x00";
    let other_binary = b"Receipt item total:\x00\x2b\x00";
    let uppercase = b"RECEIPT FOR ENVELOPES";
    let archive = zip::zip(&[("receipt.txt", receipt)], true, false, false)?;
    let yara = r#"rule ProfileStationery {
        strings:
            $receipt = "stationery receipt"
            $item = "paper clips"
        condition:
            all of them
    }
    rule ProfileReceiptBinary {
        strings:
            $tag = "Receipt item total"
            $number = { 00 2A 00 }
        condition:
            all of them
    }
    rule ProfileReceiptCase {
        strings:
            $label = "Receipt for envelopes" nocase
        condition:
            $label
    }"#;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.write("receipt.yara", yara);
        f.write("receipt.hdb", rule(exact, "Profile.YaraWhole"));
        f.config.disable_cache = true;
        let cases: &[(&[u8], Option<&str>)] = &[
            (receipt, Some(YARA)),
            (&archive, Some(YARA)),
            (exact, Some(WHOLE)),
            (other, None),
            (binary, Some(BINARY)),
            (other_binary, None),
            (uppercase, Some(FOLDED)),
        ];
        compare_verified_controls(
            &f,
            version,
            "DisableCache yes\nBytecode yes\nBytecodeUnsigned no\nHeuristicScanPrecedence no\n",
            cases,
        )?;
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and sigtool, BARNACLE_CVD_DIR and BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn stock_local_cud_across_generations() -> io::Result<()> {
    const HASH: &str = "Profile.CudHash.UNOFFICIAL";
    const BODY: &str = "Profile.CudBody.UNOFFICIAL";
    const SHA: &str = "Profile.CudSHA256.UNOFFICIAL";
    let later = later_daily_from_env()?;
    let receipt = b"Ordinary warehouse stationery purchase receipt";
    let body = b"Ordinary library stationery purchase receipt";
    let sha = b"Ordinary office stationery purchase receipt";
    let other = b"Ordinary stationery order form";
    let body_hex: String = body.iter().map(|b| format!("{b:02x}")).collect();
    let sha_hex: String = Sha256::digest(sha)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let archive = zip::zip(&[("receipt.txt", receipt)], true, false, false)?;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        let cud = cud_fixture::build_cud(
            &f.root.path().join("local-cud"),
            1,
            &rule(receipt, "Profile.CudHash"),
            &format!("Profile.CudBody:0:*:{body_hex}\n"),
            &format!("{sha_hex}:{}:Profile.CudSHA256\n", sha.len()),
        )?;
        fs::copy(cud, f.config.database_directory.join("receipt.cud"))?;
        f.config.disable_cache = true;
        let cases: &[(&[u8], Option<&str>)] = &[
            (receipt, Some(HASH)),
            (&archive, Some(HASH)),
            (body, Some(BODY)),
            (sha, Some(SHA)),
            (other, None),
        ];
        compare_verified_controls(
            &f,
            version,
            "DisableCache yes\nBytecode yes\nBytecodeUnsigned no\nHeuristicScanPrecedence no\n",
            cases,
        )?;
        f.config.official_database_only = true;
        let official_only: &[(&[u8], Option<&str>)] = &[(receipt, None), (body, None), (sha, None)];
        compare_verified_controls(
            &f,
            version,
            "OfficialDatabaseOnly yes\nDisableCache yes\nBytecode yes\nBytecodeUnsigned no\nHeuristicScanPrecedence no\n",
            official_only,
        )?;
    }
    Ok(())
}

#[cfg(feature = "qualification")]
mod feed_differential;
