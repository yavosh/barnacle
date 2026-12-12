use super::*;

#[path = "../../../../tests/common/office_headers.rs"]
mod office_headers;

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_office_member_precedence() -> io::Result<()> {
    const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let later = later_daily_from_env()?;
    let mut cases = vec![("CL_TYPE_MSOLE2", ole_package::package_document(EICAR)?)];
    for (kind, part) in [
        ("CL_TYPE_OOXML_WORD", "word/document.xml"),
        ("CL_TYPE_OOXML_XL", "xl/workbook.xml"),
        ("CL_TYPE_OOXML_PPT", "ppt/presentation.xml"),
    ] {
        cases.push((
            kind,
            zip::zip(
                &[(part, b"ordinary report"), ("media/control.txt", EICAR)],
                true,
                false,
                false,
            )?,
        ));
    }
    let pdf = include_bytes!("../../../../tests/fixtures/pdf/open/ordinary.pdf");
    let mut siblings = [("note.pdf", pdf.as_slice()), ("control.txt", EICAR)];
    let earlier_pdf = zip::zip(&siblings, true, false, false)?;
    siblings.reverse();
    let later_pdf = zip::zip(&siblings, true, false, false)?;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.config.stream_max_length = 25 << 20;
        {
            let (_daemon, socket) =
                start_verified_stock(&f, "DisableCache yes\nStreamMaxLength 25M\n", version)?;
            for bytes in cases
                .iter()
                .map(|(_, bytes)| bytes)
                .chain([&earlier_pdf, &later_pdf])
            {
                assert_eq!(
                    stock::unix_request(&socket, &stock::stream_frame(bytes)?)?,
                    "stream: Eicar-Test-Signature FOUND\0",
                    "{version}"
                );
            }
        }
        let db = Generation::load(&f.config)?;
        assert_eq!(db.version(), version);
        for (kind, bytes) in &cases {
            let reply = db.scan_checked_observed(
                bytes.as_slice(),
                || Ok(()),
                |r| {
                    assert_eq!(r.verdict, Verdict::Found("Eicar-Test-Signature".into()));
                    assert_eq!(r.root_type, Some(*kind));
                },
            )?;
            assert!(
                matches!(reply, ScanResult::Found(ref hit) if hit.name == "Eicar-Test-Signature")
            );
        }
        for (bytes, saw_pdf) in [(&earlier_pdf, true), (&later_pdf, false)] {
            let reply = db.scan_checked_observed(
                bytes.as_slice(),
                || Ok(()),
                |result| {
                    assert_eq!(
                        result.verdict,
                        Verdict::Found("Eicar-Test-Signature".into())
                    );
                    assert_eq!(result.encountered_types.contains(&"CL_TYPE_PDF"), saw_pdf);
                },
            )?;
            if saw_pdf {
                assert!(matches!(reply, ScanResult::Incomplete));
            } else {
                assert!(
                    matches!(reply, ScanResult::Found(ref hit) if hit.name == "Eicar-Test-Signature")
                );
            }
        }
        drop(db);
        // The same signatures and objects require fresh qualification when caching changes.
        f.config.disable_cache = false;
        let changed = Generation::load(&f.config)?;
        for (_, bytes) in &cases {
            let reply = changed.scan_checked_observed(
                bytes.as_slice(),
                || Ok(()),
                |result| {
                    assert_eq!(
                        result.verdict,
                        Verdict::Found("Eicar-Test-Signature".into())
                    );
                },
            )?;
            assert!(matches!(reply, ScanResult::Incomplete));
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_document_winners_stay_internal() -> io::Result<()> {
    let later = later_daily_from_env()?;
    let pdf = include_bytes!("../../../../tests/fixtures/pdf/open/ordinary.pdf");
    let docx = office_headers::DOCX;
    let xls = include_bytes!("../../../../tests/fixtures/xls/arithmetic.xls");
    let image = include_bytes!("../../../../tests/fixtures/xls/dots.png");
    let note = b"Quarterly statement from accounting.";
    let rules = rule(pdf, "PdfEnvelope")
        + &rule(note, "PdfNote")
        + &rule(docx, "WordEnvelope")
        + &rule(xls, "XlsEnvelope")
        + &rule(image, "Image")
        + "6f8e0cdd2d9acee8886fe702cf9d6a81:2666:WordXml\n";
    let cases: &[(&[u8], &str)] = &[
        (pdf, "PdfEnvelope.UNOFFICIAL"),
        (docx, "WordXml.UNOFFICIAL"),
        (xls, "Image.UNOFFICIAL"),
    ];
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.write("document.hdb", &rules);
        {
            let (_daemon, socket) = start_verified_stock(&f, "DisableCache yes\n", version)?;
            for &(bytes, winner) in cases {
                assert_eq!(
                    stock::unix_request(&socket, &stock::stream_frame(bytes)?)?,
                    format!("stream: {winner} FOUND\0"),
                    "{version}"
                );
            }
        }
        let db = Generation::load(&f.config)?;
        assert_eq!(db.version(), version);
        for &(bytes, winner) in cases {
            let mut observed = false;
            let reply = db.scan_checked_observed(
                bytes,
                || Ok(()),
                |result| {
                    assert_eq!(result.verdict, Verdict::Found(winner.into()), "{version}");
                    observed = true;
                },
            )?;
            assert!(observed);
            assert!(matches!(reply, ScanResult::Incomplete));
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires Debian control files and both verified daily generations"]
fn debian_document_winners() -> io::Result<()> {
    let path = PathBuf::from(
        std::env::var_os("BARNACLE_DEBIAN_CORPUS")
            .ok_or_else(|| io::Error::other("set BARNACLE_DEBIAN_CORPUS"))?,
    );
    let baseline: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../docs/compatibility/clamav-testfiles-results.json"
    ))?;
    let later = later_daily_from_env()?;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.config.stream_max_length = 25 << 20;
        let db = Generation::load(&f.config)?;
        assert_eq!(db.version(), version);
        let mut withheld = Vec::new();
        for (name, kind) in [
            ("clam_ISmsi_int.exe", "CL_TYPE_MSOLE2"),
            ("clam.pdf", "CL_TYPE_PDF"),
            ("clam.ole.doc", "CL_TYPE_MSOLE2"),
            ("clam.ppt", "CL_TYPE_MSOLE2"),
        ] {
            let bytes = fs::read(path.join(name))?;
            let expected = &baseline["scans"][name];
            let digest: String = Sha256::digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(expected["sha256"], digest);
            let mut observed = false;
            let reply = db.scan_checked_observed(
                bytes.as_slice(),
                || Ok(()),
                |result| {
                    eprintln!(
                        "{version} {name} {:?} {:?}",
                        result.encountered_types, result.verdict
                    );
                    let stage = if kind == "CL_TYPE_PDF" {
                        objects::Stage::PdfPrecedence
                    } else {
                        objects::Stage::OlePrecedence
                    };
                    let count = result.stage_evidence.count(
                        objects::StageScope::Object(kind),
                        stage,
                        objects::StageOutcome::Stopped,
                    );
                    assert_eq!(count, if name == "clam.ppt" { 2 } else { 1 }, "{name}");
                    assert!(result.encountered_types.contains(&kind));
                    assert_eq!(
                        result.verdict,
                        Verdict::Found(expected["stock"]["signature"].as_str().unwrap().into())
                    );
                    observed = true;
                },
            )?;
            assert!(observed);
            if !matches!(reply, ScanResult::Found(ref hit) if hit.name == expected["stock"]["signature"].as_str().unwrap())
            {
                withheld.push(name);
            }
        }
        assert!(withheld.is_empty(), "{version}: {withheld:?}");
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_office_header_winners_stay_internal() -> io::Result<()> {
    use office_headers::*;
    let later = later_daily_from_env()?;
    let headers = typed_headers() + &header_rule("GenericZip", "CL_TYPE_ZIP", CORE);
    let hashes = envelopes()? + MEMBER_RULES;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        for enabled in [true, false] {
            let mut f = verified_fixture_with_daily(daily)?;
            f.config.disable_cache = true;
            f.config.objects.scan_archive = enabled;
            f.config.bytecode_mode = crate::daemon::config::BytecodeMode::ForceInterpreter;
            f.write("office-headers.cdb", &headers);
            f.write("office-hashes.hdb", &hashes);
            let options = if enabled {
                "DisableCache yes\nBytecodeMode ForceInterpreter\n"
            } else {
                "DisableCache yes\nBytecodeMode ForceInterpreter\nScanArchive no\n"
            };
            let envelope = "CoverageGate.OfficeHeader.Envelope.UNOFFICIAL";
            let names = if enabled {
                [
                    "CoverageGate.OfficeHeader.WordLast.UNOFFICIAL",
                    "CoverageGate.OfficeHeader.Sheet.UNOFFICIAL",
                    "CoverageGate.OfficeHeader.Slide.UNOFFICIAL",
                ]
            } else {
                [envelope; 3]
            };
            compare_verified_controls(
                &f,
                version,
                options,
                &[
                    (DOCX, Some(names[0])),
                    (XLSX, Some(names[1])),
                    (PPTX, Some(names[2])),
                ],
            )?;
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_office_generic_zip_winners_stay_internal() -> io::Result<()> {
    use office_headers::*;
    let later = later_daily_from_env()?;
    let generic = header_rule("GenericZip", "CL_TYPE_ZIP", CORE);
    let hashes = envelopes()?;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        for competing in [false, true] {
            let mut f = verified_fixture_with_daily(daily)?;
            f.config.disable_cache = true;
            f.config.bytecode_mode = crate::daemon::config::BytecodeMode::ForceInterpreter;
            f.write("office-headers.cdb", &generic);
            let winner = if competing {
                f.write("office-hashes.hdb", &hashes);
                "CoverageGate.OfficeHeader.Envelope.UNOFFICIAL"
            } else {
                "CoverageGate.OfficeHeader.GenericZip.UNOFFICIAL"
            };
            compare_verified_controls(
                &f,
                version,
                "DisableCache yes\nBytecodeMode ForceInterpreter\n",
                &[DOCX, XLSX, PPTX].map(|bytes| (bytes, Some(winner))),
            )?;
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_document_exact_budget_winners_stay_internal() -> io::Result<()> {
    let later = later_daily_from_env()?;
    let pdf = include_bytes!("../../../../tests/fixtures/pdf/open/ordinary.pdf");
    let xls = include_bytes!("../../../../tests/fixtures/xls/dots.xls");
    let image = include_bytes!("../../../../tests/fixtures/xls/dots.png");
    let note = b"Quarterly statement from accounting.";
    let children = rule(note, "PdfAttachment") + &rule(image, "InventoryImage");
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        for (file, size, winner) in [
            (pdf.as_slice(), note.len(), "PdfAttachment.UNOFFICIAL"),
            (xls.as_slice(), image.len(), "InventoryImage.UNOFFICIAL"),
        ] {
            let mut f = verified_fixture_with_daily(daily)?;
            let budget = (file.len() + size) as u64;
            f.config.disable_cache = true;
            f.config.bytecode_mode = crate::daemon::config::BytecodeMode::ForceInterpreter;
            f.config.objects.max_scan_size = budget;
            f.config.objects.alert_exceeds_max = true;
            f.write("document-stages.hdb", &children);
            let options = format!(
                "DisableCache yes\nBytecodeMode ForceInterpreter\nMaxScanSize {budget}\nAlertExceedsMax yes\n"
            );
            compare_verified_controls(&f, version, &options, &[(file, Some(winner))])?;
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_xml_attachment_and_sibling_order() -> io::Result<()> {
    let later = later_daily_from_env()?;
    let attachment = b"ordinary XML attachment";
    let sibling = b"warehouse receipt";
    let mut cases = Vec::new();
    for (bom, root, tag, kind) in [
        ("", "w:wordDocument", "w:binData", "CL_TYPE_XML_WORD"),
        ("", "Workbook", "binData", "CL_TYPE_XML_XL"),
        ("\u{feff}", "HWPML", "BINDATA", "CL_TYPE_XML_HWP"),
    ] {
        let start = format!(
            r#"{bom}<?xml version="1.0" encoding="UTF-8"?><{root} xmlns:w="http://schemas.microsoft.com/office/word/2003/wordml">"#
        );
        let attached = format!(
            "{start}<{tag} Encoding=\"Base64\" name=\"note.txt\">b3JkaW5hcnkgWE1MIGF0dGFjaG1lbnQ=\n</{tag}></{root}>"
        );
        cases.push((attached.into_bytes(), "Attachment.UNOFFICIAL", Some(kind)));
        let plain = format!("{start}</{root}>");
        let mut entries = [
            ("note.txt", sibling.as_slice()),
            ("report.xml", plain.as_bytes()),
        ];
        for expected_type in [None, Some(kind)] {
            cases.push((
                zip::zip(&entries, true, false, false)?,
                "Sibling.UNOFFICIAL",
                expected_type,
            ));
            entries.reverse();
        }
    }
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.write(
            "xml.hdb",
            rule(attachment, "Attachment") + &rule(sibling, "Sibling"),
        );
        {
            let (_daemon, socket) = start_verified_stock(&f, "DisableCache yes\n", version)?;
            for (bytes, winner, kind) in &cases {
                assert_eq!(
                    stock::unix_request(&socket, &stock::stream_frame(bytes)?)?,
                    format!("stream: {winner} FOUND\0"),
                    "{version} {kind:?}"
                );
            }
        }
        let db = Generation::load(&f.config)?;
        assert_eq!(db.version(), version);
        for (bytes, winner, kind) in &cases {
            let mut observed = false;
            let reply = db.scan_checked_observed(
                bytes.as_slice(),
                || Ok(()),
                |result| {
                    assert_eq!(
                        result.verdict,
                        Verdict::Found((*winner).into()),
                        "{version} {kind:?}"
                    );
                    if let Some(kind) = kind {
                        assert!(result.encountered_types.contains(kind), "{version} {kind}");
                    }
                    observed = true;
                },
            )?;
            assert!(observed);
            if kind.is_some() {
                assert!(matches!(reply, ScanResult::Incomplete));
            } else {
                assert!(matches!(reply, ScanResult::Found(hit) if hit.name == *winner));
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_document_local_rule_selection() -> io::Result<()> {
    use office_headers::*;
    use std::io::{Cursor, Read};

    let later = later_daily_from_env()?;
    let pdf = include_bytes!("../../../../tests/fixtures/pdf/open/ordinary.pdf");
    let ppt = include_bytes!("../../../../tests/fixtures/legacy-office/inventory.ppt");
    let xls = include_bytes!("../../../../tests/fixtures/xls/arithmetic.xls");
    let image = include_bytes!("../../../../tests/fixtures/xls/dots.png");
    let mut slide = Vec::new();
    cfb::CompoundFile::open(Cursor::new(ppt))?
        .open_stream("/PowerPoint Document")?
        .read_to_end(&mut slide)?;
    let note = b"Ordinary inventory receipt.";
    let package = ole_package::package_document(note)?;
    let members =
        rule(note, "PackageNote") + &rule(&slide, "Slide") + &rule(image, "Image") + MEMBER_RULES;
    let rules = envelopes()?
        + &rule(ppt, "Slides")
        + &rule(xls, "Workbook")
        + &rule(&package, "Package")
        + &rule(pdf, "PdfEnvelope")
        + &rule(b"Quarterly statement from accounting.", "PdfNote")
        + &members;
    // The PDF envelope runs first. Office processes the children before the envelope.
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        for allowlisted in [false, true] {
            let mut f = verified_fixture_with_daily(daily)?;
            f.config.disable_cache = true;
            f.write("inventory.hdb", &rules);
            let mut ignored = String::from("PdfEnvelope\n");
            if allowlisted {
                f.write("inventory.fp", &members);
            } else {
                for line in members.lines() {
                    ignored.push_str(line.rsplit_once(':').unwrap().1);
                    ignored.push('\n');
                }
            }
            f.write("inventory.ign2", ignored);
            let envelope = Some("CoverageGate.OfficeHeader.Envelope.UNOFFICIAL");
            compare_verified_controls(
                &f,
                version,
                "DisableCache yes\n",
                &[
                    (pdf, Some("PdfNote.UNOFFICIAL")),
                    (DOCX, envelope),
                    (XLSX, envelope),
                    (PPTX, envelope),
                    (&package, Some("Package.UNOFFICIAL")),
                    (xls, Some("Workbook.UNOFFICIAL")),
                    (ppt, Some("Slides.UNOFFICIAL")),
                ],
            )?;
        }
    }
    Ok(())
}
