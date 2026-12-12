use super::*;

mod temporary;

#[path = "../../../../tests/common/office_headers.rs"]
mod office_headers;

#[path = "../../../../tests/common/packed_aes.rs"]
mod packed_aes;

#[path = "../../../../tests/common/pdf_streams.rs"]
mod pdf_streams;

mod images;
mod small_members;
mod workbook;

const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

const BLUE: &[u8] = include_bytes!("../../../../tests/fixtures/images/blue.jpg");

const PACKED: &[u8] = include_bytes!("../../../../tests/fixtures/pdf/qpdf-object-stream.pdf");

fn compact_pdf() -> Vec<u8> {
    let mut compact = PACKED.to_vec();
    let marker = b" /Type /ObjStm";
    let at = compact
        .windows(marker.len())
        .position(|w| w == marker)
        .unwrap();
    compact[at..at + marker.len()].copy_from_slice(b"  /Type/ObjStm");
    compact
}

fn cross_reference_controls() -> io::Result<[Vec<u8>; 4]> {
    let pdf = pdf_page::document(&[
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Count 0 /Kids [] >>",
        b"<< /Length 9\n>>\nstream\nwarehouse\nendstream",
    ])?;
    let mut stale = pdf.clone();
    let row = stale.windows(7).position(|w| w == b"xref\n0 ").unwrap()
        + b"xref\n0 4\n0000000000 65535 f \n".len();
    stale[row + 9] += 1;
    let mut zero = stale.clone();
    zero[row..row + 10].copy_from_slice(b"0000000000");
    let mut wrong_generation = zero.clone();
    wrong_generation[row + 15] = b'1';
    Ok([pdf, stale, zero, wrong_generation])
}

const PROJECT_NOTE: &[u8] = b"Ordinary stream record from the supply office.";
const ROOM_NOTE: &[u8] = b"map room 10";

fn directory_documents() -> io::Result<Vec<(&'static str, Vec<u8>)>> {
    let mut docs = Vec::new();
    for (forward, reverse, selector, text, directory) in [
        (
            "word-record.doc",
            "record-word.doc",
            "/WordDocument",
            &[0; 0x120][..],
            ROOM_NOTE,
        ),
        (
            "project-dir.doc",
            "dir-project.doc",
            "/_VBA_PROJECT",
            PROJECT_NOTE,
            pdf_page::ORDINARY_PAGE_TEXT,
        ),
    ] {
        let mut streams = [(selector, text), ("/dir", directory)];
        for name in [forward, reverse] {
            docs.push((name, ole_package::compound(&streams)?));
            streams.reverse();
        }
    }
    Ok(docs)
}

const SHORT_PACKAGES: [(&str, usize, usize); 6] = [
    ("short-block.ole", 8191, 0),
    ("whole-block.ole", 8192, 8192),
    ("short-tail.ole", 8193, 8192),
    ("short-second.ole", 16383, 8192),
    ("whole-second.ole", 16384, 16384),
    ("two-blocks.ole", 16385, 16384),
];

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_short_package_precedence() -> io::Result<()> {
    use std::io::{Cursor, Read};
    let later = later_daily_from_env()?;
    let mut envelopes = String::new();
    let mut streams = String::new();
    let mut children = String::new();
    let mut docs = Vec::new();
    for (index, (_, available, retained)) in SHORT_PACKAGES.into_iter().enumerate() {
        let text = vec![b'a' + index as u8; available];
        let doc = ole_package::package_document_with_size(&text, available as u32 + 1)?;
        let mut raw = Vec::new();
        cfb::CompoundFile::open(Cursor::new(&doc))?
            .open_stream("/\x01Ole10Native")?
            .read_to_end(&mut raw)?;
        envelopes += &rule(&doc, "Envelope");
        streams += &rule(&raw, "Stream");
        if retained != 0 {
            children += &rule(&text[..retained], "Retained");
        }
        // A final incomplete request must never extend the scanned child.
        if retained < available {
            children += &rule(&text, "Partial");
        }
        docs.push((doc, retained));
    }
    let raw = envelopes.clone() + &streams;
    let all = raw.clone() + &children;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        for (rules, winner) in [
            (&all, "Retained.UNOFFICIAL"),
            (&raw, "Stream.UNOFFICIAL"),
            (&envelopes, "Envelope.UNOFFICIAL"),
        ] {
            let mut f = verified_fixture_with_daily(daily)?;
            f.config.disable_cache = true;
            f.write("package.hdb", rules);
            let cases: Vec<_> = docs
                .iter()
                .map(|(doc, retained)| {
                    let name = if *retained == 0 && winner == "Retained.UNOFFICIAL" {
                        "Stream.UNOFFICIAL"
                    } else {
                        winner
                    };
                    (doc.as_slice(), Some(name))
                })
                .collect();
            compare_verified_controls(&f, version, "DisableCache yes\n", &cases)?;
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires both verified daily generations"]
fn signed_short_package_receipt_policy() -> io::Result<()> {
    use objects::{Stage::*, StageOutcome::*, StageScope::Object};
    use std::io::{Cursor, Read};
    let later = later_daily_from_env()?;
    let mut cases = Vec::new();
    let mut rules = String::new();
    for (available, fill, payload, winner) in [
        (8191, b'a', Unrecognized, "Stream.UNOFFICIAL"),
        (8192, b'b', Stopped, "Retained.UNOFFICIAL"),
        (8193, b'c', Returned, "Stream.UNOFFICIAL"),
    ] {
        let text = vec![fill; available];
        let doc = ole_package::package_document_with_size(&text, available as u32 + 1)?;
        let mut raw = Vec::new();
        cfb::CompoundFile::open(Cursor::new(&doc))?
            .open_stream("/\x01Ole10Native")?
            .read_to_end(&mut raw)?;
        rules += &rule(&raw, "Stream");
        if payload == Stopped {
            rules += &rule(&text, "Retained");
        }
        cases.push((doc, payload, winner));
    }
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut base = verified_fixture_with_daily(daily)?;
        let mut local = verified_fixture_with_daily(daily)?;
        for f in [&mut base, &mut local] {
            f.config.disable_cache = true;
            f.config.stream_max_length = 25 << 20;
        }
        local.write("package.hdb", &rules);
        let signed = Generation::load(&base.config)?;
        let overlay = Generation::load(&local.config)?;
        assert_eq!(signed.version(), version);
        assert_eq!(overlay.version(), version);
        for &(ref doc, payload, winner) in &cases {
            let mut observed = false;
            let reply = overlay.scan_checked_observed(
                doc.as_slice(),
                || Ok(()),
                |result| {
                    observed = true;
                    assert_eq!(result.verdict, Verdict::Found(winner.into()));
                    let count = |stage, outcome| {
                        result
                            .stage_evidence
                            .count(Object("CL_TYPE_MSOLE2"), stage, outcome)
                    };
                    let copy = if payload == Unrecognized {
                        Unrecognized
                    } else {
                        Returned
                    };
                    assert_eq!(count(OlePackageShortCopy, copy), 1);
                    assert_eq!(count(OleNativePayload, payload), 1);
                    assert_eq!(count(OleStream, Stopped), u64::from(payload != Stopped));
                    // Check the observed order against the unmodified signed profile.
                    assert!(
                        precedence::permits_finding(&signed, result),
                        "{version} {payload:?}"
                    );
                },
            )?;
            assert!(observed);
            assert!(matches!(reply, ScanResult::Incomplete));
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_directory_reader_precedence() -> io::Result<()> {
    let later = later_daily_from_env()?;
    let docs = directory_documents()?;
    // A discarded report must not win against either raw stream or its envelope.
    let mut base = rule(
        b"REM VBA project extracted from Microsoft Office document\n\n",
        "Report",
    );
    for (_, doc) in &docs {
        base += &rule(doc, "Envelope");
    }
    let selectors = rule(&[0; 0x120], "Selector") + &rule(PROJECT_NOTE, "Selector");
    let directories =
        rule(ROOM_NOTE, "Directory") + &rule(pdf_page::ORDINARY_PAGE_TEXT, "Directory");
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        for (extra, expected) in [
            (selectors.as_str(), "Selector.UNOFFICIAL"),
            (directories.as_str(), "Directory.UNOFFICIAL"),
            ("", "Envelope.UNOFFICIAL"),
        ] {
            let mut f = verified_fixture_with_daily(daily)?;
            f.config.disable_cache = true;
            f.write("directory.hdb", base.clone() + extra);
            let cases: Vec<_> = docs
                .iter()
                .map(|(_, doc)| (doc.as_slice(), Some(expected)))
                .collect();
            compare_verified_controls(&f, version, "DisableCache yes\n", &cases)?;
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_office_member_precedence() -> io::Result<()> {
    let later = later_daily_from_env()?;
    use std::io::{Cursor, Write};
    let package = ole_package::package_document(EICAR)?;
    let mut project = cfb::CompoundFile::open(Cursor::new(package.clone()))?;
    // The attachment wins before VBA selection. The project stream contains ordinary text.
    project
        .create_stream("/_VBA_PROJECT")?
        .write_all(b"Ordinary stream record from the supply office.")?;
    let workbook = ole_package::ordinary_workbook();
    let mut cases = vec![
        ("CL_TYPE_MSOLE2", package),
        ("CL_TYPE_MSOLE2", project.into_inner().into_inner()),
        (
            "CL_TYPE_MSOLE2",
            ole_package::compound(&[("/_VBA_PROJECT", EICAR)])?,
        ),
        (
            "CL_TYPE_MSOLE2",
            ole_package::compound(&[("/Workbook", &workbook), ("/Notes", EICAR)])?,
        ),
        (
            "CL_TYPE_MSOLE2",
            ole_package::compound(&[("/Notes", EICAR), ("/Book", &workbook)])?,
        ),
    ];
    for directory in [pdf_page::ORDINARY_PAGE_TEXT, ROOM_NOTE] {
        let mut streams = [("/_VBA_PROJECT", EICAR), ("/dir", directory)];
        for _ in 0..2 {
            cases.push(("CL_TYPE_MSOLE2", ole_package::compound(&streams)?));
            streams.reverse();
        }
    }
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
    // Stock can enumerate temporary files in either order. The winner
    // must be independent of that order before it can be published.
    let mut scratch = Vec::new();
    for name in ["/Agenda", "/Notes", "/Report", "/Summary"] {
        let mut streams = [("/WordDocument", &[0; 0x120][..]), (name, EICAR)];
        scratch.push(ole_package::compound(&streams)?);
        streams.reverse();
        scratch.push(ole_package::compound(&streams)?);
    }
    let [_, stale, zero, wrong_generation] = cross_reference_controls()?;
    let after = |name: &str, first: &[u8]| {
        scratch
            .iter()
            .map(|doc| {
                zip::zip(
                    &[(name, first), ("report.doc", doc.as_slice())],
                    true,
                    false,
                    false,
                )
            })
            .collect::<io::Result<Vec<_>>>()
    };
    let nested = after("readme.txt", b"Ordinary report")?;
    let after_stale = after("report.pdf", &stale)?;
    let after_zero = after("report.pdf", &zero)?;
    let after_invalid = after("report.pdf", &wrong_generation)?;
    let word = ("/WordDocument", &[0; 0x120][..]);
    let notes = ("/Notes", EICAR);
    let agenda = ("/Agenda", EICAR);
    let mut agreement = Vec::new();
    for (mut streams, stops) in [
        (vec![word, notes, agenda], 2),
        (
            vec![
                word,
                notes,
                ("/Minutes", b"ordinary meeting"),
                agenda,
                ("/Summary", EICAR),
            ],
            3,
        ),
    ] {
        for _ in 0..2 {
            let doc = ole_package::compound(&streams)?;
            let archive = zip::zip(
                &[("readme.txt", b"Ordinary report"), ("report.doc", &doc)],
                true,
                false,
                false,
            )?;
            for bytes in [doc, archive] {
                agreement.push((bytes, streams.len() as u64, stops));
            }
            streams.reverse();
        }
    }
    let controls = || {
        cases
            .iter()
            .map(|(_, file)| file)
            .chain(&scratch)
            .chain(&nested)
            .chain(&after_stale)
            .chain(&after_zero)
            .chain(&after_invalid)
            .chain(agreement.iter().map(|(bytes, _, _)| bytes))
    };
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.config.stream_max_length = 25 << 20;
        {
            let (_daemon, socket) =
                start_verified_stock(&f, "DisableCache yes\nStreamMaxLength 25M\n", version)?;
            for bytes in controls() {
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
        let mut replays = 0;
        for (bytes, streams, stops) in scratch
            .iter()
            .chain(&nested)
            .chain(&after_stale)
            .chain(&after_zero)
            .map(|bytes| (bytes, 2, 1))
            .chain(
                agreement
                    .iter()
                    .map(|(bytes, streams, stops)| (bytes, *streams, *stops)),
            )
        {
            use objects::{Stage, StageOutcome::*, StageScope::Object};
            let scope = Object("CL_TYPE_MSOLE2");
            let reply = db.scan_checked_observed(
                bytes.as_slice(),
                || Ok(()),
                |r| {
                    assert_eq!(r.verdict, Verdict::Found("Eicar-Test-Signature".into()));
                    let count = |stage, outcome| r.stage_evidence.count(scope, stage, outcome);
                    assert_eq!(count(Stage::OleOfficeKind, Returned), streams);
                    assert_eq!(count(Stage::OleStream, Returned), streams - stops);
                    assert_eq!(count(Stage::OleStream, Stopped), stops);
                    assert_eq!(count(Stage::OleTemporaryPass, Stopped), 1);
                    assert_eq!(count(Stage::OlePrecedence, Stopped), 1);
                    if stops > 1 {
                        assert!(r.stage_evidence.office_order_verified());
                    }
                    replays += usize::from(r.stage_evidence.office_order_verified());
                },
            )?;
            assert!(
                matches!(reply, ScanResult::Found(ref hit) if hit.name == "Eicar-Test-Signature")
            );
        }
        eprintln!(
            "{version} verified {replays} early stops across {} temporary winners",
            scratch.len() + nested.len() + after_stale.len() + after_zero.len() + agreement.len()
        );
        for bytes in &after_invalid {
            let reply = db.scan_checked_observed(
                bytes.as_slice(),
                || Ok(()),
                |r| {
                    assert_eq!(r.verdict, Verdict::Found("Eicar-Test-Signature".into()));
                },
            )?;
            assert!(matches!(reply, ScanResult::Incomplete));
        }
        drop(db);
        // The same signatures and objects require fresh qualification when caching changes.
        f.config.disable_cache = false;
        let changed = Generation::load(&f.config)?;
        for bytes in controls() {
            let reply = changed.scan_checked_observed(
                bytes.as_slice(),
                || Ok(()),
                |result| {
                    assert!(!result.stage_evidence.office_order_verified());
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
fn signed_classic_pdf_physical_order() -> io::Result<()> {
    use objects::{Stage::*, StageOutcome::*, StageScope::Object};
    use pdf_page::{ORDINARY_PAGE_CONTENT, ORDINARY_PAGE_TEXT, flate_page};

    let later = later_daily_from_env()?;
    let exact = flate_page(ORDINARY_PAGE_CONTENT)?;
    let table = memchr::memmem::rfind(&exact, b"xref\n0 6\n").unwrap();
    let first = table + b"xref\n0 6\n0000000000 65535 f \n".len();
    let mut zero = exact.clone();
    zero[first..first + 10].fill(b'0');
    let mut swapped = exact.clone();
    // Exchange the catalog and page stream offsets without changing the objects.
    let (catalog, stream) = swapped[first..].split_at_mut(3 * 20);
    catalog[..10].swap_with_slice(&mut stream[..10]);
    let mut wrong_generation = zero.clone();
    wrong_generation[first + 15] = b'1';
    let cases = [
        ("exact", exact, true, true),
        ("zero", zero, false, true),
        ("swapped", swapped, false, true),
        ("generation", wrong_generation, false, false),
    ];
    let text = rule(ORDINARY_PAGE_TEXT, "PageText");
    let both = rule(ORDINARY_PAGE_CONTENT, "PageStream") + &text;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut base = verified_fixture_with_daily(daily)?;
        base.config.disable_cache = true;
        base.config.stream_max_length = 25 << 20;
        let signed = Generation::load(&base.config)?;
        assert_eq!(signed.version(), version);
        for (rules, winner, stop) in [
            (&both, "PageStream.UNOFFICIAL", PdfStream),
            (&text, "PageText.UNOFFICIAL", PdfText),
        ] {
            let mut local = verified_fixture_with_daily(daily)?;
            local.config.disable_cache = true;
            local.config.stream_max_length = 25 << 20;
            local.write("ordering.hdb", rules);
            {
                let (_daemon, socket) = start_verified_stock(
                    &local,
                    "DisableCache yes\nStreamMaxLength 25M\n",
                    version,
                )?;
                for (name, bytes, _, _) in &cases {
                    assert_eq!(
                        stock::unix_request(&socket, &stock::stream_frame(bytes)?)?,
                        format!("stream: {winner} FOUND\0"),
                        "{version} {name}"
                    );
                }
            }
            let overlay = Generation::load(&local.config)?;
            assert_eq!(overlay.version(), version);
            for &(name, ref bytes, strict, permitted) in &cases {
                let mut observed = false;
                let reply = overlay.scan_checked_observed(
                    bytes.as_slice(),
                    || Ok(()),
                    |result| {
                        observed = true;
                        assert_eq!(result.verdict, Verdict::Found(winner.into()));
                        let count = |stage, outcome| {
                            result
                                .stage_evidence
                                .count(Object("CL_TYPE_PDF"), stage, outcome)
                        };
                        assert_eq!(count(stop, Stopped), 1);
                        assert_eq!(
                            count(
                                PdfCrossReference,
                                if strict { Returned } else { Incomplete }
                            ),
                            1
                        );
                        assert_eq!(
                            count(PdfPhysicalOrder, Returned),
                            u64::from(permitted && !strict)
                        );
                        assert_eq!(count(PdfPrecedence, Stopped), u64::from(permitted));
                        assert_eq!(
                            precedence::permits_finding(&signed, result),
                            permitted,
                            "{version} {name}"
                        );
                    },
                )?;
                assert!(observed);
                assert!(matches!(reply, ScanResult::Incomplete));
            }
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
    let encrypted = include_bytes!("../../../../tests/fixtures/pdf/open/r6.pdf");
    let two = include_bytes!("../../../../tests/fixtures/pdf/open/two.pdf");
    let stored_aes = include_bytes!("../../../../tests/fixtures/pdf/open/stored.pdf");
    let restricted = include_bytes!("../../../../tests/fixtures/pdf/open/restricted.pdf");
    let encrypted_packed = packed_aes::R6;
    let streams: Vec<_> = memchr::memmem::find_iter(stored_aes, b"\nstream\n")
        .map(|pos| {
            let bytes = &stored_aes[pos + b"\nstream\n".len()..];
            &bytes[..memchr::memmem::find(bytes, b"endstream").unwrap()]
        })
        .collect();
    let [attachment, page] = streams.as_slice() else {
        panic!("expected two stored streams");
    };
    assert_eq!([attachment.len(), page.len()], [64, 48]);
    let compact = compact_pdf();
    let spaced = pdf_streams::sample(false, true, "[]", [8, 6, 7])?;
    let resolved = pdf_streams::sample(true, true, "6 0 R", [8, 6, 7])?;
    let stored = pdf_streams::sample(true, false, "6 0 R", [8, 6, 7])?;
    let single_space = pdf_streams::single_space_sample()?;
    let sheet = ole_package::ordinary_workbook();
    let book = ole_package::compound(&[("/Workbook", &sheet)])?;
    let drawing = ole_package::workbook_with_picture(BLUE)?;
    // Remove the optional JPEG encoder comment for a second distinct picture hash.
    assert_eq!(&BLUE[20..24], &[0xff, 0xfe, 0, 15]);
    let plain = [&BLUE[..20], &BLUE[37..]].concat();
    let blue_first = ole_package::picture_workbook(&[BLUE, &plain]);
    let blue_first = ole_package::compound(&[("/Workbook", &blue_first)])?;
    let plain_first = ole_package::picture_workbook(&[&plain, BLUE]);
    let plain_first = ole_package::compound(&[("/Workbook", &plain_first)])?;
    let pictures = rule(BLUE, "BluePicture") + &rule(&drawing, "DrawingEnvelope");
    let note_first = ole_package::compound(&[("/Note", note), ("/Workbook", &sheet)])?;
    let book_first = ole_package::compound(&[("/Workbook", &sheet), ("/Note", note)])?;
    let word = [0; 0x120];
    let word_document = ole_package::compound(&[("/WordDocument", &word)])?;
    let directory = ole_package::compound(&[
        ("/WordDocument", &word),
        ("/dir", pdf_page::ORDINARY_PAGE_TEXT),
    ])?;
    let directory_rule = rule(&directory, "DirectoryEnvelope");
    let project = ole_package::compound(&[("/_VBA_PROJECT", note)])?;
    let rules = rule(pdf, "PdfEnvelope")
        + &rule(
            b"Dispatch note for seven boxes of stationery.\n",
            "Dispatch",
        )
        + &rule(b"quarterly report", "PdfPageText")
        + &rule(attachment, "StoredAttachment")
        + &rule(page, "StoredPage")
        + &pictures
        + &rule(&plain, "PlainPicture")
        + &rule(&book, "WorkbookEnvelope")
        + &rule(&word_document, "WordDocumentEnvelope")
        + &directory_rule
        + &rule(&word, "WordStream")
        + &rule(&project, "ProjectEnvelope")
        + &rule(&sheet, "WorkbookStream")
        + &rule(note, "PdfNote")
        + &rule(docx, "WordEnvelope")
        + &rule(xls, "XlsEnvelope")
        + &rule(image, "Image")
        + "6f8e0cdd2d9acee8886fe702cf9d6a81:2666:WordXml\n";
    let cases: &[(&[u8], &str)] = &[
        (pdf, "PdfEnvelope.UNOFFICIAL"),
        (encrypted, "PdfNote.UNOFFICIAL"),
        (two, "Dispatch.UNOFFICIAL"),
        (stored_aes, "StoredAttachment.UNOFFICIAL"),
        (encrypted_packed, "PdfNote.UNOFFICIAL"),
        (restricted, "PdfNote.UNOFFICIAL"),
        (PACKED, "PdfNote.UNOFFICIAL"),
        (&compact, "PdfPageText.UNOFFICIAL"),
        (&spaced.file, "PdfNote.UNOFFICIAL"),
        (&resolved.file, "PdfPageText.UNOFFICIAL"),
        (&stored.file, "PdfPageText.UNOFFICIAL"),
        (&single_space.file, "PdfPageText.UNOFFICIAL"),
        (&book, "WorkbookStream.UNOFFICIAL"),
        (&drawing, "BluePicture.UNOFFICIAL"),
        (&blue_first, "BluePicture.UNOFFICIAL"),
        (&plain_first, "PlainPicture.UNOFFICIAL"),
        (&note_first, "PdfNote.UNOFFICIAL"),
        (&book_first, "WorkbookStream.UNOFFICIAL"),
        (&word_document, "WordStream.UNOFFICIAL"),
        (&directory, "WordStream.UNOFFICIAL"),
        (&project, "PdfNote.UNOFFICIAL"),
        (docx, "WordXml.UNOFFICIAL"),
        (xls, "Image.UNOFFICIAL"),
    ];
    let report = b"-- BIFF content extracted and disassembled from CL_TYPE_MSXL .xls file because a XLM macro was found in the document\n";
    let alternate = pictures
        + &rule(report, "Report")
        + &rule(page, "StoredPage")
        + &directory_rule
        + &rule(pdf_page::ORDINARY_PAGE_TEXT, "Directory");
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
        drop(db);
        // Add the earlier report match and remove the earlier attachment match.
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.write("document.hdb", &alternate);
        compare_verified_controls(
            &f,
            version,
            "DisableCache yes\n",
            &[
                (&drawing, Some("Report.UNOFFICIAL")),
                (stored_aes, Some("StoredPage.UNOFFICIAL")),
                (&directory, Some("Directory.UNOFFICIAL")),
            ],
        )?;
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_packed_aes_winners() -> io::Result<()> {
    use packed_aes::{CARRIER, PAGE, R6, predictor_rows};
    let later = later_daily_from_env()?;
    let rows = predictor_rows()?;
    let compact = packed_aes::compact(R6);
    let views = [
        (CARRIER, "Carrier"),
        (pdf_streams::ATTACHMENT, "Note"),
        (PAGE, "Operators"),
        (&rows, "Predictors"),
    ];
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        // Only the compact carrier resolves page text before the predictor rows.
        for first in 0..=views.len() {
            let mut f = verified_fixture_with_daily(daily)?;
            f.config.disable_cache = true;
            let mut rules = rule(b"quarterly report", "Text");
            for (bytes, name) in &views[first..] {
                rules += &rule(bytes, name);
            }
            let expected = views
                .get(first)
                .map(|(_, name)| format!("{name}.UNOFFICIAL"));
            let compact_winner = if first < 3 {
                expected.as_deref()
            } else {
                Some("Text.UNOFFICIAL")
            };
            f.write("ordering.hdb", rules);
            compare_verified_controls(
                &f,
                version,
                "DisableCache yes\n",
                &[(R6, expected.as_deref()), (&compact, compact_winner)],
            )?;
        }
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.write("ordering.hdb", rule(&rows, "Predictors"));
        compare_verified_controls(
            &f,
            version,
            "DisableCache yes\n",
            &[(&compact, Some("Predictors.UNOFFICIAL"))],
        )?;
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_stored_packed_aes_winners() -> io::Result<()> {
    use objects::{Stage::*, StageOutcome::*, StageScope::Object};
    use packed_aes::physical_stream;
    let later = later_daily_from_env()?;
    let file = include_bytes!("../../../../tests/fixtures/pdf/open/r6-stored-packed.pdf");
    let views = [
        (physical_stream(file, b"\n2 0 obj\n"), "StoredCarrier"),
        (physical_stream(file, b"\n7 0 obj\n"), "StoredAttachment"),
        // Stock's header-relative EOL probe trims one byte from the page.
        (&physical_stream(file, b"\n8 0 obj\n")[..47], "StoredPage"),
        (physical_stream(file, b"\n10 0 obj\n"), "StoredXref"),
    ];
    assert_eq!(views.map(|(bytes, _)| bytes.len()), [272, 64, 47, 45]);
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut base = verified_fixture_with_daily(daily)?;
        base.config.disable_cache = true;
        base.config.stream_max_length = 25 << 20;
        let signed = Generation::load(&base.config)?;
        assert_eq!(signed.version(), version);
        for (first, (_, name)) in views.iter().enumerate() {
            let mut local = verified_fixture_with_daily(daily)?;
            local.config.disable_cache = true;
            local.config.stream_max_length = 25 << 20;
            let mut rules = rule(packed_aes::CARRIER, "PlainCarrier");
            for (bytes, name) in &views[first..] {
                rules += &rule(bytes, name);
            }
            local.write("ordering.hdb", rules);
            let winner = format!("{name}.UNOFFICIAL");
            {
                let (_daemon, socket) = start_verified_stock(
                    &local,
                    "DisableCache yes\nStreamMaxLength 25M\n",
                    version,
                )?;
                assert_eq!(
                    stock::unix_request(&socket, &stock::stream_frame(file)?)?,
                    format!("stream: {winner} FOUND\0"),
                    "{version} {winner}"
                );
            }
            let overlay = Generation::load(&local.config)?;
            assert_eq!(overlay.version(), version);
            let mut observed = false;
            let reply = overlay.scan_checked_observed(
                file.as_slice(),
                || Ok(()),
                |result| {
                    observed = true;
                    assert_eq!(result.verdict, Verdict::Found(winner.clone()), "{version}");
                    let count = |stage, outcome| {
                        result
                            .stage_evidence
                            .count(Object("CL_TYPE_PDF"), stage, outcome)
                    };
                    assert_eq!(count(PdfEncryptedDirectory, Returned), 1);
                    assert_eq!(count(PdfPackedDirectory, Unrecognized), 1);
                    assert_eq!(count(PdfStream, Returned), first as u64);
                    assert_eq!(count(PdfStream, Stopped), 1);
                    assert_eq!(count(PdfPrecedence, Stopped), 1);
                    assert!(
                        precedence::permits_finding(&signed, result),
                        "{version} {winner}"
                    );
                },
            )?;
            assert!(observed);
            assert!(matches!(reply, ScanResult::Incomplete));
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires both verified daily generations"]
fn signed_compact_aes_receipt_policy() -> io::Result<()> {
    use objects::{Stage::*, StageOutcome::*, StageScope::Object};
    let later = later_daily_from_env()?;
    let compact = packed_aes::compact(packed_aes::R6);
    let rows = rule(&packed_aes::predictor_rows()?, "Predictors");
    let text = rule(b"quarterly report", "Text") + &rows;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut base = verified_fixture_with_daily(daily)?;
        base.config.disable_cache = true;
        base.config.stream_max_length = 25 << 20;
        let signed = Generation::load(&base.config)?;
        assert_eq!(signed.version(), version);
        for (rules, winner, outcome) in [
            (&text, "Text.UNOFFICIAL", Stopped),
            (&rows, "Predictors.UNOFFICIAL", Returned),
        ] {
            let mut local = verified_fixture_with_daily(daily)?;
            local.config.disable_cache = true;
            local.config.stream_max_length = 25 << 20;
            local.write("ordering.hdb", rules);
            let overlay = Generation::load(&local.config)?;
            assert_eq!(overlay.version(), version);
            let mut observed = false;
            let reply = overlay.scan_checked_observed(
                compact.as_slice(),
                || Ok(()),
                |result| {
                    observed = true;
                    assert_eq!(result.verdict, Verdict::Found(winner.into()));
                    let count = |stage, outcome| {
                        result
                            .stage_evidence
                            .count(Object("CL_TYPE_PDF"), stage, outcome)
                    };
                    assert_eq!(count(PdfPackedContents, Returned), 1);
                    assert_eq!(count(PdfText, outcome), 1);
                    assert_eq!(count(PdfPrecedence, Stopped), 1);
                    assert!(
                        precedence::permits_finding(&signed, result),
                        "{version} {winner}"
                    );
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
    let drawing = ole_package::workbook_with_picture(BLUE)?;
    let children =
        rule(note, "PdfAttachment") + &rule(image, "InventoryImage") + &rule(BLUE, "BluePicture");
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        for (file, size, winner) in [
            (pdf.as_slice(), note.len(), "PdfAttachment.UNOFFICIAL"),
            (xls.as_slice(), image.len(), "InventoryImage.UNOFFICIAL"),
            (drawing.as_slice(), BLUE.len(), "BluePicture.UNOFFICIAL"),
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

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_document_siblings() -> io::Result<()> {
    use pdf_page::*;
    let later = later_daily_from_env()?;
    let [pdf, stale, zero, wrong_generation] = cross_reference_controls()?;
    let page = flate_page(ORDINARY_PAGE_CONTENT)?;
    let compound = ole_package::compound(&[
        ("/Notes", ORDINARY_PAGE_TEXT),
        ("/Report", b"ordinary report"),
    ])?;
    let package = ole_package::package_document(ORDINARY_PAGE_TEXT)?;
    // The last field counts required returns. None means the document must
    // keep the later finding incomplete even if the internal matcher reports it.
    let mut cases = vec![
        ("report.pdf", "CL_TYPE_PDF", pdf, Some(1)),
        ("stale.pdf", "CL_TYPE_PDF", stale, Some(1)),
        ("zero.pdf", "CL_TYPE_PDF", zero, Some(1)),
        ("generation.pdf", "CL_TYPE_PDF", wrong_generation, None),
        (
            "short.ole",
            "CL_TYPE_MSOLE2",
            ole_package::package_document_with_size(ORDINARY_PAGE_TEXT, 30)?,
            Some(1),
        ),
        ("page.pdf", "CL_TYPE_PDF", page, Some(1)),
        ("notes.ole", "CL_TYPE_MSOLE2", compound, Some(1)),
        (
            "drawing.xls",
            "CL_TYPE_MSOLE2",
            ole_package::workbook_with_picture(BLUE)?,
            Some(1),
        ),
        (
            "two-drawings.xls",
            "CL_TYPE_MSOLE2",
            ole_package::compound(&[("/Workbook", &ole_package::picture_workbook(&[BLUE, BLUE]))])?,
            Some(1),
        ),
        ("package.ole", "CL_TYPE_MSOLE2", package, Some(1)),
        (
            "ordinary.pdf",
            "CL_TYPE_PDF",
            include_bytes!("../../../../tests/fixtures/pdf/open/ordinary.pdf").to_vec(),
            Some(1),
        ),
    ];
    for (index, (name, available, _)) in SHORT_PACKAGES.into_iter().enumerate() {
        let text = vec![b'a' + index as u8; available];
        cases.push((
            name,
            "CL_TYPE_MSOLE2",
            ole_package::package_document_with_size(&text, available as u32 + 1)?,
            Some(1),
        ));
    }
    let open = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pdf/open");
    for (name, expected) in [
        ("r4.pdf", Some(1)),
        ("r5.pdf", Some(1)),
        ("r6.pdf", Some(1)),
        ("two.pdf", Some(1)),
        ("stored.pdf", Some(1)),
        ("r6-stored-packed.pdf", Some(1)),
        ("restricted.pdf", Some(1)),
        ("locked.pdf", None),
    ] {
        cases.push((name, "CL_TYPE_PDF", fs::read(open.join(name))?, expected));
    }
    for (name, compact_name) in [
        ("r4-packed.pdf", "r4-compact.pdf"),
        ("r5-packed.pdf", "r5-compact.pdf"),
        ("r6-packed.pdf", "r6-compact.pdf"),
        ("r6-restricted-packed.pdf", "restricted-compact.pdf"),
        ("r6-two-packed.pdf", "two-compact.pdf"),
    ] {
        let file = fs::read(open.join(name))?;
        cases.push((
            compact_name,
            "CL_TYPE_PDF",
            packed_aes::compact(&file),
            Some(1),
        ));
        cases.push((name, "CL_TYPE_PDF", file, Some(1)));
    }
    cases.push(("packed.pdf", "CL_TYPE_PDF", PACKED.to_vec(), Some(1)));
    let compact = compact_pdf();
    cases.push(("compact.pdf", "CL_TYPE_PDF", compact, Some(1)));
    for (name, compact, flate, contents) in [
        ("raw-spaced.pdf", false, true, "[]"),
        ("raw-resolved.pdf", true, true, "6 0 R"),
        ("raw-stored.pdf", true, false, "6 0 R"),
    ] {
        let sample = pdf_streams::sample(compact, flate, contents, [8, 6, 7])?;
        cases.push((name, "CL_TYPE_PDF", sample.file, Some(1)));
    }
    cases.push((
        "raw-single-space.pdf",
        "CL_TYPE_PDF",
        pdf_streams::single_space_sample()?.file,
        Some(1),
    ));
    cases.push((
        "project.ole",
        "CL_TYPE_MSOLE2",
        ole_package::compound(&[(
            "/_VBA_PROJECT",
            b"Ordinary stream record from the supply office.",
        )])?,
        Some(1),
    ));
    cases.push((
        "word-dir.doc",
        "CL_TYPE_MSOLE2",
        ole_package::compound(&[("/WordDocument", &[0; 0x120]), ("/dir", ORDINARY_PAGE_TEXT)])?,
        Some(1),
    ));
    cases.push((
        "dir-word.doc",
        "CL_TYPE_MSOLE2",
        ole_package::compound(&[("/dir", ORDINARY_PAGE_TEXT), ("/WordDocument", &[0; 0x120])])?,
        Some(1),
    ));
    for (name, doc) in directory_documents()? {
        cases.push((name, "CL_TYPE_MSOLE2", doc, Some(1)));
    }
    let workbook = ole_package::ordinary_workbook();
    let word = [0; 0x120];
    for (name, entries) in [
        ("book.xls", vec![("/Book", workbook.as_slice())]),
        (
            "worksheet.xls",
            vec![("/Workbook", &workbook), ("/Notes", ORDINARY_PAGE_TEXT)],
        ),
        ("word.doc", vec![("/WordDocument", &word)]),
        (
            "notes.doc",
            vec![
                ("/WordDocument", &word),
                ("/Notes", ORDINARY_PAGE_TEXT),
                ("/Agenda", b"ordinary report"),
            ],
        ),
        (
            "agenda.doc",
            vec![
                ("/Agenda", b"ordinary report"),
                ("/Notes", ORDINARY_PAGE_TEXT),
                ("/WordDocument", &word),
            ],
        ),
    ] {
        cases.push((
            name,
            "CL_TYPE_MSOLE2",
            ole_package::compound(&entries)?,
            Some(1),
        ));
    }
    for (name, kind, part, count, descriptor) in [
        (
            "report.docx",
            "CL_TYPE_OOXML_WORD",
            "word/document.xml",
            2,
            false,
        ),
        (
            "report.xlsx",
            "CL_TYPE_OOXML_XL",
            "xl/workbook.xml",
            2,
            false,
        ),
        (
            "report.pptx",
            "CL_TYPE_OOXML_PPT",
            "ppt/presentation.xml",
            2,
            false,
        ),
        (
            "single.docx",
            "CL_TYPE_OOXML_WORD",
            "word/document.xml",
            1,
            false,
        ),
        (
            "multiple.xlsx",
            "CL_TYPE_OOXML_XL",
            "xl/workbook.xml",
            3,
            false,
        ),
        (
            "descriptor.docx",
            "CL_TYPE_OOXML_WORD",
            "word/document.xml",
            3,
            true,
        ),
        (
            "descriptor.xlsx",
            "CL_TYPE_OOXML_XL",
            "xl/workbook.xml",
            2,
            true,
        ),
        (
            "descriptor.pptx",
            "CL_TYPE_OOXML_PPT",
            "ppt/presentation.xml",
            2,
            true,
        ),
    ] {
        let entries = [
            (part, b"ordinary report".as_slice()),
            ("media/note.txt", ORDINARY_PAGE_TEXT),
            ("media/list.txt", b"office supplies"),
        ];
        let office = zip::zip(&entries[..count], true, descriptor, false)?;
        cases.push((
            name,
            kind,
            office,
            Some(if descriptor { 0 } else { (count - 1) as u64 }),
        ));
    }
    let mut archives = Vec::new();
    for (name, kind, doc, expected) in &cases {
        let mut entries = [(*name, doc.as_slice()), ("control.txt", EICAR)];
        for first in [true, false] {
            archives.push((
                *name,
                *kind,
                first,
                *expected,
                zip::zip(&entries, true, false, false)?,
            ));
            entries.reverse();
        }
    }
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.config.stream_max_length = 25 << 20;
        {
            let (_daemon, socket) =
                start_verified_stock(&f, "DisableCache yes\nStreamMaxLength 25M\n", version)?;
            for (name, _, first, _, bytes) in &archives {
                assert_eq!(
                    stock::unix_request(&socket, &stock::stream_frame(bytes)?)?,
                    "stream: Eicar-Test-Signature FOUND\0",
                    "{version} {name} {first}"
                );
            }
        }
        let db = Generation::load(&f.config)?;
        assert_eq!(db.version(), version);
        let mut differences = Vec::new();
        for &(name, kind, first, expected, ref bytes) in &archives {
            let reply = db.scan_checked_observed(
                bytes.as_slice(),
                || Ok(()),
                |r| {
                    assert_eq!(
                        r.verdict,
                        Verdict::Found("Eicar-Test-Signature".into()),
                        "{name}"
                    );
                    assert_eq!(r.encountered_types.contains(&kind), first, "{name}");
                    if first {
                        use objects::{Stage, StageOutcome::Returned, StageScope::Object};
                        let (scope, stage) = match kind {
                            "CL_TYPE_MSOLE2" => (kind, Stage::OlePrecedence),
                            "CL_TYPE_PDF" => (kind, Stage::PdfPrecedence),
                            _ => ("CL_TYPE_ZIP", Stage::ZipLocalHeader),
                        };
                        let count = r.stage_evidence.count(Object(scope), stage, Returned);
                        assert_eq!(count, expected.unwrap_or(0), "{name}");
                        if matches!(name, "stale.pdf" | "zero.pdf" | "generation.pdf") {
                            let evidence = |stage, outcome| {
                                r.stage_evidence.count(Object(scope), stage, outcome)
                            };
                            assert_eq!(
                                evidence(
                                    Stage::PdfCrossReference,
                                    objects::StageOutcome::Incomplete
                                ),
                                1
                            );
                            assert_eq!(
                                evidence(Stage::PdfPhysicalOrder, Returned),
                                expected.unwrap_or(0)
                            );
                        }
                    }
                },
            )?;
            let found = match reply {
                ScanResult::Found(hit) => {
                    assert_eq!(hit.name, "Eicar-Test-Signature");
                    true
                }
                ScanResult::Incomplete => false,
                _ => panic!("unexpected public reply for {name}"),
            };
            if found != (!first || expected.is_some()) {
                differences.push((name, first, found));
            }
        }
        assert!(differences.is_empty(), "{version}: {differences:?}");
    }
    Ok(())
}

#[test]
#[ignore = "requires both verified daily generations"]
fn signed_pdf_stream_overlay_precedence() -> io::Result<()> {
    let later = later_daily_from_env()?;
    let overlays = [pdf_streams::packed_pages()?, pdf_streams::revisions()?];
    let mut scans = 0;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        for overlay in &overlays {
            for profile in &overlay.profiles {
                let mut f = verified_fixture_with_daily(daily)?;
                f.config.disable_cache = true;
                f.config.bytecode = overlay.bytecode;
                f.config.bytecode_mode = crate::daemon::config::BytecodeMode::ForceInterpreter;
                f.config.objects.scan_html = false;
                if let Some(max) = profile.max_files {
                    f.config.objects.max_files = max;
                    f.config.objects.alert_exceeds_max = true;
                }
                f.write(overlay.database, &profile.rules);
                let db = Generation::load(&f.config)?;
                assert_eq!(db.version(), version);
                assert!(db.has_archive);
                for (label, file, winner) in &profile.cases {
                    let context = format!("{version} {} {label}", profile.label);
                    let limit = *winner == Some(pdf_streams::FILE_LIMIT);
                    // The deferred page still has an unresolved END hook when
                    // the file count prevents the page dump.
                    let pending = overlay.bytecode && limit;
                    let expected = if pending {
                        Verdict::Incomplete
                    } else {
                        winner.map_or(Verdict::Miss, |name| Verdict::Found(name.into()))
                    };
                    let reply = db.scan_checked_observed(
                        file.as_slice(),
                        || Ok(()),
                        |result| {
                            scans += 1;
                            assert_eq!(result.verdict, expected, "{context}");
                            assert_eq!(result.limit_reached, limit, "{context}");
                            assert_eq!(result.deferred_finding, limit && !pending, "{context}");
                            assert_eq!(
                                result.finished,
                                !pending && (limit || winner.is_none()),
                                "{context}"
                            );
                        },
                    )?;
                    assert!(matches!(reply, ScanResult::Incomplete), "{context}");
                }
            }
        }
    }
    assert_eq!(scans, 28);
    Ok(())
}
