//! Classic image streams, attachments and subsequent ZIP findings on both verified feeds.
use super::*;
use objects::{Stage::*, StageOutcome::*, StageScope::Object};

#[path = "../../../../../tests/common/pdf_artwork.rs"]
mod artwork;

const NOTE: &[u8] = b"Quarterly artwork inventory";
const OPTIONS: &str = "DisableCache yes\nStreamMaxLength 25M\n";
const FILTERS: [Option<&str>; 4] = [None, Some("FlateDecode"), Some("DCT"), Some("DCTDecode")];

struct Case {
    bytes: Vec<u8>,
    jpeg: bool,
    image_first: bool,
    sibling: bool,
}

fn after(pdf: &[u8]) -> io::Result<Vec<u8>> {
    zip::zip(
        &[("report.pdf", pdf), ("control.txt", EICAR)],
        true,
        false,
        false,
    )
}

fn cases() -> io::Result<Vec<Case>> {
    let mut cases = Vec::new();
    for filter in FILTERS {
        for image_first in [true, false] {
            for sibling in [true, false] {
                let note = if sibling { NOTE } else { EICAR };
                let pdf = artwork::image_and_attachment(filter, image_first, note)?;
                cases.push(Case {
                    bytes: if sibling { after(&pdf)? } else { pdf },
                    jpeg: matches!(filter, Some("DCT" | "DCTDecode")),
                    image_first,
                    sibling,
                });
            }
        }
    }
    Ok(cases)
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_classic_image_order() -> io::Result<()> {
    let later = later_daily_from_env()?;
    let cases = cases()?;
    let page = after(&artwork::artwork_page(true)?)?;
    let mut stale = artwork::image_and_attachment(Some("DCTDecode"), true, NOTE)?;
    let table = memchr::memmem::rfind(&stale, b"xref\n0 6\n").unwrap();
    let first = table + b"xref\n0 6\n0000000000 65535 f \n".len();
    stale[first..first + 10].fill(b'0');
    let mut uncertain = artwork::image_and_attachment(None, true, NOTE)?;
    let width = memchr::memmem::find(&uncertain, b"/Width 2").unwrap();
    uncertain[width + 7] = b'0';
    let withheld = [after(&stale)?, after(&uncertain)?];
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.config.stream_max_length = 25 << 20;
        {
            let (_daemon, socket) = start_verified_stock(&f, OPTIONS, version)?;
            for (i, bytes) in cases
                .iter()
                .map(|c| &c.bytes)
                .chain([&page])
                .chain(&withheld)
                .enumerate()
            {
                assert_eq!(
                    stock::unix_request(&socket, &stock::stream_frame(bytes)?)?,
                    "stream: Eicar-Test-Signature FOUND\0",
                    "{version} case {i}"
                );
            }
        }
        let db = Generation::load(&f.config)?;
        assert_eq!(db.version(), version);
        for (i, case) in cases.iter().enumerate() {
            let mut observed = false;
            let reply = db.scan_checked_observed(
                case.bytes.as_slice(),
                || Ok(()),
                |r| {
                    observed = true;
                    let count = |stage, outcome| {
                        r.stage_evidence
                            .count(Object("CL_TYPE_PDF"), stage, outcome)
                    };
                    let image = case.image_first || case.sibling;
                    let dumped = image && case.jpeg;
                    let returned = u64::from(case.sibling) + u64::from(dumped);
                    assert_eq!(
                        r.verdict,
                        Verdict::Found("Eicar-Test-Signature".into()),
                        "case {i}"
                    );
                    assert_eq!(count(PdfCrossReference, Returned), 1, "case {i}");
                    assert_eq!(count(PdfImage, Returned), u64::from(dumped), "case {i}");
                    assert_eq!(
                        count(PdfImage, Unrecognized),
                        u64::from(image && !case.jpeg),
                        "case {i}"
                    );
                    assert_eq!(
                        r.encountered_types.contains(&"CL_TYPE_JPEG"),
                        dumped,
                        "case {i}"
                    );
                    assert_eq!(count(PdfStream, Returned), returned, "case {i}");
                    assert_eq!(
                        count(PdfStream, Stopped),
                        u64::from(!case.sibling),
                        "case {i}"
                    );
                    assert_eq!(count(PdfHookPostDump, Returned), returned, "case {i}");
                    assert_eq!(
                        count(PdfHookEnd, Returned),
                        u64::from(case.sibling && case.jpeg),
                        "case {i}"
                    );
                    assert_eq!(
                        count(PdfHookEnd, Unrecognized),
                        u64::from(case.sibling && !case.jpeg),
                        "case {i}"
                    );
                    assert_eq!(
                        count(PdfPrecedence, if case.sibling { Returned } else { Stopped }),
                        1,
                        "case {i}"
                    );
                },
            )?;
            assert!(observed);
            assert!(
                matches!(reply, ScanResult::Found(ref hit) if hit.name == "Eicar-Test-Signature"),
                "{version} case {i}"
            );
        }
        let found = Verdict::Found("Eicar-Test-Signature".into());
        for (label, bytes, expected, publish) in [
            ("page", &page, &found, true),
            ("stale offset", &withheld[0], &found, false),
            ("zero width", &withheld[1], &Verdict::Incomplete, false),
        ] {
            let mut observed = false;
            let reply = db.scan_checked_observed(
                bytes.as_slice(),
                || Ok(()),
                |r| {
                    observed = true;
                    assert_eq!(&r.verdict, expected, "{version} {label}");
                    let count = |stage, outcome| {
                        r.stage_evidence
                            .count(Object("CL_TYPE_PDF"), stage, outcome)
                    };
                    assert_eq!(count(PdfPrecedence, Returned), u64::from(publish));
                    if publish {
                        assert_eq!(count(PdfText, Returned), 1);
                        assert_eq!(count(PdfImage, Unrecognized), 1);
                    }
                },
            )?;
            assert!(observed);
            if publish {
                assert!(
                    matches!(reply, ScanResult::Found(ref hit) if hit.name == "Eicar-Test-Signature")
                );
            } else {
                assert!(matches!(reply, ScanResult::Incomplete));
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_classic_image_local_rules() -> io::Result<()> {
    let later = later_daily_from_env()?;
    let mut docs = Vec::new();
    for filter in FILTERS {
        for first in [true, false] {
            docs.push((
                artwork::image_and_attachment(filter, first, NOTE)?,
                matches!(filter, Some("DCT" | "DCTDecode")),
                first,
            ));
        }
    }
    let pictures = rule(artwork::BLUE, "BlueImage") + &rule(artwork::ARTWORK, "Pixels");
    let both = pictures.clone() + &rule(NOTE, "Inventory");
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.config.stream_max_length = 25 << 20;
        let signed = Generation::load(&f.config)?;
        assert_eq!(signed.version(), version);
        for (rules, note) in [(&pictures, false), (&both, true)] {
            f.write("artwork.hdb", rules);
            let winner = |jpeg: bool, first: bool| {
                if jpeg && (first || !note) {
                    Some("BlueImage.UNOFFICIAL")
                } else {
                    note.then_some("Inventory.UNOFFICIAL")
                }
            };
            {
                let (_daemon, socket) = start_verified_stock(&f, OPTIONS, version)?;
                for (bytes, jpeg, first) in &docs {
                    let reply = winner(*jpeg, *first).map_or_else(
                        || "stream: OK\0".to_owned(),
                        |name| format!("stream: {name} FOUND\0"),
                    );
                    assert_eq!(
                        stock::unix_request(&socket, &stock::stream_frame(bytes)?)?,
                        reply,
                        "{version} jpeg={jpeg} first={first} note={note}"
                    );
                }
            }
            let overlay = Generation::load(&f.config)?;
            assert_eq!(overlay.version(), version);
            for (bytes, jpeg, first) in &docs {
                let expected = winner(*jpeg, *first);
                let mut observed = false;
                let reply = overlay.scan_checked_observed(
                    bytes.as_slice(),
                    || Ok(()),
                    |r| {
                        observed = true;
                        assert_eq!(
                            r.verdict,
                            expected.map_or(Verdict::Miss, |name| Verdict::Found(name.into()))
                        );
                        let outcome = if expected.is_some() {
                            Stopped
                        } else {
                            Returned
                        };
                        assert_eq!(
                            r.stage_evidence
                                .count(Object("CL_TYPE_PDF"), PdfPrecedence, outcome),
                            1
                        );
                        assert_eq!(precedence::permits_finding(&signed, r), expected.is_some());
                    },
                )?;
                assert!(observed);
                assert!(matches!(reply, ScanResult::Incomplete));
            }
        }
    }
    Ok(())
}
