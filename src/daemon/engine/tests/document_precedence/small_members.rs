//! Verify short Office ZIP members before an immediate or later finding.
use super::*;
use objects::{ReceiptKind, ReceiptStage::*, ReceiptStep::*, StageOutcome::*};

struct Case {
    label: String,
    bytes: Vec<u8>,
    kind: &'static str,
    first: bool,
    descriptor: bool,
    wrapped: bool,
    member: objects::StageOutcome,
}

fn cases() -> io::Result<Vec<Case>> {
    let mut cases = Vec::new();
    for (name, kind, part) in [
        ("report.docx", "CL_TYPE_OOXML_WORD", "word/document.xml"),
        ("report.xlsx", "CL_TYPE_OOXML_XL", "xl/workbook.xml"),
        ("report.pptx", "CL_TYPE_OOXML_PPT", "ppt/presentation.xml"),
    ] {
        for (size, first, method, descriptor) in [
            (0, true, 0, false),
            (0, false, 8, true),
            (1, true, 8, false),
            (1, false, 0, true),
            (5, true, 9, true),
            (5, false, 12, false),
            (5, false, 8, false),
            (5, false, 6, false),
            (6, true, 0, true),
            (6, false, 8, false),
        ] {
            let small = &b"pencil"[..size];
            for wrapped in [false, true] {
                let mut entries = if first {
                    vec![(part, small)]
                } else {
                    vec![
                        (part, b"ordinary report".as_slice()),
                        ("media/item.txt", small),
                    ]
                };
                entries.push((
                    "media/note.txt",
                    if wrapped { b"office note" } else { EICAR },
                ));
                let office = zip::zip_with_method(&entries, method, descriptor, false)?;
                let bytes = if wrapped {
                    zip::zip(
                        &[(name, &office), ("control.txt", EICAR)],
                        true,
                        false,
                        false,
                    )?
                } else {
                    office
                };
                cases.push(Case {
                    label: format!("{name} {size} bytes first={first} method={method} descriptor={descriptor} wrapped={wrapped}"),
                    bytes, kind, first, descriptor, wrapped,
                    member: if size <= 5 { Unrecognized } else { Returned },
                });
            }
        }
    }

    // Keep the headers consistent with each other but disagree with the decoded five bytes.
    let office = zip::zip(
        &[("word/document.xml", b"paper"), ("media/note.txt", EICAR)],
        true,
        false,
        false,
    )?;
    let central = memchr::memmem::find(&office, b"PK\x01\x02").unwrap();
    for (label, field) in [("wrong CRC", 14), ("wrong expanded size", 22)] {
        let mut bytes = office.clone();
        bytes[field] ^= 1;
        bytes[central + field + 2] ^= 1;
        cases.push(Case {
            label: label.into(),
            bytes,
            kind: "CL_TYPE_OOXML_WORD",
            first: true,
            descriptor: false,
            wrapped: false,
            member: Incomplete,
        });
    }
    Ok(cases)
}

fn check_members(case: &Case, result: &TraversalResult) {
    let label = &case.label;
    let (patterns, order) = result.stage_evidence.ordered_receipts().unwrap();
    let pattern =
        |frame: &objects::OrderedReceipt| &patterns[usize::from(frame.pattern_index)].pattern;
    let office = order
        .iter()
        .find(|frame| pattern(frame).initial_type == case.kind)
        .unwrap_or_else(|| panic!("missing Office classification for {label}"));
    assert_eq!(pattern(office).kind, ReceiptKind::Classified, "{label}");
    assert_eq!(pattern(office).root, !case.wrapped, "{label}");
    let mut steps = office.steps.iter().copied();
    assert!(steps.any(|s| s == Call(ZipDirectory, Returned)), "{label}");
    let terminal = if case.wrapped { Returned } else { Stopped };
    let mut outcomes = vec![case.member, terminal];
    if !case.first {
        outcomes.insert(0, Returned);
    }
    for (i, outcome) in outcomes.into_iter().enumerate() {
        let header = steps.next().unwrap();
        assert!(
            matches!(header, ZipHeader { offset, descriptor }
            if (offset == 0) == (i == 0) && descriptor == case.descriptor),
            "{label}"
        );
        let admitted = matches!(outcome, Returned | Stopped);
        if admitted {
            assert!(matches!(steps.next(), Some(Child(_))), "{label}");
        }
        assert_eq!(steps.next(), Some(Call(ZipMember, outcome)), "{label}");
        if case.wrapped && i != 0 {
            let suffix = order
                .iter()
                .find(|frame| {
                    pattern(frame).kind == ReceiptKind::Embedded && frame.steps.contains(&header)
                })
                .unwrap_or_else(|| panic!("missing Office ZIP suffix for {label}"));
            let mut local = suffix.steps.iter().copied();
            assert!(local.any(|s| s == header));
            if case.descriptor {
                assert_eq!(
                    local.next(),
                    Some(Call(ZipLocalHeader, Unrecognized)),
                    "{label}"
                );
            } else {
                assert_eq!(
                    local.next(),
                    Some(Call(ZipLocalHeader, Returned)),
                    "{label}"
                );
                if admitted {
                    assert!(matches!(local.next(), Some(Child(_))), "{label}");
                }
                assert_eq!(local.next(), Some(Call(ZipMember, outcome)), "{label}");
            }
            assert_eq!(
                local.next(),
                Some(Call(EmbeddedHandler, Returned)),
                "{label}"
            );
        }
    }
    assert_eq!(steps.next(), Some(Call(ZipMembers, terminal)), "{label}");
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_small_office_members() -> io::Result<()> {
    let later = later_daily_from_env()?;
    let cases = cases()?;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.config.stream_max_length = 25 << 20;
        {
            let (_daemon, socket) =
                start_verified_stock(&f, "DisableCache yes\nStreamMaxLength 25M\n", version)?;
            for case in &cases {
                assert_eq!(
                    stock::unix_request(&socket, &stock::stream_frame(&case.bytes)?)?,
                    "stream: Eicar-Test-Signature FOUND\0",
                    "{version} {}",
                    case.label
                );
            }
        }
        let db = Generation::load(&f.config)?;
        assert_eq!(db.version(), version);
        for case in &cases {
            let mut observed = false;
            let reply = db.scan_checked_observed(
                case.bytes.as_slice(),
                || Ok(()),
                |result| {
                    observed = true;
                    assert_eq!(
                        result.verdict,
                        Verdict::Found("Eicar-Test-Signature".into()),
                        "{}",
                        case.label
                    );
                    check_members(case, result);
                },
            )?;
            assert!(observed, "{}", case.label);
            if case.member == Incomplete {
                assert!(matches!(reply, ScanResult::Incomplete), "{}", case.label);
            } else {
                assert!(
                    matches!(reply, ScanResult::Found(ref hit) if hit.name == "Eicar-Test-Signature"),
                    "{version} {}",
                    case.label
                );
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_small_office_member_rules() -> io::Result<()> {
    let later = later_daily_from_env()?;
    let header = office_headers::header_rule("Labels", "CL_TYPE_ZIP", "^labels[.]txt$");
    let mut hashes = rule(b"paper", "SmallExact") + &rule(b"pencil", "SixExact");
    for (item, name) in [(b"notes".as_slice(), "SmallAny"), (b"labels", "SixAny")] {
        hashes += &format!("{}:*:{name}:73\n", barnacle::hash_reader(item)?.md5_hex());
    }
    let mut cases = Vec::new();
    for part in [
        "word/document.xml",
        "xl/workbook.xml",
        "ppt/presentation.xml",
    ] {
        for descriptor in [false, true] {
            for (item, winner) in [
                (
                    b"paper".as_slice(),
                    "CoverageGate.OfficeHeader.Labels.UNOFFICIAL",
                ),
                (b"notes", "Envelope.UNOFFICIAL"),
                (b"pencil", "SixExact.UNOFFICIAL"),
                (b"labels", "SixAny.UNOFFICIAL"),
            ] {
                let package = zip::zip(
                    &[(part, b"ordinary report"), ("labels.txt", item)],
                    true,
                    descriptor,
                    false,
                )?;
                // Only the first case reaches ZIP metadata after raw package matching.
                if item != b"paper" {
                    hashes += &rule(&package, "Envelope");
                }
                cases.push((package, winner));
            }
        }
    }
    let inputs: Vec<_> = cases
        .iter()
        .map(|(bytes, winner)| (bytes.as_slice(), Some(*winner)))
        .collect();
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.write("labels.cdb", &header);
        f.write("labels.hdb", &hashes);
        compare_verified_controls(&f, version, "DisableCache yes\n", &inputs)?;
    }
    Ok(())
}
