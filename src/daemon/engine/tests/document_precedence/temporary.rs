//! Pin the Office reader order independently of temporary file enumeration.
use super::*;

struct Case {
    bytes: Vec<u8>,
    streams: u64,
    workbooks: u64,
    project: bool,
    directory: bool,
    stops: u64,
}

fn mixed_documents(modern: Option<&[u8]>) -> io::Result<Vec<Case>> {
    let workbook = ole_package::ordinary_workbook();
    let book = ("/Book", workbook.as_slice());
    let sheet = ("/Workbook", workbook.as_slice());
    let word = ("/WordDocument", modern.unwrap_or(&[0; 0x120]));
    let project = ("/_VBA_PROJECT", PROJECT_NOTE);
    let dir = ("/dir", ROOM_NOTE);
    let mut cases = Vec::new();
    let layouts = if modern.is_some() {
        vec![vec![word], vec![dir, word, project, sheet]]
    } else {
        vec![
            vec![project],
            vec![project, dir],
            vec![word, sheet],
            vec![project, book],
            vec![word, sheet, dir],
            vec![project, dir, book, word, sheet],
        ]
    };
    for members in layouts {
        for reverse in [false, true] {
            for (name, stops) in [
                ("/Agenda", 1),
                ("/Agenda", 0),
                ("/Notes", 1),
                ("/Notes", 0),
                ("/Notes", 2),
            ] {
                let note = if stops == 0 {
                    b"ordinary meeting".as_slice()
                } else {
                    EICAR
                };
                let mut streams = members.clone();
                streams.push((name, note));
                if stops == 2 {
                    streams.push(("/Agenda", EICAR));
                }
                if reverse {
                    streams.reverse();
                }
                let doc = ole_package::compound(&streams)?;
                let bytes = if stops == 0 {
                    zip::zip(
                        &[("report.doc", &doc), ("control.txt", EICAR)],
                        true,
                        false,
                        false,
                    )?
                } else {
                    doc
                };
                cases.push(Case {
                    bytes,
                    streams: streams.len() as u64,
                    workbooks: u64::from(streams.contains(&book))
                        + u64::from(streams.contains(&sheet)),
                    project: streams.contains(&project),
                    directory: streams.contains(&dir),
                    stops,
                });
            }
        }
    }
    Ok(cases)
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_mixed_office_order() -> io::Result<()> {
    let cases = mixed_documents(None)?;
    let workbook = ole_package::ordinary_workbook();
    let word = ("/WordDocument", &[0; 0x120][..]);
    let note = ("/Notes", EICAR);
    let uncertain = [ole_package::compound(&[
        word,
        ("/Book", &workbook[..workbook.len() - 1]),
        note,
    ])?];
    check_office_order(&cases, &uncertain, false)
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_modern_word_order() -> io::Result<()> {
    let mut cases = Vec::new();
    for year in [1997, 2000, 2002, 2003, 2007] {
        cases.extend(mixed_documents(Some(&ole_package::modern_word(year)))?);
    }
    let mut wrapped = ole_package::modern_word(2003);
    wrapped[0x118..0x11c].copy_from_slice(&(u32::MAX - 1).to_le_bytes());
    wrapped[0x11c..0x120].copy_from_slice(&2u32.to_le_bytes());
    let note = ("/Notes", EICAR);
    let uncertain = [ole_package::compound(&[("/WordDocument", &wrapped), note])?];
    check_office_order(&cases, &uncertain, true)
}

fn check_office_order(cases: &[Case], uncertain: &[Vec<u8>], modern: bool) -> io::Result<()> {
    use objects::{Stage::*, StageOutcome::*, StageScope::Object};

    let later = later_daily_from_env()?;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.config.stream_max_length = 25 << 20;
        {
            let (_daemon, socket) =
                start_verified_stock(&f, "DisableCache yes\nStreamMaxLength 25M\n", version)?;
            for (i, bytes) in cases
                .iter()
                .map(|case| &case.bytes)
                .chain(uncertain)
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
        let mut replays = 0;
        for (i, case) in cases.iter().enumerate() {
            let mut observed = false;
            let reply = db.scan_checked_observed(
                case.bytes.as_slice(),
                || Ok(()),
                |r| {
                    observed = true;
                    assert_eq!(
                        r.verdict,
                        Verdict::Found("Eicar-Test-Signature".into()),
                        "case {i}"
                    );
                    let count = |stage, outcome| {
                        r.stage_evidence
                            .count(Object("CL_TYPE_MSOLE2"), stage, outcome)
                    };
                    assert_eq!(
                        count(OleWorkbookSurvey, Returned),
                        case.workbooks,
                        "case {i}"
                    );
                    assert_eq!(
                        count(OleTemporaryWorkbook, Returned),
                        case.workbooks,
                        "case {i}"
                    );
                    assert_eq!(count(OleVbaProject, Unrecognized), u64::from(case.project));
                    assert_eq!(count(OleWordBasic, Unrecognized), u64::from(modern));
                    assert_eq!(
                        count(OleVbaDirectory, Unrecognized),
                        u64::from(case.directory)
                    );
                    let terminal = if case.stops == 0 { Returned } else { Stopped };
                    assert_eq!(
                        count(OleStream, Returned),
                        case.streams - case.stops,
                        "case {i}"
                    );
                    assert_eq!(count(OleStream, Stopped), case.stops, "case {i}");
                    if case.stops > 1 {
                        assert!(r.stage_evidence.office_order_verified(), "case {i}");
                    }
                    assert_eq!(count(OleTemporaryPass, terminal), 1);
                    assert_eq!(count(OlePrecedence, terminal), 1);
                    replays += usize::from(r.stage_evidence.office_order_verified());
                },
            )?;
            assert!(observed);
            assert!(
                matches!(reply, ScanResult::Found(ref hit) if hit.name == "Eicar-Test-Signature"),
                "{version} case {i}"
            );
        }
        for (i, bytes) in uncertain.iter().enumerate() {
            let mut observed = false;
            let reply = db.scan_checked_observed(
                bytes.as_slice(),
                || Ok(()),
                |r| {
                    observed = true;
                    assert_eq!(r.verdict, Verdict::Found("Eicar-Test-Signature".into()));
                    assert!(!r.stage_evidence.office_order_verified());
                    assert_eq!(
                        r.stage_evidence
                            .count(Object("CL_TYPE_MSOLE2"), OlePrecedence, Stopped),
                        0
                    );
                },
            )?;
            assert!(observed, "{version} withheld case {i}");
            assert!(matches!(reply, ScanResult::Incomplete));
        }
        eprintln!(
            "{version} mixed Office: {} published, {replays} replays, {} withheld",
            cases.len(),
            uncertain.len()
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_mixed_office_reader_order() -> io::Result<()> {
    let later = later_daily_from_env()?;
    let workbook = ole_package::ordinary_workbook();
    let word = &[0; 0x120][..];
    let mut streams = [
        ("/Workbook", workbook.as_slice()),
        ("/WordDocument", word),
        ("/dir", ROOM_NOTE),
        ("/_VBA_PROJECT", PROJECT_NOTE),
    ];
    let first = ole_package::compound(&streams)?;
    streams.reverse();
    let second = ole_package::compound(&streams)?;
    let base = rule(
        b"REM VBA project extracted from Microsoft Office document\n\n",
        "Report",
    ) + &rule(&first, "Envelope")
        + &rule(&second, "Envelope");
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        for (extra, winner) in [
            (rule(&workbook, "Workbook"), "Workbook.UNOFFICIAL"),
            (rule(word, "Word"), "Word.UNOFFICIAL"),
            (rule(PROJECT_NOTE, "Project"), "Project.UNOFFICIAL"),
            (rule(ROOM_NOTE, "Directory"), "Directory.UNOFFICIAL"),
            (String::new(), "Envelope.UNOFFICIAL"),
        ] {
            let mut f = verified_fixture_with_daily(daily)?;
            f.config.disable_cache = true;
            f.write("mixed.hdb", base.clone() + &extra);
            compare_verified_controls(
                &f,
                version,
                "DisableCache yes\n",
                &[(&first, Some(winner)), (&second, Some(winner))],
            )?;
        }
    }
    Ok(())
}
