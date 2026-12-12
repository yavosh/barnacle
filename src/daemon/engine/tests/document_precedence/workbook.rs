//! Compare the mapped BIFF report with stock before admitting any later picture.
use super::*;

const SHEETS: [usize; 7] = [1, 26, 27, 32, 53, 54, 64];

// The 117-byte preamble is shared by the one-sheet and 26-sheet controls.
// The remaining hashes cover the preamble plus one or two flushed blocks.
const REPORTS: &str = "\
86a18c17ac9114d9239fff7d0a18d1f4:117:Report
0ec2536367a92cc33e236643eab33cfb:4213:Report
09e99dd626f8b1784571a912411dd4b2:4213:Report
906b94f574d55ab11198893e470aa62b:4213:Report
b7c983b80eb19602104c7abbe8545592:8309:Report
ddf782bbf139323f176ca9850cc1d0e1:8309:Report
";

fn documents() -> io::Result<Vec<Vec<u8>>> {
    SHEETS
        .into_iter()
        .map(|count| {
            let workbook = ole_package::picture_sheets(BLUE, count);
            ole_package::compound(&[("/Workbook", &workbook)])
        })
        .collect()
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_workbook_report_order() -> io::Result<()> {
    use objects::{Stage::*, StageOutcome::*, StageScope::Object};
    let later = later_daily_from_env()?;
    let docs = documents()?;
    let mut pictures = rule(BLUE, "Picture");
    for doc in &docs {
        pictures += &rule(doc, "Envelope");
    }
    let reports = pictures.clone() + REPORTS;
    let marker = "4249464620636f6e74656e7420657874726163746564"; // BIFF content extracted
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.config.stream_max_length = 25 << 20;
        let signed = Generation::load(&f.config)?;
        assert_eq!(signed.version(), version);
        for (rules, target, winner) in [
            (&reports, None, "Report.UNOFFICIAL"),
            (&reports, Some(0), "Body.UNOFFICIAL"),
            (&pictures, Some(7), "Picture.UNOFFICIAL"),
        ] {
            let mut local = verified_fixture_with_daily(daily)?;
            local.config.disable_cache = true;
            local.config.stream_max_length = 25 << 20;
            local.write("workbook.hdb", rules);
            if let Some(target) = target {
                local.write("report.ndb", format!("Body:{target}:*:{marker}\n"));
            }
            {
                let (_daemon, socket) = start_verified_stock(
                    &local,
                    "DisableCache yes\nStreamMaxLength 25M\n",
                    version,
                )?;
                for (sheets, doc) in SHEETS.into_iter().zip(&docs) {
                    assert_eq!(
                        stock::unix_request(&socket, &stock::stream_frame(doc)?)?,
                        format!("stream: {winner} FOUND\0"),
                        "{version} {sheets} sheets"
                    );
                }
            }
            let overlay = Generation::load(&local.config)?;
            assert_eq!(overlay.version(), version);
            for (sheets, doc) in SHEETS.into_iter().zip(&docs) {
                let mut observed = false;
                let reply = overlay.scan_checked_observed(
                    doc.as_slice(),
                    || Ok(()),
                    |r| {
                        observed = true;
                        assert_eq!(
                            r.verdict,
                            Verdict::Found(winner.into()),
                            "{version} {sheets} sheets"
                        );
                        let count = |stage, outcome| {
                            r.stage_evidence
                                .count(Object("CL_TYPE_MSOLE2"), stage, outcome)
                        };
                        let picture = winner == "Picture.UNOFFICIAL";
                        assert_eq!(
                            count(OleWorkbookReport, if picture { Returned } else { Stopped }),
                            1
                        );
                        assert_eq!(count(OleWorkbookImage, Stopped), u64::from(picture));
                        assert_eq!(count(OlePrecedence, Stopped), 1);
                        // Only the unchanged signed profile can accept the observed sequence.
                        assert!(
                            precedence::permits_finding(&signed, r),
                            "{version} {sheets} sheets {winner}"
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
fn signed_workbook_report_returns() -> io::Result<()> {
    use objects::{Stage::*, StageOutcome::Returned, StageScope::Object};
    let later = later_daily_from_env()?;
    let mut cases = Vec::new();
    for doc in documents()? {
        cases.push(zip::zip(
            &[("ledger.xls", &doc), ("note.txt", EICAR)],
            true,
            false,
            false,
        )?);
    }
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.config.stream_max_length = 25 << 20;
        {
            let (_daemon, socket) =
                start_verified_stock(&f, "DisableCache yes\nStreamMaxLength 25M\n", version)?;
            for bytes in &cases {
                assert_eq!(
                    stock::unix_request(&socket, &stock::stream_frame(bytes)?)?,
                    "stream: Eicar-Test-Signature FOUND\0"
                );
            }
        }
        let db = Generation::load(&f.config)?;
        assert_eq!(db.version(), version);
        for (sheets, bytes) in SHEETS.into_iter().zip(&cases) {
            let mut observed = false;
            let reply = db.scan_checked_observed(
                bytes.as_slice(),
                || Ok(()),
                |r| {
                    observed = true;
                    assert_eq!(r.verdict, Verdict::Found("Eicar-Test-Signature".into()));
                    for stage in [
                        OleWorkbookReport,
                        OleWorkbookImage,
                        OleWorkbookPass,
                        OlePrecedence,
                    ] {
                        assert_eq!(
                            r.stage_evidence
                                .count(Object("CL_TYPE_MSOLE2"), stage, Returned),
                            1,
                            "{version} {sheets} sheets {stage:?}"
                        );
                    }
                },
            )?;
            assert!(observed);
            assert!(
                matches!(reply, ScanResult::Found(ref hit) if hit.name == "Eicar-Test-Signature"),
                "{version} {sheets} sheets"
            );
        }
    }
    Ok(())
}
