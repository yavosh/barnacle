use super::*;

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn signed_document_winners_stay_internal() -> io::Result<()> {
    let later = later_daily_from_env()?;
    let pdf = include_bytes!("../../../../tests/fixtures/pdf/open/ordinary.pdf");
    let docx = include_bytes!("../../../../tests/fixtures/ooxml/report.docx");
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
                    assert!(result.encountered_types.contains(&kind));
                    assert_eq!(
                        result.verdict,
                        Verdict::Found(expected["stock"]["signature"].as_str().unwrap().into())
                    );
                    observed = true;
                },
            )?;
            assert!(observed);
            assert!(matches!(reply, ScanResult::Incomplete));
        }
    }
    Ok(())
}
