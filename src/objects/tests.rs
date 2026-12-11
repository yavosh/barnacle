use super::*;

#[path = "../../tests/common/zip.rs"]
mod zip;

fn observe(
    bytes: &[u8],
    options: &Options,
    mut matcher: impl FnMut(Object<'_>) -> Verdict,
) -> io::Result<TraversalResult> {
    let directory = tempfile::tempdir()?;
    scan_with_file_magic_result(
        bytes,
        options,
        directory.path(),
        ScanRules {
            early_raw: false,
            pdf_hooks: None,
            pe_hooks: None,
            section_hashes: None,
            import_hashes: None,
            certificates: None,
            metadata: None,
            phishing: None,
            allowlist: None,
            root_hashes: None,
        },
        None,
        |object, _| Ok(matcher(object)),
        || Ok(()),
    )
}

#[test]
fn traversal_evidence_distinguishes_walk_omission_and_stop() -> io::Result<()> {
    let receipt = b"office stationery received on Tuesday";
    let note = b"please file the receipt with the other records";
    for skipped in [false, true] {
        let first: &[u8] = if skipped { b"notes" } else { note };
        let bytes = zip::zip(
            &[("notes.txt", first), ("receipt.txt", receipt)],
            true,
            false,
            false,
        )?;
        let evidence = observe(&bytes, &Options::default(), |_| Verdict::Miss)?;
        assert_eq!(evidence.verdict, Verdict::Miss);
        assert_eq!(evidence.root_type, Some("CL_TYPE_ZIP"));
        assert_eq!(
            evidence.encountered_types,
            ["CL_TYPE_ZIP", "CL_TYPE_TEXT_ASCII"]
        );
        assert_eq!(evidence.skipped_object, skipped);
        assert!(evidence.finished);
        assert!(!evidence.limit_reached);
        assert!(!evidence.handler_omission);
    }

    let bytes = zip::zip(
        &[("receipt.txt", receipt), ("notes.txt", note)],
        true,
        false,
        false,
    )?;
    let options = Options {
        max_files: 1,
        ..Options::default()
    };
    let evidence = observe(&bytes, &options, |_| Verdict::Miss)?;
    assert_eq!(evidence.verdict, Verdict::Miss);
    assert_eq!(evidence.root_type, Some("CL_TYPE_ZIP"));
    assert_eq!(evidence.encountered_types, ["CL_TYPE_ZIP"]);
    assert!(evidence.limit_reached);
    assert!(!evidence.skipped_object);
    assert!(!evidence.handler_omission);

    let evidence = observe(&bytes, &Options::default(), |object| {
        if object.bytes == receipt {
            Verdict::Found("Local.Receipt".into())
        } else {
            Verdict::Miss
        }
    })?;
    assert_eq!(evidence.verdict, Verdict::Found("Local.Receipt".into()));
    assert_eq!(evidence.root_type, Some("CL_TYPE_ZIP"));
    assert_eq!(
        evidence.encountered_types,
        ["CL_TYPE_ZIP", "CL_TYPE_TEXT_ASCII"]
    );
    assert!(!evidence.finished);
    assert!(!evidence.skipped_object);
    assert!(!evidence.limit_reached);
    assert!(!evidence.handler_omission);
    Ok(())
}

#[test]
fn traversal_evidence_includes_normalized_text_views() -> io::Result<()> {
    let mut bytes = vec![0xff, 0xfe];
    for point in "office stationery receipt".encode_utf16() {
        bytes.extend(point.to_le_bytes());
    }
    for mapped in [false, true] {
        let options = Options {
            map_normalized_script: mapped,
            ..Options::default()
        };
        let evidence = observe(&bytes, &options, |_| Verdict::Miss)?;
        assert_eq!(evidence.verdict, Verdict::Miss);
        assert_eq!(evidence.root_type, Some("CL_TYPE_TEXT_UTF16LE"));
        assert_eq!(
            evidence.encountered_types,
            ["CL_TYPE_TEXT_UTF16LE", "CL_TYPE_TEXT_ASCII"]
        );
        assert!(evidence.finished);
        assert!(!evidence.skipped_object);
        assert!(!evidence.limit_reached);
        assert!(!evidence.handler_omission);
    }
    Ok(())
}

#[test]
fn traversal_evidence_records_ole_budget_omission() -> io::Result<()> {
    let bytes = include_bytes!("../../tests/fixtures/xls/ledger-summary.xls");
    let options = Options {
        max_scan_size: bytes.len() as u64,
        ..Options::default()
    };
    let evidence = observe(bytes, &options, |_| Verdict::Miss)?;
    assert_eq!(evidence.verdict, Verdict::Miss);
    assert_eq!(evidence.root_type, Some("CL_TYPE_MSOLE2"));
    assert!(evidence.handler_omission);
    assert!(evidence.finished);
    assert!(!evidence.limit_reached);
    let evidence = observe(bytes, &Options::default(), |_| Verdict::Miss)?;
    assert!(!evidence.handler_omission);
    Ok(())
}

#[test]
fn traversal_evidence_does_not_classify_tiny_root() -> io::Result<()> {
    let evidence = observe(b"notes", &Options::default(), |_| Verdict::Miss)?;
    assert_eq!(evidence.verdict, Verdict::Miss);
    assert_eq!(evidence.root_type, None);
    assert!(evidence.encountered_types.is_empty());
    assert!(evidence.skipped_object);
    assert!(evidence.finished);
    Ok(())
}
