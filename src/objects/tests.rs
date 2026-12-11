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
        assert_eq!(
            evidence.stage_evidence.count(
                StageScope::Object("CL_TYPE_TEXT_ASCII"),
                Stage::Classification,
                StageOutcome::Returned
            ),
            if skipped { 1 } else { 2 }
        );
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
    assert_eq!(
        evidence.stage_evidence.count(
            StageScope::Object("CL_TYPE_TEXT_ASCII"),
            Stage::Classification,
            StageOutcome::Returned
        ),
        0
    );
    assert_eq!(
        evidence.stage_evidence.count(
            StageScope::Scan,
            Stage::Finalization,
            StageOutcome::Returned
        ),
        1
    );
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
    assert_eq!(
        evidence.stage_evidence.count(
            StageScope::Object("CL_TYPE_TEXT_ASCII"),
            Stage::RawSignatureEvaluation,
            StageOutcome::Stopped
        ),
        1
    );
    assert!(
        !evidence
            .stage_evidence
            .entries()
            .any(|entry| entry.scope == StageScope::Scan)
    );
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
        assert_eq!(
            evidence.stage_evidence.count(
                StageScope::Object("CL_TYPE_TEXT_ASCII"),
                Stage::RawSignatureEvaluation,
                StageOutcome::Returned
            ),
            1
        );
        assert_eq!(
            evidence.stage_evidence.count(
                StageScope::Object("CL_TYPE_TEXT_ASCII"),
                Stage::Classification,
                StageOutcome::Returned
            ),
            0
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
    assert_eq!(
        evidence.stage_evidence.count(
            StageScope::Object("CL_TYPE_MSOLE2"),
            Stage::BeforeRawDispatch,
            StageOutcome::Returned
        ),
        1
    );
    assert!(evidence.finished);
    assert!(!evidence.limit_reached);
    let evidence = observe(bytes, &Options::default(), |_| Verdict::Miss)?;
    assert!(!evidence.handler_omission);
    Ok(())
}

#[test]
fn document_stage_evidence_records_parser_dispatch() -> io::Result<()> {
    let cases: &[(&[u8], &str, Stage, StageOutcome, u64)] = &[
        (
            include_bytes!("../../tests/fixtures/pdf/open/ordinary.pdf"),
            "CL_TYPE_PDF",
            Stage::AfterRawDispatch,
            StageOutcome::Returned,
            1,
        ),
        (
            include_bytes!("../../tests/fixtures/ooxml/report.docx"),
            "CL_TYPE_OOXML_WORD",
            Stage::BeforeRawDispatch,
            StageOutcome::Returned,
            1,
        ),
        (
            include_bytes!("../../tests/fixtures/ooxml/report.xlsx"),
            "CL_TYPE_OOXML_XL",
            Stage::BeforeRawDispatch,
            StageOutcome::Returned,
            1,
        ),
        (
            include_bytes!("../../tests/fixtures/ooxml/report.pptx"),
            "CL_TYPE_OOXML_PPT",
            Stage::BeforeRawDispatch,
            StageOutcome::Returned,
            1,
        ),
        (
            include_bytes!("../../tests/fixtures/xls/arithmetic.xls"),
            "CL_TYPE_MSOLE2",
            Stage::BeforeRawDispatch,
            StageOutcome::Returned,
            1,
        ),
        (
            include_bytes!("../../tests/fixtures/legacy-office/inventory.doc"),
            "CL_TYPE_MSOLE2",
            Stage::BeforeRawDispatch,
            StageOutcome::Incomplete,
            0,
        ),
        (
            include_bytes!("../../tests/fixtures/legacy-office/inventory.ppt"),
            "CL_TYPE_MSOLE2",
            Stage::BeforeRawDispatch,
            StageOutcome::Returned,
            1,
        ),
    ];
    for (bytes, file_type, parser_phase, outcome, raw_returns) in cases {
        let evidence = observe(bytes, &Options::default(), |_| Verdict::Miss)?;
        let scope = StageScope::Object(file_type);
        assert_eq!(evidence.root_type, Some(*file_type));
        assert_eq!(
            evidence
                .stage_evidence
                .count(scope, Stage::Classification, StageOutcome::Returned),
            1
        );
        assert_eq!(
            evidence
                .stage_evidence
                .count(scope, *parser_phase, *outcome),
            1,
            "{file_type}: {:?}",
            evidence.stage_evidence
        );
        assert_eq!(
            evidence.stage_evidence.count(
                scope,
                Stage::RawSignatureEvaluation,
                StageOutcome::Returned
            ),
            *raw_returns
        );
    }
    Ok(())
}

#[test]
fn traversal_evidence_does_not_classify_tiny_root() -> io::Result<()> {
    let evidence = observe(b"notes", &Options::default(), |_| Verdict::Miss)?;
    assert_eq!(evidence.verdict, Verdict::Miss);
    assert_eq!(evidence.root_type, None);
    assert!(evidence.encountered_types.is_empty());
    assert_eq!(
        evidence.stage_evidence.entries().collect::<Vec<_>>(),
        [StageCount {
            scope: StageScope::Scan,
            stage: Stage::Finalization,
            outcome: StageOutcome::Returned,
            count: 1
        }]
    );
    assert!(evidence.skipped_object);
    assert!(evidence.finished);
    Ok(())
}

#[test]
fn stage_evidence_distinguishes_returns_from_absent_calls() -> io::Result<()> {
    let bytes = b"please file the ordinary office receipt";
    let options = Options {
        scan_normalized_script: false,
        ..Options::default()
    };
    let scope = StageScope::Object("CL_TYPE_TEXT_ASCII");
    let miss = observe(bytes, &options, |_| Verdict::Miss)?;
    assert_eq!(
        miss.stage_evidence
            .count(scope, Stage::Classification, StageOutcome::Returned),
        1
    );
    assert_eq!(
        miss.stage_evidence
            .count(scope, Stage::BeforeRawDispatch, StageOutcome::Unrecognized),
        1
    );
    assert_eq!(
        miss.stage_evidence
            .count(scope, Stage::RawSignatureEvaluation, StageOutcome::Returned),
        1
    );
    assert_eq!(
        miss.stage_evidence
            .count(scope, Stage::AfterRawDispatch, StageOutcome::Unrecognized),
        1
    );
    assert_eq!(
        miss.stage_evidence.count(
            StageScope::Scan,
            Stage::Finalization,
            StageOutcome::Returned
        ),
        1
    );
    assert!(
        !miss
            .stage_evidence
            .entries()
            .any(|entry| entry.stage == Stage::EmbeddedHandler)
    );

    let incomplete = observe(bytes, &options, |_| Verdict::Incomplete)?;
    assert_eq!(incomplete.verdict, Verdict::Incomplete);
    assert_eq!(
        incomplete.stage_evidence.count(
            scope,
            Stage::RawSignatureEvaluation,
            StageOutcome::Incomplete
        ),
        1
    );
    assert!(
        !incomplete
            .stage_evidence
            .entries()
            .any(|entry| matches!(entry.stage, Stage::AfterRawDispatch | Stage::Finalization))
    );
    Ok(())
}
