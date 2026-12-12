use super::*;

#[path = "../../tests/common/ole_mso.rs"]
mod ole_mso;
#[path = "../../tests/common/pdf_page.rs"]
mod pdf_page;
#[path = "../../tests/common/zip.rs"]
mod zip;
#[path = "../../tests/common/zip_descriptors.rs"]
mod zip_descriptors;

fn observe(
    bytes: &[u8],
    options: &Options,
    matcher: impl FnMut(Object<'_>) -> Verdict,
) -> io::Result<TraversalResult> {
    observe_with_matchers(bytes, options, None, None, matcher)
}

fn observe_with_matchers(
    bytes: &[u8],
    options: &Options,
    metadata: Option<&crate::ContainerMetadata>,
    file_magic: Option<&FileMagic>,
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
            metadata,
            phishing: None,
            allowlist: None,
            root_hashes: None,
        },
        file_magic,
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
        assert!(evidence.stage_evidence.receipts_accounted());
        let children: Vec<_> = evidence
            .stage_evidence
            .receipts()
            .filter(|r| r.pattern.kind == ReceiptKind::Classified && !r.pattern.root)
            .collect();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].count, if skipped { 1 } else { 2 });
        assert_eq!(children[0].pattern.initial_type, "CL_TYPE_TEXT_ASCII");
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
    assert!(evidence.stage_evidence.receipts_accounted());
    let receipts: Vec<_> = evidence.stage_evidence.receipts().collect();
    assert_eq!(receipts.len(), 1);
    assert!(receipts[0].pattern.root);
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
    assert!(evidence.stage_evidence.receipts_accounted());
    assert!(
        evidence
            .stage_evidence
            .receipts()
            .all(|r| r.pattern.terminal == ReceiptTerminal::Stopped)
    );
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
fn ole_mso_marks_unproven_wrapper_and_retains_child_finding() -> io::Result<()> {
    let note = b"The office confirmed the stationery order.\n";
    let complete = ole_mso::mso(note)?;
    let scope = StageScope::Object("CL_TYPE_MSOLE2");
    for (extra, omission, outcome) in [
        (0, false, StageOutcome::Stopped),
        (1, true, StageOutcome::Incomplete),
    ] {
        let declared_size = note.len() as u32 + extra;
        let wrapper = ole_mso::mso_with_size(note, declared_size)?;
        assert_eq!(wrapper[4..], complete[4..]);
        let document = ole_mso::compound(&wrapper)?;
        let mut matches = 0;
        let result = observe(&document, &Options::default(), |object| {
            if object.parents.is_empty() {
                Verdict::Miss
            } else {
                assert_eq!(object.parents.len(), 1);
                assert_eq!(object.parents[0].file_type, "CL_TYPE_MSOLE2");
                assert_eq!(object.bytes, note);
                matches += 1;
                Verdict::Found("Local.Stationery".into())
            }
        })?;
        assert_eq!(matches, 1);
        assert_eq!(result.verdict, Verdict::Found("Local.Stationery".into()));
        assert!(!result.limit_reached);
        assert_eq!(
            result.handler_omission, omission,
            "declared_size={declared_size}"
        );
        assert_eq!(
            result.stage_evidence.count(scope, Stage::OleMso, outcome),
            1
        );
    }
    Ok(())
}

#[test]
fn ole_mso_checks_decoded_sizes_before_child_limits() -> io::Result<()> {
    let note = b"The office confirmed the stationery order.\n".repeat(220);
    let wrapper = ole_mso::mso(&note)?;
    let document = ole_mso::compound(&wrapper)?;
    let source_size = document.len() as u64;
    let short = wrapper.len() as u64 + 1;
    assert!(note.len() > 8192);
    assert!(source_size < 8192 && short < 8192);
    let scope = StageScope::Object("CL_TYPE_MSOLE2");
    let full = note.len() as u64;
    for (max_files, max_recursion, child_limit) in
        [(1, 17, Limit::MaxFiles), (0, 1, Limit::MaxRecursion)]
    {
        for (remaining, max_file_size, limit, omission) in [
            (short, source_size, Limit::MaxScanSize, true),
            (full, source_size, Limit::MaxFileSize, true),
            (full, full, child_limit, child_limit == Limit::MaxFiles),
        ] {
            let options = Options {
                max_scan_size: source_size + remaining,
                max_file_size,
                max_files,
                max_recursion,
                alert_exceeds_max: true,
                ..Options::default()
            };
            let result = observe(&document, &options, |object| {
                assert!(object.parents.is_empty());
                Verdict::Miss
            })?;
            assert_eq!(
                result.verdict,
                Verdict::Found(limit.signature()),
                "child_limit={child_limit:?}, remaining={remaining}, max_file_size={max_file_size}"
            );
            assert!(result.limit_reached);
            assert_eq!(result.handler_omission, omission);
            assert_eq!(
                result
                    .stage_evidence
                    .count(scope, Stage::OleMso, StageOutcome::Incomplete),
                1
            );
        }
    }

    let tiny = ole_mso::compound(&ole_mso::mso(b"notes")?)?;
    for (max_files, limit, outcome) in [
        (0, None, StageOutcome::Unrecognized),
        (1, Some(Limit::MaxFiles), StageOutcome::Incomplete),
    ] {
        let options = Options {
            max_files,
            max_recursion: 1,
            alert_exceeds_max: true,
            ..Options::default()
        };
        let result = observe(&tiny, &options, |object| {
            assert!(object.parents.is_empty());
            Verdict::Miss
        })?;
        assert_eq!(
            result.verdict,
            limit.map_or(Verdict::Miss, |limit| Verdict::Found(limit.signature()))
        );
        assert_eq!(result.limit_reached, limit.is_some());
        assert_eq!(result.handler_omission, limit.is_some());
        assert_eq!(
            result.stage_evidence.count(scope, Stage::OleMso, outcome),
            1
        );
    }
    Ok(())
}

#[test]
fn zip_member_receipts_distinguish_admission_outcomes() -> io::Result<()> {
    let note: &[u8] = b"stationery delivery confirmed on Friday";
    let scope = StageScope::Object("CL_TYPE_ZIP");
    let cases = [
        (note, StageOutcome::Returned, None),
        (note, StageOutcome::Stopped, None),
        (note, StageOutcome::Incomplete, Some(Limit::MaxScanSize)),
        (note, StageOutcome::Incomplete, Some(Limit::MaxFiles)),
        (b"notes", StageOutcome::Unrecognized, None),
        (b"", StageOutcome::Unrecognized, None),
    ];
    for (method, descriptor) in [0, 6, 8, 9, 12]
        .into_iter()
        .flat_map(|method| [(method, false), (method, true)])
    {
        for (member, outcome, limit) in cases {
            let context = format!(
                "method={method}, descriptor={descriptor}, {outcome:?}, {limit:?}, {} bytes",
                member.len()
            );
            let archive = zip::zip_with_method(&[("note.txt", member)], method, descriptor, false)?;
            let mut options = Options {
                scan_html: false,
                alert_exceeds_max: true,
                ..Options::default()
            };
            if outcome != StageOutcome::Unrecognized {
                let budget = (archive.len() + member.len()) as u64;
                options.max_scan_size = budget - u64::from(limit == Some(Limit::MaxScanSize));
            }
            if limit == Some(Limit::MaxFiles) {
                options.max_files = 1;
            }
            let evidence = observe(&archive, &options, |object| {
                if outcome == StageOutcome::Stopped && object.bytes == member {
                    Verdict::Found("Local.Zip.Note".into())
                } else {
                    Verdict::Miss
                }
            })?;
            let verdict = match limit {
                Some(limit) => Verdict::Found(limit.signature()),
                None if outcome == StageOutcome::Stopped => Verdict::Found("Local.Zip.Note".into()),
                None => Verdict::Miss,
            };
            assert_eq!(evidence.verdict, verdict, "{context}");
            assert_eq!(evidence.limit_reached, limit.is_some(), "{context}");
            assert_eq!(
                evidence.skipped_object,
                matches!(method, 6 | 8 | 12) && outcome == StageOutcome::Unrecognized,
                "{context}"
            );
            assert!(evidence.stage_evidence.receipts_accounted(), "{context}");
            let root = evidence
                .stage_evidence
                .receipts()
                .find(|receipt| receipt.pattern.root)
                .unwrap();
            assert_eq!(root.pattern.initial_type, "CL_TYPE_ZIP", "{context}");
            let members: Vec<_> = root
                .pattern
                .observations
                .iter()
                .filter(|entry| entry.stage == ReceiptStage::ZipMember)
                .map(|entry| (entry.scope, entry.outcome, entry.count))
                .collect();
            assert_eq!(members, [(scope, outcome, 1)], "{context}");
            assert_eq!(
                evidence
                    .stage_evidence
                    .count(scope, Stage::ZipMember, outcome),
                1,
                "{context}"
            );
            let classified_children: u64 = evidence
                .stage_evidence
                .receipts()
                .filter(|receipt| {
                    receipt.pattern.kind == ReceiptKind::Classified && !receipt.pattern.root
                })
                .map(|receipt| receipt.count)
                .sum();
            let admitted = matches!(outcome, StageOutcome::Returned | StageOutcome::Stopped);
            assert_eq!(classified_children, u64::from(admitted), "{context}");
        }
    }
    Ok(())
}

#[test]
fn zip_member_receipt_checks_descriptor_without_marker() -> io::Result<()> {
    let archive = zip_descriptors::receipt_archive_without_marker()?;
    let result = observe(&archive, &Options::default(), |_| Verdict::Miss)?;
    assert_eq!(result.verdict, Verdict::Miss);
    let evidence = &result.stage_evidence;
    assert!(evidence.receipts_accounted());
    let scope = StageScope::Object("CL_TYPE_ZIP");
    assert_eq!(
        evidence.count(scope, Stage::ZipMember, StageOutcome::Returned),
        1
    );
    Ok(())
}

#[test]
fn zip_member_receipt_records_clipped_compressed_prefix() -> io::Result<()> {
    let note = b"stationery delivery confirmed on Friday\n".repeat(256);
    let scope = StageScope::Object("CL_TYPE_ZIP");
    for method in [8, 12] {
        let archive = zip::zip_with_method(&[("note.txt", &note)], method, false, false)?;
        for max_file_size in [8192, 8193] {
            let options = Options {
                max_file_size,
                scan_html: false,
                ..Options::default()
            };
            let mut children = 0;
            let evidence = observe(&archive, &options, |object| {
                if !object.parents.is_empty() {
                    assert_eq!(object.parents.len(), 1);
                    assert_eq!(object.parents[0].file_type, "CL_TYPE_ZIP");
                    assert_eq!(object.bytes, &note[..8192]);
                    children += 1;
                }
                Verdict::Miss
            })?;
            assert_eq!(children, 1, "method={method}, MaxFileSize={max_file_size}");
            assert_eq!(evidence.verdict, Verdict::Miss);
            assert!(!evidence.limit_reached);
            assert!(evidence.stage_evidence.receipts_accounted());
            let root = evidence
                .stage_evidence
                .receipts()
                .find(|receipt| receipt.pattern.root)
                .unwrap();
            let members: Vec<_> = root
                .pattern
                .observations
                .iter()
                .filter(|entry| entry.stage == ReceiptStage::ZipMember)
                .map(|entry| (entry.scope, entry.outcome, entry.count))
                .collect();
            assert_eq!(members, [(scope, StageOutcome::Incomplete, 1)]);
        }
    }
    Ok(())
}

#[test]
fn zip_member_receipts_finish_deflate64_ledger() -> io::Result<()> {
    let archive = include_bytes!("../../tests/fixtures/zip/ledger-deflate64.zip");
    for (max_file_size, expected) in [
        (0, &[(StageOutcome::Returned, 2)][..]),
        (
            16384,
            &[(StageOutcome::Returned, 1), (StageOutcome::Incomplete, 1)],
        ),
    ] {
        let options = Options {
            max_file_size,
            ..Options::default()
        };
        let result = observe(archive, &options, |_| Verdict::Miss)?;
        assert_eq!(result.verdict, Verdict::Miss);
        assert!(!result.limit_reached);
        let evidence = &result.stage_evidence;
        assert!(evidence.receipts_accounted());
        let root = evidence
            .receipts()
            .find(|receipt| receipt.pattern.root)
            .unwrap();
        let members: Vec<_> = root
            .pattern
            .observations
            .iter()
            .filter(|entry| entry.stage == ReceiptStage::ZipMember)
            .map(|entry| {
                assert_eq!(entry.scope, StageScope::Object("CL_TYPE_ZIP"));
                (entry.outcome, entry.count)
            })
            .collect();
        assert_eq!(members, expected, "MaxFileSize={max_file_size}");
    }
    Ok(())
}

#[test]
fn zip_members_receipt_reconciles_direct_visits() -> io::Result<()> {
    let first: &[u8] = b"stationery delivery confirmed on Friday";
    let second: &[u8] = b"the office opens at nine every Monday";
    let members = [("delivery.txt", first), ("schedule.txt", second)];
    let scope = StageScope::Object("CL_TYPE_ZIP");
    for deflate in [false, true] {
        let archive = zip::zip(&members, deflate, false, false)?;
        let budget = (archive.len() + first.len() + second.len()) as u64;
        for (find_first, short, outcome, expected_children) in [
            (false, false, StageOutcome::Returned, 2),
            (true, false, StageOutcome::Stopped, 1),
            (false, true, StageOutcome::Incomplete, 1),
        ] {
            let context = format!("deflate={deflate}, find_first={find_first}, short={short}");
            let options = Options {
                max_scan_size: budget - u64::from(short),
                alert_exceeds_max: true,
                scan_html: false,
                ..Options::default()
            };
            let mut children = 0;
            let evidence = observe(&archive, &options, |object| {
                if !object.parents.is_empty() {
                    assert_eq!(object.bytes, members[children].1, "{context}");
                    children += 1;
                    if find_first {
                        return Verdict::Found("Local.Zip.Delivery".into());
                    }
                }
                Verdict::Miss
            })?;
            let verdict = if find_first {
                Verdict::Found("Local.Zip.Delivery".into())
            } else if short {
                Verdict::Found(Limit::MaxScanSize.signature())
            } else {
                Verdict::Miss
            };
            assert_eq!(evidence.verdict, verdict, "{context}");
            assert_eq!(evidence.limit_reached, short, "{context}");
            assert_eq!(children, expected_children, "{context}");
            assert!(evidence.stage_evidence.receipts_accounted(), "{context}");
            let root = evidence
                .stage_evidence
                .receipts()
                .find(|receipt| receipt.pattern.root)
                .unwrap();
            for (stage, expected) in [
                (ReceiptStage::ZipDirectory, StageOutcome::Returned),
                (ReceiptStage::ZipMembers, outcome),
            ] {
                let observations: Vec<_> = root
                    .pattern
                    .observations
                    .iter()
                    .filter(|entry| entry.stage == stage)
                    .map(|entry| (entry.scope, entry.outcome, entry.count))
                    .collect();
                assert_eq!(observations, [(scope, expected, 1)], "{context} {stage:?}");
            }
        }
    }
    Ok(())
}

#[test]
fn zip_members_receipts_separate_nested_archives() -> io::Result<()> {
    let inner = zip::zip(
        &[
            ("delivery.txt", b"stationery delivery confirmed on Friday"),
            ("schedule.txt", b"the office opens at nine every Monday"),
        ],
        true,
        false,
        false,
    )?;
    let outer = zip::zip(&[("office.zip", &inner)], true, false, false)?;
    let options = Options {
        scan_html: false,
        ..Options::default()
    };
    let result = observe(&outer, &options, |_| Verdict::Miss)?;
    assert_eq!(result.verdict, Verdict::Miss);
    assert!(!result.limit_reached);
    let evidence = &result.stage_evidence;
    assert!(evidence.receipts_accounted());
    let scope = StageScope::Object("CL_TYPE_ZIP");
    assert_eq!(
        evidence.count(scope, Stage::ZipMembers, StageOutcome::Returned),
        2
    );
    for (root, direct_members) in [(true, 1), (false, 2)] {
        let mut receipts = evidence.receipts().filter(|receipt| {
            receipt.pattern.initial_type == "CL_TYPE_ZIP" && receipt.pattern.root == root
        });
        let receipt = receipts.next().expect("ZIP receipt");
        assert!(receipts.next().is_none());
        assert_eq!(receipt.count, 1);
        for (stage, count) in [
            (ReceiptStage::ZipDirectory, 1),
            (ReceiptStage::ZipMembers, 1),
            (ReceiptStage::ZipMember, direct_members),
        ] {
            let observations: Vec<_> = receipt
                .pattern
                .observations
                .iter()
                .filter(|entry| entry.stage == stage)
                .map(|entry| (entry.scope, entry.outcome, entry.count))
                .collect();
            assert_eq!(observations, [(scope, StageOutcome::Returned, count)]);
        }
    }
    Ok(())
}

#[test]
fn ooxml_header_receipts_follow_exact_type_and_archive_option() -> io::Result<()> {
    let document = include_bytes!("../../tests/fixtures/ooxml/report.docx");
    let word = "CL_TYPE_OOXML_WORD";
    let core = "^docProps/core[.]xml$";
    let scope = StageScope::Object(word);
    let root = tempfile::tempdir()?;
    let path = root.path().join("headers.cdb");
    // The tenth of 17 entries is docProps/core.xml. Each entry has both headers.
    let cases = [
        (
            word,
            core,
            true,
            &[(StageOutcome::Returned, 9), (StageOutcome::Stopped, 1)][..],
            &[(StageOutcome::Returned, 9)][..],
        ),
        (
            word,
            "^docProps/absent[.]xml$",
            true,
            &[(StageOutcome::Returned, 17)],
            &[(StageOutcome::Returned, 17)],
        ),
        ("CL_TYPE_OOXML_XL", core, true, &[], &[]),
        (word, core, false, &[], &[]),
    ];
    for (rule_type, pattern, scan_archive, central, local) in cases {
        let context = format!("{rule_type} {pattern}, ScanArchive={scan_archive}");
        std::fs::write(
            &path,
            format!("Metadata.Word:{rule_type}:*:{pattern}:*:*:0:*:*:*\n"),
        )?;
        let metadata = crate::ContainerMetadata::load(
            &[(path.as_path(), false)],
            crate::PINNED_FLEVEL,
            &crate::IgnoreSet::default(),
        )?;
        let options = Options {
            scan_archive,
            scan_html: false,
            ..Options::default()
        };
        let result =
            observe_with_matchers(document, &options, Some(&metadata), None, |_| Verdict::Miss)?;
        let verdict = if scan_archive && rule_type == word && pattern == core {
            Verdict::Found("Metadata.Word.UNOFFICIAL".into())
        } else {
            Verdict::Miss
        };
        assert_eq!(result.verdict, verdict, "{context}");
        assert!(!result.limit_reached, "{context}");
        let evidence = &result.stage_evidence;
        assert!(evidence.receipts_accounted(), "{context}");
        let root = evidence
            .receipts()
            .find(|receipt| receipt.pattern.root)
            .unwrap();
        assert_eq!(root.pattern.initial_type, word, "{context}");
        for (stage, expected) in [
            (ReceiptStage::ZipCentralMetadata, central),
            (ReceiptStage::ZipLocalMetadata, local),
        ] {
            let observations: Vec<_> = root
                .pattern
                .observations
                .iter()
                .filter(|entry| entry.stage == stage)
                .map(|entry| {
                    assert_eq!(entry.scope, scope, "{context}");
                    (entry.outcome, entry.count)
                })
                .collect();
            assert_eq!(observations, expected, "{context}: {stage:?}");
        }
        for outcome in [
            StageOutcome::Returned,
            StageOutcome::Stopped,
            StageOutcome::Unrecognized,
            StageOutcome::Incomplete,
        ] {
            let count: u64 = central
                .iter()
                .chain(local)
                .filter(|(expected, _)| *expected == outcome)
                .map(|&(_, count)| count)
                .sum();
            assert_eq!(
                evidence.count(scope, Stage::ZipMetadata, outcome),
                count,
                "{context}"
            );
        }
    }
    Ok(())
}

#[test]
fn zip_descriptor_crc_stops_at_the_central_metadata_receipt() -> io::Result<()> {
    let note = b"ordinary ZIP delivery receipt";
    let archive = zip::zip(&[("receipt.txt", note)], true, true, false)?;
    assert_eq!(&archive[14..18], &[0; 4]);
    let mut crc = flate2::Crc::new();
    crc.update(note);
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("descriptor.zmd");
    std::fs::write(
        &path,
        format!(
            "Metadata.Descriptor:0:^receipt[.]txt$:{}:*:{:08x}:*:1:*\n",
            note.len(),
            crc.sum()
        ),
    )?;
    let metadata = crate::ContainerMetadata::load(
        &[(path.as_path(), false)],
        crate::PINNED_FLEVEL,
        &crate::IgnoreSet::default(),
    )?;
    let result =
        observe_with_matchers(&archive, &Options::default(), Some(&metadata), None, |_| {
            Verdict::Miss
        })?;
    assert_eq!(
        result.verdict,
        Verdict::Found("Metadata.Descriptor.UNOFFICIAL".into())
    );
    assert!(!result.limit_reached);
    let evidence = &result.stage_evidence;
    assert!(evidence.receipts_accounted());
    let scope = StageScope::Object("CL_TYPE_ZIP");
    let observations = |evidence: &StageEvidence| -> Vec<_> {
        evidence
            .receipts()
            .find(|receipt| receipt.pattern.root)
            .unwrap()
            .pattern
            .observations
            .iter()
            .filter(|entry| {
                matches!(
                    entry.stage,
                    ReceiptStage::ZipCentralMetadata | ReceiptStage::ZipLocalMetadata
                )
            })
            .copied()
            .collect()
    };
    assert_eq!(
        observations(evidence),
        [ReceiptObservation {
            scope,
            stage: ReceiptStage::ZipCentralMetadata,
            outcome: StageOutcome::Stopped,
            count: 1,
        }]
    );
    assert_eq!(
        evidence.count(scope, Stage::ZipMetadata, StageOutcome::Stopped),
        1
    );

    let path = temp.path().join("descriptor.fp");
    let hash = crate::hash_reader(archive.as_slice())?;
    std::fs::write(
        &path,
        format!("{}:{}:Allow.Descriptor\n", hash.md5_hex(), archive.len()),
    )?;
    let allowlist =
        FileAllowlist::load(&[&path], crate::PINNED_FLEVEL, &crate::IgnoreSet::default())?;
    let allowed = scan_with_file_magic_result(
        &archive,
        &Options::default(),
        temp.path(),
        ScanRules {
            early_raw: false,
            pdf_hooks: None,
            pe_hooks: None,
            section_hashes: None,
            import_hashes: None,
            certificates: None,
            metadata: Some(&metadata),
            phishing: None,
            allowlist: Some(&allowlist),
            root_hashes: None,
        },
        None,
        |_, _| Ok(Verdict::Miss),
        || Ok(()),
    )?;
    assert_eq!(allowed.verdict, Verdict::Miss);
    assert!(allowed.stage_evidence.receipts_accounted());
    let expected = [
        ReceiptStage::ZipCentralMetadata,
        ReceiptStage::ZipLocalMetadata,
    ]
    .map(|stage| ReceiptObservation {
        scope,
        stage,
        outcome: StageOutcome::Unrecognized,
        count: 1,
    });
    assert_eq!(observations(&allowed.stage_evidence), expected);
    assert_eq!(
        allowed
            .stage_evidence
            .count(scope, Stage::ZipMetadata, StageOutcome::Unrecognized),
        2
    );
    Ok(())
}

#[test]
fn ooxml_small_members_require_complete_output_before_exclusion() -> io::Result<()> {
    use StageOutcome::{Incomplete, Returned, Unrecognized};
    let word = StageScope::Object("CL_TYPE_OOXML_WORD");
    let raw = StageScope::Object("CL_TYPE_ZIP");
    let options = Options {
        scan_html: false,
        ..Options::default()
    };
    for method in [0, 6, 8, 9, 12] {
        for size in [0, 1, 5, 6] {
            let member = &b"labels"[..size];
            let bytes = zip::zip_with_method(
                &[
                    ("word/document.xml", b"office report"),
                    ("labels.txt", member),
                ],
                method,
                false,
                false,
            )?;
            let result = observe(&bytes, &options, |_| Verdict::Miss)?;
            let context = format!("method {method}, size {size}");
            assert_eq!(result.root_type, Some("CL_TYPE_OOXML_WORD"), "{context}");
            assert!(!result.skipped_object, "{context}");
            assert!(!result.handler_omission, "{context}");
            assert!(!result.limit_reached, "{context}");
            let count = |scope, outcome| {
                result
                    .stage_evidence
                    .count(scope, Stage::ZipMember, outcome)
            };
            for scope in [word, raw] {
                assert_eq!(
                    count(scope, Unrecognized),
                    u64::from(size <= 5),
                    "{context}"
                );
                let ordinary = u64::from(scope == word) + u64::from(size == 6);
                assert_eq!(count(scope, Returned), ordinary, "{context}");
                assert_eq!(count(scope, Incomplete), 0, "{context}");
            }
        }
    }
    Ok(())
}

#[test]
fn ooxml_short_declaration_cannot_hide_a_larger_member() -> io::Result<()> {
    for method in [8, 12] {
        let mut bytes =
            zip::zip_with_method(&[("xl/workbook.xml", b"labels")], method, false, false)?;
        let central = memchr::memmem::find(&bytes, b"PK\x01\x02").unwrap();
        bytes[22] = 5;
        bytes[central + 24] = 5;
        let scope = StageScope::Object("CL_TYPE_OOXML_XL");
        for remaining in [5, 6] {
            let options = Options {
                max_scan_size: bytes.len() as u64 + remaining,
                scan_html: false,
                ..Options::default()
            };
            let mut visits = 0;
            let result = observe(&bytes, &options, |object| {
                if object.bytes == b"labels" {
                    visits += 1;
                }
                Verdict::Miss
            })?;
            assert_eq!(visits, usize::from(remaining == 6));
            assert_eq!(result.limit_reached, remaining == 5);
            let count = |outcome| {
                result
                    .stage_evidence
                    .count(scope, Stage::ZipMember, outcome)
            };
            assert_eq!(count(StageOutcome::Incomplete), 1);
            assert_eq!(count(StageOutcome::Unrecognized), 0);
        }
    }
    Ok(())
}

#[test]
fn ooxml_late_zip_receipts_separate_source_and_local_headers() -> io::Result<()> {
    let document = include_bytes!("../../tests/fixtures/ooxml/report.docx");
    let word = StageScope::Object("CL_TYPE_OOXML_WORD");
    let zip = StageScope::Object("CL_TYPE_ZIP");
    let core = "^docProps/core[.]xml$";
    let default = Options {
        alert_exceeds_max: true,
        scan_html: false,
        ..Options::default()
    };
    // Recognition skips the first header at offset zero. The core file is tenth.
    let cases = [
        (
            "matching local header",
            core,
            default.clone(),
            Verdict::Found("Metadata.GenericZip.UNOFFICIAL".into()),
            &[(StageOutcome::Returned, 8), (StageOutcome::Stopped, 1)][..],
            &[(StageOutcome::Returned, 9), (StageOutcome::Unrecognized, 1)][..],
        ),
        (
            "missing member name",
            "^docProps/absent[.]xml$",
            default.clone(),
            Verdict::Miss,
            &[(StageOutcome::Returned, 16)],
            &[
                (StageOutcome::Returned, 16),
                (StageOutcome::Unrecognized, 1),
            ],
        ),
        (
            "archive parser disabled",
            core,
            Options {
                scan_archive: false,
                ..default.clone()
            },
            Verdict::Miss,
            &[],
            &[],
        ),
        (
            "ZIP module disabled",
            core,
            Options {
                scan_zip: false,
                ..default.clone()
            },
            Verdict::Miss,
            &[(StageOutcome::Unrecognized, 16)],
            &[(StageOutcome::Unrecognized, 17)],
        ),
        (
            "file cap denies the first embedded view",
            core,
            Options {
                max_files: 1,
                ..default
            },
            Verdict::Found(Limit::MaxFiles.signature()),
            &[(StageOutcome::Incomplete, 1)],
            &[
                (StageOutcome::Returned, 1),
                (StageOutcome::Unrecognized, 1),
                (StageOutcome::Incomplete, 15),
            ],
        ),
    ];
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("headers.cdb");
    let observations = |receipt: &ReceiptCount, stage| -> Vec<_> {
        receipt
            .pattern
            .observations
            .iter()
            .filter(|entry| entry.stage == stage)
            .map(|entry| (entry.scope, entry.outcome, entry.count))
            .collect()
    };
    for (label, pattern, options, verdict, source_counts, candidate_counts) in cases {
        std::fs::write(
            &path,
            format!("Metadata.GenericZip:CL_TYPE_ZIP:*:{pattern}:*:*:0:*:*:*\n"),
        )?;
        let metadata = crate::ContainerMetadata::load(
            &[(path.as_path(), false)],
            crate::PINNED_FLEVEL,
            &crate::IgnoreSet::default(),
        )?;
        let result =
            observe_with_matchers(document, &options, Some(&metadata), None, |_| Verdict::Miss)?;
        assert_eq!(result.verdict, verdict, "{label}");
        assert_eq!(result.limit_reached, options.max_files == 1, "{label}");
        let evidence = &result.stage_evidence;
        assert!(evidence.receipts_accounted(), "{label}");
        let root = evidence
            .receipts()
            .find(|receipt| receipt.pattern.root)
            .unwrap();
        assert_eq!(root.pattern.initial_type, "CL_TYPE_OOXML_WORD", "{label}");
        let candidates: Vec<_> = candidate_counts
            .iter()
            .map(|&(outcome, count)| (word, outcome, count))
            .collect();
        assert_eq!(
            observations(root, ReceiptStage::ZipCandidate),
            candidates,
            "{label}"
        );
        let source: Vec<_> = source_counts
            .iter()
            .map(|&(outcome, count)| (word, outcome, count))
            .collect();
        assert_eq!(
            observations(root, ReceiptStage::ZipEmbedded),
            source,
            "{label}"
        );
        assert!(
            observations(root, ReceiptStage::ZipLocalHeader).is_empty(),
            "{label}"
        );
        for stage in [
            ReceiptStage::ZipCentralMetadata,
            ReceiptStage::ZipLocalMetadata,
        ] {
            assert!(observations(root, stage).is_empty(), "{label}: {stage:?}");
        }

        let mut embedded_count = 0;
        for receipt in evidence.receipts().filter(|receipt| {
            receipt.pattern.kind == ReceiptKind::Embedded
                && receipt.pattern.initial_type == "CL_TYPE_ZIP"
        }) {
            embedded_count += receipt.count;
            assert!(!receipt.pattern.root, "{label}");
            assert!(
                observations(receipt, ReceiptStage::ZipCandidate).is_empty(),
                "{label}"
            );
            assert!(
                observations(receipt, ReceiptStage::ZipEmbedded).is_empty(),
                "{label}"
            );
            let header = observations(receipt, ReceiptStage::ZipLocalHeader);
            assert!(
                matches!(header.as_slice(), [(scope, StageOutcome::Returned | StageOutcome::Stopped, 1)] if *scope == zip),
                "{label}: {header:?}"
            );
            assert_eq!(
                observations(receipt, ReceiptStage::ZipLocalMetadata),
                header,
                "{label}"
            );
            assert!(
                observations(receipt, ReceiptStage::ZipCentralMetadata).is_empty(),
                "{label}"
            );
        }
        let parsed: Vec<_> = source_counts
            .iter()
            .filter(|(outcome, _)| {
                matches!(outcome, StageOutcome::Returned | StageOutcome::Stopped)
            })
            .map(|&(outcome, count)| (zip, outcome, count))
            .collect();
        assert_eq!(
            embedded_count,
            parsed.iter().map(|&(_, _, count)| count).sum::<u64>(),
            "{label}"
        );
        for (stage, expected) in [
            (Stage::ZipCandidate, &candidates),
            (Stage::ZipEmbedded, &source),
            (Stage::ZipLocalHeader, &parsed),
            (Stage::ZipMetadata, &parsed),
        ] {
            let actual: Vec<_> = evidence
                .entries()
                .filter(|entry| entry.stage == stage)
                .map(|entry| (entry.scope, entry.outcome, entry.count))
                .collect();
            assert_eq!(&actual, expected, "{label}: {stage:?}");
        }
    }
    Ok(())
}

#[test]
fn zip_member_records_encrypted_omission_before_later_child() -> io::Result<()> {
    let archive = include_bytes!("../../tests/fixtures/zip/mixed-encryption.zip");
    let later = "Local.Zip.Receipt";
    let result = observe(archive, &Options::default(), |object| {
        if object.bytes == b"Quarterly statement from accounting." {
            return Verdict::Found(later.into());
        }
        Verdict::Miss
    })?;
    assert_eq!(result.verdict, Verdict::Found(later.into()));
    assert!(result.handler_omission);
    let evidence = &result.stage_evidence;
    assert!(evidence.receipts_accounted());
    let scope = StageScope::Object("CL_TYPE_ZIP");
    assert_eq!(
        evidence.count(scope, Stage::ZipMember, StageOutcome::Incomplete),
        1
    );
    assert_eq!(
        evidence.count(scope, Stage::ZipMember, StageOutcome::Stopped),
        1
    );
    Ok(())
}

#[test]
fn raw_zip_descriptor_receipts_distinguish_metadata_and_admission() -> io::Result<()> {
    use StageOutcome::{Returned, Stopped, Unrecognized};
    use zip_descriptors::{NOTE, receipt_archive, streaming_word_package, with_attachment};

    let raw = with_attachment(&receipt_archive(true)?);
    let regular = with_attachment(&receipt_archive(false)?);
    let word = streaming_word_package()?;
    let temp = tempfile::tempdir()?;
    let rules = temp.path().join("raw-zip.cdb");
    let load_rule = |pattern: &str| {
        std::fs::write(
            &rules,
            format!("Metadata.RawDescriptor:CL_TYPE_ZIP:*:{pattern}:0:0:0:0:*:*\n"),
        )?;
        crate::ContainerMetadata::load(
            &[(rules.as_path(), false)],
            crate::PINNED_FLEVEL,
            &crate::IgnoreSet::default(),
        )
    };
    let matching = load_rule("^receipt[.]txt$")?;
    let missing = load_rule("^absent[.]txt$")?;
    let options = Options {
        scan_html: false,
        alert_exceeds_max: true,
        ..Options::default()
    };
    let limited = Options {
        max_recursion: 1,
        ..options.clone()
    };
    let scope = StageScope::Object("CL_TYPE_ZIP");
    for (label, bytes, metadata, options, verdict, headers, metadata_outcome, note_children) in [
        (
            "raw without local rules",
            &raw,
            None,
            &options,
            Verdict::Miss,
            Some((Unrecognized, 1)),
            None,
            0,
        ),
        (
            "raw metadata miss",
            &raw,
            Some(&missing),
            &options,
            Verdict::Miss,
            Some((Unrecognized, 1)),
            Some(Returned),
            0,
        ),
        (
            "raw metadata hit",
            &raw,
            Some(&matching),
            &options,
            Verdict::Found("Metadata.RawDescriptor.UNOFFICIAL".into()),
            Some((Stopped, 1)),
            Some(Stopped),
            0,
        ),
        (
            "ordinary raw header",
            &regular,
            None,
            &options,
            Verdict::Miss,
            Some((Returned, 1)),
            None,
            1,
        ),
        (
            "streaming Word package",
            &word,
            None,
            &options,
            Verdict::Miss,
            Some((Unrecognized, 2)),
            None,
            0,
        ),
        (
            "recursion limit before local header",
            &raw,
            Some(&matching),
            &limited,
            Verdict::Found(Limit::MaxRecursion.signature()),
            None,
            None,
            0,
        ),
    ] {
        let mut observed_note = 0;
        let result = observe_with_matchers(bytes, options, metadata, None, |object| {
            if object.bytes == NOTE {
                assert_eq!(object.parents.last().unwrap().file_type, "CL_TYPE_ZIP");
                observed_note += 1;
            }
            Verdict::Miss
        })?;
        assert_eq!(result.verdict, verdict, "{label}");
        assert_eq!(observed_note, note_children, "{label}");
        let evidence = &result.stage_evidence;
        assert!(evidence.receipts_accounted(), "{label}");
        let embedded: Vec<_> = evidence
            .receipts()
            .filter(|receipt| {
                receipt.pattern.kind == ReceiptKind::Embedded
                    && receipt.pattern.initial_type == "CL_TYPE_ZIP"
            })
            .collect();
        assert_eq!(
            embedded.iter().map(|receipt| receipt.count).sum::<u64>(),
            headers.map_or(0, |(_, count)| count),
            "{label}"
        );
        for receipt in embedded {
            let header = headers.unwrap().0;
            for (stage, outcome) in [
                (ReceiptStage::ZipLocalHeader, Some(header)),
                (ReceiptStage::ZipLocalMetadata, metadata_outcome),
                (
                    ReceiptStage::ZipMember,
                    (header == Returned).then_some(Returned),
                ),
            ] {
                let observations: Vec<_> = receipt
                    .pattern
                    .observations
                    .iter()
                    .filter(|entry| entry.stage == stage)
                    .copied()
                    .collect();
                let expected = outcome.map(|outcome| ReceiptObservation {
                    scope,
                    stage,
                    outcome,
                    count: 1,
                });
                assert_eq!(observations, expected.as_slice(), "{label}: {stage:?}");
            }
        }
        let notes: Vec<_> = evidence
            .entries()
            .filter(|entry| entry.scope == scope && entry.stage == Stage::ZipLocalHeader)
            .map(|entry| (entry.outcome, entry.count))
            .collect();
        assert_eq!(notes, headers.as_slice(), "{label}");
    }
    Ok(())
}

#[test]
fn disabled_zip_parser_skips_imploded_members() -> io::Result<()> {
    let note: &[u8] = b"library catalogue entry";
    let archive = zip::zip_with_method(&[("notes", note)], 6, false, false)?;
    let options = Options {
        scan_zip: false,
        ..Options::default()
    };
    let result = observe(&archive, &options, |obj| {
        assert_ne!(obj.bytes, note);
        Verdict::Miss
    })?;
    assert_eq!(result.verdict, Verdict::Miss);
    Ok(())
}

#[test]
fn pe_classification_without_a_dos_header_leaves_later_members_eligible() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("package.ftm");
    std::fs::write(
        &path,
        "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n1:*:50454d41524b:PE marker:CL_TYPE_ANY:CL_TYPE_MSEXE\n",
    )?;
    let magic = FileMagic::load(&[&path], crate::PINNED_FLEVEL)?;
    let note: &[u8] = b"second envelope";
    for (first, verdict) in [
        (b"prefix PEMARK".as_slice(), Verdict::Found("Later".into())),
        (b"MZ truncated PEMARK", Verdict::Incomplete),
        (b"ZM truncated PEMARK", Verdict::Incomplete),
    ] {
        let zip = zip::zip(&[("a", first), ("b", note)], true, false, false)?;
        let result = observe_with_matchers(&zip, &Options::default(), None, Some(&magic), |obj| {
            if obj.bytes == note {
                Verdict::Found("Later".into())
            } else {
                Verdict::Miss
            }
        })?;
        assert_eq!(result.verdict, verdict, "{first:?}");
    }
    Ok(())
}

#[test]
fn embedded_zip_filename_outside_map_leaves_later_candidates_eligible() -> io::Result<()> {
    let payload = b"quarterly records for the library";
    let good = zip::zip(&[("note.txt", payload)], false, false, false)?;
    let mut carrier = vec![b' '; 2048];
    let mut header = [0; 30];
    header[..4].copy_from_slice(b"PK\x03\x04");
    for length in [good.len() as u16, u16::MAX] {
        header[26..28].copy_from_slice(&length.to_le_bytes());
        carrier.truncate(2048);
        carrier.extend(header);
        carrier.extend(&good);
        let result = observe(&carrier, &Options::default(), |object| {
            if object.bytes == payload {
                Verdict::Found("Later".into())
            } else {
                Verdict::Miss
            }
        })?;
        assert_eq!(result.verdict, Verdict::Found("Later".into()));
        assert_eq!(
            result.stage_evidence.count(
                StageScope::Object("CL_TYPE_ZIP"),
                Stage::ZipLocalHeader,
                StageOutcome::Unrecognized
            ),
            1
        );
    }
    Ok(())
}

#[test]
fn zip_candidate_receipts_distinguish_configured_hits_and_queue_rejection() -> io::Result<()> {
    let archive = zip::zip(&[("note.txt", b"notes")], false, false, false)?;
    let mut carrier = b"Office report with ZIP appendices\n".to_vec();
    carrier.resize(2048, b' ');
    let last = carrier.len() + 3 * archive.len();
    for _ in 0..4 {
        carrier.extend_from_slice(&archive);
    }
    let root = tempfile::tempdir()?;
    let types = root.path().join("appendices.ftm");
    std::fs::write(
        &types,
        format!("1:{last}:504b0304:Office appendix:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n"),
    )?;
    let file_magic = FileMagic::load(&[&types], crate::PINNED_FLEVEL)?;
    let source_scope = StageScope::Object("CL_TYPE_TEXT_ASCII");
    let zip_scope = StageScope::Object("CL_TYPE_ZIP");
    let cases = [
        (
            "built-in cap",
            None,
            true,
            2,
            &[(StageOutcome::Returned, 3), (StageOutcome::Incomplete, 1)][..],
        ),
        (
            "configured plus built-in",
            Some(&file_magic),
            true,
            0,
            &[(StageOutcome::Returned, 5)],
        ),
        (
            "configured plus built-in cap",
            Some(&file_magic),
            true,
            2,
            &[(StageOutcome::Returned, 3), (StageOutcome::Incomplete, 2)],
        ),
        (
            "built-in with archive parser disabled",
            None,
            false,
            0,
            &[(StageOutcome::Unrecognized, 4)],
        ),
        (
            "configured with archive parser disabled",
            Some(&file_magic),
            false,
            0,
            &[(StageOutcome::Unrecognized, 5)],
        ),
    ];
    for (label, file_magic, scan_archive, max_files, expected) in cases {
        let options = Options {
            scan_archive,
            max_files,
            scan_html: false,
            alert_exceeds_max: true,
            ..Options::default()
        };
        let result = observe_with_matchers(&carrier, &options, None, file_magic, |object| {
            // Stored members of five bytes do not enter the ordinary child scan.
            assert!(object.parents.is_empty(), "{label}");
            Verdict::Miss
        })?;
        assert_eq!(result.verdict, Verdict::Miss, "{label}");
        assert!(result.finished, "{label}");
        assert!(!result.limit_reached, "{label}");
        assert!(!result.skipped_object, "{label}");
        assert!(!result.handler_omission, "{label}");
        let evidence = &result.stage_evidence;
        assert!(evidence.receipts_accounted(), "{label}");
        let root = evidence
            .receipts()
            .find(|receipt| receipt.pattern.root)
            .unwrap();
        assert_eq!(root.pattern.initial_type, "CL_TYPE_TEXT_ASCII", "{label}");
        let candidates: Vec<_> = root
            .pattern
            .observations
            .iter()
            .filter(|entry| entry.stage == ReceiptStage::ZipCandidate)
            .map(|entry| (entry.scope, entry.outcome, entry.count))
            .collect();
        let wanted: Vec<_> = expected
            .iter()
            .map(|&(outcome, count)| (source_scope, outcome, count))
            .collect();
        assert_eq!(candidates, wanted, "{label}");
        let aggregate: Vec<_> = evidence
            .entries()
            .filter(|entry| entry.stage == Stage::ZipCandidate)
            .map(|entry| (entry.scope, entry.outcome, entry.count))
            .collect();
        assert_eq!(aggregate, wanted, "{label}");
        let admitted = expected
            .iter()
            .find(|&&(outcome, _)| outcome == StageOutcome::Returned)
            .map_or(0, |&(_, count)| count);
        assert_eq!(
            evidence.count(source_scope, Stage::ZipEmbedded, StageOutcome::Returned),
            admitted,
            "{label}"
        );
        assert_eq!(
            evidence.count(zip_scope, Stage::ZipLocalHeader, StageOutcome::Returned),
            admitted,
            "{label}"
        );
    }
    Ok(())
}

#[test]
fn configured_zip_collection_cap_records_one_omission() -> io::Result<()> {
    let archive = zip::zip(&[("note.txt", b"notes")], false, false, false)?;
    let mut carrier = b"Office report with ZIP appendices\n".to_vec();
    carrier.resize(2048, b' ');
    for _ in 0..5 {
        carrier.extend_from_slice(&archive);
    }
    let root = tempfile::tempdir()?;
    let types = root.path().join("configured-appendices.ftm");
    // The fixed type rule replaces built-in magic so only configured hits are counted.
    std::fs::write(
        &types,
        concat!(
            "0:0:4f6666696365:Office report:CL_TYPE_ANY:CL_TYPE_TEXT_ASCII\n",
            "1:*:504b0304:Office appendix:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n",
        ),
    )?;
    let file_magic = FileMagic::load(&[&types], crate::PINNED_FLEVEL)?;
    let scope = StageScope::Object("CL_TYPE_TEXT_ASCII");
    for (label, max_files, scan_archive, scan_zip, queued, excluded, omitted) in [
        ("collection cap", 2, true, true, 3, 0, 1),
        ("exact allowance", 4, true, true, 5, 0, 0),
        ("unlimited", 0, true, true, 5, 0, 0),
        ("archive parser disabled", 2, false, true, 0, 3, 0),
        ("ZIP parser disabled", 2, true, false, 0, 3, 0),
    ] {
        let options = Options {
            max_files,
            scan_archive,
            scan_zip,
            scan_html: false,
            ..Options::default()
        };
        let result = observe_with_matchers(&carrier, &options, None, Some(&file_magic), |_| {
            Verdict::Miss
        })?;
        assert_eq!(result.verdict, Verdict::Miss, "{label}");
        assert!(result.finished, "{label}");
        assert!(!result.limit_reached, "{label}");
        let evidence = &result.stage_evidence;
        assert!(evidence.receipts_accounted(), "{label}");
        let root = evidence
            .receipts()
            .find(|receipt| receipt.pattern.root)
            .unwrap();
        assert_eq!(root.pattern.initial_type, "CL_TYPE_TEXT_ASCII", "{label}");
        let candidates: Vec<_> = root
            .pattern
            .observations
            .iter()
            .filter(|entry| entry.stage == ReceiptStage::ZipCandidate)
            .map(|entry| (entry.scope, entry.outcome, entry.count))
            .collect();
        let expected: Vec<_> = [
            (StageOutcome::Returned, queued),
            (StageOutcome::Unrecognized, excluded),
            (StageOutcome::Incomplete, omitted),
        ]
        .into_iter()
        .filter(|&(_, count)| count != 0)
        .map(|(outcome, count)| (scope, outcome, count))
        .collect();
        assert_eq!(candidates, expected, "{label}");
        assert_eq!(
            evidence.count(scope, Stage::ZipEmbedded, StageOutcome::Returned),
            queued,
            "{label}"
        );
    }
    Ok(())
}

#[test]
fn configured_zip_collection_cap_excludes_offset_zero_and_zip_carrier() -> io::Result<()> {
    let appendix = zip::zip(&[("note.txt", b"notes")], false, false, false)?;
    let mut report = b"Office report with ZIP appendices\n".to_vec();
    report.resize(2048, b' ');
    for _ in 0..3 {
        report.extend_from_slice(&appendix);
    }
    report.extend_from_slice(b"End of report\n");
    let root = tempfile::tempdir()?;
    let types = root.path().join("configured-exclusions.ftm");
    std::fs::write(
        &types,
        concat!(
            "0:0:4f6666696365:Office report:CL_TYPE_ANY:CL_TYPE_TEXT_ASCII\n",
            "0:0:504b0304:Ordinary ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n",
            "1:*:504b0304:Office appendix:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n",
            "1:0:4f6666696365*456e64206f66207265706f7274:Report markers:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n",
        ),
    )?;
    let file_magic = FileMagic::load(&[&types], crate::PINNED_FLEVEL)?;
    let scope = StageScope::Object("CL_TYPE_TEXT_ASCII");
    // The multipart rule reaches the queue after the three appendices and starts at zero.
    for (max_files, excluded) in [(0, 1), (2, 0)] {
        let options = Options {
            max_files,
            scan_html: false,
            ..Options::default()
        };
        let result = observe_with_matchers(&report, &options, None, Some(&file_magic), |_| {
            Verdict::Miss
        })?;
        assert_eq!(result.verdict, Verdict::Miss);
        assert_eq!(result.root_type, Some("CL_TYPE_TEXT_ASCII"));
        let evidence = &result.stage_evidence;
        for (outcome, count) in [
            (StageOutcome::Returned, 3),
            (StageOutcome::Unrecognized, excluded),
            (StageOutcome::Incomplete, 0),
        ] {
            assert_eq!(
                evidence.count(scope, Stage::ZipCandidate, outcome),
                count,
                "max_files={max_files}, outcome={outcome:?}"
            );
        }
    }

    let archive = zip::zip(
        &[
            ("a.txt", b"alpha"),
            ("b.txt", b"bravo"),
            ("c.txt", b"notes"),
        ],
        false,
        false,
        false,
    )?;
    let options = Options {
        max_files: 2,
        ..Options::default()
    };
    let result = observe_with_matchers(&archive, &options, None, Some(&file_magic), |_| {
        Verdict::Miss
    })?;
    assert_eq!(result.root_type, Some("CL_TYPE_ZIP"));
    assert!(result.limit_reached);
    assert!(
        result
            .stage_evidence
            .entries()
            .all(|entry| entry.stage != Stage::ZipCandidate)
    );
    Ok(())
}

#[test]
fn zip_candidate_receipts_account_for_raw_cutoffs_and_window_replay() -> io::Result<()> {
    let appendix = zip::zip(&[("note.txt", b"notes")], false, false, false)?;
    let mut report = b"Office report with ZIP appendices\n".to_vec();
    report.resize(2048, b' ');
    report.extend_from_slice(&appendix);
    report.extend_from_slice(b"\nEnd of report\n");
    let root = tempfile::tempdir()?;
    let types = root.path().join("report-end.ftm");
    std::fs::write(
        &types,
        "1:*:456e64206f66207265706f7274:Report end:CL_TYPE_ANY:CL_TYPE_IGNORED\n",
    )?;
    let file_magic = FileMagic::load(&[&types], crate::PINNED_FLEVEL)?;
    let scope = StageScope::Object("CL_TYPE_TEXT_ASCII");
    for (label, appendix_at, scan_zip, admitted, omitted, excluded) in [
        ("same window", 4096, true, 1, 1, 0),
        (
            "overlap replay",
            crate::body::STOCK_WINDOW - 16,
            true,
            2,
            0,
            0,
        ),
        ("ZIP parser disabled", 4096, false, 0, 0, 1),
    ] {
        let mut bytes = report.clone();
        bytes.resize(appendix_at, b' ');
        bytes.extend_from_slice(&appendix);
        let options = Options {
            scan_zip,
            scan_html: false,
            ..Options::default()
        };
        let result =
            observe_with_matchers(&bytes, &options, None, Some(&file_magic), |_| Verdict::Miss)?;
        assert_eq!(result.verdict, Verdict::Miss, "{label}");
        assert!(result.finished, "{label}");
        let evidence = &result.stage_evidence;
        assert!(evidence.receipts_accounted(), "{label}");
        let source = evidence
            .receipts()
            .find(|receipt| receipt.pattern.root)
            .unwrap();
        assert_eq!(source.pattern.initial_type, "CL_TYPE_TEXT_ASCII", "{label}");
        let candidates: Vec<_> = source
            .pattern
            .observations
            .iter()
            .filter(|entry| entry.stage == ReceiptStage::ZipCandidate)
            .map(|entry| (entry.scope, entry.outcome, entry.count))
            .collect();
        let expected: Vec<_> = [
            (StageOutcome::Returned, admitted),
            (StageOutcome::Unrecognized, excluded),
            (StageOutcome::Incomplete, omitted),
        ]
        .into_iter()
        .filter(|&(_, count)| count != 0)
        .map(|(outcome, count)| (scope, outcome, count))
        .collect();
        assert_eq!(candidates, expected, "{label}");
        assert_eq!(
            evidence.count(scope, Stage::ZipEmbedded, StageOutcome::Returned),
            admitted,
            "{label}"
        );
    }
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
        assert!(evidence.stage_evidence.receipts_accounted());
        let receipts: Vec<_> = evidence.stage_evidence.receipts().collect();
        assert_eq!(receipts.len(), 2);
        let view = receipts
            .iter()
            .find(|r| r.pattern.kind == ReceiptKind::Virtual)
            .unwrap();
        assert!(!view.pattern.root);
        assert_eq!(view.pattern.encountered_types, ["CL_TYPE_TEXT_ASCII"]);
        assert_eq!(view.pattern.terminal, ReceiptTerminal::Returned);
        let root = receipts.iter().find(|r| r.pattern.root).unwrap();
        assert_eq!(root.pattern.encountered_types, ["CL_TYPE_TEXT_UTF16LE"]);
        assert!(
            root.pattern
                .observations
                .iter()
                .all(|o| o.scope == StageScope::Object("CL_TYPE_TEXT_UTF16LE"))
        );
        assert!(evidence.finished);
        assert!(!evidence.skipped_object);
        assert!(!evidence.limit_reached);
        assert!(!evidence.handler_omission);
    }
    Ok(())
}

#[test]
fn script_normalization_receipts_distinguish_admission_outcomes() -> io::Result<()> {
    let source = b"DocUMent     Key";
    let normalized = b"document key";
    let budget = (source.len() + normalized.len()) as u64;
    let baseline = Options {
        map_normalized_script: true,
        max_scan_size: budget,
        ..Options::default()
    };
    let cases = [
        (baseline.clone(), Some(StageOutcome::Returned), false, false),
        (baseline.clone(), Some(StageOutcome::Stopped), false, true),
        (
            Options {
                max_scan_size: budget - 1,
                ..baseline.clone()
            },
            Some(StageOutcome::Incomplete),
            true,
            false,
        ),
        (
            Options {
                max_script_normalize: source.len() as u64 - 1,
                ..baseline.clone()
            },
            Some(StageOutcome::Unrecognized),
            false,
            false,
        ),
        (
            Options {
                scan_html: false,
                ..baseline
            },
            None,
            false,
            false,
        ),
    ];
    let scope = StageScope::Object("CL_TYPE_TEXT_ASCII");
    for (options, expected, limit, stop) in cases {
        let mut matched = false;
        let evidence = observe(source, &options, |object| {
            if object.bytes == normalized {
                matched = true;
                if stop {
                    return Verdict::Found("Script.View".to_owned());
                }
            }
            Verdict::Miss
        })?;
        assert_eq!(
            matched,
            matches!(
                expected,
                Some(StageOutcome::Returned | StageOutcome::Stopped)
            )
        );
        assert_eq!(evidence.limit_reached, limit);
        assert!(evidence.stage_evidence.receipts_accounted());
        let root = evidence
            .stage_evidence
            .receipts()
            .find(|r| r.pattern.root)
            .unwrap();
        let outcomes = root
            .pattern
            .observations
            .iter()
            .filter(|entry| {
                entry.scope == scope && entry.stage == ReceiptStage::ScriptNormalization
            })
            .map(|entry| (entry.outcome, entry.count))
            .collect::<Vec<_>>();
        assert_eq!(outcomes, expected.map(|outcome| (outcome, 1)).as_slice());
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
    let scope = StageScope::Object("CL_TYPE_MSOLE2");
    assert!(evidence.stage_evidence.receipts_accounted());
    let root = evidence
        .stage_evidence
        .receipts()
        .find(|receipt| receipt.pattern.root)
        .unwrap();
    let inventory: Vec<_> = root
        .pattern
        .observations
        .iter()
        .filter(|entry| entry.stage == ReceiptStage::OleInventory)
        .map(|entry| (entry.scope, entry.outcome, entry.count))
        .collect();
    assert_eq!(inventory, [(scope, StageOutcome::Incomplete, 1)]);
    assert_eq!(
        evidence
            .stage_evidence
            .count(scope, Stage::OleInventory, StageOutcome::Incomplete),
        1
    );
    assert_eq!(
        evidence
            .stage_evidence
            .count(scope, Stage::BeforeRawDispatch, StageOutcome::Returned),
        1
    );
    assert!(evidence.finished);
    assert!(!evidence.limit_reached);
    let evidence = observe(bytes, &Options::default(), |_| Verdict::Miss)?;
    assert!(!evidence.handler_omission);
    assert_eq!(
        evidence
            .stage_evidence
            .count(scope, Stage::OleInventory, StageOutcome::Returned),
        1
    );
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
        assert!(
            evidence.stage_evidence.receipts_accounted(),
            "{file_type}: {:?}",
            evidence.stage_evidence
        );
        let roots: Vec<_> = evidence
            .stage_evidence
            .receipts()
            .filter(|r| r.pattern.root)
            .collect();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].count, 1);
        assert_eq!(roots[0].pattern.initial_type, *file_type);
        let has = |stage, outcome| {
            roots[0]
                .pattern
                .observations
                .iter()
                .any(|o| o.scope == scope && o.stage == stage && o.outcome == outcome)
        };
        match *file_type {
            "CL_TYPE_PDF" => {
                assert!(has(ReceiptStage::PdfInventory, StageOutcome::Returned));
                assert!(has(ReceiptStage::PdfStream, StageOutcome::Returned));
            }
            "CL_TYPE_OOXML_WORD" | "CL_TYPE_OOXML_XL" | "CL_TYPE_OOXML_PPT" => {
                assert!(has(ReceiptStage::ZipMembers, StageOutcome::Returned));
                assert!(has(ReceiptStage::ZipMember, StageOutcome::Returned));
            }
            "CL_TYPE_MSOLE2" => {
                assert!(has(ReceiptStage::OleInventory, StageOutcome::Returned));
                if *bytes == include_bytes!("../../tests/fixtures/legacy-office/inventory.ppt") {
                    assert!(has(ReceiptStage::OlePowerPoint, StageOutcome::Unrecognized));
                }
                if *outcome == StageOutcome::Incomplete {
                    assert_eq!(roots[0].pattern.terminal, ReceiptTerminal::Incomplete);
                    assert!(has(
                        ReceiptStage::BeforeRawDispatch,
                        StageOutcome::Incomplete
                    ));
                } else {
                    assert!(
                        roots[0]
                            .pattern
                            .observations
                            .iter()
                            .any(|o| o.scope == scope && o.stage == ReceiptStage::OleOfficeKind),
                        "{file_type}: {:?}",
                        roots[0].pattern
                    );
                }
            }
            _ => unreachable!(),
        }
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
    assert!(evidence.stage_evidence.receipts_accounted());
    assert_eq!(evidence.stage_evidence.receipts().count(), 0);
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
fn pdf_security_receipts_distinguish_open_and_locked_documents() -> io::Result<()> {
    let cases: &[(&[u8], StageOutcome)] = &[
        (
            include_bytes!("../../tests/fixtures/pdf/open/r4.pdf"),
            StageOutcome::Returned,
        ),
        (
            include_bytes!("../../tests/fixtures/pdf/open/locked.pdf"),
            StageOutcome::Incomplete,
        ),
    ];
    let scope = StageScope::Object("CL_TYPE_PDF");
    for (bytes, outcome) in cases {
        let evidence = observe(bytes, &Options::default(), |_| Verdict::Miss)?;
        assert!(evidence.stage_evidence.receipts_accounted());
        assert_eq!(
            evidence
                .stage_evidence
                .count(scope, Stage::PdfSecurity, *outcome),
            1
        );
        let root = evidence
            .stage_evidence
            .receipts()
            .find(|receipt| receipt.pattern.root)
            .expect("root receipt");
        assert!(
            root.pattern
                .observations
                .iter()
                .any(|entry| entry.scope == scope
                    && entry.stage == ReceiptStage::PdfSecurity
                    && entry.outcome == *outcome
                    && entry.count == 1)
        );
    }
    Ok(())
}

#[test]
fn pdf_stream_receipts_track_decoded_child_admission() -> io::Result<()> {
    let content = pdf_page::ORDINARY_PAGE_CONTENT;
    let page = pdf_page::flate_page(content)?;
    let tiny = pdf_page::flate_page(b"q Q\n")?;
    let limited = Options {
        max_scan_size: (page.len() + content.len() - 1) as u64,
        ..Options::default()
    };
    let max_files = Options {
        max_files: 1,
        ..Options::default()
    };
    let max_recursion = Options {
        max_recursion: 1,
        ..Options::default()
    };
    let scope = StageScope::Object("CL_TYPE_PDF");
    for (profile, bytes, options, expected, stop) in [
        (
            "admitted",
            &page,
            Options::default(),
            StageOutcome::Returned,
            false,
        ),
        (
            "match",
            &page,
            Options::default(),
            StageOutcome::Stopped,
            true,
        ),
        ("size", &page, limited, StageOutcome::Incomplete, false),
        ("files", &page, max_files, StageOutcome::Incomplete, false),
        (
            "recursion",
            &page,
            max_recursion.clone(),
            StageOutcome::Incomplete,
            false,
        ),
        (
            "tiny",
            &tiny,
            Options::default(),
            StageOutcome::Unrecognized,
            false,
        ),
        (
            "tiny at recursion cap",
            &tiny,
            max_recursion,
            StageOutcome::Unrecognized,
            false,
        ),
    ] {
        let mut matched = false;
        let evidence = observe(bytes, &options, |object| {
            if object.bytes == content {
                matched = true;
                if stop {
                    return Verdict::Found("Page.Stream".to_owned());
                }
            }
            Verdict::Miss
        })?;
        assert_eq!(
            matched,
            matches!(expected, StageOutcome::Returned | StageOutcome::Stopped),
            "{profile}"
        );
        assert_eq!(
            evidence.limit_reached,
            expected == StageOutcome::Incomplete,
            "{profile}"
        );
        assert!(evidence.stage_evidence.receipts_accounted(), "{profile}");
        let root = evidence
            .stage_evidence
            .receipts()
            .find(|r| r.pattern.root)
            .unwrap();
        let stream_outcome = root
            .pattern
            .observations
            .iter()
            .filter(|entry| entry.scope == scope && entry.stage == ReceiptStage::PdfStream)
            .map(|entry| (entry.outcome, entry.count))
            .collect::<Vec<_>>();
        assert_eq!(stream_outcome, [(expected, 1)], "{profile}");
    }
    Ok(())
}

#[test]
fn pdf_stream_receipts_track_unfiltered_child_budget() -> io::Result<()> {
    let content = b"q\n1 0 0 1 0 0 cm\nQ";
    let page = pdf_page::page(content, None)?;
    // The unfiltered dump includes the line break before `endstream`.
    let dumped = b"q\n1 0 0 1 0 0 cm\nQ\n";
    let budget = (page.len() + dumped.len()) as u64;
    let scope = StageScope::Object("CL_TYPE_PDF");
    for (max_scan_size, expected) in [
        (budget, StageOutcome::Stopped),
        (budget - 1, StageOutcome::Incomplete),
    ] {
        let options = Options {
            max_scan_size,
            ..Options::default()
        };
        let mut visited = false;
        let result = observe(&page, &options, |object| {
            if object.bytes == dumped {
                visited = true;
                return Verdict::Found("Plain.Stream".to_owned());
            }
            Verdict::Miss
        })?;
        let denied = max_scan_size < budget;
        assert_eq!(visited, !denied, "{:?}", result.stage_evidence);
        assert_eq!(result.limit_reached, denied);
        assert!(result.stage_evidence.receipts_accounted());
        let root = result
            .stage_evidence
            .receipts()
            .find(|receipt| receipt.pattern.root)
            .unwrap();
        let streams = root
            .pattern
            .observations
            .iter()
            .filter(|entry| entry.scope == scope && entry.stage == ReceiptStage::PdfStream)
            .map(|entry| (entry.outcome, entry.count))
            .collect::<Vec<_>>();
        assert_eq!(streams, [(expected, 1)]);
        assert_eq!(
            result
                .stage_evidence
                .receipts()
                .filter(|receipt| !receipt.pattern.root)
                .map(|receipt| receipt.count)
                .sum::<u64>(),
            u64::from(!denied)
        );
    }
    Ok(())
}

#[test]
fn mapped_script_limit_precedence_controls_pdf_text() -> io::Result<()> {
    let content = pdf_page::ORDINARY_PAGE_CONTENT;
    let normalized = pdf_page::ORDINARY_PAGE_TEXT;
    let page = pdf_page::flate_page(content)?;
    let budget = (page.len() + content.len() + normalized.len()) as u64;
    let scope = StageScope::Object("CL_TYPE_PDF");
    for (precedence, alert, expected, page_text_visits) in [
        (false, true, "Page.Text", 1),
        (true, false, "Page.Text", 1),
        (true, true, "Heuristics.Limits.Exceeded.MaxScanSize", 0),
    ] {
        let options = Options {
            map_normalized_script: true,
            max_scan_size: budget,
            heuristic_scan_precedence: precedence,
            alert_exceeds_max: alert,
            ..Options::default()
        };
        let result = observe(&page, &options, |object| {
            if object.bytes == normalized {
                Verdict::Found("Page.Text".to_owned())
            } else {
                Verdict::Miss
            }
        })?;
        assert!(result.limit_reached);
        assert!(result.stage_evidence.receipts_accounted());
        assert_eq!(result.verdict, Verdict::Found(expected.to_owned()));
        assert_eq!(
            result
                .stage_evidence
                .count(scope, Stage::PdfText, StageOutcome::Stopped),
            page_text_visits
        );
    }
    Ok(())
}

#[test]
fn pdf_text_receipts_track_normalized_child_admission() -> io::Result<()> {
    let content = pdf_page::ORDINARY_PAGE_CONTENT;
    let normalized = pdf_page::ORDINARY_PAGE_TEXT;
    let full = pdf_page::flate_page(content)?;
    let short = pdf_page::flate_page(b"BT\n/F1 12 Tf\n10 20 Td\n[(Short)] TJ\nET")?;
    let budget = (full.len() + content.len() + normalized.len()) as u64;
    let exact = Options {
        max_scan_size: budget,
        ..Options::default()
    };
    let limited = Options {
        max_scan_size: budget - 1,
        ..Options::default()
    };
    let disabled = Options {
        scan_pdf: false,
        ..Options::default()
    };
    let scope = StageScope::Object("CL_TYPE_PDF");
    for (bytes, options, expected, limit, stop) in [
        (
            &full,
            Options::default(),
            Some(StageOutcome::Returned),
            false,
            false,
        ),
        (&full, exact, Some(StageOutcome::Returned), false, false),
        (
            &full,
            Options::default(),
            Some(StageOutcome::Stopped),
            false,
            true,
        ),
        (
            &short,
            Options::default(),
            Some(StageOutcome::Unrecognized),
            false,
            false,
        ),
        (&full, limited, Some(StageOutcome::Incomplete), true, false),
        (&full, disabled, None, false, false),
    ] {
        let mut matched = false;
        let evidence = observe(bytes, &options, |object| {
            if object.bytes == normalized {
                matched = true;
                if stop {
                    return Verdict::Found("Page.Text".to_owned());
                }
            }
            Verdict::Miss
        })?;
        assert_eq!(
            matched,
            matches!(
                expected,
                Some(StageOutcome::Returned | StageOutcome::Stopped)
            )
        );
        assert_eq!(evidence.limit_reached, limit);
        assert!(evidence.stage_evidence.receipts_accounted());
        let root = evidence
            .stage_evidence
            .receipts()
            .find(|r| r.pattern.root)
            .unwrap();
        let text_outcome = root
            .pattern
            .observations
            .iter()
            .filter(|entry| entry.scope == scope && entry.stage == ReceiptStage::PdfText)
            .map(|entry| (entry.outcome, entry.count))
            .collect::<Vec<_>>();
        assert_eq!(
            text_outcome,
            expected.map(|outcome| (outcome, 1)).as_slice()
        );
    }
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
    assert!(incomplete.stage_evidence.receipts_accounted());
    let receipt = incomplete.stage_evidence.receipts().next().unwrap();
    assert_eq!(receipt.pattern.terminal, ReceiptTerminal::Incomplete);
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

#[test]
fn receipts_distinguish_same_type_children_with_different_returns() -> io::Result<()> {
    let note = b"ordinary office filing note for the inventory";
    let receipt = b"ordinary office stationery receipt";
    let bytes = zip::zip(
        &[("notes.txt", note), ("receipt.txt", receipt)],
        true,
        false,
        false,
    )?;
    let evidence = observe(&bytes, &Options::default(), |object| {
        if object.bytes == receipt {
            Verdict::Found("Local.Receipt".into())
        } else {
            Verdict::Miss
        }
    })?;
    assert_eq!(evidence.verdict, Verdict::Found("Local.Receipt".into()));
    assert!(evidence.stage_evidence.receipts_accounted());
    let children: Vec<_> = evidence
        .stage_evidence
        .receipts()
        .filter(|r| {
            r.pattern.kind == ReceiptKind::Classified
                && !r.pattern.root
                && r.pattern.initial_type == "CL_TYPE_TEXT_ASCII"
        })
        .collect();
    assert_eq!(children.len(), 2);
    assert!(children.iter().all(|r| r.count == 1));
    assert!(
        children
            .iter()
            .any(|r| r.pattern.terminal == ReceiptTerminal::Returned)
    );
    assert!(
        children
            .iter()
            .any(|r| r.pattern.terminal == ReceiptTerminal::Stopped)
    );
    let root = evidence
        .stage_evidence
        .receipts()
        .find(|r| r.pattern.root)
        .unwrap();
    assert_eq!(root.pattern.terminal, ReceiptTerminal::Stopped);
    assert_eq!(root.pattern.encountered_types, ["CL_TYPE_ZIP"]);
    assert!(
        root.pattern
            .observations
            .iter()
            .all(|o| o.scope == StageScope::Object("CL_TYPE_ZIP"))
    );
    Ok(())
}

#[test]
fn receipts_attribute_direct_archive_map_and_children_separately() -> io::Result<()> {
    // Exercise the common embedded-map call boundary with an ordinary ZIP.
    // This does not exercise recognition of an embedded carrier.
    let bytes = zip::zip(
        &[("receipt.txt", b"office stationery received on Tuesday")],
        true,
        false,
        false,
    )?;
    let directory = tempfile::tempdir()?;
    let options = Options::default();
    let mut matcher = |_: Object<'_>, _: &mut dyn FnMut() -> io::Result<()>| Ok(Verdict::Miss);
    let mut walk = Traversal {
        options: &options,
        early_raw: false,
        temporary_directory: directory.path(),
        section_hashes: None,
        import_hashes: None,
        certificates: None,
        metadata: None,
        phishing: None,
        file_magic: None,
        allowlist: None,
        root_hashes: None,
        allowed: false,
        parents: Vec::new(),
        root_type: None,
        encountered_types: Vec::new(),
        stage_evidence: StageEvidence::default(),
        allow_replay: None,
        replay_verdict: None,
        normalized_depth: 0,
        bytes_scanned: 0,
        files_scanned: 0,
        stopped: None,
        consumed_stop: false,
        skipped_object: false,
        handler_omission: false,
        first_limit: None,
        gzip_recursion_only: false,
        deferred_heuristic: None,
        last_handler_hash: [0; 16],
        pdf_hooks: None,
        pe_hooks: None,
        pe_hook_hits: Vec::new(),
        pdf_hook_hits: Vec::new(),
        matcher: &mut matcher,
        check: &mut || Ok(()),
    };
    let root = walk.stage_evidence.open(ReceiptKind::Classified, None);
    walk.record_classified_type("CL_TYPE_TEXT_ASCII", InputKind::File);
    walk.parents.push(Layer {
        normalized: false,
        file_type: "CL_TYPE_TEXT_ASCII",
        target: Target::Ascii,
        name: None,
        size: 32,
    });
    assert_eq!(
        walk.embedded_archive("CL_TYPE_ZIP", &bytes)?,
        Handling::Complete
    );
    walk.parents.pop();
    walk.stage_evidence.close(root, ReceiptTerminal::Returned);
    assert!(walk.stage_evidence.receipts_accounted());
    let embedded = walk
        .stage_evidence
        .receipts()
        .find(|r| r.pattern.kind == ReceiptKind::Embedded)
        .unwrap();
    assert_eq!(embedded.count, 1);
    assert_eq!(embedded.pattern.initial_type, "CL_TYPE_ZIP");
    assert_eq!(embedded.pattern.encountered_types, ["CL_TYPE_ZIP"]);
    assert!(
        embedded.pattern.observations.iter().any(
            |o| o.stage == ReceiptStage::EmbeddedHandler && o.outcome == StageOutcome::Returned
        )
    );
    assert!(
        embedded
            .pattern
            .observations
            .iter()
            .any(|o| o.stage == ReceiptStage::ZipMember && o.outcome == StageOutcome::Returned)
    );
    assert!(
        walk.stage_evidence
            .receipts()
            .any(|r| r.pattern.kind == ReceiptKind::Classified
                && !r.pattern.root
                && r.pattern.initial_type == "CL_TYPE_TEXT_ASCII")
    );
    Ok(())
}
