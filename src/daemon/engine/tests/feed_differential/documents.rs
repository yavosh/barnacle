//! Signed-feed differential for standard qpdf-generated document fixtures.
use super::*;

#[path = "../../../../../tests/common/pdf_artwork.rs"]
mod pdf_artwork;

fn document_corpus() -> io::Result<Vec<Case>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pdf/open");
    // Only unmodified qpdf controls documented in the fixture README.
    [
        "ordinary.pdf",
        "locked.pdf",
        "r2-rc4.pdf",
        "r3-rc4.pdf",
        "r4-rc4.pdf",
        "r4.pdf",
        "r5.pdf",
        "r6.pdf",
        "r4-clear-metadata.pdf",
        "r6-clear-metadata.pdf",
        "stored.pdf",
        "restricted.pdf",
        "two.pdf",
        "r3-packed.pdf",
        "r4-packed.pdf",
        "r5-packed.pdf",
        "r6-packed.pdf",
        "r6-restricted-packed.pdf",
        "r6-stored-packed.pdf",
        "r6-two-packed.pdf",
    ]
    .into_iter()
    .map(|name| {
        Ok(Case {
            name,
            bytes: fs::read(root.join(name))?,
        })
    })
    .collect()
}

#[test]
#[ignore = "requires pinned Debian clamd and verified archives in BARNACLE_CVD_DIR and one later daily environment path"]
fn signed_qpdf_document_qualification() -> io::Result<()> {
    let cases = document_corpus()?;
    let later = later_daily_from_env()?;
    let mut total = Summary::default();
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        for enabled in [true, false] {
            f.config.bytecode = enabled;
            let options = if enabled {
                STOCK_OPTIONS.to_owned()
            } else {
                STOCK_OPTIONS.replace("Bytecode yes\n", "Bytecode no\n")
            };
            let stock_outcomes = {
                let (_daemon, socket) = start_verified_stock(&f, &options, version)?;
                cases
                    .iter()
                    .map(|case| stock_outcome(&socket, &case.bytes))
                    .collect::<Vec<_>>()
            };
            let db = Generation::load(&f.config)?;
            assert_eq!(db.version(), version);
            assert!(db.has_archive);
            qualification::take_distinct();
            let mut summary = Summary::default();
            let mut exercised = qualification::Counts::default();
            for (case, stock) in cases.iter().zip(stock_outcomes) {
                let (reported, internal, counts) = qualified_scan(&db, case.bytes.as_slice());
                exercised.logical += counts.logical;
                exercised.pdf_pre += counts.pdf_pre;
                exercised.pdf_parsed += counts.pdf_parsed;
                exercised.pdf_post_dump += counts.pdf_post_dump;
                exercised.pdf_end += counts.pdf_end;
                exercised.pe_all += counts.pe_all;
                exercised.pe_unpacker += counts.pe_unpacker;
                println!(
                    "{version}\tBytecode={enabled}\t{}\tstock={stock:?}\treported={reported:?}\tinternal={internal:?}\tinvocations={counts:?}",
                    case.name
                );
                summary.record(&stock, &internal);
                total.record(&stock, &internal);
                assert_eq!(
                    stock,
                    Outcome::Miss,
                    "{version}: Bytecode={enabled} {} stock",
                    case.name
                );
                assert_eq!(
                    internal,
                    Outcome::Miss,
                    "{version}: Bytecode={enabled} {} internal",
                    case.name
                );
                assert_eq!(
                    reported,
                    Outcome::Incomplete,
                    "{version}: Bytecode={enabled} {} reported",
                    case.name
                );
            }
            let distinct = qualification::take_distinct();
            println!(
                "{version}\tBytecode={enabled}\tsummary={summary:?}\tinvocations={exercised:?}\tdistinct={distinct:?}"
            );
            let (expected_entries, expected_distinct) = if enabled {
                (
                    qualification::Counts {
                        pdf_pre: 40,
                        pdf_parsed: 40,
                        pdf_post_dump: 112,
                        pdf_end: 38,
                        ..qualification::Counts::default()
                    },
                    qualification::DistinctCounts {
                        pdf: 2,
                        ..qualification::DistinctCounts::default()
                    },
                )
            } else {
                (
                    qualification::Counts::default(),
                    qualification::DistinctCounts::default(),
                )
            };
            assert_eq!(exercised, expected_entries, "{version}: Bytecode={enabled}");
            assert_eq!(distinct, expected_distinct, "{version}: Bytecode={enabled}");
        }
    }
    println!("documents total={total:?}");
    assert_eq!(
        total.disagreements + total.errors + total.incomplete + total.skipped,
        0,
        "signed-feed standard document coverage is not qualified"
    );
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and verified archives in BARNACLE_CVD_DIR and one later daily environment path"]
fn signed_pdf_native_stage_receipts_follow_profile() -> io::Result<()> {
    use barnacle::objects::{ReceiptStage, Stage, StageOutcome, StageScope};

    let cases: &[&[u8]] = &[
        include_bytes!("../../../../../tests/fixtures/pdf/open/ordinary.pdf"),
        include_bytes!("../../../../../tests/fixtures/pdf/open/r4.pdf"),
    ];
    let image = pdf_artwork::artwork_page(true)?;
    let later = later_daily_from_env()?;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        for enabled in [true, false] {
            f.config.bytecode = enabled;
            let db = Generation::load(&f.config)?;
            let scope = StageScope::Object("CL_TYPE_PDF");
            for (index, bytes) in cases.iter().enumerate() {
                let mut observed = false;
                let result = db.scan_checked_observed(
                    *bytes,
                    || Ok(()),
                    |result| {
                        observed = true;
                        let evidence = &result.stage_evidence;
                        assert!(evidence.receipts_accounted());
                        let root = evidence.receipts()
                            .find(|receipt| receipt.pattern.root).expect("root receipt");
                        assert_eq!(root.count, 1);
                        assert_eq!(root.pattern.initial_type, "CL_TYPE_PDF");
                        assert_eq!(evidence.count(scope, Stage::PdfInventory, StageOutcome::Returned), 1);
                        assert_eq!(evidence.count(scope, Stage::PdfCrossReference, StageOutcome::Returned), 1);
                        assert!(evidence.count(scope, Stage::PdfStream, StageOutcome::Returned) > 0);
                        assert_eq!(evidence.count(scope, Stage::PdfSecurity, StageOutcome::Returned), index as u64);
                        for (stage, receipt_stage, expected) in [
                            (Stage::PdfHookPre, ReceiptStage::PdfHookPre, enabled),
                            (Stage::PdfHookParsed, ReceiptStage::PdfHookParsed, enabled),
                            (Stage::PdfHookPostDump, ReceiptStage::PdfHookPostDump, enabled),
                            (Stage::PdfHookEnd, ReceiptStage::PdfHookEnd, enabled && index == 1),
                        ] {
                            let count = evidence.count(scope, stage, StageOutcome::Returned);
                            assert_eq!(count > 0, expected);
                            assert_eq!(root.pattern.observations.iter()
                                .filter(|entry| entry.scope == scope && entry.stage == receipt_stage
                                    && entry.outcome == StageOutcome::Returned)
                                .map(|entry| entry.count).sum::<u64>(), count);
                        }
                        println!("{version}: Bytecode={enabled} PDF control {index}: end-phase returns={}",
                            evidence.count(scope, Stage::PdfHookEnd, StageOutcome::Returned));
                    },
                )?;
                assert!(observed);
                assert!(matches!(result, ScanResult::Incomplete));
            }
            let mut observed = false;
            let result = db.scan_checked_observed(
                image.as_slice(),
                || Ok(()),
                |result| {
                    observed = true;
                    let evidence = &result.stage_evidence;
                    assert!(evidence.receipts_accounted());
                    assert_eq!(
                        evidence.count(scope, Stage::PdfHookParsed, StageOutcome::Returned),
                        u64::from(enabled)
                    );
                    assert_eq!(
                        evidence.count(scope, Stage::PdfImage, StageOutcome::Unrecognized),
                        1
                    );
                    assert_eq!(
                        evidence.count(scope, Stage::PdfPrecedence, StageOutcome::Returned),
                        1
                    );
                    for (outcome, count) in [
                        (StageOutcome::Returned, 1),
                        (StageOutcome::Unrecognized, 5),
                        (StageOutcome::Incomplete, 0),
                    ] {
                        assert_eq!(
                            evidence.count(scope, Stage::PdfPhysicalObject, outcome),
                            count,
                            "{version}: Bytecode={enabled} image {outcome:?}",
                        );
                    }
                },
            )?;
            assert!(observed);
            assert!(matches!(result, ScanResult::Incomplete));
            let packed = include_bytes!("../../../../../tests/fixtures/pdf/qpdf-object-stream.pdf");
            let mut observed = false;
            let result = db.scan_checked_observed(
                packed.as_slice(),
                || Ok(()),
                |result| {
                    observed = true;
                    let evidence = &result.stage_evidence;
                    assert!(evidence.receipts_accounted());
                    assert_eq!(
                        evidence.count(scope, Stage::PdfCrossReference, StageOutcome::Returned),
                        1,
                        "{version}: Bytecode={enabled} qpdf cross-reference"
                    );
                    assert_eq!(
                        evidence.count(
                            scope,
                            Stage::PdfPackedDirectory,
                            StageOutcome::Unrecognized
                        ),
                        1,
                        "{version}: Bytecode={enabled} qpdf packed directory"
                    );
                },
            )?;
            assert!(observed);
            assert!(matches!(result, ScanResult::Incomplete));
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires verified archives in BARNACLE_CVD_DIR and one later daily environment path"]
fn signed_pdf_text_budget_receipts() -> io::Result<()> {
    use barnacle::objects::{ReceiptKind, ReceiptStage, Stage, StageOutcome, StageScope};

    const TEXT: &str = "CoverageGate.PdfPage.Text.UNOFFICIAL";
    let page = pdf_page::flate_page(pdf_page::ORDINARY_PAGE_CONTENT)?;
    let budget = (page.len()
        + pdf_page::ORDINARY_PAGE_CONTENT.len()
        + pdf_page::ORDINARY_PAGE_TEXT.len()) as u64;
    let later = later_daily_from_env()?;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.config.objects.alert_exceeds_max = true;
        f.write(
            "page-text.hdb",
            rule(pdf_page::ORDINARY_PAGE_TEXT, "CoverageGate.PdfPage.Text"),
        );
        {
            let options = format!(
                "DisableCache yes\nAlertExceedsMax yes\nMaxScanSize {}\n",
                budget - 1
            );
            let (_daemon, socket) = start_verified_stock(&f, &options, version)?;
            assert_eq!(
                stock::unix_request(&socket, &stock::stream_frame(&page)?)?,
                format!("stream: {} FOUND\0", Limit::MaxScanSize.signature()),
                "{version}"
            );
        }
        let scope = StageScope::Object("CL_TYPE_PDF");
        for (max_scan_size, scan_html, precedence, text_outcome) in [
            (budget, true, false, Some(StageOutcome::Stopped)),
            (budget - 1, true, false, Some(StageOutcome::Incomplete)),
            (budget, false, false, Some(StageOutcome::Stopped)),
            (budget, true, true, None),
        ] {
            f.config.objects.max_scan_size = max_scan_size;
            f.config.objects.scan_html = scan_html;
            f.config.objects.heuristic_scan_precedence = precedence;
            let db = Generation::load(&f.config)?;
            assert!(db.objects.map_normalized_script, "{version:?}");
            let mut observed = false;
            let result = db.scan_checked_observed(
                page.as_slice(),
                || Ok(()),
                |result| {
                    observed = true;
                    assert!(result.stage_evidence.receipts_accounted());
                    assert_eq!(
                        result.limit_reached, scan_html,
                        "{version:?} {max_scan_size}"
                    );
                    assert!(!result.skipped_object && !result.handler_omission);
                    for outcome in [
                        StageOutcome::Stopped,
                        StageOutcome::Incomplete,
                        StageOutcome::Returned,
                        StageOutcome::Unrecognized,
                    ] {
                        assert_eq!(
                            result.stage_evidence.count(scope, Stage::PdfText, outcome),
                            u64::from(text_outcome == Some(outcome))
                        );
                    }
                    let script_limits: u64 = result
                        .stage_evidence
                        .receipts()
                        .filter(|receipt| {
                            !receipt.pattern.root
                                && receipt.pattern.kind == ReceiptKind::Classified
                                && receipt.pattern.initial_type == "CL_TYPE_TEXT_ASCII"
                        })
                        .map(|receipt| {
                            receipt.count
                                * receipt
                                    .pattern
                                    .observations
                                    .iter()
                                    .filter(|entry| {
                                        entry.scope == StageScope::Object("CL_TYPE_TEXT_ASCII")
                                            && entry.stage == ReceiptStage::ScriptNormalization
                                            && entry.outcome == StageOutcome::Incomplete
                                    })
                                    .map(|entry| entry.count)
                                    .sum::<u64>()
                        })
                        .sum();
                    assert_eq!(
                        script_limits,
                        u64::from(scan_html),
                        "{version:?} {max_scan_size}"
                    );
                    // With a verified zero flag word no END hook is pending.
                    // A short text budget leaves the limit for scan finalization.
                    assert_eq!(result.deferred_finding, max_scan_size < budget);
                    let expected = if precedence || max_scan_size < budget {
                        Verdict::Found(Limit::MaxScanSize.signature())
                    } else {
                        Verdict::Found(TEXT.to_owned())
                    };
                    assert_eq!(result.verdict, expected);
                },
            )?;
            assert!(observed);
            assert_eq!(reported(Ok(result)), Outcome::Incomplete);
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires verified archives in BARNACLE_CVD_DIR and one later daily environment path"]
fn signed_ooxml_zip_directory_receipts_follow_profile() -> io::Result<()> {
    use barnacle::objects::{ReceiptStage, Stage, StageOutcome, StageScope};

    let cases: &[(&str, &[u8])] = &[
        (
            "CL_TYPE_OOXML_WORD",
            include_bytes!("../../../../../tests/fixtures/ooxml/report.docx"),
        ),
        (
            "CL_TYPE_OOXML_PPT",
            include_bytes!("../../../../../tests/fixtures/ooxml/report.pptx"),
        ),
        (
            "CL_TYPE_OOXML_XL",
            include_bytes!("../../../../../tests/fixtures/ooxml/report.xlsx"),
        ),
    ];
    let later = later_daily_from_env()?;
    for (daily, version) in [(None, PINNED_VERSION), (Some(&later), LATER_VERSION)] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        f.config.objects.alert_exceeds_max = true;
        let default_max_files = f.config.objects.max_files;
        for (scan_archive, max_files, zip_outcome) in [
            (true, default_max_files, Some(StageOutcome::Returned)),
            (true, 1, Some(StageOutcome::Incomplete)),
            (false, default_max_files, None),
        ] {
            f.config.objects.scan_archive = scan_archive;
            f.config.objects.max_files = max_files;
            let db = Generation::load(&f.config)?;
            assert_eq!(db.version(), version);
            assert!(db.has_archive);
            let capped = max_files == 1;
            for &(file_type, bytes) in cases {
                let context = format!(
                    "{version:?} {file_type}, ScanArchive={scan_archive}, MaxFiles={max_files}"
                );
                let scope = StageScope::Object(file_type);
                let mut observed = false;
                let result = db.scan_checked_observed(
                    bytes,
                    || Ok(()),
                    |result| {
                        observed = true;
                        let evidence = &result.stage_evidence;
                        assert!(evidence.receipts_accounted(), "{context}");
                        let mut roots = evidence.receipts().filter(|receipt| receipt.pattern.root);
                        let root = roots.next().expect("root receipt");
                        assert!(roots.next().is_none(), "{context}");
                        assert_eq!(root.count, 1, "{context}");
                        assert_eq!(root.pattern.initial_type, file_type, "{context}");
                        for (stage, receipt_stage) in [
                            (Stage::ZipDirectory, ReceiptStage::ZipDirectory),
                            (Stage::ZipMembers, ReceiptStage::ZipMembers),
                        ] {
                            let observations: Vec<_> = root
                                .pattern
                                .observations
                                .iter()
                                .filter(|entry| entry.stage == receipt_stage)
                                .map(|entry| (entry.scope, entry.outcome, entry.count))
                                .collect();
                            let expected = zip_outcome.map(|outcome| (scope, outcome, 1));
                            assert_eq!(observations, expected.as_slice(), "{context} {stage:?}");
                            if let Some(outcome) = zip_outcome {
                                assert_eq!(evidence.count(scope, stage, outcome), 1, "{context}");
                            }
                        }
                        let verdict = if capped {
                            Verdict::Found(Limit::MaxFiles.signature())
                        } else {
                            Verdict::Miss
                        };
                        assert_eq!(result.verdict, verdict, "{context}");
                        assert_eq!(result.limit_reached, capped, "{context}");
                        assert_eq!(result.deferred_finding, capped, "{context}");
                    },
                )?;
                assert!(observed, "{context}");
                assert_eq!(reported(Ok(result)), Outcome::Incomplete, "{context}");
                println!("{context}, ZIP directory and members outcomes={zip_outcome:?}");
            }
        }
    }
    Ok(())
}
