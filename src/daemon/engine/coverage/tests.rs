use super::*;
use barnacle::objects::{self, ScanRules, StageEvidence};
use std::io::{self, Write};

fn modeled_identity(scratch_root: &Path) -> QualificationIdentity {
    // A test-only identity models the private policy. It is not a verified generation or registry entry.
    let config = Config {
        temporary_directory: scratch_root.to_owned(),
        ..Config::default()
    };
    QualificationIdentity {
        inputs: Inputs::Archives,
        archive_provenance: vec![
            "modeled-main".into(),
            "modeled-daily".into(),
            "modeled-bytecode".into(),
        ],
        build: BuildScope {
            identity: BuildIdentity::ModeledVerified("modeled-build-A"),
            ..BuildScope::current()
        },
        scratch: ScratchBinding::capture(scratch_root).unwrap(),
        report_block_size: Some(4096),
        requested: RequestedProfile::capture(&config, config.pua_policy().unwrap()),
        effective: EffectiveProfile {
            objects: config.objects.clone(),
            dconf_imports: true,
            load_certificates: true,
            certificates_loaded: false,
            phishing_loaded: false,
            file_magic_loaded: false,
            section_hashes_loaded: false,
            import_hashes_loaded: false,
            allowlist_active: false,
            scan_limit: config.objects.max_file_size,
            early_raw: false,
            needs_hashes: false,
            has_hash_rules: false,
        },
    }
}

#[test]
fn workbook_reports_require_the_pinned_stdio_block_size() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let mut identity = modeled_identity(dir.path());
    assert!(workbook_report_profile(Some(&identity)));
    for size in [None, Some(512), Some(8192)] {
        identity.report_block_size = size;
        assert!(!workbook_report_profile(Some(&identity)));
    }
    Ok(())
}

fn observed_receipt(scratch_root: &Path, matcher_result: Verdict) -> io::Result<TraversalResult> {
    observed_receipt_for(scratch_root, b"ordinary inventory note", matcher_result)
}

fn observed_receipt_for(
    scratch_root: &Path,
    bytes: &[u8],
    matcher_result: Verdict,
) -> io::Result<TraversalResult> {
    observe_map(
        scratch_root,
        bytes,
        &Options::default(),
        |_| match &matcher_result {
            Verdict::Found(name) => Verdict::Found(name.clone()),
            Verdict::Incomplete => Verdict::Incomplete,
            _ => Verdict::Miss,
        },
    )
}

fn observe_map(
    scratch_root: &Path,
    bytes: &[u8],
    options: &Options,
    mut visit: impl FnMut(&[u8]) -> Verdict,
) -> io::Result<TraversalResult> {
    objects::scan_with_file_magic_result(
        bytes,
        options,
        scratch_root,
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
        |obj, _| Ok(visit(obj.bytes)),
        || Ok(()),
    )
}

fn modeled_scope(identity: &QualificationIdentity, result: &TraversalResult) -> ApprovedScope {
    // Model an exact receipt separately from the authored policy for the ordinary text fixture.
    ApprovedScope {
        identity: ApprovedIdentity::Modeled(Box::new(identity.clone())),
        scratch_ordering: ScratchOrderingEvidence::ModeledVerified(identity.scratch.clone()),
        root_type: result.root_type.unwrap(),
        encountered_types: result.encountered_types.clone(),
        patterns: result
            .stage_evidence
            .receipts()
            .map(|receipt| ApprovedPattern {
                receipt: receipt.pattern.clone(),
                stages: modeled_text_stages(receipt.pattern.kind),
            })
            .collect(),
    }
}

fn modeled_text_stages(kind: ReceiptKind) -> Vec<StagePolicy> {
    ReceiptStage::OBJECT_STAGES
        .iter()
        .map(|&stage| {
            let disposition = match (kind, stage) {
                (_, ReceiptStage::RawSignatureEvaluation) => StageDisposition::Observed {
                    returned: 1,
                    unrecognized: 0,
                    rationale: "The modeled matcher evaluated the text map or script view.",
                },
                (ReceiptKind::Classified, ReceiptStage::Classification) => {
                    StageDisposition::Observed {
                        returned: 1,
                        unrecognized: 0,
                        rationale: "The built-in classifier identified basic ASCII text.",
                    }
                }
                (
                    ReceiptKind::Classified,
                    ReceiptStage::BeforeRawDispatch | ReceiptStage::RawTypeDispatch,
                ) => StageDisposition::Observed {
                    returned: 0,
                    unrecognized: 1,
                    rationale: "The plain text needs no early parser and has no embedded object.",
                },
                (
                    ReceiptKind::Classified,
                    ReceiptStage::AfterRawDispatch | ReceiptStage::ScriptNormalization,
                ) => StageDisposition::Observed {
                    returned: 1,
                    unrecognized: 0,
                    rationale: "The scanner passed the ordinary text through script normalization.",
                },
                (ReceiptKind::Virtual, _) => StageDisposition::Excluded {
                    rationale: "The script view is match-only and has no classified child or parser.",
                },
                (_, ReceiptStage::RawTypePrepare | ReceiptStage::RawTypeFinish) => {
                    StageDisposition::Excluded {
                        rationale: "The modeled scanner has no file magic table.",
                    }
                }
                _ => StageDisposition::Excluded {
                    rationale: "The modeled plain ASCII note has no container or document format.",
                },
            };
            StagePolicy {
                file_type: "CL_TYPE_TEXT_ASCII",
                stage,
                disposition,
            }
        })
        .collect()
}

#[test]
fn modeled_receipt_scope_does_not_activate_production_clean() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let identity = modeled_identity(root.path());
    let result = observed_receipt(root.path(), Verdict::Miss)?;
    let scope = modeled_scope(&identity, &result);
    assert_eq!(result.verdict, Verdict::Miss);
    assert!(scope.permits(&identity, root.path(), &result));
    assert!(!permits_clean(Some(&identity), root.path(), &result));
    assert!(!permits_clean(None, root.path(), &result));
    Ok(())
}

#[test]
fn matching_scope_cannot_approve_an_unverified_build() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let mut identity = modeled_identity(root.path());
    let result = observed_receipt(root.path(), Verdict::Miss)?;
    identity.build = BuildScope::current();
    assert!(!identity.build.identity.independently_verified());
    // Even a matching scope with modeled scratch evidence must reject this production identity.
    let scope = modeled_scope(&identity, &result);
    assert!(!scope.permits(&identity, root.path(), &result));
    assert!(identity_for_scan(Some(&identity), root.path()).is_none());
    assert!(!permits_clean(Some(&identity), root.path(), &result));
    Ok(())
}

#[test]
fn scratch_binding_and_independent_ordering_evidence_are_both_required() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let scratch = root.path().join("scratch");
    fs::create_dir(&scratch)?;
    let identity = modeled_identity(&scratch);
    let result = observed_receipt(&scratch, Verdict::Miss)?;
    let mut scope = modeled_scope(&identity, &result);
    assert!(scope.permits(&identity, &scratch, &result));

    scope.scratch_ordering = ScratchOrderingEvidence::Unverified;
    assert!(!scope.permits(&identity, &scratch, &result));
    let other = root.path().join("other");
    fs::create_dir(&other)?;
    scope.scratch_ordering =
        ScratchOrderingEvidence::ModeledVerified(ScratchBinding::capture(&other).unwrap());
    assert!(!scope.permits(&identity, &scratch, &result));
    scope.scratch_ordering = ScratchOrderingEvidence::ModeledVerified(identity.scratch.clone());
    assert!(scope.permits(&identity, &scratch, &result));

    // An alternate configured path is not the captured binding, even with the same directory.
    let alias = root.path().join("alias");
    std::os::unix::fs::symlink(&scratch, &alias)?;
    let alternate = ScratchBinding::capture(&alias).unwrap();
    assert_eq!(alternate.device, identity.scratch.device);
    assert_eq!(alternate.inode, identity.scratch.inode);
    assert!(identity_for_scan(Some(&identity), &alias).is_none());
    assert!(!scope.permits(&identity, &alias, &result));

    let missing = root.path().join("missing");
    assert!(ScratchBinding::capture(&missing).is_none());
    assert!(identity_for_scan(Some(&identity), &missing).is_none());
    assert!(!scope.permits(&identity, &missing, &result));

    let admitted = identity_for_scan(Some(&identity), &scratch).unwrap();
    // Keep the old private directory alive to distinguish a replacement at the same path.
    let old = root.path().join("old");
    fs::rename(&scratch, &old)?;
    assert!(!scope.permits(admitted, &scratch, &result));
    fs::create_dir(&scratch)?;
    assert!(identity_for_scan(Some(&identity), &scratch).is_none());
    assert!(!scope.permits(admitted, &scratch, &result));
    Ok(())
}

#[test]
fn clean_gate_requires_exact_identity_and_receipt_patterns() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let identity = modeled_identity(root.path());
    let mut result = observed_receipt(root.path(), Verdict::Miss)?;
    let mut scope = modeled_scope(&identity, &result);
    assert!(scope.permits(&identity, root.path(), &result));

    let mut changed = identity.clone();
    changed.archive_provenance.swap(0, 1);
    assert!(!scope.permits(&changed, root.path(), &result));
    changed = identity.clone();
    changed.requested.pcre.match_limit += 1;
    assert!(!scope.permits(&changed, root.path(), &result));
    changed = identity.clone();
    changed.requested.bytecode_mode = BytecodeMode::ForceInterpreter;
    assert!(!scope.permits(&changed, root.path(), &result));
    changed = identity.clone();
    changed.effective.objects.scan_pdf = !changed.effective.objects.scan_pdf;
    assert!(!scope.permits(&changed, root.path(), &result));
    changed = identity.clone();
    changed.effective.load_certificates = !changed.effective.load_certificates;
    assert!(!scope.permits(&changed, root.path(), &result));
    changed = identity.clone();
    changed.build.candidate_arch = "modeled-other-architecture";
    assert!(!scope.permits(&changed, root.path(), &result));
    changed = identity.clone();
    changed.build.identity = BuildIdentity::ModeledVerified("modeled-build-B");
    assert!(!scope.permits(&changed, root.path(), &result));

    result.encountered_types.push("CL_TYPE_UNQUALIFIED_TEST");
    assert!(!scope.permits(&identity, root.path(), &result));
    result.encountered_types.pop();
    let root_type = result.root_type.take();
    assert!(!scope.permits(&identity, root.path(), &result));
    result.root_type = root_type;

    let index = scope
        .patterns
        .iter()
        .position(|pattern| pattern.receipt.root)
        .unwrap();
    scope.patterns[index].receipt.root = false;
    assert!(!scope.permits(&identity, root.path(), &result));
    scope.patterns[index].receipt.root = true;
    scope.patterns[index].receipt.observations[0].count += 1;
    assert!(!scope.permits(&identity, root.path(), &result));
    scope.patterns[index].receipt.observations[0].count -= 1;
    assert!(scope.permits(&identity, root.path(), &result));
    scope.patterns.pop();
    assert!(!scope.permits(&identity, root.path(), &result));
    scope.patterns.clear();
    result.stage_evidence = StageEvidence::default();
    assert!(!scope.permits(&identity, root.path(), &result));
    Ok(())
}

#[test]
fn exact_receipt_requires_an_explicit_policy_for_absent_stages() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let identity = modeled_identity(root.path());
    let result = observed_receipt(root.path(), Verdict::Miss)?;
    let mut scope = modeled_scope(&identity, &result);
    assert!(scope.permits(&identity, root.path(), &result));

    let stage = ReceiptStage::RawTypePrepare;
    let index = scope.patterns.iter().position(|p| p.receipt.root).unwrap();
    let pattern = &mut scope.patterns[index];
    assert!(
        !pattern
            .receipt
            .observations
            .iter()
            .any(|o| o.stage == stage)
    );
    let slot = pattern
        .stages
        .iter()
        .position(|policy| policy.stage == stage)
        .unwrap();
    pattern.stages[slot].disposition = StageDisposition::Observed {
        returned: 1,
        unrecognized: 0,
        rationale: "This modeled audit requires a file magic preparation call.",
    };
    assert!(!scope.permits(&identity, root.path(), &result));

    scope.patterns[index].stages.remove(slot);
    assert!(!scope.permits(&identity, root.path(), &result));
    scope.patterns[index].stages.push(StagePolicy {
        file_type: "CL_TYPE_TEXT_ASCII",
        stage,
        disposition: StageDisposition::Excluded { rationale: " \n" },
    });
    assert!(!scope.permits(&identity, root.path(), &result));
    Ok(())
}

#[test]
fn stage_policy_rejects_duplicate_or_foreign_pairs() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let result = observed_receipt(root.path(), Verdict::Miss)?;
    let mut scope = modeled_scope(&modeled_identity(root.path()), &result);
    let pattern = scope.patterns.iter_mut().find(|p| p.receipt.root).unwrap();
    assert!(pattern.stages_cover(&pattern.receipt));

    let slot = pattern
        .stages
        .iter()
        .position(|p| p.stage == ReceiptStage::PdfText)
        .unwrap();
    pattern.stages[slot].stage = ReceiptStage::PdfInventory;
    assert!(!pattern.stages_cover(&pattern.receipt));
    pattern.stages[slot].stage = ReceiptStage::Finalization;
    assert!(!pattern.stages_cover(&pattern.receipt));
    pattern.stages[slot].stage = ReceiptStage::PdfText;
    pattern.stages[slot].file_type = "CL_TYPE_UNQUALIFIED_TEST";
    assert!(!pattern.stages_cover(&pattern.receipt));

    pattern.stages[slot].file_type = "CL_TYPE_TEXT_ASCII";
    let mut receipt = pattern.receipt.clone();
    receipt.encountered_types.push("CL_TYPE_PDF");
    assert!(!pattern.stages_cover(&receipt));
    receipt.encountered_types.pop();
    receipt.encountered_types.push("CL_TYPE_TEXT_ASCII");
    assert!(!pattern.stages_cover(&receipt));
    Ok(())
}

#[test]
fn stage_policy_matches_normal_returns_and_reviewed_no_output() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let result = observed_receipt(root.path(), Verdict::Miss)?;
    let mut scope = modeled_scope(&modeled_identity(root.path()), &result);
    let pattern = scope.patterns.iter_mut().find(|p| p.receipt.root).unwrap();
    let stage = ReceiptStage::RawTypeDispatch;
    let slot = pattern
        .stages
        .iter()
        .position(|p| p.stage == stage)
        .unwrap();
    assert!(pattern.stages_cover(&pattern.receipt));
    for (returned, unrecognized, rationale) in [
        (1, 0, "The audit expects a normal return."),
        (0, 0, "No call counts cannot qualify an observation."),
        (0, 2, "The audit requires exactly two no-output calls."),
        (0, 1, " \t"),
        (
            u64::MAX,
            1,
            "Overflowing counts cannot qualify an observation.",
        ),
    ] {
        pattern.stages[slot].disposition = StageDisposition::Observed {
            returned,
            unrecognized,
            rationale,
        };
        assert!(!pattern.stages_cover(&pattern.receipt));
    }
    pattern.stages[slot].disposition = StageDisposition::Excluded {
        rationale: "This modeled audit expects no raw type dispatch.",
    };
    assert!(!pattern.stages_cover(&pattern.receipt));

    let mut receipt = pattern.receipt.clone();
    let index = receipt
        .observations
        .iter()
        .position(|o| o.stage == stage)
        .unwrap();
    let mut normal_return = receipt.observations[index];
    normal_return.outcome = StageOutcome::Returned;
    normal_return.count = 2;
    receipt.observations.push(normal_return);
    pattern.stages[slot].disposition = StageDisposition::Observed {
        returned: 2,
        unrecognized: 1,
        rationale: "The modeled dispatcher returns twice and recognizes no work on one call.",
    };
    assert!(pattern.stages_cover(&receipt));

    let last = receipt.observations.len() - 1;
    receipt.observations.push(normal_return);
    assert!(!pattern.stages_cover(&receipt));
    receipt.observations.pop();
    for count in [0, u64::MAX] {
        receipt.observations[last].count = count;
        assert!(!pattern.stages_cover(&receipt));
    }
    receipt.observations[last] = normal_return;
    for outcome in [StageOutcome::Stopped, StageOutcome::Incomplete] {
        receipt.observations[last].outcome = outcome;
        assert!(!pattern.stages_cover(&receipt));
    }
    receipt.observations[last] = normal_return;
    for stage_scope in [StageScope::Object("CL_TYPE_PDF"), StageScope::Scan] {
        receipt.observations[last].scope = stage_scope;
        assert!(!pattern.stages_cover(&receipt));
    }
    receipt.observations[last] = normal_return;
    receipt.observations[last].stage = ReceiptStage::Finalization;
    assert!(!pattern.stages_cover(&receipt));
    Ok(())
}

#[test]
fn clean_gate_rejects_incomplete_or_stopped_traversal() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let identity = modeled_identity(root.path());
    let mut result = observed_receipt(root.path(), Verdict::Miss)?;
    let scope = modeled_scope(&identity, &result);
    assert!(scope.permits(&identity, root.path(), &result));
    result.verdict = Verdict::Incomplete;
    assert!(!scope.permits(&identity, root.path(), &result));
    result.verdict = Verdict::Miss;
    result.finished = false;
    assert!(!scope.permits(&identity, root.path(), &result));
    result.finished = true;
    result.consumed_stop = true;
    assert!(!scope.permits(&identity, root.path(), &result));
    result.consumed_stop = false;
    result.deferred_finding = true;
    assert!(!scope.permits(&identity, root.path(), &result));
    result.deferred_finding = false;
    result.limit_reached = true;
    assert!(!scope.permits(&identity, root.path(), &result));
    result.limit_reached = false;
    result.handler_omission = true;
    assert!(!scope.permits(&identity, root.path(), &result));
    result.handler_omission = false;
    result.skipped_object = true;
    assert!(!scope.permits(&identity, root.path(), &result));

    for verdict in [Verdict::Incomplete, Verdict::Found("Receipt".to_owned())] {
        let mut stopped = observed_receipt(root.path(), verdict)?;
        let scope = modeled_scope(&identity, &stopped);
        // An incorrect summary cannot override the recorded stop or incomplete disposition.
        stopped.verdict = Verdict::Miss;
        stopped.finished = true;
        stopped.deferred_finding = false;
        assert!(!scope.permits(&identity, root.path(), &stopped));
    }
    Ok(())
}

#[test]
fn each_classified_receipt_requires_one_classification_at_its_initial_type() -> io::Result<()> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(b"ordinary inventory note")?;
    let gzip = encoder.finish()?;
    let root = tempfile::tempdir()?;
    let result = observed_receipt_for(root.path(), &gzip, Verdict::Miss)?;
    let mut child = result
        .stage_evidence
        .receipts()
        .find(|receipt| receipt.pattern.kind == ReceiptKind::Classified && !receipt.pattern.root)
        .unwrap()
        .pattern
        .clone();
    assert!(valid_classification(&child));
    let index = child
        .observations
        .iter()
        .position(|observation| observation.stage == ReceiptStage::Classification)
        .unwrap();
    let classification = child.observations[index];
    child.observations[index].count = 2;
    assert!(!valid_classification(&child));
    child.observations[index] = classification;
    child.observations[index].outcome = StageOutcome::Unrecognized;
    assert!(!valid_classification(&child));
    child.observations[index] = classification;
    child.observations.push(classification);
    assert!(!valid_classification(&child));
    child.observations.pop();
    child.observations.remove(index);
    assert!(!valid_classification(&child));
    Ok(())
}

#[test]
fn archive_only_layout_rejects_extra_entries_and_inactive_local_overlays() -> io::Result<()> {
    // These empty files test directory selection only. They are not loaded as databases.
    let root = tempfile::tempdir()?;
    let mut config = Config {
        database_directory: root.path().to_owned(),
        ..Config::default()
    };
    for name in ["main.cvd", "daily.cvd", "bytecode.cvd"] {
        fs::write(root.path().join(name), b"")?;
    }
    let inputs = super::super::sources(&config)?;
    assert!(archive_inputs_only(&config, &inputs, 3));
    assert!(!archive_inputs_only(&config, &inputs, 2));
    // Extra recognized sources disqualify the identity even if the configuration ignores them.
    fs::write(root.path().join("receipt.hdb"), b"")?;
    assert!(!archive_inputs_only(&config, &inputs, 3));
    config.official_database_only = true;
    let filtered = super::super::sources(&config)?;
    assert_eq!(filtered.len(), 3);
    assert!(!archive_inputs_only(&config, &filtered, 3));
    Ok(())
}

#[test]
fn archive_only_layout_requires_all_three_roles() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let config = Config {
        database_directory: root.path().to_owned(),
        ..Config::default()
    };
    // Duplicate main role and missing bytecode role. These files are never loaded.
    for name in ["main.cvd", "main.cld", "daily.cvd"] {
        fs::write(root.path().join(name), b"")?;
    }
    let inputs = super::super::sources(&config)?;
    assert_eq!(inputs.len(), 3);
    assert!(!archive_inputs_only(&config, &inputs, 3));
    Ok(())
}

#[test]
fn tiny_html_projection_is_accounted_before_the_attachment() -> io::Result<()> {
    let scratch = tempfile::tempdir()?;
    let result = observed_receipt_for(
        scratch.path(),
        b"<html><img src=\"data:text/plain;base64,YXR0YWNobWVudA==\"></html>",
        Verdict::Miss,
    )?;
    assert!(!result.skipped_object);
    assert_eq!(
        result.stage_evidence.count(
            StageScope::Object("CL_TYPE_HTML"),
            Stage::HtmlProjectionMinimumSize,
            StageOutcome::Unrecognized
        ),
        1
    );
    assert!(result.encountered_types.contains(&"CL_TYPE_MAIL"));
    Ok(())
}

use super::super::tests::pe;

fn tar_gzip(members: &[&[u8]]) -> io::Result<Vec<u8>> {
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut tar = tar::Builder::new(encoder);
    for member in members {
        let mut header = tar::Header::new_gnu();
        header.set_size(member.len() as u64);
        header.set_mode(0o600);
        tar.append_data(&mut header, "member", *member)?;
    }
    tar.into_inner()?.finish()
}

fn corpus_identity(scratch: &Path) -> (Config, QualificationIdentity) {
    let config = Config {
        disable_cache: true,
        stream_max_length: 25 << 20,
        ..Config::default()
    };
    let mut identity = modeled_identity(scratch);
    identity.requested = RequestedProfile::capture(&config, PuaPolicy::Disabled);
    identity.archive_provenance = vec![
        "daily.cvd version=28187 flevel=90 sha256=423f7774182bfbc82b50c7796c68a93f8b1817ef7ebbc88d7def444bc2c8f35b".into(),
        "main.cvd version=63 flevel=90 sha256=0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365".into(),
        "bytecode.cvd version=339 flevel=90 sha256=6d4aa01f219e988060fc419f495d07f27e0cdf1a2cccc065971da922c76f7ffb".into(),
    ];
    (config, identity)
}

#[test]
fn document_profile_requires_exact_effective_settings_and_scratch() -> io::Result<()> {
    let scratch = tempfile::tempdir_in("/tmp")?;
    let (_, mut identity) = corpus_identity(scratch.path());
    identity.build.candidate_os = "linux";
    identity.build.candidate_arch = "aarch64";
    identity.effective.objects.map_normalized_script = true;
    identity.effective.certificates_loaded = true;
    identity.effective.phishing_loaded = true;
    identity.effective.file_magic_loaded = true;
    identity.effective.section_hashes_loaded = true;
    identity.effective.allowlist_active = true;
    identity.effective.needs_hashes = true;
    identity.effective.has_hash_rules = true;
    let permits =
        |candidate: &QualificationIdentity| document_profile(Some(candidate), scratch.path());
    assert!(permits(&identity));
    assert!(!document_profile(None, scratch.path()));
    let root = scratch.path().canonicalize()?;
    for (bytes, accepted) in [(159, true), (160, false)] {
        let path = root.join("a".repeat(bytes - root.as_os_str().len() - 1));
        fs::create_dir(&path)?;
        let mut candidate = identity.clone();
        candidate.scratch = ScratchBinding::capture(&path).unwrap();
        assert_eq!(document_profile(Some(&candidate), &path), accepted);
    }
    let mut long_root = scratch.path().to_owned();
    while long_root.as_os_str().len() <= DOCUMENT_ROOT_LIMIT {
        long_root.push(".");
    }
    let mut long = identity.clone();
    long.scratch = ScratchBinding::capture(&long_root).unwrap();
    assert!(long.scratch.matches_current(&long_root));
    assert!(!document_profile(Some(&long), &long_root));
    assert!(!document_profile(Some(&identity), &long_root));
    let deep = scratch.path().join("a".repeat(DOCUMENT_ROOT_LIMIT));
    fs::create_dir(&deep)?;
    let link = scratch.path().join("short");
    std::os::unix::fs::symlink(&deep, &link)?;
    long.scratch = ScratchBinding::capture(&link).unwrap();
    assert!(long.scratch.matches_current(&link));
    assert!(!document_profile(Some(&long), &link));
    assert!(!document_profile(
        Some(&identity),
        tempfile::tempdir_in("/tmp")?.path()
    ));
    for change in [
        |id: &mut QualificationIdentity| id.effective.objects.scan_ole2 = false,
        |id: &mut QualificationIdentity| id.effective.objects.scan_pdf = false,
        |id: &mut QualificationIdentity| id.effective.allowlist_active = false,
        |id: &mut QualificationIdentity| id.effective.early_raw = true,
        |id: &mut QualificationIdentity| id.requested.disable_cache = false,
        |id: &mut QualificationIdentity| id.requested.stream_max_length += 1,
        |id: &mut QualificationIdentity| id.archive_provenance[0].push('x'),
        |id: &mut QualificationIdentity| id.inputs = Inputs::Other,
        |id: &mut QualificationIdentity| id.build.candidate_arch = "other",
    ] {
        let mut changed = identity.clone();
        change(&mut changed);
        assert!(!permits(&changed));
    }
    Ok(())
}

#[test]
fn only_the_verified_tar_sibling_finding_can_survive_a_recursion_denial() -> io::Result<()> {
    let scratch = tempfile::tempdir()?;
    let leaf = pe::benign_pe();
    let mut nested = tar_gzip(&[&leaf])?;
    for _ in 0..6 {
        nested = tar_gzip(&[&nested])?;
    }
    let deep = tar_gzip(&[&nested])?;
    let scan = |members: &[&[u8]], options: &Options| {
        observe_map(scratch.path(), &tar_gzip(members)?, options, |bytes| {
            if bytes == leaf {
                Verdict::Found("Inner".into())
            } else {
                Verdict::Miss
            }
        })
    };
    let (config, mut identity) = corpus_identity(scratch.path());
    let options = Options::default();
    let positive = scan(&[&deep, &nested], &options)?;
    assert_eq!(positive.verdict, Verdict::Found("Inner".into()));
    assert!(positive.limit_reached);
    assert!(!positive.consumed_stop);
    assert!(permits_tar_sibling(Some(&identity), &positive));
    let db = tempfile::tempdir()?;
    fs::write(
        db.path().join("receipt.ndb"),
        "Receipt:0:*:526563656970742e\n",
    )?;
    let generation = super::super::Generation::load(&Config {
        database_directory: db.path().to_owned(),
        ..config
    })?;
    assert!(super::super::precedence::permits_finding(
        &generation,
        &positive
    ));
    for rejected in [
        scan(&[&deep], &options)?,
        scan(&[&deep, &deep, &nested], &options)?,
        scan(&[&deep, b"tiny", &nested], &options)?,
        scan(&[&nested, &deep], &options)?,
    ] {
        assert!(!permits_tar_sibling(Some(&identity), &rejected));
    }
    assert!(!permits_tar_sibling(None, &positive));
    identity.requested.objects.alert_exceeds_max = true;
    assert!(!permits_tar_sibling(Some(&identity), &positive));
    identity.requested.objects.alert_exceeds_max = false;
    identity.requested.disable_cache = false;
    assert!(!permits_tar_sibling(Some(&identity), &positive));
    identity.requested.disable_cache = true;
    identity.archive_provenance[0].push('x');
    assert!(!permits_tar_sibling(Some(&identity), &positive));
    Ok(())
}

#[test]
fn local_receipt_identity_rejects_changed_rules_and_overlays() -> io::Result<()> {
    use super::super::Generation;
    let root = tempfile::tempdir()?;
    let config = Config {
        database_directory: root.path().join("db"),
        temporary_directory: root.path().to_owned(),
        ..Config::default()
    };
    fs::create_dir(&config.database_directory)?;
    let rule = config.database_directory.join("receipt.hdb");
    fs::write(&rule, b"372d30dd2849813ef674855253900679:9:Receipt\n")?;
    let generation = Generation::load(&config)?;
    assert!(generation.qualification_identity.is_some());
    fs::write(&rule, b"372d30dd2849813ef674855253900679:9:Invoice\n")?;
    assert!(
        Generation::reload(&config)?
            .qualification_identity
            .is_none()
    );
    fs::write(&rule, b"372d30dd2849813ef674855253900679:9:Receipt\n")?;
    fs::write(config.database_directory.join("notes.txt"), b"inventory")?;
    assert!(
        Generation::reload(&config)?
            .qualification_identity
            .is_none()
    );
    Ok(())
}

#[test]
fn short_text_scope_requires_the_audited_profile_and_a_single_complete_map() -> io::Result<()> {
    use super::super::{Generation, ScanResult};
    let root = tempfile::tempdir()?;
    let config = Config {
        database_directory: root.path().join("db"),
        temporary_directory: root.path().to_owned(),
        ..Config::default()
    };
    fs::create_dir(&config.database_directory)?;
    fs::write(config.database_directory.join("receipt.hdb"), LOCAL_RECEIPT)?;
    let mut generation = Generation::load(&config)?;
    let scan = |db: &Generation, bytes: &[u8]| db.scan_checked(bytes, || Ok(()));
    assert!(matches!(
        scan(&generation, b"ledger")?,
        ScanResult::Incomplete
    ));

    // Model only the release attestation. Use the actual generation, rules and traversal.
    let identity = generation.qualification_identity.as_mut().unwrap();
    identity.build.identity = BuildIdentity::ModeledVerified("reviewed-release");
    identity.build.candidate_os = "linux";
    identity.build.candidate_arch = "aarch64";
    identity.build.debug_assertions = false;
    identity.build.qualification_instrumentation = false;
    let approved = identity.clone();
    for bytes in [b"ledger".as_slice(), &[b'a'; 64]] {
        assert!(matches!(scan(&generation, bytes)?, ScanResult::Clean));
    }
    assert!(
        matches!(scan(&generation, b"warehouse")?, ScanResult::Found(hit)
        if hit.name == "Receipt.UNOFFICIAL")
    );
    // The raw matcher also declines some lowercase words with reserved markers.
    for bytes in [
        b"Ledger".as_slice(),
        b"an entry",
        &[b'a'; 65],
        b"ledger\n",
        b"xavier",
        b"mimetype",
    ] {
        assert!(matches!(scan(&generation, bytes)?, ScanResult::Incomplete));
    }
    assert!(!short_text(b"short"));

    let directory = root.path();
    let result = observe_map(directory, b"ledger", &generation.objects, |_| Verdict::Miss)?;
    let permits =
        |identity: &QualificationIdentity| permits_clean(Some(identity), directory, &result);
    assert!(permits(&approved));
    let mut changed = approved.clone();
    changed.inputs = Inputs::Archives;
    assert!(!permits(&changed));
    changed = approved.clone();
    changed.archive_provenance.push("daily".into());
    assert!(!permits(&changed));
    changed = approved.clone();
    changed.build.identity = BuildIdentity::Unverified;
    assert!(!permits(&changed));
    changed = approved.clone();
    changed.build.qualification_instrumentation = true;
    assert!(!permits(&changed));
    changed = approved.clone();
    changed.requested.disable_cache = true;
    assert!(!permits(&changed));
    changed = approved.clone();
    changed.effective.allowlist_active = true;
    assert!(!permits(&changed));
    let extra_view = observed_receipt_for(directory, b"ledger", Verdict::Miss)?;
    assert!(!permits_clean(Some(&approved), directory, &extra_view));
    Ok(())
}
