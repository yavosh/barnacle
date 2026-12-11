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

fn observed_receipt(scratch_root: &Path, matcher_result: Verdict) -> io::Result<TraversalResult> {
    observed_receipt_for(scratch_root, b"ordinary inventory note", matcher_result)
}

fn observed_receipt_for(
    scratch_root: &Path,
    bytes: &[u8],
    matcher_result: Verdict,
) -> io::Result<TraversalResult> {
    objects::scan_with_file_magic_result(
        bytes,
        &Options::default(),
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
        |_, _| {
            Ok(match &matcher_result {
                Verdict::Found(name) => Verdict::Found(name.clone()),
                Verdict::Incomplete => Verdict::Incomplete,
                _ => Verdict::Miss,
            })
        },
        || Ok(()),
    )
}

fn modeled_scope(identity: &QualificationIdentity, result: &TraversalResult) -> ApprovedScope {
    // Only this test models an approval from observed patterns. Real approval requires a stage audit.
    ApprovedScope {
        identity: identity.clone(),
        scratch_ordering: ScratchOrderingEvidence::ModeledVerified(identity.scratch.clone()),
        root_type: result.root_type.unwrap(),
        encountered_types: result.encountered_types.clone(),
        patterns: result
            .stage_evidence
            .receipts()
            .map(|receipt| receipt.pattern.clone())
            .collect(),
    }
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
        .position(|pattern| pattern.root)
        .unwrap();
    scope.patterns[index].root = false;
    assert!(!scope.permits(&identity, root.path(), &result));
    scope.patterns[index].root = true;
    scope.patterns[index].observations[0].count += 1;
    assert!(!scope.permits(&identity, root.path(), &result));
    scope.patterns[index].observations[0].count -= 1;
    assert!(scope.permits(&identity, root.path(), &result));
    scope.patterns.pop();
    assert!(!scope.permits(&identity, root.path(), &result));
    scope.patterns.clear();
    result.stage_evidence = StageEvidence::default();
    assert!(!scope.permits(&identity, root.path(), &result));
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
