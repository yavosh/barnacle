use super::*;

const TYPE: &str = "CL_TYPE_TEXT_ASCII";
const SCOPE: StageScope = StageScope::Object(TYPE);

fn virtual_frame(evidence: &mut StageEvidence) -> FrameToken {
    evidence.open(ReceiptKind::Virtual, Some(TYPE))
}

fn raw(evidence: &mut StageEvidence) {
    evidence.record(
        SCOPE,
        ReceiptStage::RawSignatureEvaluation,
        StageOutcome::Returned,
    );
}

#[test]
fn office_replay_requires_the_same_nested_document() -> std::io::Result<()> {
    fn open_nested(evidence: &mut StageEvidence) -> FrameToken {
        evidence.open(ReceiptKind::Classified, Some("CL_TYPE_ZIP"));
        evidence.open(ReceiptKind::Classified, Some("CL_TYPE_MSOLE2"))
    }
    let mut first = StageEvidence::default();
    let frame = open_nested(&mut first);
    first.ole_stream_stop(2, false, Some(&mut || true));
    assert!(first.early_office_stop().is_none());
    first.bind_office_map(frame, b"report one", &mut || Ok(()))?;
    let target = first.early_office_stop().unwrap();

    for (bytes, verified) in [(b"report one", true), (b"report two", false)] {
        let mut replay = StageEvidence::replay_office(target);
        let frame = open_nested(&mut replay);
        assert_eq!(replay.ole_last_stream(), Some(2));
        replay.ole_stream_stop(2, true, None);
        assert!(!replay.office_order_verified());
        replay.bind_office_map(frame, bytes, &mut || Ok(()))?;
        assert_eq!(replay.office_order_verified(), verified);
    }

    let mut shifted = StageEvidence::replay_office(target);
    virtual_frame(&mut shifted);
    let frame = open_nested(&mut shifted);
    assert_eq!(shifted.ole_last_stream(), None);
    shifted.ole_stream_stop(2, true, None);
    shifted.bind_office_map(frame, b"report one", &mut || Ok(()))?;
    assert!(!shifted.office_order_verified());
    Ok(())
}

#[test]
fn receipts_group_identical_views_and_preserve_nested_attribution() {
    let mut evidence = StageEvidence::default();
    let root = evidence.open(ReceiptKind::Classified, None);
    evidence.identify(TYPE, true);
    evidence.record(SCOPE, ReceiptStage::Classification, StageOutcome::Returned);
    evidence.encounter("CL_TYPE_PDF");
    for _ in 0..2 {
        let view = virtual_frame(&mut evidence);
        raw(&mut evidence);
        evidence.close(view, ReceiptTerminal::Returned);
    }
    let embedded = evidence.open(ReceiptKind::Embedded, Some("CL_TYPE_ZIP"));
    evidence.record_native(
        Some("CL_TYPE_ZIP"),
        Stage::ZipMember,
        StageOutcome::Returned,
    );
    evidence.close(embedded, ReceiptTerminal::Returned);
    evidence.record_native(
        Some("CL_TYPE_PDF"),
        Stage::PdfInventory,
        StageOutcome::Returned,
    );
    evidence.close(root, ReceiptTerminal::Returned);
    assert!(evidence.receipts_accounted());
    let receipts: Vec<_> = evidence.receipts().collect();
    assert_eq!(receipts.len(), 3);
    assert_eq!(receipts[0].pattern.kind, ReceiptKind::Virtual);
    assert_eq!(receipts[0].count, 2);
    assert_eq!(receipts[0].pattern.encountered_types, [TYPE]);
    assert_eq!(receipts[1].pattern.kind, ReceiptKind::Embedded);
    assert_eq!(
        receipts[1].pattern.observations[0].scope,
        StageScope::Object("CL_TYPE_ZIP")
    );
    let root = &receipts[2].pattern;
    assert!(root.root);
    assert!(root.raw_type_eligible);
    assert!(!receipts[0].pattern.raw_type_eligible);
    assert_eq!(root.encountered_types, [TYPE, "CL_TYPE_PDF"]);
    assert_eq!(root.observations.len(), 2);
    assert!(root.observations.iter().any(|observation| observation.stage
        == ReceiptStage::PdfInventory
        && observation.scope == StageScope::Object("CL_TYPE_PDF")));
    assert_eq!(
        evidence.count(SCOPE, Stage::RawSignatureEvaluation, StageOutcome::Returned),
        2
    );
}

#[test]
fn receipts_fail_accounting_on_unique_pattern_overflow() {
    let mut evidence = StageEvidence::default();
    for n in 0..=MAX_PATTERNS {
        let frame = virtual_frame(&mut evidence);
        for _ in 0..n {
            raw(&mut evidence);
        }
        evidence.close(frame, ReceiptTerminal::Returned);
    }
    assert_eq!(evidence.receipts().count(), MAX_PATTERNS);
    assert!(!evidence.receipts_accounted());
}

#[test]
fn receipts_fail_accounting_on_active_frame_overflow() {
    let mut evidence = StageEvidence::default();
    let frames: Vec<_> = (0..=MAX_ACTIVE_FRAMES)
        .map(|_| virtual_frame(&mut evidence))
        .collect();
    raw(&mut evidence);
    for frame in frames.into_iter().rev() {
        evidence.close(frame, ReceiptTerminal::Returned);
    }
    assert!(evidence.frames.is_empty());
    assert_eq!(evidence.overflow_depth, 0);
    assert_eq!(
        evidence.receipts().next().unwrap().count,
        MAX_ACTIVE_FRAMES as u64
    );
    // The omitted frame's raw return is not misattributed to its parent.
    assert!(
        evidence
            .receipts()
            .next()
            .unwrap()
            .pattern
            .observations
            .is_empty()
    );
    assert!(!evidence.receipts_accounted());
}

#[test]
fn receipts_fail_accounting_on_unmatched_or_unattributed_calls() {
    let mut evidence = StageEvidence::default();
    let frame = virtual_frame(&mut evidence);
    assert!(!evidence.receipts_accounted());
    evidence.close(frame, ReceiptTerminal::Returned);
    assert!(evidence.receipts_accounted());
    let next = virtual_frame(&mut evidence);
    evidence.close(frame, ReceiptTerminal::Returned);
    evidence.close(next, ReceiptTerminal::Returned);
    assert!(!evidence.receipts_accounted());

    let mut evidence = StageEvidence::default();
    raw(&mut evidence);
    assert!(!evidence.receipts_accounted());

    let mut evidence = StageEvidence::default();
    let missing = evidence.open(ReceiptKind::Classified, None);
    evidence.close(missing, ReceiptTerminal::Error);
    assert!(!evidence.receipts_accounted());

    let mut evidence = StageEvidence::default();
    let frame = virtual_frame(&mut evidence);
    evidence.record(
        StageScope::Object("CL_TYPE_ZIP"),
        ReceiptStage::RawSignatureEvaluation,
        StageOutcome::Returned,
    );
    evidence.close(frame, ReceiptTerminal::Returned);
    assert!(!evidence.receipts_accounted());
}

#[test]
fn receipts_fail_accounting_on_counter_overflow() {
    let mut evidence = StageEvidence::default();
    let frame = virtual_frame(&mut evidence);
    raw(&mut evidence);
    evidence.close(frame, ReceiptTerminal::Returned);
    evidence.receipts[0].count = u64::MAX;
    let frame = virtual_frame(&mut evidence);
    raw(&mut evidence);
    evidence.close(frame, ReceiptTerminal::Returned);
    assert_eq!(evidence.receipts[0].count, u64::MAX);
    assert!(!evidence.receipts_accounted());

    let mut evidence = StageEvidence::default();
    let frame = virtual_frame(&mut evidence);
    evidence.counts.insert(
        (SCOPE, Stage::RawSignatureEvaluation, StageOutcome::Returned),
        u64::MAX,
    );
    raw(&mut evidence);
    evidence.close(frame, ReceiptTerminal::Returned);
    assert_eq!(
        evidence.count(SCOPE, Stage::RawSignatureEvaluation, StageOutcome::Returned),
        u64::MAX
    );
    assert!(!evidence.receipts_accounted());
}

#[test]
fn receipts_account_for_each_aggregate_object_return() {
    let mut evidence = StageEvidence::default();
    for _ in 0..2 {
        let frame = virtual_frame(&mut evidence);
        for stage in [
            ReceiptStage::RawTypePrepare,
            ReceiptStage::RawTypeFinish,
            ReceiptStage::RawTypeDispatch,
        ] {
            evidence.record(SCOPE, stage, StageOutcome::Returned);
        }
        evidence.close(frame, ReceiptTerminal::Returned);
    }
    evidence.record(
        StageScope::Scan,
        ReceiptStage::Finalization,
        StageOutcome::Returned,
    );
    assert!(evidence.receipts_accounted());
    assert_eq!(
        evidence.count(SCOPE, Stage::RawTypeRecognition, StageOutcome::Returned),
        6
    );
    assert_eq!(evidence.receipts[0].pattern.observations.len(), 3);
    // A lost observation must invalidate accounting, even without a latched error.
    evidence.receipts[0].pattern.observations.pop();
    assert!(!evidence.receipts_accounted());
}

#[test]
fn receipts_reject_ambiguous_native_layer_attribution() {
    for actual in [None, Some("CL_TYPE_ZIP")] {
        let mut evidence = StageEvidence::default();
        let frame = virtual_frame(&mut evidence);
        evidence.record_native(actual, Stage::ZipMember, StageOutcome::Returned);
        evidence.close(frame, ReceiptTerminal::Returned);
        assert!(!evidence.receipts_accounted());
    }
}

#[test]
fn ordered_receipts_preserve_identical_children_and_policy_order() {
    use ReceiptStep::*;
    let mut evidence = StageEvidence::default();
    let root = evidence.open(ReceiptKind::Classified, None);
    evidence.map_policy(false);
    evidence.identify(TYPE, true);
    evidence.record(SCOPE, ReceiptStage::Classification, StageOutcome::Returned);
    for allowlisted in [true, false] {
        let frame = virtual_frame(&mut evidence);
        evidence.map_policy(allowlisted);
        raw(&mut evidence);
        evidence.close(frame, ReceiptTerminal::Returned);
        raw(&mut evidence);
    }
    evidence.close(root, ReceiptTerminal::Returned);
    let (patterns, order) = evidence.ordered_receipts().unwrap();
    assert_eq!(patterns.len(), 2);
    assert_eq!(patterns[0].count, 2);
    assert_eq!(order.len(), 3);
    assert_eq!(order[0].pattern_index, order[1].pattern_index);
    assert_eq!(order[0].steps[0], Map { allowlisted: true });
    assert_eq!(order[1].steps[0], Map { allowlisted: false });
    let matched = Call(ReceiptStage::RawSignatureEvaluation, StageOutcome::Returned);
    assert_eq!(
        order[2].steps,
        [
            Map { allowlisted: false },
            Call(ReceiptStage::Classification, StageOutcome::Returned),
            Child(0),
            matched,
            Child(1),
            matched
        ]
    );
}

#[test]
fn ordered_receipt_budget_never_accepts_a_partial_trace() {
    let mut evidence = StageEvidence::default();
    let frame = virtual_frame(&mut evidence);
    for _ in 0..MAX_ORDER_STEPS {
        raw(&mut evidence);
    }
    evidence.close(frame, ReceiptTerminal::Returned);
    assert!(evidence.receipts_accounted());
    assert!(evidence.ordered_receipts().is_none());
}
