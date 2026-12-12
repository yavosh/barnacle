//! Evidence required before publishing an immediate finding from an archive generation.
use super::{Generation, TraversalResult, Verdict, coverage};
use barnacle::objects::{
    ReceiptKind, ReceiptPattern, ReceiptStage, ReceiptTerminal, StageOutcome, StageScope,
};

pub(super) fn permits_finding(generation: &Generation, result: &TraversalResult) -> bool {
    let evidence = &result.stage_evidence;
    if !matches!(result.verdict, Verdict::Found(_))
        || result.deferred_finding
        || result.consumed_stop
        || !evidence.receipts_accounted()
        || evidence.entries().any(|entry| {
            entry.scope == StageScope::Scan
                || entry.outcome == StageOutcome::Incomplete
                || entry.count == u64::MAX
        })
    {
        return false;
    }

    // The audit has no independent precedence proof for these parsers, even on a normal return.
    // Check the whole visited prefix, including earlier siblings and reclassified views.
    if result.encountered_types.iter().any(|&kind| {
        matches!(
            kind,
            "CL_TYPE_PDF"
                | "CL_TYPE_XDP"
                | "CL_TYPE_MSOLE2"
                | "CL_TYPE_HWPOLE2"
                | "CL_TYPE_XML_WORD"
                | "CL_TYPE_XML_XL"
                | "CL_TYPE_XML_HWP"
        ) || kind.starts_with("CL_TYPE_OOXML_")
    }) {
        return false;
    }

    let mut root = false;
    for receipt in evidence.receipts() {
        let pattern = &receipt.pattern;
        if receipt.count == 0
            || receipt.count == u64::MAX
            || !pattern.encountered_types.contains(&pattern.initial_type)
            || pattern
                .encountered_types
                .iter()
                .any(|kind| !result.encountered_types.contains(kind))
            || !coverage::valid_classification(pattern)
            || !has_required_calls(generation, pattern)
        {
            return false;
        }
        if pattern.root {
            if root
                || receipt.count != 1
                || pattern.kind != ReceiptKind::Classified
                || pattern.terminal != ReceiptTerminal::Stopped
                || result.root_type != Some(pattern.initial_type)
            {
                return false;
            }
            root = true;
        }
    }
    root && result.encountered_types.iter().all(|kind| {
        evidence
            .receipts()
            .any(|receipt| receipt.pattern.encountered_types.contains(kind))
    })
}

fn has_required_calls(generation: &Generation, pattern: &ReceiptPattern) -> bool {
    let stopped = match pattern.terminal {
        ReceiptTerminal::Stopped => true,
        ReceiptTerminal::Returned => false,
        _ => return false,
    };
    let observed = |stage, stop| {
        pattern.observations.iter().any(|entry| {
            entry.scope == StageScope::Object(pattern.initial_type)
                && entry.stage == stage
                && (entry.outcome == StageOutcome::Stopped) == stop
        })
    };
    let raw = ReceiptStage::RawSignatureEvaluation;
    let before = ReceiptStage::BeforeRawDispatch;
    let after = ReceiptStage::AfterRawDispatch;
    match pattern.kind {
        ReceiptKind::Virtual => observed(raw, stopped),
        ReceiptKind::Embedded => observed(ReceiptStage::EmbeddedHandler, stopped),
        ReceiptKind::Classified => {
            if generation.early_raw {
                if stopped && observed(raw, true) {
                    return true;
                }
                if !observed(raw, false) {
                    return false;
                }
            }
            if stopped && observed(before, true) {
                return true;
            }
            if !observed(before, false) {
                return false;
            }
            if !generation.early_raw {
                let html = generation.objects.scan_html && pattern.initial_type == "CL_TYPE_HTML";
                let raw_stop = stopped && observed(raw, true);
                if pattern.raw_type_eligible
                    && !html
                    && !has_raw_recognition(generation, pattern, raw_stop && !observed(raw, false))
                {
                    return false;
                }
                if raw_stop {
                    return true;
                }
                if !html && !observed(raw, false) {
                    return false;
                }
            }
            observed(after, stopped)
        }
    }
}

fn has_raw_recognition(
    generation: &Generation,
    pattern: &ReceiptPattern,
    stopped_at_match: bool,
) -> bool {
    let outcome = |stage| {
        pattern
            .observations
            .iter()
            .find(|entry| {
                entry.scope == StageScope::Object(pattern.initial_type) && entry.stage == stage
            })
            .map(|entry| entry.outcome)
    };
    let prepare = generation.file_magic.as_ref().map(|magic| {
        if magic.has_patterns() {
            StageOutcome::Returned
        } else {
            StageOutcome::Unrecognized
        }
    });
    // A first-pass raw winner stops before the prepared recognizer can finish.
    let finish = prepare == Some(StageOutcome::Returned) && !stopped_at_match;
    outcome(ReceiptStage::RawTypePrepare) == prepare
        && outcome(ReceiptStage::RawTypeFinish) == finish.then_some(StageOutcome::Returned)
        && outcome(ReceiptStage::RawTypeDispatch).is_some() != stopped_at_match
}
