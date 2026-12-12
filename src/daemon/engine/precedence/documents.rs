//! Check the ordered scan prefix through an immediate document finding.
use super::{Generation, TraversalResult, coverage};
use barnacle::objects::{
    ReceiptKind,
    ReceiptStage::*,
    ReceiptStep::{self, *},
    ReceiptTerminal,
    StageOutcome::{self, *},
};

pub(super) fn applies(kind: &str) -> bool {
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
}

pub(super) fn permits(generation: &Generation, result: &TraversalResult) -> bool {
    if result.limit_reached
        || result.handler_omission
        || result.skipped_object
        || !coverage::document_profile(
            generation.qualification_identity.as_ref(),
            &generation.temporary_directory,
        )
        || generation.early_raw
        || !generation.disable_cache
    {
        return false;
    }
    let Some((patterns, order)) = result.stage_evidence.ordered_receipts() else {
        return false;
    };
    // A stopping child must be its parent's last child. Each ancestor must propagate
    // that same stop. Validate every earlier map independently, even repeated maps.
    let mut pending = None;
    for (index, frame) in order.iter().enumerate() {
        let pattern = &patterns[usize::from(frame.pattern_index)].pattern;
        let kind = pattern.initial_type;
        if pattern.encountered_types != [kind] || pattern.root != (index + 1 == order.len()) {
            return false;
        }
        let terminal = match pattern.terminal {
            ReceiptTerminal::Returned => Returned,
            ReceiptTerminal::Stopped => Stopped,
            _ => return false,
        };
        let [Map { allowlisted: false }, steps @ ..] = frame.steps.as_slice() else {
            return false;
        };
        let stopping_child = pending.take();
        if let Some(child) = stopping_child
            && (terminal != Stopped
                || steps.iter().rev().find(|step| matches!(step, Child(_))) != Some(&Child(child)))
        {
            return false;
        }
        if terminal == Stopped {
            pending = Some(index as u16);
        }
        let valid = match pattern.kind {
            ReceiptKind::Classified => {
                let [Call(Classification, Returned), calls @ ..] = steps else {
                    return false;
                };
                match kind {
                    "CL_TYPE_MSOLE2" => stopping_child.is_some() && ole(calls),
                    "CL_TYPE_PDF" => stopping_child.is_some() && pdf(calls),
                    "CL_TYPE_OOXML_WORD" | "CL_TYPE_OOXML_XL" | "CL_TYPE_OOXML_PPT"
                    | "CL_TYPE_ZIP" => zip(
                        calls,
                        generation.metadata.has_zip(kind),
                        terminal,
                        stopping_child.is_some(),
                    ),
                    "CL_TYPE_MSCAB" => {
                        stopping_child.is_some()
                            && matches!(calls, [Child(_), Call(BeforeRawDispatch, Stopped)])
                    }
                    _ => ordinary(kind, calls, terminal, stopping_child.is_some()),
                }
            }
            ReceiptKind::Virtual => {
                kind == "CL_TYPE_TEXT_ASCII"
                    && terminal == Returned
                    && matches!(steps, [Call(RawSignatureEvaluation, Returned)])
            }
            ReceiptKind::Embedded => match kind {
                "CL_TYPE_ISHIELD_MSI" => {
                    stopping_child.is_some()
                        && matches!(steps,
                    [prefix @ .., Child(_), Call(EmbeddedHandler, Stopped)] if prefix.iter().all(|s|
                        matches!(s, Child(_) | Call(InstallShieldMemberMinimumSize, Unrecognized))))
                }
                "CL_TYPE_MSEXE" => {
                    terminal == Returned
                        && matches!(steps, [Child(_), Call(EmbeddedHandler, Returned)])
                }
                _ => false,
            },
        };
        if !valid {
            return false;
        }
    }
    pending.is_some()
}

fn ordinary(kind: &str, steps: &[ReceiptStep], terminal: StageOutcome, child_stop: bool) -> bool {
    let text = matches!(
        kind,
        "CL_TYPE_TEXT_ASCII" | "CL_TYPE_TEXT_UTF16LE" | "CL_TYPE_TEXT_UTF16BE"
    );
    if !text
        && !matches!(
            kind,
            "CL_TYPE_MSEXE" | "CL_TYPE_BINARY_DATA" | "CL_TYPE_JPEG"
        )
    {
        return false;
    }
    let [
        Call(BeforeRawDispatch, before),
        Call(RawTypePrepare, Returned),
        rest @ ..,
    ] = steps
    else {
        return false;
    };
    if *before != if text { Unrecognized } else { Returned } {
        return false;
    }
    if terminal == Stopped && !child_stop {
        return matches!(rest, [Call(RawSignatureEvaluation, Stopped)]);
    }
    let [
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        rest @ ..,
    ] = rest
    else {
        return false;
    };
    if child_stop {
        return kind == "CL_TYPE_MSEXE"
            && matches!(
                rest,
                [
                    Child(_),
                    Call(RawTypeDispatch, Stopped),
                    Call(AfterRawDispatch, Stopped)
                ]
            );
    }
    if text {
        return matches!(
            rest,
            [
                Call(RawTypeDispatch, Unrecognized),
                Child(_),
                Call(ScriptNormalization, Returned),
                Call(AfterRawDispatch, Returned)
            ]
        );
    }
    if kind == "CL_TYPE_BINARY_DATA" {
        return matches!(
            rest,
            [
                Call(RawTypeDispatch, Unrecognized),
                Call(AfterRawDispatch, Unrecognized),
                Call(RawSignatureEvaluation, Returned)
            ]
        );
    }
    matches!(rest, [children @ .., Call(RawTypeDispatch, Unrecognized), Call(AfterRawDispatch, Unrecognized)]
        if children.is_empty() || kind == "CL_TYPE_MSEXE" && children.iter().all(|s| matches!(s, Child(_))))
}

fn zip(steps: &[ReceiptStep], metadata: bool, terminal: StageOutcome, child_stop: bool) -> bool {
    let mut steps = steps;
    let mut headers = 0;
    while let [
        Call(ZipCentralMetadata, Returned),
        Call(ZipLocalMetadata, Returned),
        next @ ..,
    ] = steps
    {
        headers += 1;
        steps = next;
    }
    if metadata != (headers != 0) {
        return false;
    }
    let [Call(ZipDirectory, Returned), entries @ ..] = steps else {
        return false;
    };
    let mut entries = entries;
    let mut prior = 0;
    while let [Child(_), Call(ZipMember, Returned), rest @ ..] = entries {
        prior += 1;
        entries = rest;
    }
    if child_stop {
        return (!metadata || prior < headers)
            && matches!(
                entries,
                [
                    Child(_),
                    Call(ZipMember, Stopped),
                    Call(ZipMembers, Stopped),
                    Call(BeforeRawDispatch, Stopped)
                ]
            );
    }
    if metadata && prior != headers {
        return false;
    }
    let [
        Call(ZipMembers, Returned),
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        rest @ ..,
    ] = entries
    else {
        return false;
    };
    match terminal {
        Stopped => matches!(rest, [Call(RawSignatureEvaluation, Stopped)]),
        Returned => matches!(
            rest,
            [
                Call(RawSignatureEvaluation, Returned),
                Call(RawTypeFinish, Returned),
                Call(RawTypeDispatch, Unrecognized),
                Call(AfterRawDispatch, Unrecognized)
            ]
        ),
        _ => false,
    }
}

fn ole(steps: &[ReceiptStep]) -> bool {
    let [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, eligibility),
        rest @ ..,
        Call(BeforeRawDispatch, Stopped),
    ] = steps
    else {
        return false;
    };
    let mut rest = rest;
    let mut survey = 0;
    while let [Call(OleOfficeKind, Returned), next @ ..] = rest {
        survey += 1;
        rest = next;
    }
    let mut streams = 0;
    while let [Child(_), Call(OleStream, Returned), next @ ..] = rest {
        streams += 1;
        rest = next;
    }
    match eligibility {
        Unrecognized => {
            survey > streams
                && matches!(
                    rest,
                    [
                        Child(_),
                        Call(OleStream, Stopped),
                        Call(OlePrecedence, Stopped)
                    ]
                )
        }
        Returned => match rest {
            [
                Child(_),
                Call(OleNativePayload, Stopped),
                Call(OlePrecedence, Stopped),
            ] => survey == 0 && streams == 0,
            [
                Child(_),
                Call(OleNativePayload, Stopped),
                Call(OlePrecedence, Stopped),
                Call(OleTemporaryPass, Stopped),
            ] => survey > 0 && streams > 0,
            [
                Child(_),
                Call(OlePrecedence, Stopped),
                Call(OlePowerPoint, Stopped),
            ]
            | [
                Child(_),
                Call(OlePrecedence, Stopped),
                Call(OlePowerPoint, Stopped),
                Call(OleTemporaryPass, Stopped),
            ] => survey > 0 && streams == 0,
            _ => false,
        },
        _ => false,
    }
}

fn pdf(steps: &[ReceiptStep]) -> bool {
    let [
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(PdfHookPre, Returned),
        Call(PdfInventory, Returned),
        Call(PdfCrossReference, Returned | Incomplete),
        Call(PdfHookParsed, Returned),
        objects @ ..,
        Call(PdfPhysicalObject, Stopped),
        Call(PdfPrecedence, Stopped),
        Call(AfterRawDispatch, Stopped),
    ] = steps
    else {
        return false;
    };
    let mut objects = objects;
    while let [Call(PdfPhysicalObject, Unrecognized), rest @ ..] = objects {
        objects = rest;
    }
    loop {
        let [Child(_), Call(PdfStream, outcome), rest @ ..] = objects else {
            return false;
        };
        if *outcome == Stopped {
            return rest.is_empty();
        }
        let [Call(PdfHookPostDump, Returned), rest @ ..] = rest else {
            return false;
        };
        if *outcome != Returned {
            return false;
        }
        objects = match rest {
            [Child(_), Call(PdfText, Stopped)] => return true,
            [
                Child(_),
                Call(PdfText, Returned),
                Call(PdfPhysicalObject, Returned),
                next @ ..,
            ]
            | [Call(PdfPhysicalObject, Returned), next @ ..] => next,
            _ => return false,
        };
    }
}

#[cfg(test)]
mod tests;
