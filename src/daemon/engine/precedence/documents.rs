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
    // Each ancestor must propagate its last child's stop. A verified Office
    // replay can also have earlier raw stops with the same signature.
    let mut pending = None;
    let mut agreements = 0usize;
    // A generic virtual map is admissible only as the report of its own workbook.
    let mut workbook_report = None;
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
        if frame.office_agreement {
            if terminal != Stopped
                || stopping_child.is_some()
                || pattern.kind != ReceiptKind::Classified
                || !matches!(kind, "CL_TYPE_BINARY_DATA" | "CL_TYPE_TEXT_ASCII")
                || !result.stage_evidence.office_order_verified()
            {
                return false;
            }
            agreements += 1;
        } else if terminal == Stopped {
            pending = Some(index as u16);
        }
        let valid = match pattern.kind {
            ReceiptKind::Classified => {
                let [Call(Classification, Returned), calls @ ..] = steps else {
                    return false;
                };
                let classified = |id: u16| {
                    let frame = order[..index].get(usize::from(id))?;
                    let child = &patterns[usize::from(frame.pattern_index)].pattern;
                    (child.kind == ReceiptKind::Classified).then_some(child.initial_type)
                };
                let is_jpeg = |id| classified(id) == Some("CL_TYPE_JPEG");
                match kind {
                    "CL_TYPE_MSOLE2" => {
                        if terminal == Stopped && stopping_child.is_none() {
                            return false;
                        }
                        if let Some(report) = workbook_report.take() {
                            drawing(calls, terminal, report, is_jpeg)
                        } else {
                            let raw_walk = calls.contains(&Call(OleTemporaryPass, Returned))
                                || calls.contains(&Call(OleTemporaryPass, Stopped))
                                    && calls.contains(&Call(OleStream, Stopped));
                            let mut accounted = 0;
                            let valid = ole(calls, terminal, |id| {
                                let agreed = order[..index]
                                    .get(usize::from(id))
                                    .is_some_and(|child| child.office_agreement);
                                accounted += usize::from(agreed);
                                agreed
                            });
                            if accounted != agreements {
                                return false;
                            }
                            agreements = 0;
                            valid
                                && (!raw_walk
                                    || calls.iter().all(|step| {
                                        let Child(id) = step else { return true };
                                        matches!(
                                            classified(*id),
                                            Some("CL_TYPE_BINARY_DATA" | "CL_TYPE_TEXT_ASCII")
                                        )
                                    }))
                        }
                    }
                    "CL_TYPE_PDF" => {
                        (terminal == Returned || stopping_child.is_some())
                            && pdf(calls, terminal, is_jpeg)
                    }
                    "CL_TYPE_OOXML_WORD" | "CL_TYPE_OOXML_XL" | "CL_TYPE_OOXML_PPT"
                    | "CL_TYPE_ZIP" => zip(
                        calls,
                        generation.metadata.has_zip(kind),
                        terminal,
                        stopping_child.is_some(),
                        (kind != "CL_TYPE_ZIP").then_some(|child: u16, step: ReceiptStep| {
                            let Some(frame) = order[..index].get(usize::from(child)) else {
                                return false;
                            };
                            let child = &patterns[usize::from(frame.pattern_index)].pattern;
                            child.kind == ReceiptKind::Embedded
                                && child.initial_type == "CL_TYPE_ZIP"
                                && frame.steps.contains(&step)
                        }),
                    ),
                    "CL_TYPE_MSCAB" => {
                        stopping_child.is_some()
                            && matches!(calls, [Child(_), Call(BeforeRawDispatch, Stopped)])
                    }
                    _ => ordinary(kind, calls, terminal, stopping_child.is_some()),
                }
            }
            ReceiptKind::Virtual => {
                matches!(steps, [Call(RawSignatureEvaluation, outcome)] if *outcome == terminal)
                    && match kind {
                        "CL_TYPE_TEXT_ASCII" => terminal == Returned,
                        "CL_TYPE_ANY" => {
                            coverage::workbook_report_profile(
                                generation.qualification_identity.as_ref(),
                            ) && workbook_report.replace((index as u16, terminal)).is_none()
                        }
                        _ => false,
                    }
            }
            ReceiptKind::Embedded => match kind {
                "CL_TYPE_ZIP" => {
                    terminal == Returned && embedded_zip(steps, generation.metadata.has_zip(kind))
                }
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
    pending.is_some() && workbook_report.is_none() && agreements == 0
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

fn embedded_zip(steps: &[ReceiptStep], metadata: bool) -> bool {
    let steps = if metadata {
        let [Call(ZipLocalMetadata, Returned), rest @ ..] = steps else {
            return false;
        };
        rest
    } else {
        steps
    };
    matches!(
        steps,
        [
            ZipHeader {
                descriptor: false,
                ..
            },
            Call(ZipLocalHeader, Returned),
            Child(_),
            Call(ZipMember, Returned),
            Call(EmbeddedHandler, Returned)
        ] | [
            ZipHeader {
                descriptor: false,
                ..
            },
            Call(ZipLocalHeader, Returned),
            Call(ZipMember, Unrecognized),
            Call(EmbeddedHandler, Returned)
        ] | [
            ZipHeader {
                descriptor: true,
                ..
            },
            Call(ZipLocalHeader, Unrecognized),
            Call(EmbeddedHandler, Returned)
        ]
    )
}

// The ledger closes each child before visiting its sibling. A repeated
// index cannot establish that a second visit completed.
fn ordered_children(steps: &[ReceiptStep]) -> bool {
    steps
        .iter()
        .filter_map(|step| match step {
            Child(index) => Some(*index),
            _ => None,
        })
        .is_sorted_by(|left, right| left < right)
}

fn zip(
    steps: &[ReceiptStep],
    metadata: bool,
    terminal: StageOutcome,
    child_stop: bool,
    office_suffix: Option<impl Fn(u16, ReceiptStep) -> bool>,
) -> bool {
    if !ordered_children(steps) {
        return false;
    }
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
    let mut remaining = entries;
    let mut prior = 0;
    let mut previous_offset = None;
    while !matches!(remaining, [Call(ZipMembers, _), ..]) {
        if office_suffix.is_some() {
            let [ZipHeader { offset, .. }, next @ ..] = remaining else {
                return false;
            };
            if previous_offset.map_or(*offset != 0, |previous| *offset <= previous) {
                return false;
            }
            previous_offset = Some(*offset);
            // The ZIP reader verifies the size and integrity of members under
            // six bytes before recording that stock admits no child.
            if let [Call(ZipMember, Unrecognized), rest @ ..] = next {
                prior += 1;
                remaining = rest;
                continue;
            }
            remaining = next;
        }
        let [Child(_), Call(ZipMember, outcome), next @ ..] = remaining else {
            return false;
        };
        if *outcome != Returned {
            return child_stop
                && *outcome == Stopped
                && (!metadata || prior < headers)
                && matches!(
                    next,
                    [Call(ZipMembers, Stopped), Call(BeforeRawDispatch, Stopped)]
                );
        }
        prior += 1;
        remaining = next;
    }
    if child_stop {
        return false;
    }
    if metadata && prior != headers {
        return false;
    }
    let [
        Call(ZipMembers, Returned),
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        rest @ ..,
    ] = remaining
    else {
        return false;
    };
    if terminal == Stopped {
        return matches!(rest, [Call(RawSignatureEvaluation, Stopped)]);
    }
    let [
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        raw @ ..,
        Call(RawTypeDispatch, Unrecognized),
        Call(AfterRawDispatch, Unrecognized),
    ] = rest
    else {
        return false;
    };
    let Some(office_suffix) = office_suffix else {
        return raw.is_empty();
    };
    // Under the pinned Office profile, the offset-zero header stays on the
    // original map. Each later local header gets a single embedded ZIP pass.
    let [Call(ZipCandidate, Unrecognized), suffixes @ ..] = raw else {
        return false;
    };
    let (visits, tail) = suffixes.as_chunks::<3>();
    let primary = &entries[..entries.len() - remaining.len()];
    if !tail.is_empty() || visits.len() + 1 != prior {
        return false;
    }
    let members = primary.split_inclusive(|step| matches!(step, Call(ZipMember, _)));
    visits.iter().zip(members.skip(1)).all(|(visit, member)| {
        let [
            Call(ZipCandidate, Returned),
            Child(child),
            Call(ZipEmbedded, Returned),
        ] = visit
        else {
            return false;
        };
        let [header @ ZipHeader { descriptor, .. }, .., admission] = member else {
            return false;
        };
        // Stock skips descriptor-only suffixes after their local metadata.
        office_suffix(*child, *header) && (*descriptor || office_suffix(*child, *admission))
    })
}

fn ole_return(steps: &[ReceiptStep]) -> bool {
    matches!(
        steps,
        [
            Call(OlePrecedence, Returned),
            Call(BeforeRawDispatch, Returned),
            Call(RawTypePrepare, Returned),
            Call(RawSignatureEvaluation, Returned),
            Call(RawTypeFinish, Returned),
            Call(RawTypeDispatch, Unrecognized),
            Call(AfterRawDispatch, Unrecognized),
        ]
    )
}

fn drawing(
    steps: &[ReceiptStep],
    terminal: StageOutcome,
    report: (u16, StageOutcome),
    is_jpeg: impl Fn(u16) -> bool,
) -> bool {
    let [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, Unrecognized),
        Call(OleWorkbookSurvey, Returned),
        Call(OleOfficeKind, Returned),
        Child(id),
        Call(OleWorkbookReport, outcome),
        rest @ ..,
    ] = steps
    else {
        return false;
    };
    let mut rest = rest;
    if (*id, *outcome) != report || !ordered_children(steps) {
        return false;
    }
    if *outcome == Stopped {
        return terminal == Stopped
            && matches!(
                rest,
                [
                    Call(OleWorkbookPass, Stopped),
                    Call(OlePrecedence, Stopped),
                    Call(BeforeRawDispatch, Stopped)
                ]
            );
    }
    if *outcome != Returned {
        return false;
    }
    loop {
        let [Child(image), Call(OleWorkbookImage, outcome), next @ ..] = rest else {
            return false;
        };
        if !is_jpeg(*image) {
            return false;
        }
        if let [Call(OleWorkbookPass, pass), tail @ ..] = next {
            return *outcome == terminal
                && *pass == terminal
                && match terminal {
                    Returned => ole_return(tail),
                    Stopped => matches!(
                        tail,
                        [
                            Call(OlePrecedence, Stopped),
                            Call(BeforeRawDispatch, Stopped)
                        ]
                    ),
                    _ => false,
                };
        }
        if *outcome != Returned {
            return false;
        }
        rest = next;
    }
}

// A short copy qualifies only for one root Package. An empty copy admits
// no child. Otherwise the retained blocks must be scanned before the raw stream.
fn short_package(steps: &[ReceiptStep], terminal: StageOutcome) -> bool {
    let raw = match steps {
        [
            Call(OlePackageShortCopy, Unrecognized),
            Call(OleNativePayload, Unrecognized),
            rest @ ..,
        ]
        | [
            Call(OlePackageShortCopy, Returned),
            Child(_),
            Call(OleNativePayload, Returned),
            rest @ ..,
        ] => rest,
        [
            Call(OlePackageShortCopy, Returned),
            Child(_),
            Call(OleNativePayload, Stopped),
            Call(OlePrecedence, Stopped),
            Call(BeforeRawDispatch, Stopped),
        ] => return terminal == Stopped,
        _ => return false,
    };
    let [
        Call(OleOfficeKind, Returned),
        Child(_),
        Call(OleStream, outcome),
        rest @ ..,
    ] = raw
    else {
        return false;
    };
    *outcome == terminal
        && match terminal {
            Returned => ole_return(rest),
            Stopped => matches!(
                rest,
                [
                    Call(OlePrecedence, Stopped),
                    Call(OleTemporaryPass, Stopped),
                    Call(BeforeRawDispatch, Stopped),
                ]
            ),
            _ => false,
        }
}

fn ole(steps: &[ReceiptStep], terminal: StageOutcome, mut agreed: impl FnMut(u16) -> bool) -> bool {
    if !ordered_children(steps) {
        return false;
    }
    let [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, eligibility),
        rest @ ..,
    ] = steps
    else {
        return false;
    };
    if !matches!(eligibility, Returned | Unrecognized) {
        return false;
    }
    let temporary = *eligibility == Returned;
    if matches!(rest.first(), Some(Call(OlePackageShortCopy, _))) {
        return temporary && short_package(rest, terminal);
    }
    let mut rest = rest;
    let payload = if temporary && let [Child(_), Call(OleNativePayload, Returned), next @ ..] = rest
    {
        rest = next;
        true
    } else {
        false
    };
    // Stock surveys workbooks before the temporary project and Word readers.
    // These workbooks must also qualify for the later raw directory walk.
    let mut workbooks = 0;
    let readers = temporary && !payload;
    if readers {
        while let [
            Call(OleWorkbookSurvey, Returned),
            Call(OleTemporaryWorkbook, Returned),
            Call(OleOfficeKind, Returned),
            next @ ..,
        ] = rest
        {
            workbooks += 1;
            rest = next;
        }
    }
    let mut survey = workbooks;
    let mut raw_only = workbooks > 0;
    if readers {
        for reader in [OleVbaProject, OleWordBasic] {
            if let [
                Call(stage, Unrecognized),
                Call(OleOfficeKind, Unrecognized),
                next @ ..,
            ] = rest
                && *stage == reader
            {
                raw_only = true;
                survey += 1;
                rest = next;
            }
        }
    }
    loop {
        rest = match rest {
            [
                Call(OleWorkbookSurvey, Returned),
                Call(OleOfficeKind, Returned),
                next @ ..,
            ] if !temporary => next,
            [Call(OleOfficeKind, Returned), next @ ..] => next,
            _ => break,
        };
        survey += 1;
    }
    // A project or Word stream must select the temporary pass. The directory
    // reader runs last, even if its stream precedes the selector in the file.
    if workbooks > 0 && survey == workbooks {
        return false;
    }
    if readers
        && survey > 0
        && let [
            Call(OleVbaDirectory, Unrecognized),
            Call(OleOfficeKind, Unrecognized),
            next @ ..,
        ] = rest
    {
        raw_only = true;
        survey += 1;
        rest = next;
    }
    let mut streams = 0;
    let mut repeated = false;
    while let [Child(id), Call(OleStream, outcome), next @ ..] = rest {
        if *outcome == Stopped && temporary && terminal == Stopped && agreed(*id) {
            repeated = true;
        } else if *outcome != Returned {
            break;
        }
        streams += 1;
        rest = next;
    }
    if terminal == Returned {
        if temporary && streams > 1 {
            let [Call(OleTemporaryPass, Returned), next @ ..] = rest else {
                return false;
            };
            rest = next;
        }
        return streams > 0 && streams == survey && ole_return(rest);
    }
    let [rest @ .., Call(BeforeRawDispatch, Stopped)] = rest else {
        return false;
    };
    // Every raw stream must return or agree with the original winner.
    // The original winner must stop last, after any Package payload.
    if temporary
        && matches!(
            rest,
            [
                Child(_),
                Call(OleStream, Stopped),
                Call(OlePrecedence, Stopped),
                Call(OleTemporaryPass, Stopped),
            ]
        )
    {
        return survey == streams + 1;
    }
    if repeated || payload || raw_only {
        return false;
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

fn pdf(steps: &[ReceiptStep], terminal: StageOutcome, is_jpeg: impl Fn(u16) -> bool) -> bool {
    if !ordered_children(steps) {
        return false;
    }
    let [
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(PdfHookPre, Returned),
        discovery @ ..,
        Call(PdfPrecedence, proof),
        Call(AfterRawDispatch, dispatch),
    ] = steps
    else {
        return false;
    };
    if *proof != terminal || *dispatch != terminal {
        return false;
    }
    let (encrypted, discovery) = match discovery {
        [Call(PdfSecurity, Returned), next @ ..] => (true, next),
        _ => (false, discovery),
    };
    let [Call(PdfInventory, Returned), discovery @ ..] = discovery else {
        return false;
    };
    let (packed_aes, discovery) = match discovery {
        [Call(PdfEncryptedDirectory, Returned), next @ ..] if encrypted => (true, next),
        _ => (false, discovery),
    };
    let [
        Call(PdfCrossReference, xref),
        Call(PdfHookParsed, Returned),
        body @ ..,
    ] = discovery
    else {
        return false;
    };
    let body = match (xref, body) {
        (Returned, body) => body,
        (Incomplete, [Call(PdfPhysicalOrder, Returned), rest @ ..]) if !encrypted => rest,
        _ => return false,
    };
    let classic = !encrypted
        && *xref == Returned
        && !matches!(body.first(), Some(Call(PdfPackedDirectory, _)));
    // Stock counts the DCT filter names separately, so a DCT image requires END.
    let needs_end = encrypted || body.contains(&Call(PdfImage, Returned));
    let mut objects = match (terminal, needs_end, body) {
        (Returned, false, [objects @ .., Call(PdfHookEnd, Unrecognized)]) => objects,
        (Returned, true, [objects @ .., Call(PdfHookEnd, Returned)]) => objects,
        (Stopped, _, objects) => objects,
        _ => return false,
    };
    if packed_aes {
        return encrypted_packed(objects, terminal);
    }
    if let [
        Call(PdfPackedDirectory, mode @ (Unrecognized | Returned)),
        rest @ ..,
    ] = objects
    {
        if encrypted || *xref != Returned {
            return false;
        }
        objects = match (terminal, rest) {
            (Returned, [next @ .., Call(PdfPackedMembers, members)]) if mode == members => next,
            (Stopped, rest) => rest,
            _ => return false,
        };
    } else {
        while let [Call(PdfPhysicalObject, Unrecognized), rest @ ..] = objects {
            objects = rest;
        }
    }
    loop {
        if let [
            Call(PdfImage, Unrecognized),
            Call(PdfPhysicalObject, Unrecognized),
            next @ ..,
        ] = objects
        {
            if !classic || next.is_empty() {
                return classic && terminal == Returned;
            }
            objects = next;
            continue;
        }
        let image = if let [Call(PdfImage, Returned), next @ ..] = objects {
            if !classic {
                return false;
            }
            objects = next;
            true
        } else {
            false
        };
        let [Child(id), Call(PdfStream, outcome), rest @ ..] = objects else {
            return false;
        };
        if image && !is_jpeg(*id) {
            return false;
        }
        let stopped = |tail: &[ReceiptStep]| {
            terminal == Stopped && matches!(tail, [Call(PdfPhysicalObject, Stopped)])
        };
        if *outcome == Stopped {
            return stopped(rest);
        }
        let [Call(PdfHookPostDump, Returned), rest @ ..] = rest else {
            return false;
        };
        if *outcome != Returned
            || image && !matches!(rest.first(), Some(Call(PdfPhysicalObject, Returned)))
        {
            return false;
        }
        objects = match rest {
            [
                Call(PdfText, Unrecognized),
                Call(PdfPhysicalObject, Returned),
                next @ ..,
            ] if encrypted => next,
            [Child(_), Call(PdfText, Stopped), tail @ ..] => return stopped(tail),
            [
                Child(_),
                Call(PdfText, Returned),
                Call(PdfPhysicalObject, Returned),
                next @ ..,
            ]
            | [Call(PdfPhysicalObject, Returned), next @ ..] => next,
            _ => return false,
        };
        if objects.is_empty() {
            return terminal == Returned;
        }
    }
}

// The catalog and security dictionary are the only passive objects.
// A compact directory resolves page references before the first stream dump.
// Spaced carriers have no packed member or page text visits.
fn encrypted_packed(objects: &[ReceiptStep], terminal: StageOutcome) -> bool {
    let [
        Call(PdfPhysicalObject, Unrecognized),
        Call(PdfPhysicalObject, Unrecognized),
        Call(PdfPackedDirectory, mode @ (Returned | Unrecognized)),
        remaining @ ..,
    ] = objects
    else {
        return false;
    };
    let stopped = |tail: &[ReceiptStep]| {
        terminal == Stopped && matches!(tail, [Call(PdfPhysicalObject, Stopped)])
    };
    let mut rest = remaining;
    let mut first = true;
    loop {
        let mut text = false;
        if *mode == Returned {
            let [
                Call(PdfPackedContents, decision @ (Returned | Unrecognized)),
                next @ ..,
            ] = rest
            else {
                return false;
            };
            text = *decision == Returned;
            if first && text {
                return false;
            }
            rest = next;
        }
        let [Child(_), Call(PdfStream, outcome), next @ ..] = rest else {
            return false;
        };
        if *outcome == Stopped {
            return stopped(next);
        }
        let [Call(PdfHookPostDump, Returned), next @ ..] = next else {
            return false;
        };
        if *outcome != Returned {
            return false;
        }
        rest = if text {
            match next {
                [Child(_), Call(PdfText, Stopped), tail @ ..] => return stopped(tail),
                [Child(_), Call(PdfText, Returned), tail @ ..] => tail,
                _ => return false,
            }
        } else {
            next
        };
        let [Call(PdfPhysicalObject, Returned), next @ ..] = rest else {
            return false;
        };
        if let [Call(PdfPackedMembers, members)] = next {
            // The final physical stream is the cross-reference table.
            return terminal == Returned && !first && !text && members == mode;
        }
        first = false;
        rest = next;
    }
}

#[cfg(test)]
mod tests;
