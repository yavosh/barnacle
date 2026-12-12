use super::*;

fn requires_each_step(steps: &[ReceiptStep], accept: impl Fn(&[ReceiptStep]) -> bool) {
    assert!(accept(steps));
    for index in 0..steps.len() {
        let mut missing = steps.to_vec();
        missing.remove(index);
        assert!(!accept(&missing), "missing {:?}", steps[index]);
        let mut extra = steps.to_vec();
        extra.insert(index, steps[index]);
        assert!(!accept(&extra), "extra {:?}", steps[index]);
    }
}

#[test]
fn pdf_requires_the_native_proof_and_each_applicable_hook() {
    let mut steps = [
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(PdfHookPre, Returned),
        Call(PdfInventory, Returned),
        Call(PdfCrossReference, Incomplete),
        Call(PdfHookParsed, Returned),
        Child(0),
        Call(PdfStream, Returned),
        Call(PdfHookPostDump, Returned),
        Call(PdfPhysicalObject, Returned),
        Child(1),
        Call(PdfStream, Stopped),
        Call(PdfPhysicalObject, Stopped),
        Call(PdfPrecedence, Stopped),
        Call(AfterRawDispatch, Stopped),
    ];
    let pdf = |calls: &[ReceiptStep]| super::pdf(calls, Stopped);
    requires_each_step(&steps, pdf);
    steps.swap(5, 8);
    assert!(!pdf(&steps));
    steps.swap(5, 8);
    steps[7] = Call(PdfCrossReference, Returned);
    steps[16] = Call(PdfPrecedence, Incomplete);
    assert!(!pdf(&steps));
}

#[test]
fn ole_requires_the_attachment_or_stream_that_propagated_the_stop() {
    let mut steps = [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, Returned),
        Child(0),
        Call(OleNativePayload, Stopped),
        Call(OlePrecedence, Stopped),
        Call(BeforeRawDispatch, Stopped),
    ];
    let ole = |calls: &[ReceiptStep]| super::ole(calls, Stopped);
    requires_each_step(&steps, ole);
    steps[1] = Call(OleVbaEligibility, Unrecognized);
    assert!(!ole(&steps));
    steps[3] = Call(OleStream, Stopped);
    assert!(!ole(&steps));
    let mut stream = steps.to_vec();
    stream.insert(2, Call(OleOfficeKind, Returned));
    assert!(ole(&stream));
    stream[1] = Call(OleVbaEligibility, Returned);
    assert!(!ole(&stream));
}

#[test]
fn office_zip_checks_both_header_passes_before_entering_a_member() {
    let mut steps = [
        Call(ZipCentralMetadata, Returned),
        Call(ZipLocalMetadata, Returned),
        Call(ZipDirectory, Returned),
        Child(0),
        Call(ZipMember, Stopped),
        Call(ZipMembers, Stopped),
        Call(BeforeRawDispatch, Stopped),
    ];
    let zip = |calls: &[ReceiptStep], metadata, terminal, child| {
        super::zip(calls, metadata, terminal, child, Some(|_| false))
    };
    requires_each_step(&steps, |calls| zip(calls, true, Stopped, true));
    assert!(!zip(&steps, false, Stopped, true));
    assert!(zip(&steps[2..], false, Stopped, true));
    assert!(!zip(&steps[2..], true, Stopped, true));
    steps.swap(0, 1);
    assert!(!zip(&steps, true, Stopped, true));
}

#[test]
fn returned_pdf_requires_exact_xref_text_and_end_decision() {
    let mut steps = [
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(PdfHookPre, Returned),
        Call(PdfInventory, Returned),
        Call(PdfCrossReference, Returned),
        Call(PdfHookParsed, Returned),
        Child(0),
        Call(PdfStream, Returned),
        Call(PdfHookPostDump, Returned),
        Child(1),
        Call(PdfText, Returned),
        Call(PdfPhysicalObject, Returned),
        Call(PdfHookEnd, Unrecognized),
        Call(PdfPrecedence, Returned),
        Call(AfterRawDispatch, Returned),
    ];
    requires_each_step(&steps, |calls| pdf(calls, Returned));
    assert!(!pdf(&steps, Stopped));
    steps[7] = Call(PdfCrossReference, Incomplete);
    assert!(!pdf(&steps, Returned));
}

#[test]
fn returned_compound_checks_every_stream_before_raw_matching() {
    let mut steps = [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, Unrecognized),
        Call(OleOfficeKind, Returned),
        Call(OleOfficeKind, Returned),
        Child(0),
        Call(OleStream, Returned),
        Child(1),
        Call(OleStream, Returned),
        Call(OlePrecedence, Returned),
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(AfterRawDispatch, Unrecognized),
    ];
    let returned_ole = |calls: &[ReceiptStep]| ole(calls, Returned);
    requires_each_step(&steps, returned_ole);
    steps[1] = Call(OleVbaEligibility, Returned);
    assert!(!returned_ole(&steps));
    steps[1] = Call(OleVbaEligibility, Unrecognized);
    steps.swap(3, 5);
    assert!(!returned_ole(&steps));
}

#[test]
fn office_return_requires_the_second_zip_pass() {
    let mut steps = [
        Call(ZipDirectory, Returned),
        Child(0),
        Call(ZipMember, Returned),
        Child(1),
        Call(ZipMember, Returned),
        Call(ZipMembers, Returned),
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(ZipCandidate, Unrecognized),
        Call(ZipCandidate, Returned),
        Child(3),
        Call(ZipEmbedded, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(AfterRawDispatch, Unrecognized),
    ];
    let accepts = |calls: &[ReceiptStep]| zip(calls, false, Returned, false, Some(|id| id == 3));
    requires_each_step(&steps, accepts);
    let mut missing = steps.to_vec();
    missing.drain(10..14);
    assert!(!accepts(&missing));
    steps[12] = Child(1);
    assert!(!accepts(&steps));

    let suffix = [
        Call(ZipLocalMetadata, Returned),
        Call(ZipLocalHeader, Returned),
        Child(2),
        Call(ZipMember, Returned),
        Call(EmbeddedHandler, Returned),
    ];
    requires_each_step(&suffix, |calls| embedded_zip(calls, true));
    assert!(!embedded_zip(&suffix, false));
    assert!(embedded_zip(&suffix[1..], false));
}

#[test]
fn office_suffix_visits_require_distinct_children_in_scan_order() {
    let mut steps = [
        Call(ZipDirectory, Returned),
        Child(0),
        Call(ZipMember, Returned),
        Child(1),
        Call(ZipMember, Returned),
        Child(2),
        Call(ZipMember, Returned),
        Call(ZipMembers, Returned),
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(ZipCandidate, Unrecognized),
        Call(ZipCandidate, Returned),
        Child(4),
        Call(ZipEmbedded, Returned),
        Call(ZipCandidate, Returned),
        Child(6),
        Call(ZipEmbedded, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(AfterRawDispatch, Unrecognized),
    ];
    let accepts =
        |calls: &[ReceiptStep]| zip(calls, false, Returned, false, Some(|id| id == 4 || id == 6));
    assert!(accepts(&steps));
    steps.swap(14, 17);
    assert!(!accepts(&steps));
    steps[14] = Child(4);
    assert!(!accepts(&steps));
}
