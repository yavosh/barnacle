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
    requires_each_step(&steps, |calls| zip(calls, true, Stopped, true));
    assert!(!zip(&steps, false, Stopped, true));
    assert!(zip(&steps[2..], false, Stopped, true));
    assert!(!zip(&steps[2..], true, Stopped, true));
    steps.swap(0, 1);
    assert!(!zip(&steps, true, Stopped, true));
}
