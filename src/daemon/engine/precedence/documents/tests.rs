use super::*;

fn ole(steps: &[ReceiptStep], terminal: StageOutcome) -> bool {
    super::ole(steps, terminal, |_| false)
}

fn pdf(steps: &[ReceiptStep], terminal: StageOutcome) -> bool {
    super::pdf(steps, terminal, |_| false)
}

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
    let pdf = |calls: &[ReceiptStep]| super::pdf(calls, Stopped, |_| false);
    assert!(!pdf(&steps));
    let mut stale = steps.to_vec();
    stale.insert(9, Call(PdfPhysicalOrder, Returned));
    requires_each_step(&stale, pdf);
    stale.swap(8, 9);
    assert!(!pdf(&stale));
    stale.swap(8, 9);
    stale[9] = Call(PdfPhysicalOrder, Incomplete);
    assert!(!pdf(&stale));
    steps[7] = Call(PdfCrossReference, Returned);
    requires_each_step(&steps, pdf);
    steps.swap(5, 8);
    assert!(!pdf(&steps));
    steps.swap(5, 8);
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
    let ole = |calls: &[ReceiptStep]| super::ole(calls, Stopped, |_| false);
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
        header(0, false),
        Child(0),
        Call(ZipMember, Stopped),
        Call(ZipMembers, Stopped),
        Call(BeforeRawDispatch, Stopped),
    ];
    let zip = |calls: &[ReceiptStep], metadata, terminal, child| {
        super::zip(calls, metadata, terminal, child, Some(|_, _| false))
    };
    requires_each_step(&steps, |calls| zip(calls, true, Stopped, true));
    assert!(!zip(&steps, false, Stopped, true));
    assert!(zip(&steps[2..], false, Stopped, true));
    assert!(!zip(&steps[2..], true, Stopped, true));
    steps.swap(0, 1);
    assert!(!zip(&steps, true, Stopped, true));
}

#[test]
fn office_tiny_member_precedes_a_child_stop_only_with_complete_evidence() {
    let mut steps = [
        Call(ZipCentralMetadata, Returned),
        Call(ZipLocalMetadata, Returned),
        Call(ZipCentralMetadata, Returned),
        Call(ZipLocalMetadata, Returned),
        Call(ZipDirectory, Returned),
        header(0, false),
        Call(ZipMember, Unrecognized),
        header(70, true),
        Child(1),
        Call(ZipMember, Stopped),
        Call(ZipMembers, Stopped),
        Call(BeforeRawDispatch, Stopped),
    ];
    let accepts = |calls: &[ReceiptStep]| zip(calls, true, Stopped, true, Some(|_, _| false));
    requires_each_step(&steps, accepts);
    assert!(!accepts(&steps[2..]));
    let mut extra = steps.to_vec();
    extra.insert(6, Child(0));
    assert!(!accepts(&extra));
    steps[6] = Call(ZipMember, Incomplete);
    assert!(!accepts(&steps));
    steps[6] = Call(ZipMember, Returned);
    assert!(!accepts(&steps));

    let plain = [
        Call(ZipDirectory, Returned),
        Call(ZipMember, Unrecognized),
        Child(0),
        Call(ZipMember, Stopped),
        Call(ZipMembers, Stopped),
        Call(BeforeRawDispatch, Stopped),
    ];
    assert!(!zip(
        &plain,
        false,
        Stopped,
        true,
        None::<fn(u16, ReceiptStep) -> bool>
    ));
}

#[test]
fn office_stop_requires_increasing_offsets_across_tiny_members() {
    let accepts = |(middle, last)| {
        let steps = [
            Call(ZipDirectory, Returned),
            header(0, false),
            Child(0),
            Call(ZipMember, Returned),
            header(middle, false),
            Call(ZipMember, Unrecognized),
            header(last, true),
            Child(1),
            Call(ZipMember, Stopped),
            Call(ZipMembers, Stopped),
            Call(BeforeRawDispatch, Stopped),
        ];
        zip(&steps, false, Stopped, true, Some(|_, _| false))
    };
    assert_eq!(
        [(70, 145), (70, 70), (145, 70)].map(accepts),
        [true, false, false]
    );
}

#[test]
fn office_tiny_member_requires_matching_raw_suffixes_in_order() {
    let tiny = [
        Call(ZipLocalMetadata, Returned),
        header(70, false),
        Call(ZipLocalHeader, Returned),
        Call(ZipMember, Unrecognized),
        Call(EmbeddedHandler, Returned),
    ];
    let descriptor = [
        Call(ZipLocalMetadata, Returned),
        header(145, true),
        Call(ZipLocalHeader, Unrecognized),
        Call(EmbeddedHandler, Returned),
    ];
    let mut steps = vec![
        Call(ZipDirectory, Returned),
        header(0, false),
        Child(0),
        Call(ZipMember, Returned),
        header(70, false),
        Call(ZipMember, Unrecognized),
        header(145, true),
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
        Child(5),
        Call(ZipEmbedded, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(AfterRawDispatch, Unrecognized),
    ];
    let accepts = |calls: &[ReceiptStep]| {
        zip(
            calls,
            false,
            Returned,
            false,
            Some(|id, step| match id {
                4 => tiny.contains(&step),
                5 => descriptor.contains(&step),
                _ => false,
            }),
        )
    };
    requires_each_step(&steps, accepts);
    requires_each_step(&tiny, |calls| embedded_zip(calls, true));
    assert!(!embedded_zip(&tiny, false));
    assert!(embedded_zip(&tiny[1..], false));
    let mut extra = tiny.to_vec();
    extra.insert(3, Child(1));
    assert!(!embedded_zip(&extra, true));
    let mut incomplete = tiny;
    incomplete[3] = Call(ZipMember, Incomplete);
    assert!(!embedded_zip(&incomplete, true));
    steps.swap(4, 6);
    assert!(!accepts(&steps));
    steps.swap(4, 6);
    steps[4] = header(70, true);
    assert!(!accepts(&steps));
    steps[4] = header(70, false);
    steps[5] = Call(ZipMember, Returned);
    steps.insert(5, Child(1));
    assert!(!accepts(&steps));
}

#[test]
fn returned_pdf_requires_verified_traversal_text_and_end_decision() {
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
    steps.swap(9, 12);
    assert!(!pdf(&steps, Returned));
    steps[9] = Child(0);
    assert!(!pdf(&steps, Returned));
    steps[12] = Child(1);
    let mut stale = steps.to_vec();
    stale.insert(9, Call(PdfPhysicalOrder, Returned));
    assert!(!pdf(&stale, Returned));
    stale[7] = Call(PdfCrossReference, Incomplete);
    requires_each_step(&stale, |calls| pdf(calls, Returned));
    stale[17] = Call(PdfPrecedence, Incomplete);
    assert!(!pdf(&stale, Returned));
}

#[test]
fn classic_pdf_images_require_matching_visits_and_end_hook() {
    let pdf = |steps: &[ReceiptStep], terminal| super::pdf(steps, terminal, |id| id == 0);
    let calls = [
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(PdfHookPre, Returned),
        Call(PdfInventory, Returned),
        Call(PdfCrossReference, Returned),
        Call(PdfHookParsed, Returned),
        Call(PdfImage, Returned),
        Child(0),
        Call(PdfStream, Returned),
        Call(PdfHookPostDump, Returned),
        Call(PdfPhysicalObject, Returned),
        Call(PdfHookEnd, Returned),
        Call(PdfPrecedence, Returned),
        Call(AfterRawDispatch, Returned),
    ];
    requires_each_step(&calls, |steps| pdf(steps, Returned));
    let mut pair = calls.to_vec();
    pair.splice(
        14..14,
        [
            Child(1),
            Call(PdfStream, Returned),
            Call(PdfHookPostDump, Returned),
            Call(PdfPhysicalObject, Returned),
        ],
    );
    assert!(pdf(&pair, Returned));
    assert!(!super::pdf(&pair, Returned, |id| id == 1));
    let mut skipped_end = calls;
    skipped_end[14] = Call(PdfHookEnd, Unrecognized);
    assert!(!pdf(&skipped_end, Returned));
    let mut extra = calls.to_vec();
    extra.splice(13..13, [Child(1), Call(PdfText, Returned)]);
    assert!(!pdf(&extra, Returned));
    let mut stale = calls.to_vec();
    stale[7] = Call(PdfCrossReference, Incomplete);
    stale.insert(9, Call(PdfPhysicalOrder, Returned));
    assert!(!pdf(&stale, Returned));
    let mut encrypted = calls.to_vec();
    encrypted.insert(6, Call(PdfSecurity, Returned));
    assert!(!pdf(&encrypted, Returned));

    let mut stop = calls[..11].to_vec();
    stop.extend([
        Call(PdfStream, Stopped),
        Call(PdfPhysicalObject, Stopped),
        Call(PdfPrecedence, Stopped),
        Call(AfterRawDispatch, Stopped),
    ]);
    assert!(pdf(&stop, Stopped));
    assert!(!super::pdf(&stop, Stopped, |_| false));
    stop[9] = Call(PdfImage, Unrecognized);
    assert!(!pdf(&stop, Stopped));
    stop[9] = Call(PdfImage, Incomplete);
    assert!(!pdf(&stop, Stopped));

    let mut steps = calls.to_vec();
    steps.remove(9);
    steps.insert(13, Call(PdfImage, Unrecognized));
    steps.insert(14, Call(PdfPhysicalObject, Unrecognized));
    steps[15] = Call(PdfHookEnd, Unrecognized);
    requires_each_step(&steps, |calls| pdf(calls, Returned));
    steps.truncate(15);
    steps.extend([
        Child(1),
        Call(PdfStream, Stopped),
        Call(PdfPhysicalObject, Stopped),
        Call(PdfPrecedence, Stopped),
        Call(AfterRawDispatch, Stopped),
    ]);
    requires_each_step(&steps, |calls| pdf(calls, Stopped));
    steps[13] = Call(PdfImage, Returned);
    assert!(!pdf(&steps, Stopped));
    steps[13] = Call(PdfImage, Incomplete);
    assert!(!pdf(&steps, Stopped));
    steps[13] = Call(PdfImage, Unrecognized);
    steps.insert(9, Call(PdfPackedDirectory, Unrecognized));
    assert!(!pdf(&steps, Stopped));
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
        header(0, false),
        Child(0),
        Call(ZipMember, Returned),
        header(70, false),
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
    let accepts = |calls: &[ReceiptStep]| {
        zip(
            calls,
            false,
            Returned,
            false,
            Some(|id, step| {
                id == 3 && [header(70, false), Call(ZipMember, Returned)].contains(&step)
            }),
        )
    };
    requires_each_step(&steps, accepts);
    let mut missing = steps.to_vec();
    missing.drain(12..16);
    assert!(!accepts(&missing));
    let mut tiny = steps.to_vec();
    tiny.remove(5);
    tiny[5] = Call(ZipMember, Unrecognized);
    assert!(!accepts(&tiny));
    steps[4] = header(71, false);
    assert!(!accepts(&steps));
    steps[4] = header(70, true);
    assert!(!accepts(&steps));
    steps[4] = header(70, false);
    steps[14] = Child(1);
    assert!(!accepts(&steps));

    let suffix = [
        Call(ZipLocalMetadata, Returned),
        header(70, false),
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
        header(0, false),
        Child(0),
        Call(ZipMember, Returned),
        header(70, false),
        Child(1),
        Call(ZipMember, Returned),
        header(145, false),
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
    let accepts = |calls: &[ReceiptStep]| {
        zip(
            calls,
            false,
            Returned,
            false,
            Some(|id, _| id == 4 || id == 6),
        )
    };
    assert_eq!(
        [(70, 145), (70, 70), (145, 70)].map(|(middle, last)| {
            let mut primary = steps;
            primary[4] = header(middle, false);
            primary[7] = header(last, false);
            accepts(&primary)
        }),
        [true, false, false]
    );
    steps.swap(17, 20);
    assert!(!accepts(&steps));
    steps[17] = Child(4);
    assert!(!accepts(&steps));
}

fn header(offset: u32, descriptor: bool) -> ReceiptStep {
    ZipHeader { offset, descriptor }
}

#[test]
fn office_descriptor_requires_the_matching_primary_header_and_metadata() {
    let mut suffix = [
        Call(ZipLocalMetadata, Returned),
        header(70, true),
        Call(ZipLocalHeader, Unrecognized),
        Call(EmbeddedHandler, Returned),
    ];
    requires_each_step(&suffix, |calls| embedded_zip(calls, true));
    assert!(embedded_zip(&suffix[1..], false));
    assert!(!embedded_zip(&suffix, false));
    suffix[1] = header(70, false);
    assert!(!embedded_zip(&suffix, true));
}

#[test]
fn returned_package_requires_the_payload_and_the_raw_stream_in_order() {
    let mut calls = [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, Returned),
        Child(0),
        Call(OleNativePayload, Returned),
        Call(OleOfficeKind, Returned),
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
    requires_each_step(&calls, |steps| ole(steps, Returned));
    calls.swap(2, 5);
    assert!(!ole(&calls, Returned));
    calls[2] = Child(0);
    assert!(!ole(&calls, Returned));
}

#[test]
fn short_package_requires_the_verified_copy_and_each_applicable_visit() {
    let empty = [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, Returned),
        Call(OlePackageShortCopy, Unrecognized),
        Call(OleNativePayload, Unrecognized),
        Call(OleOfficeKind, Returned),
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
    requires_each_step(&empty, |steps| ole(steps, Returned));
    let mut raw = empty[..6].to_vec();
    raw.extend([
        Call(OleStream, Stopped),
        Call(OlePrecedence, Stopped),
        Call(OleTemporaryPass, Stopped),
        Call(BeforeRawDispatch, Stopped),
    ]);
    requires_each_step(&raw, |steps| ole(steps, Stopped));
    for (steps, terminal) in [(empty.as_slice(), Returned), (&raw, Stopped)] {
        let mut retained = steps.to_vec();
        retained[2] = Call(OlePackageShortCopy, Returned);
        assert!(!ole(&retained, terminal));
        retained[3] = Call(OleNativePayload, Returned);
        assert!(!ole(&retained, terminal));
        retained.insert(3, Child(0));
        assert!(ole(&retained, terminal));
        retained.swap(3, 6);
        assert!(!ole(&retained, terminal));
        retained.swap(3, 6);
        retained[2] = Call(OlePackageShortCopy, Unrecognized);
        assert!(!ole(&retained, terminal));
        retained[2] = Call(OlePackageShortCopy, Incomplete);
        assert!(!ole(&retained, terminal));
    }
    let mut stop = [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, Returned),
        Call(OlePackageShortCopy, Returned),
        Child(0),
        Call(OleNativePayload, Stopped),
        Call(OlePrecedence, Stopped),
        Call(BeforeRawDispatch, Stopped),
    ];
    assert!(ole(&stop, Stopped));
    stop[2] = Call(OlePackageShortCopy, Unrecognized);
    assert!(!ole(&stop, Stopped));
    stop[2] = Call(OlePackageShortCopy, Returned);
    stop[4] = Call(OleNativePayload, Incomplete);
    assert!(!ole(&stop, Stopped));
}

#[test]
fn encrypted_returns_require_open_security_and_a_completed_end_hook() {
    let mut calls = [
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(PdfHookPre, Returned),
        Call(PdfSecurity, Returned),
        Call(PdfInventory, Returned),
        Call(PdfCrossReference, Returned),
        Call(PdfHookParsed, Returned),
        Child(0),
        Call(PdfStream, Returned),
        Call(PdfHookPostDump, Returned),
        Call(PdfPhysicalObject, Returned),
        Call(PdfHookEnd, Returned),
        Call(PdfPrecedence, Returned),
        Call(AfterRawDispatch, Returned),
    ];
    requires_each_step(&calls, |steps| pdf(steps, Returned));
    let mut stored = calls.to_vec();
    stored.insert(13, Call(PdfText, Unrecognized));
    assert!(pdf(&stored, Returned));
    stored[13] = Call(PdfText, Incomplete);
    assert!(!pdf(&stored, Returned));
    stored[13] = Call(PdfText, Unrecognized);
    stored.swap(12, 13);
    assert!(!pdf(&stored, Returned));
    stored.swap(12, 13);
    stored.remove(6);
    stored[14] = Call(PdfHookEnd, Unrecognized);
    assert!(!pdf(&stored, Returned));
    calls[8] = Call(PdfCrossReference, Incomplete);
    assert!(!pdf(&calls, Returned));
    let mut stale = calls.to_vec();
    stale.insert(10, Call(PdfPhysicalOrder, Returned));
    assert!(!pdf(&stale, Returned));
    calls[8] = Call(PdfCrossReference, Returned);
    calls[14] = Call(PdfHookEnd, Unrecognized);
    assert!(!pdf(&calls, Returned));
    calls[14] = Call(PdfHookEnd, Returned);
    calls[6] = Call(PdfSecurity, Incomplete);
    assert!(!pdf(&calls, Returned));
}

#[test]
fn packed_returns_pair_directory_and_member_decisions() {
    for mode in [Returned, Unrecognized] {
        let mut calls = [
            Call(BeforeRawDispatch, Returned),
            Call(RawTypePrepare, Returned),
            Call(RawSignatureEvaluation, Returned),
            Call(RawTypeFinish, Returned),
            Call(RawTypeDispatch, Unrecognized),
            Call(PdfHookPre, Returned),
            Call(PdfInventory, Returned),
            Call(PdfCrossReference, Returned),
            Call(PdfHookParsed, Returned),
            Call(PdfPackedDirectory, mode),
            Child(0),
            Call(PdfStream, Returned),
            Call(PdfHookPostDump, Returned),
            Call(PdfPhysicalObject, Returned),
            Call(PdfPackedMembers, mode),
            Call(PdfHookEnd, Unrecognized),
            Call(PdfPrecedence, Returned),
            Call(AfterRawDispatch, Returned),
        ];
        requires_each_step(&calls, |steps| pdf(steps, Returned));
        calls[14] = Call(
            PdfPackedMembers,
            if mode == Returned {
                Unrecognized
            } else {
                Returned
            },
        );
        assert!(!pdf(&calls, Returned));
        calls[14] = Call(PdfPackedMembers, mode);
        calls[7] = Call(PdfCrossReference, Incomplete);
        assert!(!pdf(&calls, Returned));
    }
}

#[test]
fn encrypted_packed_documents_require_the_security_and_directory_decisions() {
    let mut calls = vec![
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(PdfHookPre, Returned),
        Call(PdfSecurity, Returned),
        Call(PdfInventory, Returned),
        Call(PdfEncryptedDirectory, Returned),
        Call(PdfCrossReference, Returned),
        Call(PdfHookParsed, Returned),
        Call(PdfPhysicalObject, Unrecognized),
        Call(PdfPhysicalObject, Unrecognized),
        Call(PdfPackedDirectory, Unrecognized),
    ];
    let mut stop = calls.clone();
    stop.extend([
        Child(0),
        Call(PdfStream, Stopped),
        Call(PdfPhysicalObject, Stopped),
        Call(PdfPrecedence, Stopped),
        Call(AfterRawDispatch, Stopped),
    ]);
    // The carrier can win before member processing or the end hook.
    requires_each_step(&stop, |steps| pdf(steps, Stopped));
    stop[13] = Call(PdfPackedDirectory, Returned);
    assert!(!pdf(&stop, Stopped));
    for id in 0..4 {
        calls.extend([
            Child(id),
            Call(PdfStream, Returned),
            Call(PdfHookPostDump, Returned),
            Call(PdfPhysicalObject, Returned),
        ]);
    }
    calls.extend([
        Call(PdfPackedMembers, Unrecognized),
        Call(PdfHookEnd, Returned),
        Call(PdfPrecedence, Returned),
        Call(AfterRawDispatch, Returned),
    ]);
    requires_each_step(&calls, |steps| pdf(steps, Returned));
    calls[13] = Call(PdfPackedDirectory, Returned);
    calls[30] = Call(PdfPackedMembers, Returned);
    assert!(!pdf(&calls, Returned));
    calls[13] = Call(PdfPackedDirectory, Unrecognized);
    calls[30] = Call(PdfPackedMembers, Unrecognized);
    calls.insert(17, Call(PdfText, Unrecognized));
    assert!(!pdf(&calls, Returned));
}

#[test]
fn compact_aes_requires_the_text_decision_before_each_dump() {
    let mut calls = vec![
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(PdfHookPre, Returned),
        Call(PdfSecurity, Returned),
        Call(PdfInventory, Returned),
        Call(PdfEncryptedDirectory, Returned),
        Call(PdfCrossReference, Returned),
        Call(PdfHookParsed, Returned),
        Call(PdfPhysicalObject, Unrecognized),
        Call(PdfPhysicalObject, Unrecognized),
        Call(PdfPackedDirectory, Returned),
    ];
    let check_stop = |prefix: &[ReceiptStep], stage| {
        let mut stop = prefix.to_vec();
        stop.extend([
            Call(stage, Stopped),
            Call(PdfPhysicalObject, Stopped),
            Call(PdfPrecedence, Stopped),
            Call(AfterRawDispatch, Stopped),
        ]);
        requires_each_step(&stop, |steps| pdf(steps, Stopped));
        stop
    };
    calls.extend([Call(PdfPackedContents, Unrecognized), Child(0)]);
    let mut carrier = check_stop(&calls, PdfStream);
    carrier[14] = Call(PdfPackedContents, Returned);
    assert!(!pdf(&carrier, Stopped));
    calls.extend([
        Call(PdfStream, Returned),
        Call(PdfHookPostDump, Returned),
        Call(PdfPhysicalObject, Returned),
        Call(PdfPackedContents, Returned),
        Child(1),
    ]);
    check_stop(&calls, PdfStream);
    calls.extend([
        Call(PdfStream, Returned),
        Call(PdfHookPostDump, Returned),
        Child(2),
    ]);
    check_stop(&calls, PdfText);
    calls.extend([
        Call(PdfText, Returned),
        Call(PdfPhysicalObject, Returned),
        Call(PdfPackedContents, Unrecognized),
        Child(3),
    ]);
    let mut xref = check_stop(&calls, PdfStream);
    xref.drain(23..25);
    assert!(!pdf(&xref, Stopped));
    calls.extend([
        Call(PdfStream, Returned),
        Call(PdfHookPostDump, Returned),
        Call(PdfPhysicalObject, Returned),
        Call(PdfPackedMembers, Returned),
        Call(PdfHookEnd, Returned),
        Call(PdfPrecedence, Returned),
        Call(AfterRawDispatch, Returned),
    ]);
    requires_each_step(&calls, |steps| pdf(steps, Returned));
    for (index, stage) in [
        (13, PdfPackedDirectory),
        (19, PdfPackedContents),
        (31, PdfPackedMembers),
    ] {
        let mut wrong = calls.clone();
        wrong[index] = Call(stage, Unrecognized);
        assert!(!pdf(&wrong, Returned));
    }
    calls.swap(23, 27);
    assert!(!pdf(&calls, Returned));
}

#[test]
fn multi_stream_temporary_returns_require_the_directory_walk() {
    let mut calls = [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, Returned),
        Call(OleOfficeKind, Returned),
        Call(OleOfficeKind, Returned),
        Child(0),
        Call(OleStream, Returned),
        Child(1),
        Call(OleStream, Returned),
        Call(OleTemporaryPass, Returned),
        Call(OlePrecedence, Returned),
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(AfterRawDispatch, Unrecognized),
    ];
    requires_each_step(&calls, |steps| ole(steps, Returned));
    let mut directory = calls.to_vec();
    directory.splice(
        3..4,
        [
            Call(OleVbaDirectory, Unrecognized),
            Call(OleOfficeKind, Unrecognized),
        ],
    );
    requires_each_step(&directory, |steps| ole(steps, Returned));
    directory.swap(2, 3);
    assert!(!ole(&directory, Returned));
    directory.swap(2, 3);
    directory[3] = Call(OleVbaDirectory, Incomplete);
    assert!(!ole(&directory, Returned));
    calls.swap(4, 6);
    assert!(!ole(&calls, Returned));
    calls.swap(4, 6);
    calls[8] = Call(OleTemporaryPass, Incomplete);
    assert!(!ole(&calls, Returned));
}

#[test]
fn project_and_directory_require_both_reader_outcomes_before_the_raw_pass() {
    let prefix = [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, Returned),
        Call(OleVbaProject, Unrecognized),
        Call(OleOfficeKind, Unrecognized),
        Call(OleVbaDirectory, Unrecognized),
        Call(OleOfficeKind, Unrecognized),
        Child(0),
        Call(OleStream, Returned),
        Child(1),
    ];
    let mut returned = prefix.to_vec();
    returned.extend([
        Call(OleStream, Returned),
        Call(OleTemporaryPass, Returned),
        Call(OlePrecedence, Returned),
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(AfterRawDispatch, Unrecognized),
    ]);
    let mut stopped = prefix.to_vec();
    stopped.extend([
        Call(OleStream, Stopped),
        Call(OlePrecedence, Stopped),
        Call(OleTemporaryPass, Stopped),
        Call(BeforeRawDispatch, Stopped),
    ]);
    for (calls, terminal) in [(returned, Returned), (stopped, Stopped)] {
        requires_each_step(&calls, |steps| ole(steps, terminal));
        let mut reversed = calls.clone();
        reversed.swap(2, 4);
        assert!(!ole(&reversed, terminal));
        for (index, reader) in [(2, OleVbaProject), (4, OleVbaDirectory)] {
            let mut unresolved = calls.clone();
            unresolved[index] = Call(reader, Incomplete);
            assert!(!ole(&unresolved, terminal));
            let mut missing = calls.clone();
            missing.drain(index..index + 2);
            assert!(!ole(&missing, terminal));
        }
    }
}

#[test]
fn temporary_workbooks_require_ordered_surveys_and_all_readers() {
    let prefix = [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, Returned),
        Call(OleWorkbookSurvey, Returned),
        Call(OleTemporaryWorkbook, Returned),
        Call(OleOfficeKind, Returned),
        Call(OleVbaProject, Unrecognized),
        Call(OleOfficeKind, Unrecognized),
        Call(OleOfficeKind, Returned),
        Call(OleVbaDirectory, Unrecognized),
        Call(OleOfficeKind, Unrecognized),
        Child(0),
        Call(OleStream, Returned),
        Child(1),
        Call(OleStream, Returned),
        Child(2),
        Call(OleStream, Returned),
        Child(3),
    ];
    let mut returned = prefix.to_vec();
    returned.extend([
        Call(OleStream, Returned),
        Call(OleTemporaryPass, Returned),
        Call(OlePrecedence, Returned),
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(AfterRawDispatch, Unrecognized),
    ]);
    let mut stopped = prefix.to_vec();
    stopped.extend([
        Call(OleStream, Stopped),
        Call(OlePrecedence, Stopped),
        Call(OleTemporaryPass, Stopped),
        Call(BeforeRawDispatch, Stopped),
    ]);
    for (calls, terminal) in [(returned, Returned), (stopped, Stopped)] {
        requires_each_step(&calls, |steps| ole(steps, terminal));
        for (index, stage) in [
            (2, OleWorkbookSurvey),
            (3, OleTemporaryWorkbook),
            (5, OleVbaProject),
            (8, OleVbaDirectory),
        ] {
            let mut failed = calls.clone();
            failed[index] = Call(stage, Incomplete);
            assert!(!ole(&failed, terminal));
        }
        let mut reordered = calls.clone();
        reordered[2..7].rotate_left(3);
        assert!(!ole(&reordered, terminal));
        let mut late_word = calls.clone();
        late_word[7..10].rotate_left(1);
        assert!(!ole(&late_word, terminal));

        let mut modern = calls.clone();
        modern.splice(
            7..8,
            [
                Call(OleWordBasic, Unrecognized),
                Call(OleOfficeKind, Unrecognized),
            ],
        );
        requires_each_step(&modern, |steps| ole(steps, terminal));
        for other in [5, 9] {
            modern.swap(7, other);
            assert!(!ole(&modern, terminal));
            modern.swap(7, other);
        }
        modern[7] = Call(OleWordBasic, Incomplete);
        assert!(!ole(&modern, terminal));

        let mut package = calls.clone();
        for step in &mut package {
            if let Child(index) = step {
                *index += 1;
            }
        }
        package.splice(2..2, [Child(0), Call(OleNativePayload, Returned)]);
        assert!(!ole(&package, terminal));
    }
}

#[test]
fn temporary_winner_requires_the_complete_office_pass() {
    let calls = [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, Returned),
        Call(OleOfficeKind, Returned),
        Child(1),
        Call(OleStream, Stopped),
        Call(OlePrecedence, Stopped),
        Call(OleTemporaryPass, Stopped),
        Call(BeforeRawDispatch, Stopped),
    ];
    let accept = |steps: &[ReceiptStep]| ole(steps, Stopped);
    requires_each_step(&calls, accept);
    let mut package = calls.to_vec();
    package.splice(2..2, [Child(0), Call(OleNativePayload, Returned)]);
    assert!(accept(&package));
    package[3] = Call(OleNativePayload, Incomplete);
    assert!(!accept(&package));
    let mut multiple = calls.to_vec();
    multiple.splice(
        3..3,
        [
            Call(OleOfficeKind, Returned),
            Child(0),
            Call(OleStream, Returned),
        ],
    );
    requires_each_step(&multiple, accept);
    multiple.insert(3, Call(OleOfficeKind, Returned));
    assert!(!accept(&multiple));
    let mut project = calls.to_vec();
    project.splice(
        2..3,
        [
            Call(OleVbaProject, Unrecognized),
            Call(OleOfficeKind, Unrecognized),
        ],
    );
    requires_each_step(&project, accept);
    project[2] = Call(OleVbaProject, Incomplete);
    assert!(!accept(&project));
}

#[test]
fn temporary_replay_binds_each_equal_finding_to_its_own_stream() {
    let calls = [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, Returned),
        Call(OleOfficeKind, Returned),
        Call(OleOfficeKind, Returned),
        Call(OleOfficeKind, Returned),
        Call(OleOfficeKind, Returned),
        Child(0),
        Call(OleStream, Stopped),
        Child(1),
        Call(OleStream, Returned),
        Child(2),
        Call(OleStream, Stopped),
        Child(3),
        Call(OleStream, Stopped),
        Call(OlePrecedence, Stopped),
        Call(OleTemporaryPass, Stopped),
        Call(BeforeRawDispatch, Stopped),
    ];
    let agreed = |id| matches!(id, 0 | 2);
    requires_each_step(&calls, |steps| super::ole(steps, Stopped, agreed));
    assert!(!ole(&calls, Stopped));
    assert!(!super::ole(&calls, Stopped, |id| id == 0));
    assert!(!super::ole(&calls, Stopped, |id| id == 2));
    assert!(!super::ole(&calls, Stopped, |_| true));
    let mut changed = calls;
    changed[1] = Call(OleVbaEligibility, Unrecognized);
    assert!(!super::ole(&changed, Stopped, agreed));
    changed = calls;
    changed[13] = Call(OleStream, Returned);
    assert!(!super::ole(&changed, Stopped, agreed));
}

#[test]
fn workbook_stop_requires_successful_survey_before_stream_children() {
    let mut calls = [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, Unrecognized),
        Call(OleWorkbookSurvey, Returned),
        Call(OleOfficeKind, Returned),
        Call(OleOfficeKind, Returned),
        Child(0),
        Call(OleStream, Returned),
        Child(1),
        Call(OleStream, Stopped),
        Call(OlePrecedence, Stopped),
        Call(BeforeRawDispatch, Stopped),
    ];
    assert!(ole(&calls, Stopped));
    calls[2] = Call(OleWorkbookSurvey, Incomplete);
    assert!(!ole(&calls, Stopped));
    calls[2] = Call(OleWorkbookSurvey, Returned);
    calls.swap(2, 5);
    assert!(!ole(&calls, Stopped));
    calls.swap(2, 5);
    calls[1] = Call(OleVbaEligibility, Returned);
    assert!(!ole(&calls, Stopped));
}

#[test]
fn workbook_report_stop_requires_its_own_map_before_any_image() {
    let calls = [
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, Unrecognized),
        Call(OleWorkbookSurvey, Returned),
        Call(OleOfficeKind, Returned),
        Child(2),
        Call(OleWorkbookReport, Stopped),
        Call(OleWorkbookPass, Stopped),
        Call(OlePrecedence, Stopped),
        Call(BeforeRawDispatch, Stopped),
    ];
    let accepts = |steps: &[ReceiptStep]| drawing(steps, Stopped, (2, Stopped), |_| false);
    requires_each_step(&calls, accepts);
    assert!(!drawing(&calls, Returned, (2, Stopped), |_| false));
    assert!(!drawing(&calls, Stopped, (1, Stopped), |_| false));
    assert!(!drawing(&calls, Stopped, (2, Returned), |_| false));
    let mut late = calls.to_vec();
    late.splice(6..6, [Child(3), Call(OleWorkbookImage, Stopped)]);
    assert!(!drawing(&late, Stopped, (2, Stopped), |_| true));
    for (index, stage) in [
        (5, OleWorkbookReport),
        (6, OleWorkbookPass),
        (7, OlePrecedence),
    ] {
        let mut incomplete = calls;
        incomplete[index] = Call(stage, Incomplete);
        assert!(!accepts(&incomplete));
    }
}

#[test]
fn workbook_drawing_requires_its_report_and_ordered_image_visits() {
    let mut steps = vec![
        Call(OleInventory, Returned),
        Call(OleVbaEligibility, Unrecognized),
        Call(OleWorkbookSurvey, Returned),
        Call(OleOfficeKind, Returned),
        Child(0),
        Call(OleWorkbookReport, Returned),
        Child(1),
        Call(OleWorkbookImage, Returned),
        Call(OleWorkbookPass, Returned),
        Call(OlePrecedence, Returned),
        Call(BeforeRawDispatch, Returned),
        Call(RawTypePrepare, Returned),
        Call(RawSignatureEvaluation, Returned),
        Call(RawTypeFinish, Returned),
        Call(RawTypeDispatch, Unrecognized),
        Call(AfterRawDispatch, Unrecognized),
    ];
    let returns = |calls: &[ReceiptStep]| drawing(calls, Returned, (0, Returned), |id| id == 1);
    requires_each_step(&steps, returns);
    assert!(!drawing(&steps, Returned, (1, Returned), |_| true));
    assert!(!drawing(&steps, Returned, (0, Returned), |_| false));
    assert!(!ole(&steps, Returned));
    steps.truncate(7);
    steps.extend([
        Call(OleWorkbookImage, Stopped),
        Call(OleWorkbookPass, Stopped),
        Call(OlePrecedence, Stopped),
        Call(BeforeRawDispatch, Stopped),
    ]);
    let stops =
        |calls: &[ReceiptStep]| drawing(calls, Stopped, (0, Returned), |id| (1..=2).contains(&id));
    requires_each_step(&steps, stops);
    steps.splice(6..6, [Child(1), Call(OleWorkbookImage, Returned)]);
    assert!(!stops(&steps));
    steps[8] = Child(2);
    assert!(stops(&steps));
    steps.swap(6, 8);
    assert!(!stops(&steps));
    steps.swap(6, 8);
    steps[7] = Call(OleWorkbookImage, Incomplete);
    assert!(!stops(&steps));
}
