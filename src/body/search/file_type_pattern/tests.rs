use super::*;

#[test]
fn multipart_starts_follow_reference_slots_and_clearing() -> io::Result<()> {
    for (preserve, expected) in [(false, [6, 0]), (true, [0, 6])] {
        let pattern = FileTypePattern::compile("*", "48656164{1-1}5461696c", preserve)?;
        let index = FileTypePatternIndex::build(vec![pattern])?;
        let input = b"Head  Head Tail";
        let mut hits = Vec::new();
        index.scan(
            input,
            None,
            0,
            || Ok(()),
            |event| {
                if let FileTypeEvent::Hit {
                    rule_id,
                    starts,
                    trigger,
                    multipart,
                } = event
                {
                    assert!(multipart);
                    assert_eq!((rule_id, trigger), (0, 14));
                    hits.push(starts.to_vec());
                }
                Ok(FileTypeDecision::Clear)
            },
        )?;
        assert_eq!(hits, [expected]);
    }
    let index = FileTypePatternIndex::build(vec![FileTypePattern::compile(
        "*",
        "48656164*5461696c",
        false,
    )?])?;
    let mut finals = 0;
    index.scan(
        b"HeadTailTailTailHeadTail",
        None,
        0,
        || Ok(()),
        |event| {
            if let FileTypeEvent::Hit { .. } = event {
                finals += 1;
                return Ok(if finals == 1 {
                    FileTypeDecision::Keep
                } else {
                    FileTypeDecision::Clear
                });
            }
            Ok(FileTypeDecision::Keep)
        },
    )?;
    assert_eq!(finals, 3);
    Ok(())
}

#[test]
fn window_stop_retains_partial_history_and_overlaps_are_replayed() -> io::Result<()> {
    let patterns = [
        ("*", "48656164*5461696c"),
        ("*", "53746f70"),
        ("EOF-4", "4e6f7465"),
    ]
    .into_iter()
    .map(|(offset, text)| FileTypePattern::compile(offset, text, false))
    .collect::<io::Result<_>>()?;
    let index = FileTypePatternIndex::build(patterns)?;
    let mut input = vec![b' '; STOCK_WINDOW + 16];
    input[..8].copy_from_slice(b"HeadStop");
    input[STOCK_WINDOW - 4..STOCK_WINDOW].copy_from_slice(b"Tail");
    input[STOCK_WINDOW + 12..].copy_from_slice(b"Note");
    let mut windows = 0;
    let mut hits = Vec::new();
    index.scan(
        &input,
        Some(&ObjectContext::raw(&input)),
        8,
        || Ok(()),
        |event| {
            match event {
                FileTypeEvent::Hit {
                    rule_id, starts, ..
                } => {
                    hits.push((rule_id, starts.to_vec()));
                    if rule_id == 1 {
                        return Ok(FileTypeDecision::StopWindow);
                    }
                }
                FileTypeEvent::EndWindow => windows += 1,
            }
            Ok(FileTypeDecision::Keep)
        },
    )?;
    assert_eq!(
        hits,
        [(1, vec![4]), (0, vec![0]), (2, vec![STOCK_WINDOW + 12])]
    );
    assert_eq!(windows, 2);
    index.scan(
        b"Note",
        None,
        0,
        || Ok(()),
        |event| {
            assert!(!matches!(event, FileTypeEvent::Hit { .. }));
            Ok(FileTypeDecision::Keep)
        },
    )?;
    Ok(())
}
