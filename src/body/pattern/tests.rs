use super::*;

fn part_hits(text: &str, data: &[u8], range: RangeInclusive<usize>) -> Vec<(usize, usize)> {
    let pattern = Pattern::compile(text).unwrap();
    assert_eq!(pattern.parts().len(), 1);
    let part = &pattern.parts()[0];
    let mut hits = Vec::new();
    for pos in 0..data.len() {
        part.hits_for_anchor(data, &[], pos, range.clone(), |a, b| hits.push((a, b)))
            .unwrap();
    }
    hits
}

fn modified_hits(
    pattern: &Pattern,
    part: usize,
    data: &[u8],
    preceding: &[u8],
) -> Vec<(usize, usize)> {
    let mut hits = Vec::new();
    for pos in 0..data.len() {
        pattern.parts()[part]
            .hits_for_anchor(data, preceding, pos, 0..=data.len(), |start, end| {
                hits.push((start, end))
            })
            .unwrap();
    }
    hits
}

#[test]
fn nocase_folds_ascii_literals_and_alternatives_but_preserves_masks() {
    let p = Pattern::compile_modified("4142(63|78)44?5", false, true, false).unwrap();
    assert!(p.parts()[0].nocase());
    assert_eq!(p.parts()[0].anchor(), b"ab");
    assert_eq!(modified_hits(&p, 0, b"ABcDe abXDE", &[]), [(0, 5), (6, 11)]);
    let mask = Pattern::compile_modified("41626?64", false, true, false).unwrap();
    assert_eq!(modified_hits(&mask, 0, b"ABcD ABCD", &[]), [(0, 4)]);
    let high = Pattern::compile_modified("c06162", false, true, false).unwrap();
    assert_eq!(modified_hits(&high, 0, b"\xc0AB \xe0ab", &[]), [(0, 3)]);
    assert!(Pattern::compile_modified("6162!(63|78)6465", false, true, false).is_err());
}

#[test]
fn wide_bytes_and_raw_gaps_keep_distinct_widths() {
    for (hex, yes, no) in [
        ("61??63", b"a\0X\0c\0".as_slice(), b"a\0XYc\0".as_slice()),
        ("61{1}63", b"a\0Xc\0", b"a\0X\0c\0"),
        ("61(62|78)63", b"a\0x\0c\0", b"a\0xXc\0"),
        ("61(62{1}|78)63", b"a\0b\0Xc\0", b"a\0b\0X\0c\0"),
        ("61[1]63", b"a\0Xc\0", b"a\0X\0c\0"),
    ] {
        let p = Pattern::compile_modified(hex, true, false, false).unwrap();
        assert_eq!(modified_hits(&p, 0, yes, &[]), [(0, yes.len())], "{hex}");
        assert!(modified_hits(&p, 0, no, &[]).is_empty(), "{hex}");
    }
    let p = Pattern::compile_modified("61{1-2}63", true, false, false).unwrap();
    assert_eq!(p.parts().len(), 2);
    let mut state = MatchState::default();
    assert_eq!(state.advance(&p, 0, 0, 2, false), None);
    assert_eq!(state.advance(&p, 1, 5, 7, false), None);
    assert_eq!(state.advance(&p, 1, 4, 6, false), Some((0, 6)));
}

#[test]
fn fullword_brackets_and_alternatives_use_reference_span() {
    for (hex, data, expected) in [
        ("61[1]626364", b" aXbcd ".as_slice(), Some((1, 6))),
        ("616263(64|6465)", b" abcde ", Some((1, 6))),
        ("(64|6564)616263", b" edabc ", None),
        ("(6564|64)616263", b" edabc ", Some((1, 6))),
    ] {
        let p = Pattern::compile_modified(hex, false, false, true).unwrap();
        assert_eq!(
            modified_hits(&p, 0, data, &[]),
            expected.into_iter().collect::<Vec<_>>(),
            "{hex}"
        );
    }
    for (hex, text, expected) in [
        ("637265646974(20|2078)", "credit x ", Some((0, 16))),
        ("(20|7820)637265646974", "x credit", None),
        ("(7820|20)637265646974", "x credit", Some((0, 16))),
    ] {
        let wide = text
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let p = Pattern::compile_modified(hex, true, false, true).unwrap();
        assert_eq!(
            modified_hits(&p, 0, &wide, &[]),
            expected.into_iter().collect::<Vec<_>>(),
            "{hex}"
        );
    }
    assert!(Pattern::compile_modified("61[1-2]626364", false, false, true).is_err());
    let p = Pattern::compile_modified("48454144*5441494c", false, false, true).unwrap();
    let data = b"xHEAD  HEAD TAIL .";
    assert_eq!(modified_hits(&p, 0, data, &[]), [(7, 11)]);
    assert_eq!(modified_hits(&p, 1, data, &[]), [(12, 16)]);
}

#[test]
fn word_boundaries_use_preceding_bytes() {
    let ascii = Pattern::compile_modified("6162", false, false, true).unwrap();
    assert_eq!(modified_hits(&ascii, 0, b"ab_", &[]), [(0, 2)]);
    assert!(modified_hits(&ascii, 0, b"ab_", b"xx").is_empty());
    assert_eq!(modified_hits(&ascii, 0, b".ab", b"xx"), [(1, 3)]);
    let wide = Pattern::compile_modified("6162", true, false, true).unwrap();
    assert_eq!(modified_hits(&wide, 0, b"Xa\0b\0", &[]), [(1, 5)]);
    assert_eq!(modified_hits(&wide, 0, b"Xa\0b\0", b"xx"), [(1, 5)]);
    assert_eq!(modified_hits(&wide, 0, b"\0a\0b\0", b"x."), [(1, 5)]);
    assert!(modified_hits(&wide, 0, b"\0a\0b\0", b".x").is_empty());
    assert!(modified_hits(&wide, 0, b".\0a\0b\0Q", b"xx").is_empty());
    assert_eq!(modified_hits(&wide, 0, b".\0a\0b\0Q!", b"xx"), [(2, 6)]);
    assert!(modified_hits(&wide, 0, b"X\0a\0b\0", &[]).is_empty());
}

#[test]
fn bytes_masks_alternatives_and_overlaps() {
    assert_eq!(part_hits("616161", b"aaaa", 0..=4), [(0, 3), (1, 4)]);
    assert_eq!(part_hits("6?6263?4??", b"abcd!abcd!", 1..=9), [(5, 10)]);
    assert_eq!(
        part_hits("6162(6364|6378)65", b"abcdeabcxe", 0..=10),
        [(0, 5), (5, 10)]
    );
    assert_eq!(
        part_hits("6162!(6364|6263)65", b"abcdeabcxe", 0..=10),
        [(5, 10)]
    );
    assert_eq!(
        part_hits("6162(63|6364)65", b"abcdeabce", 0..=9),
        [(0, 5), (5, 9)]
    );
    assert_eq!(
        part_hits("6162(63{1}|7?7?)65", b"abcdeabzze", 0..=10),
        [(0, 5), (5, 10)]
    );
    // Preserve alternative order when different lengths can both finish at this anchor.
    assert_eq!(part_hits("616263(6465|64)", b"abcde", 0..=5), [(0, 5)]);
}

#[test]
fn single_arm_groups_keep_the_stock_anchor_and_width() {
    assert_eq!(part_hits("4142(6364)4546", b"--ABcdEF--", 2..=2), [(2, 8)]);
    assert!(part_hits("4142(6364)4546", b"---ABcdEF--", 2..=2).is_empty());
    assert!(part_hits("4142(6364)4546", b"--ABEF--", 2..=2).is_empty());
    assert!(Pattern::compile("(414263644546)").is_err());
    assert_eq!(
        part_hits("4142!(6364)4546", b"--ABcdEF--ABxyEF--", 0..=18),
        [(10, 16)]
    );
    assert_eq!(part_hits("4142(63?4)4546", b"--ABcTEF--", 0..=10), [(2, 8)]);
    let fullword = Pattern::compile_modified("4142(6364)4546", false, false, true).unwrap();
    assert_eq!(
        modified_hits(&fullword, 0, b"-ABcdEF-ABcdEFx", &[]),
        [(1, 7)]
    );
}

#[test]
fn trailing_empty_arm_depends_on_anchor_direction() {
    let data = b"--ABCDcdEFGH--ABCDEFGH--ABCDxyEFGH--";
    assert_eq!(
        part_hits("41424344(6364|)45464748", data, 0..=data.len()),
        [(2, 12), (14, 22)]
    );
    assert_eq!(
        part_hits("4142(6364|)4546", b"--ABcdEF--ABEF--", 0..=16),
        [(2, 8)]
    );
    let wide = Pattern::compile_modified("4142(6364|)4546", true, false, false).unwrap();
    assert_eq!(modified_hits(&wide, 0, b"A\0B\0E\0F\0", &[]), [(0, 8)]);
    let fullword = Pattern::compile_modified("41424344(6364|)", false, false, true).unwrap();
    assert_eq!(
        modified_hits(&fullword, 0, b" ABCDcd ABCD! ABCDxy ", &[]),
        [(1, 7), (8, 12)]
    );
}

#[test]
fn bracket_flanks_keep_core_coordinates() {
    let pattern = "41[1-2]424344[0-1]45";
    assert_eq!(part_hits(pattern, b"AxBCDE", 2..=2), [(2, 5)]);
    assert_eq!(part_hits(pattern, b"AxxBCDxE", 3..=3), [(3, 6)]);
    assert!(part_hits(pattern, b"AxxxBCDE", 0..=8).is_empty());
    assert!(part_hits(pattern, b"AxBCDx", 0..=6).is_empty());
    assert!(part_hits(pattern, b"AxBCDE", 0..=0).is_empty());
}

#[test]
fn multipart_reports_stock_first_position_for_each_final_hit() {
    let pattern = Pattern::compile("6162{2-5}6364*6566").unwrap();
    let mut state = MatchState::default();
    assert_eq!(state.advance(&pattern, 0, 1, 3, false), None);
    assert_eq!(state.advance(&pattern, 0, 9, 11, false), None);
    assert_eq!(state.advance(&pattern, 1, 13, 15, false), None);
    assert_eq!(state.advance(&pattern, 2, 15, 17, false), Some((9, 17)));
    assert_eq!(state.advance(&pattern, 2, 20, 22, false), Some((9, 22)));
}

#[test]
fn multipart_tracks_first_slot_and_eight_recent_ends() {
    let pattern = Pattern::compile("6162{1-1}6364").unwrap();
    let mut state = MatchState::default();
    for start in 0..11 {
        assert_eq!(state.advance(&pattern, 0, start, start + 2, false), None);
    }
    // The oldest start is retained even after the history wraps.
    assert_eq!(state.advance(&pattern, 1, 3, 5, false), Some((0, 5)));
    assert_eq!(state.advance(&pattern, 1, 4, 6, false), None);
    assert_eq!(state.advance(&pattern, 1, 13, 15, false), Some((10, 15)));
}

#[test]
fn malformed_and_unimplemented_syntax_returns_errors() {
    for text in [
        "a",
        "6162?",
        "6162**6364",
        "6162{4-2}6364",
        "6162{a}6364",
        "6162!",
        "????",
        "61[34]6263",
        "6162[1-2]ff00",
        "6162(63|646)",
        "6162!(63|6465)",
        "6162()",
        "6162(|63)",
        "6162!(63|)",
        "(63|)6162",
        "6162(63||64)",
        "6162(6*|6465)",
        "6162(B)",
        "6162{2",
    ] {
        assert!(Pattern::compile(text).is_err(), "{text}");
    }
}
