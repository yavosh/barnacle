use super::*;
use crate::body::{Offset, Pattern};

#[test]
fn seed_prefers_a_byte_change_over_rare_padding() -> io::Result<()> {
    let mut frequencies = vec![20; 65536];
    frequencies[pair(b"..")] = 0;
    let pattern = Pattern::compile("4162636465662e2e2e2e2e2e2e2e")?;
    let (key, shift) = seed(&pattern.parts()[0], &frequencies);
    assert_eq!((key.bytes(), shift), (b"f.....".as_slice(), 5));
    let repeats = Pattern::compile("2e2e2e2e2e2e2e2e")?;
    let (key, shift) = seed(&repeats.parts()[0], &frequencies);
    assert_eq!((key.bytes(), shift), (b"......".as_slice(), 0));
    Ok(())
}

fn rule(text: &str, nocase: bool) -> io::Result<Rule> {
    Ok(Rule {
        target: Target::Generic,
        offset: Offset::parse("*", Target::Generic)?,
        pattern: Pattern::compile_modified(text, false, nocase, false)?,
        bm_prefix: None,
    })
}

#[test]
fn exact_and_folded_seeds_share_ordered_multipart_evidence() -> io::Result<()> {
    // Both multipart records activate at Head. Only the folded record accepts
    // the final mixed-case run, which straddles a stock window boundary.
    let mut rules = Vec::new();
    for (text, nocase) in [
        ("48656164*41414141", false),
        ("68456144*61616161", true),
        ("4e6f7465", false),
        ("6e4f7445", true),
        ("31323334", true),
    ] {
        rules.push(rule(text, nocase)?);
    }
    let idx = SearchIndex::build(&rules)?;
    let mut bytes = vec![b'.'; STOCK_WINDOW + 12];
    bytes[8150..8154].copy_from_slice(b"Head");
    bytes[BLOCK - 1..BLOCK + 3].copy_from_slice(b"nOtE");
    bytes[STOCK_WINDOW - 2..STOCK_WINDOW + 2].copy_from_slice(b"aAaA");
    bytes[STOCK_WINDOW + 5..STOCK_WINDOW + 9].copy_from_slice(b"1234");
    let mut hits = Vec::new();
    idx.run(
        &rules,
        &bytes,
        &ObjectContext::raw(&bytes),
        false,
        || Ok(()),
        &mut |hit| hits.push((hit.rule_id, hit.start, hit.end)),
    )?;
    hits.sort_unstable();
    assert_eq!(
        hits,
        [
            (1, 8150, STOCK_WINDOW + 2),
            (3, BLOCK - 1, BLOCK + 3),
            (4, STOCK_WINDOW + 5, STOCK_WINDOW + 9),
        ]
    );
    Ok(())
}

#[test]
fn splitting_dense_mixed_blocks_keeps_each_occurrence() -> io::Result<()> {
    let rules = [
        rule("414141", false)?,
        rule("616161", true)?,
        rule("414141", true)?,
    ];
    let idx = SearchIndex::build(&rules)?;
    // Three overlapping programs exceed EVENT_LIMIT in an unsplit block.
    let bytes = vec![b'A'; BLOCK + 100];
    let mut counts = [0; 3];
    idx.run(
        &rules,
        &bytes,
        &ObjectContext::raw(&bytes),
        false,
        || Ok(()),
        &mut |hit| counts[hit.rule_id as usize] += 1,
    )?;
    assert_eq!(counts, [bytes.len() - 2; 3]);
    Ok(())
}

#[test]
fn deferred_body_hit_hides_only_its_own_phase_and_window() -> io::Result<()> {
    use crate::body::BodyIndex;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("cards.ndb");
    std::fs::write(
        &path,
        concat!(
            "Future:0:*:667574757265:214\n",
            "PUA.Test.Card:0:*:63617264\n",
            "Other.BM:0:*:6e6f7465\n",
            "Other.AC:0:*:6d656d6f??626f6f6b\n",
        ),
    )?;
    let index = BodyIndex::load_sources(&[(&path, true)], 213, &crate::IgnoreSet::default())?;
    assert_eq!(index.rule_count(), 3);
    assert_eq!(index.name(0), "PUA.Test.Card");
    assert_eq!(index.name(1), "Other.BM");
    assert_eq!(index.name(2), "Other.AC");
    let scan = |bytes: &[u8]| {
        let mut seen = Vec::new();
        let hit = index.first_match_ordered_with_pua(
            bytes,
            &ObjectContext::raw(bytes),
            None,
            &mut BodyWindowStops::default(),
            || Ok(()),
            |name| {
                seen.push(name.to_owned());
                crate::is_pua_name(name)
            },
        )?;
        Ok::<_, io::Error>((hit, seen))
    };
    let (hit, names) = scan(b"card ... note ... memo book")?;
    assert_eq!(names, ["PUA.Test.Card", "Other.AC"]);
    assert_eq!(hit, Some("Other.AC"));
    assert_eq!(scan(b"card ... note")?.0, None);
    for len in [STOCK_WINDOW, STOCK_WINDOW + 12] {
        let mut bytes = vec![b'.'; len];
        bytes[..4].copy_from_slice(b"card");
        bytes[STOCK_WINDOW - 4..STOCK_WINDOW].copy_from_slice(b"note");
        assert_eq!(scan(&bytes)?.0, Some("Other.BM"));
    }
    Ok(())
}

#[test]
fn category_filter_checks_ndu_after_fields_and_before_pattern() -> io::Result<()> {
    use crate::{IgnoreSet, PuaPolicy, body::BodyIndex};
    let directory = tempfile::tempdir()?;
    let pua = directory.path().join("optional.NDU");
    let regular = directory.path().join("regular.ndb");
    std::fs::write(
        &pua,
        "PUA.Other.Sample:0:*:invalid\nPUA.Cards.Sample:0:*:63617264\n",
    )?;
    std::fs::write(&regular, "Other:0:*:6e6f7465\n")?;
    let policy = PuaPolicy::from_categories(true, &["Cards".into()], &[])?;
    let load = || {
        BodyIndex::load_with_pua(
            &[(&pua, true), (&regular, true)],
            213,
            &IgnoreSet::default(),
            true,
            &policy,
            |p| std::fs::File::open(p),
        )
    };
    let index = load()?;
    assert_eq!(index.rule_count(), 2);
    assert_eq!(index.inventory[0].skipped_pua, 1);
    std::fs::write(&pua, "PUA.Other.Sample:0\n")?;
    assert!(load().is_err());
    Ok(())
}
