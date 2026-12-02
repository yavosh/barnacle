use super::*;
use std::fs;

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

#[test]
fn catalog_entries_use_algorithm_specific_size_gates() -> io::Result<()> {
    let bytes = b"stationery receipt";
    let hashes = crate::hash_reader(bytes.as_slice())?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("catalog.sfp");
    let ignores = IgnoreSet::default();
    let sha1 = hex(&sha1::Sha1::digest(bytes));
    let sha256 = hex(&Sha256::digest(bytes));
    let load = |text: &str| {
        fs::write(&path, text)?;
        FileAllowlist::load(&[&path], PINNED_FLEVEL, &ignores)
    };
    let sha1_catalog = load(&format!("{sha1}:1:Catalog\n"))?;
    assert!(sha1_catalog.matches_hashes(&hashes));
    let sha256_catalog = load(&format!("{sha256}:1:Catalog\n"))?;
    assert!(!sha256_catalog.matches_bytes(bytes, &mut || panic!("ineligible size was hashed"))?);
    let other = hex(&Sha256::digest(b"another receipt"));
    for size in [bytes.len().to_string(), "*".into()] {
        let table = load(&format!("{sha256}:1:Catalog\n{other}:{size}:Other:73\n"))?;
        assert!(table.matches_bytes(bytes, &mut || Ok(()))?);
    }
    let table = load(&format!("{sha1}:2:Signed\n{sha256}:2:Signed\n"))?;
    assert!(table.has_authenticode(Algorithm::Sha1));
    assert!(table.has_authenticode(Algorithm::Sha256));
    assert!(!table.has_authenticode(Algorithm::Md5));
    assert!(table.matches_authenticode(Algorithm::Sha1, &sha1::Sha1::digest(bytes)));
    assert!(table.matches_authenticode(Algorithm::Sha256, &Sha256::digest(bytes)));
    assert!(!table.matches_hashes(&hashes));
    assert!(!table.may_match_size(2));
    assert!(!table.may_match_above(1));
    assert!(load(&format!("{sha1}:2:Future:214\n"))?.is_empty());
    Ok(())
}

#[test]
fn section_sources_keep_original_lines_and_hash_buckets() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let mdb = dir.path().join("notes.MDB");
    let msb = dir.path().join("receipts.msb");
    let md5 = hex(&Md5::digest(b"notes")).to_ascii_uppercase();
    let sha1 = hex(&sha1::Sha1::digest(b"notes"));
    let sha256 = hex(&Sha256::digest(b"notes"));
    let ignored = format!("03:{md5}:Receipt:73:213");
    let first = format!(
        "# notes\r\n{ignored}\r\n4:{md5}:Receipt\r\n*:{md5}:Any:73\r\n5:{md5}:Earlier\r\n\
         3:{md5}:Future:214\r\n3:{md5}:Expired:73:212\r\n"
    );
    let second = format!("5:{md5}:Later\n*:{sha1}:Sha1:73\n3:{sha256}:Sha256\n");
    fs::write(&mdb, &first)?;
    fs::write(&msb, &second)?;
    let mut ignores = IgnoreSet::default();
    ignores.add(&format!(
        "Receipt:{}",
        hex(&Md5::digest(ignored.as_bytes()))
    ))?;
    let feed = Feed::load_section_sources(&[(&mdb, false), (&msb, true)], PINNED_FLEVEL, &ignores)?;
    assert_eq!(feed.inventory[0].records, 6);
    assert_eq!(feed.inventory[0].skipped_ignored, 1);
    assert_eq!(feed.inventory[0].skipped_flevel, 2);
    assert_eq!(feed.inventory[0].eligible, [[2, 1], [0, 0], [0, 0]]);
    assert_eq!(feed.inventory[1].eligible, [[1, 0], [0, 1], [1, 0]]);
    for (source, contents) in feed.inventory.iter().zip([first, second]) {
        assert_eq!(source.sha256, hex(&Sha256::digest(contents.as_bytes())));
    }
    assert_eq!(feed.duplicate_keys, 1);
    let hashes = crate::hash_reader(&b"notes"[..])?;
    for rule in &feed.rules {
        assert_eq!(rule.digest, hashes.digests[rule.algorithm as usize]);
    }
    let keys: Vec<_> = feed
        .rules
        .iter()
        .map(|r| (r.algorithm, r.size, r.name.as_str()))
        .collect();
    assert_eq!(
        keys,
        [
            (Algorithm::Md5, None, "Any.UNOFFICIAL"),
            (Algorithm::Md5, Some(4), "Receipt.UNOFFICIAL"),
            (Algorithm::Md5, Some(5), "Later"),
            (Algorithm::Sha1, None, "Sha1"),
            (Algorithm::Sha256, Some(3), "Sha256"),
        ]
    );
    Ok(())
}

#[test]
fn section_sources_reject_other_families_and_invalid_sizes() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let ignores = IgnoreSet::default();
    for ext in ["hdb", "hsb", "mdu", "msu", "ign", "fp"] {
        let path = dir.path().join(format!("notes.{ext}"));
        let error = Feed::load_section_sources(&[(&path, false)], PINNED_FLEVEL, &ignores)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
    let path = dir.path().join("notes.mdb");
    fs::write(
        &path,
        format!("# note\n*:{}:Note\n", hex(&Md5::digest(b"notes"))),
    )?;
    let error = Feed::load_section_sources(&[(&path, false)], PINNED_FLEVEL, &ignores)
        .err()
        .unwrap();
    assert!(error.to_string().contains("notes.mdb:2: wildcard size"));
    let error = Feed::load_sources(&[(&path, false)], PINNED_FLEVEL)
        .err()
        .unwrap();
    assert!(error.to_string().contains("unsupported database family"));
    Ok(())
}

#[test]
fn pua_categories_match_the_configured_sequence() -> io::Result<()> {
    let categories = ["Alpha".into(), "Beta".into()];
    let include = PuaPolicy::from_categories(true, &categories, &[])?;
    let exclude = PuaPolicy::from_categories(true, &[], &categories)?;
    assert!(include.allows("PUA.Test.Alpha.Beta.Receipt"));
    assert!(!exclude.allows("PUA.Test.Alpha.Beta.Receipt"));
    for other in [
        "PUA.Beta.Alpha.Receipt",
        "PUA.Alpha.beta.Receipt",
        "PUA.Alpha.Note.Beta.Receipt",
    ] {
        assert!(!include.allows(other));
        assert!(exclude.allows(other));
    }
    for malformed in ["Other.Alpha.Beta.Receipt", "PUA.Alpha", "PUA"] {
        assert!(!exclude.allows(malformed));
    }
    let category = "a".repeat(29);
    let limit = PuaPolicy::from_categories(true, std::slice::from_ref(&category), &[])?;
    assert!(limit.allows(&format!("PUA.{category}.Receipt")));
    assert!(!exclude.allows(&format!("PUA.{category}a.Receipt")));
    assert!(PuaPolicy::from_categories(false, &categories, &categories)? == PuaPolicy::Disabled);
    assert!(PuaPolicy::from_categories(true, &categories, &categories).is_err());
    Ok(())
}

#[test]
fn pua_hashes_apply_size_then_category_then_ignore_and_digest() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let include = PuaPolicy::from_categories(true, &["Alpha".into()], &[])?;
    let md5 = hex(&Md5::digest(b"invoice"));
    let ignore = dir.path().join("receipt.ign2");
    let hash = dir.path().join("receipt.hdu");
    let sections = dir.path().join("receipt.msu");
    let ordinary = dir.path().join("ordinary.hsb");
    let ignored = "bad:7:PUA.Alpha.Ignore";
    fs::write(
        &ignore,
        format!("PUA.Alpha.Ignore:{}\n", hex(&Md5::digest(ignored))),
    )?;
    fs::write(
        &hash,
        format!("{ignored}\nbad:7:PUA.Beta.Broken\n{md5}:7:PUA.Alpha.Hash\n"),
    )?;
    fs::write(&ordinary, format!("{md5}:8:Ordinary\n"))?;
    let (feed, ignores) = Feed::load_sources_with_ignores_and_pua(
        &[(&hash, false), (&ordinary, false), (&ignore, true)],
        PINNED_FLEVEL,
        &include,
    )?;
    assert_eq!(feed.rules.len(), 2);
    assert_eq!(feed.rules[0].name, "PUA.Alpha.Hash.UNOFFICIAL");
    assert_eq!(feed.rules[1].name, "Ordinary.UNOFFICIAL");
    assert_eq!(feed.inventory[1].skipped_pua, 1);
    assert_eq!(feed.inventory[1].skipped_ignored, 1);
    fs::write(
        &sections,
        format!("*:bad:PUA.Beta.Broken:73\n*:{md5}:PUA.Alpha.Section:73\n"),
    )?;
    let feed = Feed::load_section_sources_with_pua(
        &[(&sections, true)],
        PINNED_FLEVEL,
        &ignores,
        &include,
    )?;
    assert_eq!(feed.rules.len(), 1);
    assert_eq!(feed.rules[0].name, "PUA.Alpha.Section");
    assert_eq!(feed.rules[0].size, None);
    fs::write(&hash, "bad:0:PUA.Beta.Broken\n")?;
    let err = Feed::load_sources_with_ignores_and_pua(&[(&hash, false)], PINNED_FLEVEL, &include)
        .err()
        .unwrap();
    assert!(err.to_string().contains("receipt.hdu:1: file size"));
    fs::write(&hash, format!("{md5}:7:Ordinary\n"))?;
    let (all, _) =
        Feed::load_sources_with_ignores_and_pua(&[(&hash, true)], PINNED_FLEVEL, &PuaPolicy::All)?;
    assert_eq!(all.rules[0].name, "Ordinary");
    Ok(())
}

#[test]
fn openioc_loads_wildcards_and_preserves_digest_spelling() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("stationery receipt.IOC");
    let digest = hex(&Md5::digest(b"receipt")).to_ascii_uppercase();
    let xml = format!(
        "<ioc><definition><Indicator operator=\"OR\"><IndicatorItem condition=\"is\"><Context document=\"FileItem\" search=\"FileItem/Md5sum\"/><Content type=\"md5\">{digest}</Content></IndicatorItem></Indicator></definition></ioc>"
    );
    fs::write(&path, &xml)?;
    let feed = Feed::load_sources(&[(&path, false)], PINNED_FLEVEL)?;
    assert_eq!(feed.inventory[0].records, 1);
    assert_eq!(feed.inventory[0].eligible, [[0, 1], [0, 0], [0, 0]]);
    assert_eq!(
        feed.inventory[0].sha256,
        hex(&Sha256::digest(xml.as_bytes()))
    );
    assert_eq!(feed.rules.len(), 1);
    assert_eq!(feed.rules[0].size, None);
    assert_eq!(
        feed.rules[0].name,
        format!("stationery_receipt.IOC.{digest}.UNOFFICIAL")
    );
    for invalid in [
        "<ioc><definition>",
        "<ioc><definition><Indicator><IndicatorItem><Context document=\"FileItem\" search=\"FileItem/Md5sum\"/><Content>not a hash</Content></IndicatorItem></Indicator></definition></ioc>",
    ] {
        fs::write(&path, invalid)?;
        let error = Feed::load_sources(&[(&path, false)], PINNED_FLEVEL)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("stationery receipt.IOC"));
    }
    Ok(())
}
