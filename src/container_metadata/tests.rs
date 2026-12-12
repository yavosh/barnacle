use super::*;
use crate::Feed;
use std::fs;

#[test]
fn byte_patterns_follow_bsd_escapes_brackets_and_anchors() {
    let re = pattern::compile(r"^notes/[a-c]+[\\]\d\.(txt|log)$").unwrap();
    assert!(re.is_match(br"notes/ac\d.txt"));
    assert!(!re.is_match(br"Notes/ac\d.txt"));
    assert!(!re.is_match(br"notes/ac\4.txt"));
    let re = pattern::compile(r"\<note\>").unwrap();
    assert!(re.is_match(b"/note."));
    assert!(!re.is_match(b"/notes"));
    assert!(!re.is_match(b"footnote"));
    assert!(pattern::compile("^.$").unwrap().is_match(b"\n"));
    assert!(pattern::compile("^.$").unwrap().is_match(&[0xff]));
    assert!(pattern::compile("^[a&&b]$").unwrap().is_match(b"&"));
    let re = pattern::compile("(?i)^notes/[a-c]+$").unwrap();
    assert!(re.is_match(b"Notes/ABc"));
    assert!(!re.is_match(b"Notes/D"));
    for expression in [
        "a+?",
        "a(?i)text",
        "(?i)(?i)x",
        "(a|)",
        "note{256}",
        "[a-b-c]",
        "[[=e=]]",
    ] {
        assert!(pattern::compile(expression).is_err(), "{expression}");
    }
}

#[test]
fn bounds_distinguish_exact_zero_from_open_intervals() {
    for (field, accepted, rejected) in [
        ("0", 0, 1),
        ("0-3", 0, 4),
        ("3-0", 8, 2),
        ("1-3", 3, 0),
        ("7", 7, 8),
    ] {
        let bounds = Bounds::parse(field).unwrap();
        assert!(bounds.contains(accepted));
        assert!(!bounds.contains(rejected));
    }
    assert!(Bounds::parse("*").unwrap().contains(u64::MAX));
}

#[test]
fn loader_checks_eligible_records_after_name_token_ignores() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let ignore = tmp.path().join("records.ign2");
    let digest = crate::hash_reader(&b"Ignore.Receipt"[..])?.md5_hex();
    fs::write(&ignore, format!("Ignore.Receipt:{digest}\n"))?;
    let (_, ignores) = Feed::load_sources_with_ignores(&[(ignore.as_path(), false)], 213)?;
    let local = tmp.path().join("local.cdb");
    fs::write(
        &local,
        concat!(
            "Ignore.Receipt (Clam) note:unsupported:*:*:*:*:*:*:*:*\n",
            "Later:unsupported:*:*:*:*:*:*:*:*:214:bad\n",
            "Old:unsupported:*:*:*:*:*:*:*:*:0:212\n",
            "Local (Clam):CL_TYPE_ZIP:*:receipt:*:*:0:1:*:\n",
            "Dormant:CL_TYPE_RAR:*:receipt:*:*:0:1:*:reserved\n"
        ),
    )?;
    let official = tmp.path().join("official.cdb");
    fs::write(&official, "Official:CL_TYPE_ZIP:*:receipt:*:*:*:*:*:*\n")?;
    let mut table = ContainerMetadata::load(&[(&local, false), (&official, true)], 213, &ignores)?;
    assert_eq!(table.rule_count(), 3);
    let member = Member {
        name: b"notes/receipt.txt",
        compressed: 1,
        expanded: 1,
        crc: 0,
        position: 1,
        encrypted: false,
    };
    assert_eq!(
        table
            .zip_rules("CL_TYPE_ZIP")
            .filter_map(|rule| rule.match_name(10, &member))
            .collect::<Vec<_>>(),
        ["Official", "Local.UNOFFICIAL"]
    );
    let err = table
        .add("Other:*:*:*:*:*:*:*:*:*", false, 213, &ignores)
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    Ok(())
}

#[test]
fn legacy_crc_matches_only_legacy_rules_and_preserves_load_order() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let cdb = tmp.path().join("receipt.cdb");
    let zmd = tmp.path().join("receipt.zmd");
    let rmd = tmp.path().join("receipt.rmd");
    fs::write(&cdb, "Extended:CL_TYPE_ZIP:*:receipt:*:*:*:*:12345678:*\n")?;
    fs::write(
        &zmd,
        concat!(
            "Zero:0:receipt:3:3:00:8:2:7\n",
            "Legacy:2:receipt:3:3:ABCDEF01:8:2:7\n",
        ),
    )?;
    fs::write(&rmd, "Dormant:0:receipt:3:3:ABCDEF01:*:2:*\n")?;
    let table = ContainerMetadata::load(
        &[(&cdb, false), (&zmd, true), (&rmd, false)],
        213,
        &IgnoreSet::default(),
    )?;
    assert_eq!(table.rule_count(), 4);
    let mut member = Member {
        name: b"receipt.txt",
        compressed: 3,
        expanded: 3,
        position: 2,
        crc: 0xabcdef01,
        encrypted: false,
    };
    let matches = |member: &Member<'_>| {
        table
            .zip_rules("CL_TYPE_ZIP")
            .filter_map(|rule| rule.match_name(10, member))
            .collect::<Vec<_>>()
    };
    assert_eq!(matches(&member), ["Legacy", "Zero", "Extended.UNOFFICIAL"]);
    member.crc = 0x12345678;
    assert_eq!(matches(&member), ["Zero", "Extended.UNOFFICIAL"]);
    Ok(())
}

#[test]
fn legacy_numeric_validation_precedes_name_ignores() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let ignore = tmp.path().join("receipt.ign2");
    let zmd = tmp.path().join("receipt.zmd");
    fs::write(&ignore, "Ignored\n")?;
    let (_, ignores) = Feed::load_sources_with_ignores(&[(&ignore, false)], 213)?;
    fs::write(&zmd, "Ignored:0:*:*:*:abc:*:*:*\n")?;
    assert_eq!(
        ContainerMetadata::load(&[(&zmd, false)], 213, &ignores)?.rule_count(),
        0
    );
    fs::write(&zmd, "# comment\nIgnored:0:*:*:*:*:bad:*:*\n")?;
    let error = ContainerMetadata::load(&[(&zmd, false)], 213, &ignores)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("receipt.zmd:2:"));
    for rule in [
        "Receipt:0:*:*:*:abc:*:*:*\n",
        "Receipt:0:*:*:*:zz:*:*:*\n",
        "Receipt:0:*:*:*:ffffffff:*:*:*\n",
    ] {
        fs::write(&zmd, rule)?;
        let error = ContainerMetadata::load(&[(&zmd, false)], 213, &ignores)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("receipt.zmd:1:"));
    }
    Ok(())
}

#[test]
fn zip_metadata_checks_cancellation_between_rule_batches() -> io::Result<()> {
    use crate::objects::{Options, ScanRules, Verdict, scan_with_rules};

    let tmp = tempfile::tempdir()?;
    let archive = include_bytes!("../../tests/fixtures/zip/ledger-deflate64.zip");
    let mut table = ContainerMetadata::default();
    let ignores = IgnoreSet::default();
    table.add("Receipt:CL_TYPE_ZIP:*:*:*:*:*:*:*:*", true, 213, &ignores)?;
    let scan = |table: &ContainerMetadata, check: &mut dyn FnMut() -> io::Result<()>| {
        scan_with_rules(
            archive,
            &Options::default(),
            tmp.path(),
            ScanRules {
                early_raw: false,
                pdf_hooks: None,
                pe_hooks: None,
                section_hashes: None,
                import_hashes: None,
                certificates: None,
                metadata: Some(table),
                phishing: None,
                allowlist: None,
                root_hashes: None,
            },
            |_, _| Ok(Verdict::Miss),
            check,
        )
    };
    let mut allowance = 0;
    assert_eq!(
        scan(&table, &mut || {
            allowance += 1;
            Ok(())
        })?,
        Verdict::Found("Receipt".into())
    );
    for _ in 0..32 {
        table.add("Other:CL_TYPE_ZIP:1:*:*:*:*:*:*:*", true, 213, &ignores)?;
    }
    let err = scan(&table, &mut || {
        if allowance == 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        allowance -= 1;
        Ok(())
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    Ok(())
}
