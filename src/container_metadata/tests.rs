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
        position: 1,
        encrypted: false,
    };
    assert_eq!(
        table
            .zip_rules()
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
                pdf_hooks: None,
                pe_hooks: None,
                section_hashes: None,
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
