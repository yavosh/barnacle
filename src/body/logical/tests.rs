use super::*;

fn load(text: &str) -> io::Result<LogicalIndex> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("sample.ldb");
    std::fs::write(&path, text)?;
    LogicalIndex::load_with(&[(&path, true)], 213, &IgnoreSet::default(), |p| {
        File::open(p)
    })
}

#[test]
fn category_filter_applies_only_to_ldu() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let pua = dir.path().join("extra.LDU");
    let ordinary = dir.path().join("base.ldb");
    std::fs::write(
        &pua,
        "PUA.Other.Card;Target:0;0;invalid\nPUA.Cards.Note;Target:0;0;6e6f7465\n",
    )?;
    std::fs::write(&ordinary, "PUA.Other.Letter;Target:0;0;6d61696c\n")?;
    let policy = crate::PuaPolicy::from_categories(true, &["Cards".into()], &[])?;
    let index = LogicalIndex::load_with_bytecode_and_pua(
        &[(&pua, true), (&ordinary, true)],
        213,
        &IgnoreSet::default(),
        Duration::from_secs(10),
        &policy,
        |p| File::open(p),
    )?;
    assert_eq!(index.rule_count(), 2);
    Ok(())
}

#[test]
fn counts_and_target_precedence_are_local_to_each_object() -> io::Result<()> {
    let index = load(concat!(
        "Generic;Target:0;0;68656164\n",
        "Missing;Target:7;0=0;7461696c\n",
        "Multiple;Target:7;0=2;68656164*7461696c\n",
        "Other;Target:7;0;7461696c\n",
    ))?;
    for (bytes, target, expected) in [
        (b"head tail tail".as_slice(), Target::Ascii, "Multiple"),
        (b"other text".as_slice(), Target::Ascii, "Missing"),
        (b"head tail".as_slice(), Target::Ascii, "Other"),
        (b"head".as_slice(), Target::Pdf, "Generic"),
    ] {
        assert_eq!(
            index.first_match_checked(
                bytes,
                &ObjectContext::typed(target, bytes),
                LogicalObject {
                    parents: &[],
                    recursion_level: 0,
                    file_size: bytes.len(),
                    unmapped_script: false,
                    script_source: None,
                },
                || Ok(())
            )?,
            Some(expected)
        );
    }
    Ok(())
}

#[test]
fn top_level_container_and_file_map_size() -> io::Result<()> {
    let index = load(concat!(
        "Top;Engine:51-255,Target:7,Container:CL_TYPE_ANY,FileSize:20-21;0;6d61726b\n",
        "Member;Engine:51-255,Target:7,Container:CL_TYPE_ZIP;0;6d61726b\n",
    ))?;
    let bytes = b"mark";
    let context = ObjectContext::typed(Target::Ascii, bytes);
    for (parent, size, expected) in [
        (None, 20, Some("Top")),
        (None, 21, Some("Top")),
        (None, 19, None),
        (Some("CL_TYPE_ZIP"), 20, Some("Member")),
        (Some("CL_TYPE_GZ"), 20, None),
    ] {
        let layers = parent.map(|file_type| Layer {
            file_type,
            target: Target::Generic,
            size,
            name: None,
            normalized: false,
        });
        assert_eq!(
            index.first_match_checked(
                bytes,
                &context,
                LogicalObject {
                    parents: layers.as_slice(),
                    recursion_level: layers.as_slice().len(),
                    file_size: size,
                    unmapped_script: false,
                    script_source: None,
                },
                || Ok(())
            )?,
            expected
        );
    }
    Ok(())
}

#[test]
fn invalid_or_unsupported_active_rules_have_located_errors() -> io::Result<()> {
    let skipped = "Future;Engine:214-255,Target:0;0;0/read/i\n";
    assert!(load(skipped)?.is_empty());
    for (rule, reason) in [
        ("Current;Target:0;1;6d61726b;0/read/j", "PCRE option"),
        (
            "Current;Target:0;0&1;6d61726b;0/r(ead;file/i",
            "PCRE2 compile error",
        ),
        (
            "Current;Engine:51-255,Target:0,HandlerType:CL_TYPE_MAIL;0;6d61726b",
            "HandlerType",
        ),
        (
            "Current;Target:0;0;616263!(64|65)666768::a",
            "negated alternatives",
        ),
        ("Current;Engine:81-255,Target:0;0;6d61726b::x", "modifier"),
        ("Current;Target:0,FileSize:4-4;0;6d61726b", "Engine minimum"),
        (
            "Current;Engine:51-255,Target:0,EntryPoint:0-0;0;6d61726b",
            "executable Target",
        ),
        (
            "Current;Engine:50-255,Target:1,NumberOfSections:1-1;0;6d61726b",
            "Engine minimum",
        ),
    ] {
        let error = load(&format!("{skipped}{rule}\n"))
            .err()
            .expect("unsupported active rule");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("sample.ldb:2:"));
        assert!(error.to_string().contains(reason), "{error}");
    }
    Ok(())
}

#[test]
fn yara_unqualified_conditions_and_duplicate_names_reject_loading() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("receipt.yara");
    let second = dir.path().join("other.yar");
    let load = |paths: &[(&Path, bool)]| {
        LogicalIndex::load_with(paths, 213, &IgnoreSet::default(), |p| File::open(p))
    };
    std::fs::write(
        &path,
        r#"rule Receipt { strings: $a = "Receipt for paper" condition: filesize > 16 and $a }"#,
    )?;
    let error = load(&[(&path, false)]).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(error.to_string().contains("receipt.yara"));
    let literal = r#"rule Receipt { strings: $a = "Receipt for paper" condition: $a }"#;
    std::fs::write(&path, literal)?;
    std::fs::write(&second, literal)?;
    assert_eq!(load(&[(&path, false)])?.rule_count(), 1);
    let error = load(&[(&path, false), (&second, false)]).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("other.yar"));
    Ok(())
}

#[test]
fn yara_named_conditions_reject_unused_declarations() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("receipt.yara");
    std::fs::write(
        &path,
        r#"rule Receipt { strings: $paper = "Receipt for paper" $pens = "Receipt for pens" condition: $pens }"#,
    )?;
    let error = LogicalIndex::load_with(&[(&path, false)], 213, &IgnoreSet::default(), |p| {
        File::open(p)
    })
    .err()
    .expect("unused YARA string");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("unreferenced YARA string"));
    Ok(())
}

#[test]
fn yara_fixed_hex_requires_bounded_byte_pairs() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("receipt.yara");
    let load = |text: &str| {
        std::fs::write(&path, text)?;
        LogicalIndex::load_with(&[(&path, false)], 213, &IgnoreSet::default(), |p| {
            File::open(p)
        })
    };
    let rule = |bytes: &str| {
        format!("rule Receipt {{ strings: $record = {{ {bytes} }} condition: $record }}")
    };
    assert_eq!(load(&rule("52 43 50 54 00 07"))?.rule_count(), 1);
    for bytes in ["52 4G".to_owned(), "52 435".to_owned(), "52 ".repeat(4097)] {
        let error = load(&rule(&bytes))
            .err()
            .expect("unqualified fixed hex literal");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(error.to_string().contains("receipt.yara"));
    }
    Ok(())
}

#[test]
fn yara_nocase_only_qualifies_text_literals() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("receipt.yara");
    let load = |literal: &str| {
        std::fs::write(
            &path,
            format!("rule Receipt {{ strings: $label = {literal} condition: $label }}"),
        )?;
        LogicalIndex::load_with(&[(&path, false)], 213, &IgnoreSet::default(), |p| {
            File::open(p)
        })
    };
    assert_eq!(load(r#""Receipt for pens" nocase"#)?.rule_count(), 1);
    for literal in [
        r#""Receipt for pens" nocase nocase"#,
        "{ 52 43 50 54 } nocase",
    ] {
        let error = load(literal).err().expect("unqualified modifier");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(error.to_string().contains("receipt.yara"));
    }
    Ok(())
}
