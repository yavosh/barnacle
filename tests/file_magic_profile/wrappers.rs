use super::{FOUND, INCOMPLETE, Profile};
use std::{io, path::Path, process::Command};

const MAGIC: &str = concat!(
    "0:0:b6b9acaefeffffff:CryptFF:CL_TYPE_ANY:CL_TYPE_CRYPTFF\n",
    "0:0:23407e5e:SCRENC:CL_TYPE_ANY:CL_TYPE_SCRENC\n",
);
const ROOT: &str = "FileMagic.Root.UNOFFICIAL FOUND";
const OPTIONS: &str = "ScanArchive no\nScanHTML no\n";

fn cryptff(receipt: &[u8]) -> Vec<u8> {
    let mut wrapped = b"\xb6\xb9\xac\xae\xfe\xff\xff\xff\0\0\0\0\0\0\0\0".to_vec();
    wrapped.extend(receipt.iter().map(|b| !b));
    wrapped
}

fn script_run(length: &[u8; 8], count: usize, tail: &[u8]) -> Vec<u8> {
    let mut input = b"#@~^".to_vec();
    input.extend(length);
    input.resize(input.len() + count, b'A');
    input.extend(tail);
    input
}

fn compare(profile: Profile<'_>) -> io::Result<()> {
    let receipt = b"Plain office receipt";
    let wrapped = cryptff(receipt);
    let tiny = cryptff(b"short");
    profile.scan_with_options(
        Some(MAGIC),
        &[receipt, b"short"],
        &[
            ("CryptFF child beats the outer hash", &wrapped, FOUND),
            ("CryptFF skips a five-byte child", &tiny, profile.miss),
        ],
        Some(&wrapped),
        OPTIONS,
    )?;
    profile.scan_with_options(
        Some(MAGIC),
        &[receipt],
        &[(
            "CryptFF file limit leaves the root eligible",
            &wrapped,
            ROOT,
        )],
        Some(&wrapped),
        "MaxFiles 1\n",
    )?;

    let script = b"#@~^DgAAAA==660r1+,D+1+b2YWAUAAA==^#~@";
    let truncated = b"#@~^DgAAAA==660r1+,D+1+b2Y";
    let wrong_footer = b"#@~^DgAAAA==660r1+,D+1+b2YAAAAAAAAxxxx";
    let short_footer = b"#@~^DgAAAA==660r1+,D+1+b2Y note";
    let extended = b"#@~^DgAAAA==660r1+,D+1+b2YWAUAAA==^#~@ note";
    let escapes = b"#@~^DgAAAA==r\0@!\r\n@#@$@&@*\x81\xa1Cr\0\0\0";
    let footer = b"AAAAAA==^#~@";
    let across_chunks = script_run(b"ACAAAA==", 8192, footer);
    let split_escape = script_run(b"9B8AAA==", 8178, b"@!AAAAAA==^#~@");
    let split_pair = script_run(b"8x8AAA==", 8178, b"\x81\xa1AAAAAA==^#~@");
    let split_footer = script_run(b"7h8AAA==", 8174, footer);
    let repeated_block = b"wEBwEBEBBEBEwBEBwBEBwwEBBEwBEBBEwwBEBEBwBwwEBwBEwBEBwwEBBwwEBwBE";
    let decoded = repeated_block.repeat(128);
    // Stock handles an escape, a high-byte pair, and a footer within each chunk.
    let [large_child, escape_child, pair_child, footer_child] = [
        (8192, b"".as_slice()),
        (8178, b"\xff"),
        (8178, b"\x81\xa1AAAAAA==^#~@"),
        (8174, b"AAAAA"),
    ]
    .map(|(length, tail)| [b"<script>", &decoded[..length], tail, b"</script>"].concat());
    profile.scan_with_options(
        Some(MAGIC),
        &[
            b"<script>Office receipt</script>",
            b"<script>Office receipt note</script>",
            b"<script></script>",
            b"<script>i<\r@\n>\x81\xa1*O</script>",
        ],
        &[
            ("decoded script beats the outer hash", script, FOUND),
            ("truncated script still produces a child", truncated, FOUND),
            ("wrong footer still produces a child", wrong_footer, FOUND),
            ("a short footer is kept verbatim", short_footer, FOUND),
            (
                "trailing bytes in the final block are kept",
                extended,
                FOUND,
            ),
            (
                "an empty script produces an empty HTML wrapper",
                b"#@~^AAAAAA==ignored trailing text",
                FOUND,
            ),
            (
                "a short length header yields no child",
                b"#@~^DgAAA",
                profile.miss,
            ),
            ("escapes, line breaks, and paired bytes", escapes, FOUND),
        ],
        Some(script),
        OPTIONS,
    )?;
    for (label, input, child) in [
        ("script spanning 8 KiB chunks", across_chunks, large_child),
        ("escape split between chunks", split_escape, escape_child),
        (
            "high-byte pair split between chunks",
            split_pair,
            pair_child,
        ),
        ("footer split between chunks", split_footer, footer_child),
    ] {
        profile.scan_with_options(
            Some(MAGIC),
            &[&child],
            &[
                (label, &input, FOUND),
                ("empty script differs", b"#@~^AAAAAA==", profile.miss),
            ],
            None,
            OPTIONS,
        )?;
    }
    for (max_size, limit) in [(60, "MaxScanSize"), (80, "MaxFiles")] {
        let expected = format!("Heuristics.Limits.Exceeded.{limit} FOUND");
        profile.scan_with_options(
            Some(MAGIC),
            &[b"<script>Office receipt</script>"],
            &[(limit, script, &expected)],
            None,
            &format!("{OPTIONS}AlertExceedsMax yes\nMaxFiles 1\nMaxScanSize {max_size}\n"),
        )?;
    }
    let crossing_limits = script_run(b"9B8AAA==", 8180, b"");
    for (max_size, limit) in [(16388, "MaxScanSize"), (16400, "MaxFileSize")] {
        let expected = format!("Heuristics.Limits.Exceeded.{limit} FOUND");
        profile.scan_with_options(
            Some(MAGIC),
            &[b"<script>Office receipt</script>"],
            &[(limit, &crossing_limits, &expected)],
            None,
            &format!("{OPTIONS}AlertExceedsMax yes\nMaxFileSize 8195\nMaxScanSize {max_size}\n"),
        )?;
    }
    profile.scan_with_options(
        None,
        &[receipt, b"<script>Office receipt</script>"],
        &[
            ("built-in CryptFF type", &wrapped, FOUND),
            ("built-in Script Encoder type", script, FOUND),
        ],
        None,
        OPTIONS,
    )
}

#[test]
fn barnacle_encoded_wrappers() -> io::Result<()> {
    compare(Profile {
        executable: Path::new(env!("CARGO_BIN_EXE_barnacle")),
        miss: INCOMPLETE,
    })
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_clamd_encoded_wrappers() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare(Profile {
        executable: Path::new("/usr/sbin/clamd"),
        miss: "OK",
    })
}
