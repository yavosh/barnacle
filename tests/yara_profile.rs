//! Compare ordinary literal YARA rules against the pinned stock daemon.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;
#[path = "common/zip.rs"]
mod zip;

use daemon::{Daemon, stream_frame, unix_request};
use md5::{Digest, Md5};
use std::{fs, io, path::Path, process::Command};

const RULES: &str = r#"
// A single literal.
rule ReceiptSingle {
    strings:
        $receipt = "Receipt for pencils"
    condition:
        $receipt
}
rule ReceiptAll {
    strings:
        $receipt = "Receipt for"
        $item = "paper clips"
    condition:
        all of them
}
rule ReceiptAny {
    strings:
        $folder = "Receipt for folders"
        $binder = "Receipt for binders"
    condition:
        any of them
}
rule ReceiptAnd {
    strings:
        $receipt = "Invoice for"
        $item = "notebooks"
    condition:
        $receipt and $item
}
rule ReceiptOr {
    strings:
        $labels = "Receipt for labels"
        $envelopes = "Receipt for envelopes"
    condition:
        ($labels or $envelopes)
}
rule ReceiptMixed {
    strings:
        $receipt = "Order for"
        $item = "pens"
        $alternate = "Order for rulers"
    condition:
        $receipt and $item or $alternate
}
rule ReceiptSecond {
    strings:
        $receipt = "Receipt for pencils"
    condition:
        $receipt
}
rule ReceiptLdb {
    strings:
        $receipt = "Receipt for stamps"
    condition:
        $receipt
}
rule ReceiptIgnored {
    strings:
        $receipt = "Receipt for staplers"
    condition:
        $receipt
}
rule ReceiptDigestIgnored {
    strings:
        $receipt = "Receipt for erasers"
    condition:
        $receipt
}
rule ReceiptHash {
    strings:
        $receipt = "Receipt for tape"
    condition:
        $receipt
}
rule ReceiptBody {
    strings:
        $receipt = "Receipt for markers"
    condition:
        $receipt
}
"#;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn compare(
    executable: &Path,
    miss: &str,
    rules: &str,
    extension: &str,
    extra: &[(&str, &str)],
    options: &str,
    cases: &[(&str, &[u8], Option<&str>)],
) -> io::Result<()> {
    let root = tempfile::tempdir_in("/tmp")?;
    let db = root.path().join("db");
    fs::create_dir(&db)?;
    fs::write(db.join(format!("receipt.{extension}")), rules)?;
    // Keep a normal signature for the empty-rule stock controls.
    fs::write(
        db.join("seed.ndb"),
        "Receipt.Seed:0:*:496e76656e746f7279207265666572656e6365\n",
    )?;
    for &(name, content) in extra {
        fs::write(db.join(name), content)?;
    }
    let socket = root.path().join("sock");
    let config = root.path().join("clamd.conf");
    fs::write(
        &config,
        format!(
            "Foreground yes\nSelfCheck 0\nDisableCache yes\nDatabaseDirectory {}\nLocalSocket {}\n{options}",
            db.display(),
            socket.display(),
        ),
    )?;
    let _daemon = Daemon::start(executable, &config, &socket)?;
    for &(label, bytes, name) in cases {
        let expected = name.map_or_else(
            || miss.to_owned(),
            |name| format!("{name}.UNOFFICIAL FOUND"),
        );
        assert_eq!(
            unix_request(&socket, &stream_frame(bytes)?)?,
            format!("stream: {expected}\0"),
            "{label}"
        );
    }
    Ok(())
}

fn exercise(executable: &Path, miss: &str) -> io::Result<()> {
    let single = b"Receipt for pencils";
    let whole = b"Receipt for tape";
    let body = b"Receipt for markers";
    let archive = zip::zip(&[("receipt.txt", single)], true, false, false)?;
    let hdb = format!(
        "{}:{}:Receipt.Whole\n",
        hex(&Md5::digest(whole)),
        whole.len()
    );
    let ndb = format!("Receipt.Body:0:*:{}\n", hex(body));
    let ldb = format!(
        "Receipt.Logical;Target:0;0;{}\n",
        hex(b"Receipt for stamps")
    );
    let ignore = format!(
        "ReceiptIgnored\nReceiptDigestIgnored:{}\nYARA.ReceiptSingle\n",
        hex(&Md5::digest(b"ReceiptDigestIgnored"))
    );
    compare(
        executable,
        miss,
        RULES,
        "yar",
        &[
            ("receipt.hdb", &hdb),
            ("receipt.ndb", &ndb),
            ("receipt.ign2", &ignore),
            ("receipt.ldb", &ldb),
        ],
        "",
        &[
            (
                "single literal and prefixed ignore",
                single,
                Some("YARA.ReceiptSingle"),
            ),
            (
                "all literals",
                b"Receipt for paper clips",
                Some("YARA.ReceiptAll"),
            ),
            ("one missing literal", b"Receipt for paint", None),
            ("any first", b"Receipt for folders", Some("YARA.ReceiptAny")),
            (
                "any second",
                b"Receipt for binders",
                Some("YARA.ReceiptAny"),
            ),
            (
                "explicit and",
                b"Invoice for notebooks",
                Some("YARA.ReceiptAnd"),
            ),
            ("explicit and miss", b"Invoice for paint", None),
            (
                "explicit or first",
                b"Receipt for labels",
                Some("YARA.ReceiptOr"),
            ),
            (
                "explicit or second",
                b"Receipt for envelopes",
                Some("YARA.ReceiptOr"),
            ),
            (
                "mixed conjunction",
                b"Order for pens",
                Some("YARA.ReceiptMixed"),
            ),
            (
                "mixed standalone alternative",
                b"Order for rulers",
                Some("YARA.ReceiptMixed"),
            ),
            ("mixed missing conjunction", b"Order for paper", None),
            (
                "generic logical competition",
                b"Receipt for stamps",
                Some("YARA.ReceiptLdb"),
            ),
            ("name ignored", b"Receipt for staplers", None),
            ("identifier digest ignored", b"Receipt for erasers", None),
            (
                "whole-file hash precedes YARA",
                whole,
                Some("Receipt.Whole"),
            ),
            ("body match precedes YARA", body, Some("Receipt.Body")),
            ("ordinary ZIP member", &archive, Some("YARA.ReceiptSingle")),
        ],
    )?;
    compare(
        executable,
        miss,
        RULES,
        "yara",
        &[],
        "",
        &[("long extension", single, Some("YARA.ReceiptSingle"))],
    )?;
    compare(
        executable,
        miss,
        RULES,
        "yar",
        &[],
        "DetectPUA yes\nIncludePUA Receipts\n",
        &[(
            "ordinary local YARA remains active with PUA category filter",
            single,
            Some("YARA.ReceiptSingle"),
        )],
    )?;
    compare(
        executable,
        miss,
        "// No rules\n",
        "yar",
        &[],
        "",
        &[("valid comment-only database", single, None)],
    )
}

#[test]
fn barnacle_yara_literals() -> io::Result<()> {
    exercise(
        Path::new(env!("CARGO_BIN_EXE_barnacle")),
        "Incomplete scan: unsupported detection coverage. ERROR",
    )
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_yara_literals() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    exercise(Path::new("/usr/sbin/clamd"), "OK")
}
