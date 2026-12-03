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

fn exercise_fixed_hex(executable: &Path, miss: &str) -> io::Result<()> {
    const FIXED: &[u8] = b"RCPT\x00\x07\x00\x2a";
    const QUANTITY: &[u8] = b"QTY\x00\x04\x00\x08";
    const NOTEBOOKS: &[u8] = b"NBK\x00\x03\x00\x0a";
    const ORDER: &[u8] = b"ORDR\x00\x05";
    const AMOUNT: &[u8] = b"AMT\x00\x96";
    const IGNORED: &[u8] = b"IGNR\x00\x01";
    let rules = r#"
rule ReceiptHex {
    strings:
        $record = { 52 43 50 54 00 07 00 2a }
    condition:
        $record
}
rule ReceiptMixedAnd {
    strings:
        $label = "Receipt quantity"
        $fields = {
            51 54 59 00
            04 00 08
        }
    condition:
        $label and $fields
}
rule ReceiptMixedOr {
    strings:
        $label = "Receipt notebooks"
        $fields = { 4E 42 4b 00 03 00 0A }
    condition:
        any of them
}
rule ReceiptAllHex {
    strings:
        $order = { 4f 52 44 52 00 05 }
        $amount = { 41 4D 54 00 96 }
    condition:
        all of them
}
rule ReceiptHexIgnored {
    strings:
        $record = { 49 47 4e 52 00 01 }
    condition:
        $record
}
"#;
    let combined = [b"Receipt quantity".as_slice(), QUANTITY].concat();
    let order = [ORDER, AMOUNT].concat();
    let whole = [FIXED, b"Office receipt hash"].concat();
    let body = [FIXED, b"Office receipt body"].concat();
    let hdb = format!(
        "{}:{}:Receipt.WholeHex\n",
        hex(&Md5::digest(&whole)),
        whole.len()
    );
    let ndb = format!("Receipt.BodyHex:0:*:{}\n", hex(b"Office receipt body"));
    let archive = zip::zip(&[("receipt.bin", FIXED)], true, false, false)?;
    compare(
        executable,
        miss,
        rules,
        "yar",
        &[
            ("receipt.hdb", &hdb),
            ("receipt.ndb", &ndb),
            ("receipt.ign2", "ReceiptHexIgnored\n"),
        ],
        "",
        &[
            ("fixed binary receipt", FIXED, Some("YARA.ReceiptHex")),
            ("different receipt quantity", b"RCPT\x00\x07\x00\x2b", None),
            (
                "mixed text and hex",
                &combined,
                Some("YARA.ReceiptMixedAnd"),
            ),
            ("only text in conjunction", b"Receipt quantity", None),
            ("only binary fields in conjunction", QUANTITY, None),
            (
                "text alternative",
                b"Receipt notebooks",
                Some("YARA.ReceiptMixedOr"),
            ),
            (
                "fixed bytes alternative",
                NOTEBOOKS,
                Some("YARA.ReceiptMixedOr"),
            ),
            ("both fixed records", &order, Some("YARA.ReceiptAllHex")),
            ("one fixed record missing", ORDER, None),
            ("ignored hex rule", IGNORED, None),
            (
                "whole-file hash precedence",
                &whole,
                Some("Receipt.WholeHex"),
            ),
            ("body precedence", &body, Some("Receipt.BodyHex")),
            (
                "ordinary binary ZIP member",
                &archive,
                Some("YARA.ReceiptHex"),
            ),
        ],
    )
}

#[test]
fn barnacle_yara_fixed_hex() -> io::Result<()> {
    exercise_fixed_hex(
        Path::new(env!("CARGO_BIN_EXE_barnacle")),
        "Incomplete scan: unsupported detection coverage. ERROR",
    )
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_yara_fixed_hex() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    exercise_fixed_hex(Path::new("/usr/sbin/clamd"), "OK")
}

fn exercise_nocase(executable: &Path, miss: &str) -> io::Result<()> {
    let rules = r#"
rule ReceiptFolded {
    strings:
        $label = "Receipt for Paper Clips" nocase
    condition:
        $label
}
rule ReceiptExactPens {
    strings:
        $label = "Receipt for Pens"
    condition:
        $label
}
rule ReceiptFoldedPens {
    strings:
        $label = "Receipt for Pens" nocase
    condition:
        $label
}
rule ReceiptFoldedAnd {
    strings:
        $label = "Receipt quantity" nocase
        $code = "Stationery Code 42"
    condition:
        $label and $code
}
rule ReceiptFoldedAny {
    strings:
        $label = "Receipt notebooks" nocase
        $code = "Office Order 17"
    condition:
        any of them
}
"#;
    let upper = b"RECEIPT FOR PAPER CLIPS";
    let whole = b"RECEIPT FOR PAPER CLIPS Office hash receipt";
    let body = b"Receipt for paper clips Office body receipt";
    let hdb = format!(
        "{}:{}:Receipt.WholeFolded\n",
        hex(&Md5::digest(whole)),
        whole.len()
    );
    let ndb = format!("Receipt.BodyFolded:0:*:{}\n", hex(b"Office body receipt"));
    let archive = zip::zip(&[("receipt.txt", upper)], true, false, false)?;
    compare(
        executable,
        miss,
        rules,
        "yara",
        &[("receipt.hdb", &hdb), ("receipt.ndb", &ndb)],
        "",
        &[
            (
                "ordinary title label",
                b"Receipt for Paper Clips",
                Some("YARA.ReceiptFolded"),
            ),
            (
                "ordinary upper-case label",
                upper,
                Some("YARA.ReceiptFolded"),
            ),
            (
                "ordinary lower-case label",
                b"receipt for paper clips",
                Some("YARA.ReceiptFolded"),
            ),
            ("different receipt label", b"Receipt for folders", None),
            (
                "case-sensitive earlier rule",
                b"Receipt for Pens",
                Some("YARA.ReceiptExactPens"),
            ),
            (
                "folded rule and case-sensitive coexistence",
                b"Receipt for pens",
                Some("YARA.ReceiptFoldedPens"),
            ),
            (
                "combined conditions",
                b"Receipt quantity Stationery Code 42",
                Some("YARA.ReceiptFoldedAnd"),
            ),
            (
                "ordinary upper-case label with exact code",
                b"RECEIPT QUANTITY Stationery Code 42",
                Some("YARA.ReceiptFoldedAnd"),
            ),
            ("conjunction missing code", b"Receipt quantity", None),
            (
                "case-sensitive companion remains exact",
                b"Receipt quantity Stationery code 42",
                None,
            ),
            (
                "folded alternative",
                b"RECEIPT NOTEBOOKS",
                Some("YARA.ReceiptFoldedAny"),
            ),
            (
                "exact alternative",
                b"Office Order 17",
                Some("YARA.ReceiptFoldedAny"),
            ),
            ("exact alternative does not fold", b"Office order 17", None),
            (
                "whole-file hash precedence",
                whole,
                Some("Receipt.WholeFolded"),
            ),
            ("body precedence", body, Some("Receipt.BodyFolded")),
            ("ordinary ZIP member", &archive, Some("YARA.ReceiptFolded")),
        ],
    )
}

#[test]
fn barnacle_yara_nocase() -> io::Result<()> {
    exercise_nocase(
        Path::new(env!("CARGO_BIN_EXE_barnacle")),
        "Incomplete scan: unsupported detection coverage. ERROR",
    )
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_yara_nocase() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    exercise_nocase(Path::new("/usr/sbin/clamd"), "OK")
}
