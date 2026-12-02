//! Compare legacy content rules with the pinned stock daemon using harmless receipts.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;

use daemon::{Daemon, stream_frame, unix_request};
use md5::{Digest, Md5};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn fixture(
    root: &Path,
    contents: &str,
    ignore: &str,
    options: &str,
) -> io::Result<(PathBuf, PathBuf)> {
    let db = root.join("db");
    fs::create_dir(&db)?;
    fs::write(db.join("receipt.db"), contents)?;
    fs::write(
        db.join("receipt.ndb"),
        format!("Receipt.Extended:0:*:{}\n", hex(b"Extended receipt")),
    )?;
    if !ignore.is_empty() {
        fs::write(db.join("receipt.ign2"), ignore)?;
    }
    let socket = root.join("socket");
    let config = root.join("clamd.conf");
    fs::write(
        &config,
        format!(
            "Foreground yes\nSelfCheck 0\nDisableCache yes\nDatabaseDirectory {}\nLocalSocket {}\n{options}",
            db.display(),
            socket.display(),
        ),
    )?;
    Ok((config, socket))
}

fn compare(executable: &Path, miss: &str) -> io::Result<()> {
    let ignored = format!("Receipt.Digest={}", hex(b"Digest ignored receipt"));
    let contents = format!(
        "# Receipt.Comment={}\r\nReceipt.Literal={}\nReceipt.Pattern={}{{2-4}}{}\n\
         Receipt.Disabled=={}\nReceipt.Name={}\n{ignored}\nReceipt.Digest={}\n\
         HTML.Phishing.ReceiptFixture={}\n",
        hex(b"Comment receipt"),
        hex(b"Literal receipt"),
        hex(b"Receipt header"),
        hex(b"Receipt footer"),
        hex(b"Disabled receipt"),
        hex(b"Named ignored receipt"),
        hex(b"Digest retained receipt"),
        hex(b"Named legacy receipt"),
    );
    let ignore = format!(
        "Receipt.Name\nReceipt.Digest:{}\n",
        hex(&Md5::digest(ignored.as_bytes()))
    );
    let cases: &[(&[u8], Option<&str>)] = &[
        (b"A Literal receipt for today", Some("Receipt.Literal")),
        (b"Receipt header---Receipt footer", Some("Receipt.Pattern")),
        (b"Receipt header-----Receipt footer", None),
        (b"Ordinary Disabled receipt", None),
        (b"Ordinary Comment receipt", None),
        (b"Ordinary Named ignored receipt", None),
        (b"Ordinary Digest ignored receipt", None),
        (b"Ordinary Digest retained receipt", Some("Receipt.Digest")),
        (b"An Extended receipt for today", Some("Receipt.Extended")),
        (
            b"A Literal receipt then Extended receipt",
            Some("Receipt.Literal"),
        ),
        (
            b"An Extended receipt then Literal receipt",
            Some("Receipt.Extended"),
        ),
        (
            b"Receipt header---Receipt footer and Extended receipt",
            Some("Receipt.Extended"),
        ),
        (
            b"An ordinary Named legacy receipt",
            Some("HTML.Phishing.ReceiptFixture"),
        ),
    ];
    for options in ["", "PhishingSignatures no\n"] {
        let temp = tempfile::tempdir_in("/tmp")?;
        let (config, socket) = fixture(temp.path(), &contents, &ignore, options)?;
        let _daemon = Daemon::start(executable, &config, &socket)?;
        for (i, &(bytes, name)) in cases.iter().enumerate() {
            let expected = match name {
                Some(name) => format!("stream: {name}.UNOFFICIAL FOUND\0"),
                None => format!("stream: {miss}\0"),
            };
            assert_eq!(
                unix_request(&socket, &stream_frame(bytes)?)?,
                expected,
                "fixture {i} with options {options:?}"
            );
        }
    }

    for contents in [
        "",
        "Receipt.MissingSeparator\n",
        "Receipt.WrongHex=not-hex\n",
    ] {
        let temp = tempfile::tempdir_in("/tmp")?;
        let (config, socket) = fixture(temp.path(), contents, "", "")?;
        assert!(
            Daemon::start(executable, &config, &socket).is_err(),
            "invalid database {contents:?}"
        );
    }
    Ok(())
}

#[test]
fn barnacle_legacy_body_rules() -> io::Result<()> {
    compare(
        Path::new(env!("CARGO_BIN_EXE_barnacle")),
        "Incomplete scan: unsupported detection coverage. ERROR",
    )
}

#[test]
fn legacy_inventory_and_located_errors() -> io::Result<()> {
    use barnacle::{IgnoreSet, PINNED_FLEVEL, body::BodyIndex};

    let dir = tempfile::tempdir()?;
    let db = dir.path().join("receipt.db");
    fs::write(
        &db,
        format!(
            "# comment\nReceipt.Disabled==unused\nReceipt.Active={}\n",
            hex(b"Receipt marker")
        ),
    )?;
    let index = BodyIndex::load_sources(&[(&db, false)], PINNED_FLEVEL, &IgnoreSet::default())?;
    assert_eq!(index.inventory[0].records, 1);
    assert_eq!(index.inventory[0].active, 1);
    let official = BodyIndex::load_sources(&[(&db, true)], PINNED_FLEVEL, &IgnoreSet::default())?;
    let bytes = b"Receipt marker";
    assert_eq!(
        official.first_match(bytes, &barnacle::body::ObjectContext::raw(bytes))?,
        Some("Receipt.Active")
    );

    fs::write(&db, "# comment\nReceipt.Invalid\n")?;
    let error = BodyIndex::load_sources(&[(&db, false)], PINNED_FLEVEL, &IgnoreSet::default())
        .err()
        .expect("malformed legacy record must fail");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("receipt.db:2:"));
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_legacy_body_rules() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare(Path::new("/usr/sbin/clamd"), "OK")
}
