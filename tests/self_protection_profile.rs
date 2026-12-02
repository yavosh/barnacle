//! Compare the legacy SDB scan stage using ordinary receipt files.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;
#[path = "common/zip.rs"]
mod zip;

use daemon::{Daemon, stream_frame, unix_request};
use md5::{Digest, Md5};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

const MARKER: &[u8] = b"Self receipt note";
const RAW: &[u8] = b"Ordinary stationery receipt";
const LOGICAL: &[u8] = b"Quarterly office ledger";
const CHILD: &[u8] = b"Office receipt item";
const HTML: &[u8] = b"<!DOCTYPE html><html><head><title>Office Receipt</title></head><body><p>Stationery receipt</p></body></html>";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hash_rule(bytes: &[u8], name: &str) -> String {
    format!("{}:{}:{name}\n", hex(&Md5::digest(bytes)), bytes.len())
}

fn fixture(
    root: &Path,
    sdb: Option<&str>,
    ignore: bool,
    hashes: &str,
) -> io::Result<(PathBuf, PathBuf)> {
    let db = root.join("db");
    fs::create_dir(&db)?;
    fs::write(
        db.join("receipt.ndb"),
        format!("Receipt.Raw:0:*:{}\n", hex(RAW)),
    )?;
    fs::write(
        db.join("receipt.ldb"),
        format!("Receipt.Logical;Target:0;0;{}\n", hex(LOGICAL)),
    )?;
    fs::write(
        db.join("receipt.cdb"),
        "Receipt.Metadata:CL_TYPE_ZIP:*:^metadata[.]txt$:*:*:*:*:*:*\n",
    )?;
    fs::write(db.join("receipt.hdb"), hashes)?;
    if let Some(sdb) = sdb {
        fs::write(db.join("receipt.sdb"), sdb)?;
    }
    if ignore {
        fs::write(db.join("receipt.ign2"), "Receipt.Self\n")?;
    }
    let socket = root.join("sock");
    let config = root.join("clamd.conf");
    fs::write(
        &config,
        format!(
            "Foreground yes\nSelfCheck 0\nDisableCache yes\nDatabaseDirectory {}\nLocalSocket {}\n",
            db.display(),
            socket.display(),
        ),
    )?;
    Ok((config, socket))
}

fn compare(executable: &Path, miss: &str) -> io::Result<()> {
    let stored = zip::zip(&[("metadata.txt", RAW)], false, false, false)?;
    let logical_archive = zip::zip(&[("metadata.txt", LOGICAL)], false, false, false)?;
    let child_archive = zip::zip(&[("receipt.txt", CHILD)], false, false, false)?;
    let compressed = zip::zip(&[("receipt.txt", CHILD)], true, false, false)?;
    let hashes = hash_rule(&child_archive, "Receipt.RootHash")
        + &hash_rule(CHILD, "Receipt.ChildHash")
        + &hash_rule(HTML, "Receipt.HtmlRaw");
    let active = format!("Receipt.Self:0:4:{}:213\n", hex(MARKER));
    let future = format!("Receipt.Self:0:4:{}:214\n", hex(MARKER));
    for (label, rules, ignore, early) in [
        ("absent", None, false, false),
        ("active", Some(active.as_str()), false, true),
        (
            "future functionality level",
            Some(future.as_str()),
            false,
            false,
        ),
        ("ignored", Some(active.as_str()), true, false),
    ] {
        let root = tempfile::tempdir_in("/tmp")?;
        let (config, socket) = fixture(root.path(), rules, ignore, &hashes)?;
        let _daemon = Daemon::start(executable, &config, &socket)?;
        let cases: &[(&str, &[u8], Option<&str>)] = &[
            (
                "SDB pattern at its configured offset",
                b"tag Self receipt note",
                early.then_some("Receipt.Self"),
            ),
            (
                "SDB pattern at another offset",
                b"label Self receipt note",
                None,
            ),
            (
                "ordinary NDB rule competes with ZIP metadata",
                &stored,
                Some(if early {
                    "Receipt.Raw"
                } else {
                    "Receipt.Metadata"
                }),
            ),
            (
                "ordinary logical rule competes with ZIP metadata",
                &logical_archive,
                Some(if early {
                    "Receipt.Logical"
                } else {
                    "Receipt.Metadata"
                }),
            ),
            (
                "root hash competes with child hash",
                &child_archive,
                Some(if early {
                    "Receipt.RootHash"
                } else {
                    "Receipt.ChildHash"
                }),
            ),
            (
                "compressed archive still scans its child",
                &compressed,
                Some("Receipt.ChildHash"),
            ),
            (
                "ordinary HTML full-file hash",
                HTML,
                early.then_some("Receipt.HtmlRaw"),
            ),
        ];
        for &(case, bytes, name) in cases {
            let expected = name.map_or_else(
                || miss.to_owned(),
                |name| format!("{name}.UNOFFICIAL FOUND"),
            );
            assert_eq!(
                unix_request(&socket, &stream_frame(bytes)?)?,
                format!("stream: {expected}\0"),
                "{label}: {case}",
            );
        }
    }

    {
        let root = tempfile::tempdir_in("/tmp")?;
        let (config, socket) = fixture(root.path(), Some(&active), false, &hashes)?;
        fs::write(
            root.path().join("db/receipt.fp"),
            hash_rule(&stored, "AllowedReceipt"),
        )?;
        let _daemon = Daemon::start(executable, &config, &socket)?;
        assert_eq!(
            unix_request(&socket, &stream_frame(&stored)?)?,
            format!("stream: {miss}\0"),
            "allowlisted receipt archive with active SDB"
        );
    }

    for rules in ["", "Receipt.Invalid\n", "Receipt.Invalid:0:*:not-hex\n"] {
        let root = tempfile::tempdir_in("/tmp")?;
        let (config, socket) = fixture(root.path(), Some(rules), false, &hashes)?;
        assert!(
            Daemon::start(executable, &config, &socket).is_err(),
            "invalid SDB: {rules:?}"
        );
    }
    Ok(())
}

#[test]
fn barnacle_self_protection() -> io::Result<()> {
    compare(
        Path::new(env!("CARGO_BIN_EXE_barnacle")),
        "Incomplete scan: unsupported detection coverage. ERROR",
    )
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_self_protection() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare(Path::new("/usr/sbin/clamd"), "OK")
}
