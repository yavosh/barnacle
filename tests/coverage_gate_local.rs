//! Exercise the real release gate in a disposable Debian arm64 qualification container.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;

use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

const FOUND: &str = "stream: Receipt.UNOFFICIAL FOUND\0";
const CLEAN: &str = "stream: OK\0";
const INCOMPLETE: &str = "stream: Incomplete scan: unsupported detection coverage. ERROR\0";

fn compare(attested: bool) -> io::Result<()> {
    let packages = Command::new("dpkg-query")
        .args(["-W", r"-f=${Version}\n", "clamav-daemon", "libclamav12"])
        .output()?;
    assert!(packages.status.success());
    assert_eq!(packages.stdout, b"1.4.3+dfsg-1\n1.4.3+dfsg-1\n");
    let root = tempfile::tempdir_in("/tmp")?;
    let db = root.path().join("db");
    fs::create_dir(&db)?;
    fs::write(
        db.join("receipt.hdb"),
        "372d30dd2849813ef674855253900679:9:Receipt\n",
    )?;
    let cases: &[(&[u8], &str, &str)] = &[
        (b"warehouse", FOUND, FOUND),
        (b"warehousf", CLEAN, CLEAN),
        (b"abcdef", CLEAN, CLEAN),
        (&[b'a'; 64], CLEAN, CLEAN),
        (&[b'a'; 65], CLEAN, INCOMPLETE),
        (b"xavier", CLEAN, INCOMPLETE),
        (b"mimetype", CLEAN, INCOMPLETE),
        (b"Warehouse", CLEAN, INCOMPLETE),
        (b"office note", CLEAN, INCOMPLETE),
        (
            include_bytes!("fixtures/pdf/open/ordinary.pdf"),
            CLEAN,
            INCOMPLETE,
        ),
        (
            include_bytes!("fixtures/ooxml/report.docx"),
            CLEAN,
            INCOMPLETE,
        ),
        (
            include_bytes!("fixtures/xls/arithmetic.xls"),
            CLEAN,
            INCOMPLETE,
        ),
    ];
    for (stock, path) in [
        (true, "/usr/sbin/clamd"),
        (false, env!("CARGO_BIN_EXE_barnacle")),
    ] {
        let temp = tempfile::tempdir_in(root.path())?;
        let socket = temp.path().join("socket");
        let config = temp.path().join("config");
        fs::write(
            &config,
            format!(
                "Foreground yes\nSelfCheck 0\nDatabaseDirectory {}\nLocalSocket {}\nTemporaryDirectory {}\n",
                db.display(),
                socket.display(),
                temp.path().display()
            ),
        )?;
        let _daemon = daemon::Daemon::start(Path::new(path), &config, &socket)?;
        for (index, &(bytes, reference, expected)) in cases.iter().enumerate() {
            let actual = daemon::unix_request(&socket, &daemon::stream_frame(bytes)?)?;
            let reply = if stock {
                reference
            } else if !attested && expected == CLEAN {
                INCOMPLETE
            } else {
                expected
            };
            assert_eq!(actual, reply, "{path} case {index}");
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and an independently attested release build"]
fn attested_local_text_scope() -> io::Result<()> {
    compare(true)
}

#[test]
#[ignore = "requires pinned Debian clamd without a matching release attestation"]
fn unverified_local_text_scope() -> io::Result<()> {
    compare(false)
}
