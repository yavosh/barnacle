//! Compare local dynamic configuration with the pinned stock daemon.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;
#[path = "common/zip.rs"]
mod zip;

use md5::{Digest, Md5};
use std::{
    fs, io,
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};

const ZIP_NOTE: &[u8] = b"Quarterly stockroom inventory receipt";
const ZIP_CHILD: &str = "Dynamic.ZipChild.UNOFFICIAL FOUND";
const ZIP_ROOT: &str = "Dynamic.ZipRoot.UNOFFICIAL FOUND";
const PDF_CHILD: &str = "Dynamic.PdfChild.UNOFFICIAL FOUND";
const OFFICE_CHILD: &str = "Dynamic.OfficeChild.UNOFFICIAL FOUND";
const INCOMPLETE: &str = "Incomplete scan: unsupported detection coverage. ERROR";

const DISABLED: &str = concat!(
    "ARCHIVE:0x3ffffffd:213:213\n",
    "DOCUMENT:0x7fb:213:213\n",
    "ARCHIVE:0x3fffffff:214\n",
    "DOCUMENT:0x7ff:1:212\n",
);
const ENABLED: &str = concat!(
    "ARCHIVE:0x3ffffffd\n",
    "DOCUMENT:0x7fb\n",
    "ARCHIVE:0x3fffffff:213:213\n",
    "DOCUMENT:0x7ff:213:213\n",
);

fn hash_rule(bytes: &[u8], name: &str) -> String {
    let hash: String = Md5::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{hash}:{}:Dynamic.{name}\n", bytes.len())
}

fn scan(socket: &Path, bytes: &[u8]) -> io::Result<String> {
    daemon::unix_request(socket, &daemon::stream_frame(bytes)?)
}

fn verify(socket: &Path, label: &str, bytes: &[u8], verdict: &str) -> io::Result<()> {
    assert_eq!(
        scan(socket, bytes)?,
        format!("stream: {verdict}\0"),
        "{label}"
    );
    Ok(())
}

fn wait_for(label: &str, mut ready: impl FnMut() -> io::Result<bool>) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready()? {
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, label));
        }
        thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn replace_config(socket: &Path, config: &Path, contents: &str) -> io::Result<()> {
    fs::write(config, contents)?;
    assert_eq!(daemon::unix_request(socket, b"zRELOAD\0")?, "RELOADING\0");
    Ok(())
}

fn compare(executable: &Path, miss: &str) -> io::Result<()> {
    let archive = zip::zip(&[("receipt.txt", ZIP_NOTE)], true, false, false)?;
    let raw_archive = zip::zip(&[("another-receipt.txt", ZIP_NOTE)], true, false, false)?;
    let mut carrier = vec![b' '; 132_000];
    carrier.extend_from_slice(&archive);
    let pdf = include_bytes!("fixtures/pdf/open/ordinary.pdf");
    let office = include_bytes!("fixtures/ooxml/report.docx");
    let samples = [
        ("ZIP member", archive.as_slice(), ZIP_CHILD),
        ("embedded ZIP member", carrier.as_slice(), ZIP_CHILD),
        ("OOXML member", office.as_slice(), OFFICE_CHILD),
        ("PDF attachment", pdf.as_slice(), PDF_CHILD),
    ];

    let root = tempfile::tempdir_in("/tmp")?;
    let db = root.path().join("db");
    fs::create_dir(&db)?;
    fs::write(
        db.join("local.hdb"),
        [
            hash_rule(ZIP_NOTE, "ZipChild"),
            hash_rule(&raw_archive, "ZipRoot"),
            hash_rule(b"Quarterly statement from accounting.", "PdfChild"),
            // Exact hash of word/document.xml in the authored DOCX fixture.
            "6f8e0cdd2d9acee8886fe702cf9d6a81:2666:Dynamic.OfficeChild\n".into(),
        ]
        .concat(),
    )?;
    fs::write(
        db.join("local.ftm"),
        format!(
            "1:EOF-{}:504b0304:Embedded receipt:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n",
            archive.len()
        ),
    )?;
    let dconf = db.join("daily.cfg");
    fs::write(&dconf, "ARCHIVE:0x3ffffffd:214\nDOCUMENT:0x7fb:1:212\n")?;

    let socket = root.path().join("sock");
    let log = root.path().join("service.log");
    let config = root.path().join("clamd.conf");
    fs::write(
        &config,
        format!(
            "Foreground yes\nDisableCache yes\nSelfCheck 0\nLocalSocket {}\nDatabaseDirectory {}\nLogFile {}\n",
            socket.display(),
            db.display(),
            log.display()
        ),
    )?;
    let _daemon = daemon::Daemon::start(executable, &config, &socket)?;
    for (label, bytes, finding) in samples {
        verify(&socket, label, bytes, finding)?;
    }

    replace_config(&socket, &dconf, DISABLED)?;
    let absent = format!("stream: {miss}\0");
    wait_for("disabled dynamic configuration did not load", || {
        Ok(scan(&socket, &archive)? == absent)
    })?;
    for (label, bytes, _) in samples {
        verify(&socket, label, bytes, miss)?;
    }
    verify(&socket, "direct root file", ZIP_NOTE, ZIP_CHILD)?;
    verify(
        &socket,
        "raw match on disabled archive",
        &raw_archive,
        ZIP_ROOT,
    )?;

    replace_config(&socket, &dconf, ENABLED)?;
    let found = format!("stream: {ZIP_CHILD}\0");
    wait_for("enabled dynamic configuration did not load", || {
        Ok(scan(&socket, &archive)? == found)
    })?;
    for (label, bytes, finding) in samples {
        verify(&socket, label, bytes, finding)?;
    }

    replace_config(
        &socket,
        &dconf,
        "ARCHIVE:0x3ffffffd\nDOCUMENT:invalid-mask:213:213\n",
    )?;
    wait_for(
        "daemon did not reject malformed dynamic configuration",
        || Ok(fs::read_to_string(&log)?.contains("Database reload failed")),
    )?;
    for (label, bytes, finding) in samples {
        verify(&socket, label, bytes, finding)?;
    }
    Ok(())
}

#[test]
fn barnacle_dynamic_config_profile() -> io::Result<()> {
    compare(Path::new(env!("CARGO_BIN_EXE_barnacle")), INCOMPLETE)
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_clamd_dynamic_config_profile() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare(Path::new("/usr/sbin/clamd"), "OK")
}
