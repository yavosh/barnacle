//! Compare file hash extraction from ordinary local OpenIOC documents.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;
#[path = "common/zip.rs"]
mod zip;

use daemon::{Daemon, stream_frame, unix_request};
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;
use std::{fs, io, path::Path, process::Command};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn item(search: &str, kind: &str, value: &str) -> String {
    format!(
        "<IndicatorItem condition=\"is\"><Context document=\"FileItem\" search=\"FileItem/{search}\" type=\"mir\"/><Content{kind}>{value}</Content></IndicatorItem>"
    )
}

fn document(items: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ioc xmlns=\"http://schemas.mandiant.com/2010/ioc\"><short_description>Local receipt checks</short_description><definition><Indicator operator=\"OR\">{items}</Indicator></definition></ioc>\n"
    )
}

fn compare(
    executable: &Path,
    miss: &str,
    ioc: &str,
    extra: &[(&str, &str)],
    cases: &[(&str, &[u8], Option<&str>)],
) -> io::Result<()> {
    let root = tempfile::tempdir_in("/tmp")?;
    let db = root.path().join("db");
    fs::create_dir(&db)?;
    fs::write(db.join("receipt.ioc"), ioc)?;
    // Stock does not count OpenIOC hashes in its normal signature count.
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
            "Foreground yes\nSelfCheck 0\nDisableCache yes\nDatabaseDirectory {}\nLocalSocket {}\n",
            db.display(),
            socket.display()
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
    let md5 = b"Receipt for paper clips";
    let sha1 = b"Receipt for pencils";
    let sha256 = b"Receipt for notebooks";
    let typed = b"Receipt for folders";
    let allowed = b"Receipt for staplers";
    let exact = b"Receipt for labels";
    let body = b"Receipt for binders";
    let unmatched = b"Receipt for envelopes";
    let md5_digest = hex(&Md5::digest(md5));
    let sha1_digest = hex(&Sha1::digest(sha1));
    let sha256_digest = hex(&Sha256::digest(sha256));
    let typed_digest = hex(&Md5::digest(typed)).to_uppercase();
    let allowed_digest = hex(&Md5::digest(allowed));
    let exact_digest = hex(&Md5::digest(exact));
    let body_digest = hex(&Md5::digest(body));
    let md5_name = format!("receipt.ioc.{md5_digest}");
    let sha1_name = format!("receipt.ioc.{sha1_digest}");
    let sha256_name = format!("receipt.ioc.{sha256_digest}");
    let typed_name = format!("receipt.ioc.{typed_digest}");
    let nested = zip::zip(&[("receipt.txt", md5)], true, false, false)?;
    let ioc = document(&format!(
        "{}<Indicator operator=\"AND\">{}{}</Indicator>{}{}{}{}{}",
        item("Md5sum", " type=\"md5\"", &md5_digest),
        item("Sha1sum", "", &sha1_digest),
        item(
            "Sha256sum",
            " type=\"sha256\"",
            &format!(" {sha256_digest} ")
        ),
        item("FullPath", " type=\"MD5\"", &typed_digest),
        item("Md5sum", " type=\"md5\"", &allowed_digest),
        item("Md5sum", " type=\"md5\"", &exact_digest),
        item("Md5sum", " type=\"md5\"", &body_digest),
        item("FileName", " type=\"string\"", "receipt.txt")
    ));
    let ignore = format!("{md5_name}\n");
    let fp = format!("{allowed_digest}:{}:Receipt.Allowed\n", allowed.len());
    let hdb = format!("{exact_digest}:{}:Receipt.Exact\n", exact.len());
    let ndb = format!("Receipt.Body:0:*:{}\n", hex(body));
    compare(
        executable,
        miss,
        &ioc,
        &[
            ("receipt.ign2", &ignore),
            ("receipt.fp", &fp),
            ("receipt.hdb", &hdb),
            ("receipt.ndb", &ndb),
        ],
        &[
            ("MD5 ignores name-list entries", md5, Some(&md5_name)),
            ("SHA1 selected by context", sha1, Some(&sha1_name)),
            (
                "SHA256 and surrounding whitespace",
                sha256,
                Some(&sha256_name),
            ),
            ("content type selects hash", typed, Some(&typed_name)),
            ("allowlisted hash", allowed, None),
            (
                "exact hash precedes IOC wildcard",
                exact,
                Some("Receipt.Exact"),
            ),
            (
                "body match precedes IOC wildcard",
                body,
                Some("Receipt.Body"),
            ),
            ("unmatched file", unmatched, None),
            ("non-hash filename is not a hash", b"receipt.txt", None),
            ("ordinary ZIP member", &nested, Some(&md5_name)),
        ],
    )?;

    let non_hash = document(&item("FileName", " type=\"string\"", "receipt.txt"));
    compare(
        executable,
        miss,
        &non_hash,
        &[],
        &[("valid document without hashes", unmatched, None)],
    )
}

#[test]
fn barnacle_openioc_hashes() -> io::Result<()> {
    exercise(
        Path::new(env!("CARGO_BIN_EXE_barnacle")),
        "Incomplete scan: unsupported detection coverage. ERROR",
    )
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_openioc_hashes() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    exercise(Path::new("/usr/sbin/clamd"), "OK")
}
