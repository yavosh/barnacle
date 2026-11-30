//! Compare local file allowlists with the pinned stock daemon.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;
#[path = "common/pe.rs"]
mod pe;
#[path = "common/zip.rs"]
mod zip;

use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;
use std::os::unix::fs::symlink;
use std::{fs, io, path::Path, process::Command};

const FIRST: &[u8] = b"Quarterly stationery receipt";
const SECOND: &[u8] = b"Independent archive note";
const LOGICAL: &[u8] = b"Office supplies inventory";
const LOCKED: &[u8] = include_bytes!("fixtures/pdf/open/locked.pdf");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn md5_rule(bytes: &[u8], name: &str) -> String {
    format!("{}:{}:{name}\n", hex(&Md5::digest(bytes)), bytes.len())
}

fn compare(
    executable: &Path,
    miss: &str,
    inputs: &[(&str, &[u8])],
    options: &str,
    cases: &[(&str, &[u8], Option<&str>)],
) -> io::Result<()> {
    compare_databases(executable, miss, inputs, options, cases, None)
}

fn compare_databases(
    executable: &Path,
    miss: &str,
    inputs: &[(&str, &[u8])],
    options: &str,
    cases: &[(&str, &[u8], Option<&str>)],
    snapshot: Option<&Path>,
) -> io::Result<()> {
    let root = tempfile::tempdir_in("/tmp")?;
    let db = root.path().join("db");
    fs::create_dir(&db)?;
    if let Some(snapshot) = snapshot {
        for name in ["main.cvd", "daily.cvd", "bytecode.cvd"] {
            symlink(snapshot.join(name), db.join(name))?;
        }
    }
    for (name, data) in inputs {
        fs::write(db.join(name), data)?;
    }
    let socket = root.path().join("sock");
    let config = root.path().join("clamd.conf");
    fs::write(
        &config,
        format!(
            "Foreground yes\nDisableCache yes\nLocalSocket {}\nDatabaseDirectory {}\n{options}",
            socket.display(),
            db.display()
        ),
    )?;
    let _daemon = daemon::Daemon::start(executable, &config, &socket)?;
    for &(label, bytes, finding) in cases {
        let reply = daemon::unix_request(&socket, &daemon::stream_frame(bytes)?)?;
        let expected = finding.map_or_else(|| miss.to_owned(), |name| format!("{name} FOUND"));
        assert_eq!(reply, format!("stream: {expected}\0"), "{label}");
    }
    Ok(())
}

fn compare_scopes(executable: &Path, miss: &str) -> io::Result<()> {
    const FIRST_HIT: &str = "Allowlist.Body.UNOFFICIAL";
    const SECOND_HIT: &str = "Allowlist.Hash.UNOFFICIAL";
    const LOGICAL_HIT: &str = "Allowlist.Logical.UNOFFICIAL";
    const SECTION_HIT: &str = "Allowlist.Section.UNOFFICIAL";
    const PDF_ALERT: &str = "Heuristics.Encrypted.PDF";
    let image = pe::benign_pe();
    let ordinary = zip::zip(
        &[("first.txt", FIRST), ("second.txt", SECOND)],
        true,
        false,
        false,
    )?;
    let inner = zip::zip(&[("second.txt", SECOND)], true, false, false)?;
    let nested = zip::zip(
        &[("inner.zip", &inner), ("later.txt", SECOND)],
        true,
        false,
        false,
    )?;
    let mut suffix = inner.clone();
    suffix.extend_from_slice(b"end of reference package");
    let mut carrier = b"Reference package\0\x01\x02\x03\x04\xff attachments\0".to_vec();
    carrier.extend_from_slice(&suffix);
    let pdf_and_pe = zip::zip(
        &[
            ("locked.pdf", LOCKED),
            ("image.exe", &image),
            ("other.txt", SECOND),
        ],
        true,
        false,
        false,
    )?;
    let raw = format!("Allowlist.Body:0:*:{}\n", hex(FIRST));
    let logical = format!("Allowlist.Logical;Target:0;0;{}\n", hex(LOGICAL));
    let hash = md5_rule(SECOND, "Allowlist.Hash");
    let section = format!(
        "512:{}:Allowlist.Section\n",
        hex(&Md5::digest(&image[512..]))
    );
    let rules = [
        ("local.ndb", raw.as_bytes()),
        ("local.ldb", logical.as_bytes()),
        ("local.hdb", hash.as_bytes()),
        ("local.mdb", section.as_bytes()),
    ];
    let options = "AlertEncryptedDoc yes\nHeuristicScanPrecedence yes\n";
    compare(
        executable,
        miss,
        &rules,
        options,
        &[
            ("unlisted archive", &ordinary, Some(FIRST_HIT)),
            ("reference logical hit", LOGICAL, Some(LOGICAL_HIT)),
            ("reference section hit", &image, Some(SECTION_HIT)),
            ("reference early heuristic", &pdf_and_pe, Some(PDF_ALERT)),
            ("reference embedded ZIP hit", &carrier, Some(SECOND_HIT)),
        ],
    )?;
    let fp = [
        md5_rule(FIRST, "First"),
        md5_rule(&inner, "Nested"),
        md5_rule(&image, "Image"),
        md5_rule(&suffix, "Embedded"),
    ]
    .concat();
    let sfp = format!(
        "{}:*:Logical:73\n{}:{}:PDF\n",
        hex(&Sha1::digest(LOGICAL)),
        hex(&Sha256::digest(LOCKED)),
        LOCKED.len()
    );
    let mut allowed_rules = rules.to_vec();
    allowed_rules.extend([("local.fp", fp.as_bytes()), ("local.sfp", sfp.as_bytes())]);
    compare(
        executable,
        miss,
        &allowed_rules,
        options,
        &[
            ("first file allowlisted", FIRST, None),
            (
                "matching child leaves unrelated sibling",
                &ordinary,
                Some(SECOND_HIT),
            ),
            (
                "matching container suppresses its whole branch",
                &inner,
                None,
            ),
            (
                "same child outside an allowlisted ancestor wins",
                &nested,
                Some(SECOND_HIT),
            ),
            (
                "embedded suffix has its own allowlist scope",
                &carrier,
                None,
            ),
            ("wildcard SHA-1", LOGICAL, None),
            ("section uses owning executable's digest", &image, None),
            (
                "allowlisted heuristic and section leave a later finding",
                &pdf_and_pe,
                Some(SECOND_HIT),
            ),
        ],
    )?;
    compare(
        executable,
        miss,
        &allowed_rules,
        "AlertExceedsMax yes\nMaxFiles 2\n",
        &[(
            "allowlisted child still charges one file",
            &ordinary,
            Some("Heuristics.Limits.Exceeded.MaxFiles"),
        )],
    )?;
    compare(
        executable,
        "OK",
        &allowed_rules,
        "AlertExceedsMax yes\nMaxScanSize 20\n",
        &[
            ("root scan-size alert is allowlisted", FIRST, None),
            (
                "root scan-size alert is reported",
                SECOND,
                Some("Heuristics.Limits.Exceeded.MaxScanSize"),
            ),
        ],
    )
}

fn compare_normalized(executable: &Path, miss: &str) -> io::Result<()> {
    let source = b"DocUMent     Key";
    let normalized = b"document key";
    let allow = md5_rule(normalized, "Allowlist.Normalized");
    let hit = Some("Allowlist.Script.UNOFFICIAL");
    let body = format!("Allowlist.Script:7:*:{}\n", hex(normalized));
    for (mapping_rule, expected) in [("", hit), ("MapScript:7:EOF-8:526f62696e\n", None)] {
        let rules = format!("{body}{mapping_rule}");
        compare(
            executable,
            miss,
            &[
                ("script.ndb", rules.as_bytes()),
                ("local.fp", allow.as_bytes()),
            ],
            "",
            &[(
                "normalized digest applies only to a real map",
                source,
                expected,
            )],
        )?;
    }
    let html = "<html><p>Quarterly   RePort</p></html>";
    let utf16: Vec<u8> = html.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let body = format!("Allowlist.Html:3:*:{}\n", hex(b"<p>quarterly report</p>"));
    let allow = md5_rule(html.as_bytes(), "Allowlist.DecodedHtml");
    compare(
        executable,
        miss,
        &[("html.ndb", body.as_bytes())],
        "",
        &[(
            "decoded HTML control",
            &utf16,
            Some("Allowlist.Html.UNOFFICIAL"),
        )],
    )?;
    compare(
        executable,
        miss,
        &[
            ("html.ndb", body.as_bytes()),
            ("local.fp", allow.as_bytes()),
        ],
        "",
        &[("UTF-16 HTML projection is an ancestor map", &utf16, None)],
    )
}

fn compare_catalog_sizes(executable: &Path, miss: &str) -> io::Result<()> {
    let hash = md5_rule(SECOND, "Allowlist.Hash");
    let sha1 = format!("{}:1:SHA1.Catalog\n", hex(&Sha1::digest(SECOND)));
    let sha256 = format!("{}:1:SHA256.Catalog\n", hex(&Sha256::digest(SECOND)));
    let candidate = format!(
        "{sha256}{}:{}:SHA256.WrongDigest\n",
        hex(&Sha256::digest(FIRST)),
        SECOND.len()
    );
    for (entries, expected) in [
        (sha1, None),
        (sha256, Some("Allowlist.Hash.UNOFFICIAL")),
        (candidate, None),
    ] {
        compare(
            executable,
            miss,
            &[
                ("hash.hdb", hash.as_bytes()),
                ("local.sfp", entries.as_bytes()),
            ],
            "",
            &[("catalog-sized SHA digest eligibility", SECOND, expected)],
        )?;
    }
    Ok(())
}

fn compare_limit_order(executable: &Path, miss: &str) -> io::Result<()> {
    const MAX_FILES: &str = "Heuristics.Limits.Exceeded.MaxFiles";
    let tar = |entries: &[(&str, &[u8])]| {
        let mut builder = tar::Builder::new(Vec::new());
        for &(name, bytes) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_mode(0o644);
            header.set_size(bytes.len() as u64);
            builder.append_data(&mut header, name, bytes)?;
        }
        builder.into_inner()
    };
    let inner = tar(&[("receipt.txt", FIRST)])?;
    let inner_entry = ("inner.tar", inner.as_slice());
    let sibling_entry = ("note.txt", SECOND);
    let inner_first = tar(&[inner_entry, sibling_entry])?;
    let sibling_first = tar(&[sibling_entry, inner_entry])?;
    let hash = md5_rule(b"Unrelated signature fixture", "Allowlist.Anchor");
    let allow = md5_rule(&inner, "Allowlist.InnerTar");
    let options = "AlertExceedsMax yes\nMaxFiles 2\n";
    compare(
        executable,
        miss,
        &[("local.hdb", hash.as_bytes())],
        options,
        &[("first limit in unlisted TAR", &inner_first, Some(MAX_FILES))],
    )?;
    compare(
        executable,
        miss,
        &[
            ("local.hdb", hash.as_bytes()),
            ("local.fp", allow.as_bytes()),
        ],
        options,
        &[
            ("first limit inside allowlisted TAR", &inner_first, None),
            (
                "first limit outside allowlisted TAR",
                &sibling_first,
                Some(MAX_FILES),
            ),
        ],
    )
}

fn compare_verified_scan_size_limit(executable: &Path) -> io::Result<()> {
    const ALLOWED: &[u8] = b"Quarterly stationery receipt A";
    const CONTROL: &[u8] = b"Quarterly stationery receipt B";
    const SIZE_ALERT: &str = "Heuristics.Limits.Exceeded.MaxScanSize";
    const OPTIONS: &str = "Bytecode no\nMaxScanSize 20\nMaxFileSize 64\nAlertExceedsMax yes\n";
    let snapshot = std::env::var_os("BARNACLE_CVD_DIR")
        .ok_or_else(|| io::Error::other("set BARNACLE_CVD_DIR to the verified snapshot"))?;
    let snapshot = Path::new(&snapshot).canonicalize()?;
    let allow = md5_rule(ALLOWED, "Allowlist.VerifiedSize");
    compare_databases(
        executable,
        "OK",
        &[("local.fp", allow.as_bytes())],
        OPTIONS,
        &[
            (
                "verified generation honors the local exact allowlist",
                ALLOWED,
                None,
            ),
            (
                "same-size unlisted control retains the size alert",
                CONTROL,
                Some(SIZE_ALERT),
            ),
        ],
        Some(&snapshot),
    )?;
    compare_databases(
        executable,
        "OK",
        &[
            ("local.fp", allow.as_bytes()),
            ("local.ign2", b"Allowlist.VerifiedSize\n"),
        ],
        OPTIONS,
        &[(
            "ignored allowlist rule leaves the size alert",
            ALLOWED,
            Some(SIZE_ALERT),
        )],
        Some(&snapshot),
    )
}

fn verify_stock() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    Ok(())
}

#[test]
fn barnacle_local_file_allowlists() -> io::Result<()> {
    let executable = Path::new(env!("CARGO_BIN_EXE_barnacle"));
    let miss = "Incomplete scan: unsupported detection coverage. ERROR";
    compare_scopes(executable, miss)?;
    compare_normalized(executable, miss)?;
    compare_catalog_sizes(executable, miss)?;
    compare_limit_order(executable, miss)
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_clamd_local_file_allowlists() -> io::Result<()> {
    verify_stock()?;
    let executable = Path::new("/usr/sbin/clamd");
    compare_scopes(executable, "OK")?;
    compare_normalized(executable, "OK")?;
    compare_catalog_sizes(executable, "OK")?;
    compare_limit_order(executable, "OK")
}

#[test]
#[ignore = "requires the verified archives in BARNACLE_CVD_DIR"]
fn barnacle_verified_allowlist_size_limit() -> io::Result<()> {
    compare_verified_scan_size_limit(Path::new(env!("CARGO_BIN_EXE_barnacle")))
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1 and BARNACLE_CVD_DIR"]
fn stock_clamd_verified_allowlist_size_limit() -> io::Result<()> {
    verify_stock()?;
    compare_verified_scan_size_limit(Path::new("/usr/sbin/clamd"))
}
