//! Check the section-table experiment's fixture against the stock PE parser and both index backends.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;
#[path = "../examples/section_prepare/fields.rs"]
mod fields;

use barnacle::{
    Feed, PINNED_FLEVEL, hash_reader,
    index::{self, Index},
};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

const DIGEST: &str = "f7ee145f039055a238206abf1e95355f";
const WINNER: &str = "Barnacle.Section.Third.UNOFFICIAL";

fn rules() -> String {
    ["First", "Second", "Third"]
        .iter()
        .map(|name| format!("512:{DIGEST}:Barnacle.Section.{name}\n"))
        .collect()
}

#[path = "common/pe.rs"]
mod pe;
#[path = "common/zip.rs"]
mod zip;
use pe::benign_pe;

#[test]
fn compact_section_tables_match_the_stock_winner() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut normalized = Vec::new();
    for rule in rules().split_inclusive('\n') {
        fields::transpose(rule, &mut normalized)?;
    }
    let source = tmp.path().join("section.hsb");
    fs::write(&source, normalized)?;
    let mut feed = Feed::load(&[source], false, PINNED_FLEVEL)?;
    assert_eq!(feed.duplicate_keys, 2);
    let table = tmp.path().join("section.bhi");
    index::build(&table, &mut feed.rules)?;
    let image = benign_pe();
    // SAFETY: the builder's inode stays immutable in this private directory until both indexes close.
    for index in [
        Index::open_memory(&table)?,
        Index::open_compact_memory(&table)?,
        unsafe { Index::open_mapped(&table)? },
    ] {
        let lookup = |bytes: &[u8]| hash_reader(bytes)?.lookup(|a, d, s| index.lookup(a, d, s));
        assert_eq!(lookup(&image[512..])?.as_deref(), Some(WINNER));
        assert_eq!(lookup(&image)?, None);
    }
    Ok(())
}

fn benign_pe64() -> Vec<u8> {
    let mut image = benign_pe();
    image.copy_within(376..416, 392);
    image[376..392].fill(0);
    image[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
    image[148..150].copy_from_slice(&240u16.to_le_bytes());
    let optional = &mut image[152..392];
    optional[..2].copy_from_slice(&0x020bu16.to_le_bytes());
    optional[24..32].copy_from_slice(&0x140000000u64.to_le_bytes());
    optional[72..112].fill(0);
    optional[108] = 16; // directory count
    image
}

fn with_legacy_overlay(mut image: Vec<u8>, child: &[u8]) -> Vec<u8> {
    // Stock uses the end of the later section to locate the overlay.
    image[134] = 2;
    image[160..164].copy_from_slice(&1024u32.to_le_bytes());
    image[208..212].copy_from_slice(&12288u32.to_le_bytes());
    image.copy_within(376..416, 416);
    image[416..424].copy_from_slice(b".notes\0\0");
    image[428..432].copy_from_slice(&8192u32.to_le_bytes());
    image[436..440].copy_from_slice(&1024u32.to_le_bytes());
    image.resize(1536, 0);
    image.extend(b"receipt.txt\0docs\0v1\0");
    image.extend(child.len().to_string().bytes());
    image.push(0);
    image.extend(child);
    image.extend([0; 4]);
    image
}

fn compare_section_matches(executable: &Path, miss: &str) -> io::Result<()> {
    let root = tempfile::tempdir_in("/tmp")?;
    let db = root.path().join("db");
    fs::create_dir(&db)?;
    let image = benign_pe();
    let mut sha_image = image.clone();
    sha_image[512] = 41;
    let mut wildcard = image.clone();
    wildcard[512] = 42;
    let mut unmatched = image.clone();
    unmatched[512] = 43;
    let md5 = |bytes: &[u8]| -> io::Result<String> { Ok(hash_reader(bytes)?.md5_hex()) };
    let sha256 = |bytes: &[u8]| {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let ignore_line = format!("512:{}:Section.Ignored", md5(&sha_image[512..])?);
    fs::write(
        db.join("fixture.mdb"),
        format!(
            "{}*:{DIGEST}:Section.Md5Wildcard:73\n*:{}:Section.Md5Only:73\n{ignore_line}\n",
            rules(),
            md5(&wildcard[512..])?
        ),
    )?;
    fs::write(
        db.join("fixture.ign2"),
        format!("Section.Ignored:{}\n", md5(ignore_line.as_bytes())?),
    )?;
    fs::write(
        db.join("fixture.msb"),
        format!(
            "512:{}:Section.ShaExact\n*:{}:Section.ShaWildcard:73\n512:{}:Section.ShaSecond\n511:{}:Section.WrongSize\n",
            sha256(&sha_image[512..]),
            sha256(&sha_image[512..]),
            sha256(&wildcard[512..]),
            sha256(&unmatched[512..])
        ),
    )?;
    let mut body = image.clone();
    body[64..72].copy_from_slice(b"BodyTest");
    let mut logical = image.clone();
    logical[64..72].copy_from_slice(b"LogicHit");
    let mut whole = image.clone();
    whole[64] = 44;
    let child = b"Ordinary section profile attachment";
    let overlay = with_legacy_overlay(image.clone(), child);
    let overlay_only = with_legacy_overlay(unmatched.clone(), child);
    let nested = zip::zip(&[("receipt.exe", &image)], true, false, false)?;
    fs::write(
        db.join("fixture.ndb"),
        "Section.Body:1:64:426f647954657374\n",
    )?;
    fs::write(
        db.join("fixture.ldb"),
        "Section.Logical;Target:1;0;64:4c6f676963486974\n",
    )?;
    fs::write(
        db.join("fixture.hdb"),
        format!(
            "{}:{}:Section.Whole\n{}:{}:Section.Child\n",
            md5(&whole)?,
            whole.len(),
            md5(child)?,
            child.len()
        ),
    )?;
    let socket = root.path().join("socket");
    let config = root.path().join("clamd.conf");
    let options = format!(
        "Foreground yes\nDisableCache yes\nDatabaseDirectory {}\nLocalSocket {}\n",
        db.display(),
        socket.display()
    );
    fs::write(&config, &options)?;
    {
        let _daemon = daemon::Daemon::start(executable, &config, &socket)?;
        for (label, bytes, expected) in [
            ("PE32 duplicates", image.as_slice(), Some(WINNER)),
            ("PE32+ duplicates", &benign_pe64(), Some(WINNER)),
            ("deflated PE32", &nested, Some(WINNER)),
            ("bare section", &image[512..], None),
            ("wrong exact size", &unmatched, None),
            (
                "SHA exact before wildcard, conditional ignore",
                &sha_image,
                Some("Section.ShaExact.UNOFFICIAL"),
            ),
            (
                "MD5 wildcard before SHA exact",
                &wildcard,
                Some("Section.Md5Only.UNOFFICIAL"),
            ),
            (
                "body before section",
                &body,
                Some("Section.Body.UNOFFICIAL"),
            ),
            (
                "whole before section",
                &whole,
                Some("Section.Whole.UNOFFICIAL"),
            ),
            (
                "logical before section",
                &logical,
                Some("Section.Logical.UNOFFICIAL"),
            ),
            ("section before overlay", &overlay, Some(WINNER)),
            (
                "overlay child alone",
                &overlay_only,
                Some("Section.Child.UNOFFICIAL"),
            ),
        ] {
            let reply = daemon::unix_request(&socket, &daemon::stream_frame(bytes)?)?;
            assert_eq!(
                reply,
                expected.map_or_else(|| miss.to_owned(), |name| format!("stream: {name} FOUND\0")),
                "{label}"
            );
        }
    }
    fs::write(&config, format!("{options}ScanPE no\n"))?;
    let _daemon = daemon::Daemon::start(executable, &config, &socket)?;
    assert_eq!(
        daemon::unix_request(&socket, &daemon::stream_frame(&image)?)?,
        miss,
        "ScanPE no"
    );
    Ok(())
}

#[test]
fn barnacle_section_matches() -> io::Result<()> {
    compare_section_matches(
        Path::new(env!("CARGO_BIN_EXE_barnacle")),
        "stream: Incomplete scan: unsupported detection coverage. ERROR\0",
    )
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn live_clamd_section_matches() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare_section_matches(Path::new("/usr/sbin/clamd"), "stream: OK\0")
}
