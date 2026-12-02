//! Compare import-table hash signatures using inert PE images containing ordinary API names.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;
#[path = "common/pe.rs"]
mod pe;
#[path = "common/pe_import.rs"]
mod pe_import;
#[path = "common/zip.rs"]
mod zip;

use daemon::{Daemon, stream_frame, unix_request};
use md5::{Digest, Md5};
use pe_import::imported_pe;
use sha1::Sha1;
use sha2::Sha256;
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
    imp: &str,
    extra: &[(&str, &str)],
    options: &str,
) -> io::Result<(PathBuf, PathBuf)> {
    let db = root.join("db");
    fs::create_dir(&db)?;
    fs::write(db.join("receipt.imp"), imp)?;
    for &(name, content) in extra {
        fs::write(db.join(name), content)?;
    }
    let socket = root.join("sock");
    let config = root.join("clamd.conf");
    fs::write(
        &config,
        format!(
            "Foreground yes\nSelfCheck 0\nDisableCache yes\nDatabaseDirectory {}\nLocalSocket {}\n{options}",
            db.display(),
            socket.display()
        ),
    )?;
    Ok((config, socket))
}

fn compare(executable: &Path, miss: &str) -> io::Result<()> {
    let imports: &[(&str, &[&str])] = &[
        ("KERNEL32.DLL", &["GetACP", "GetOEMCP"]),
        ("USER32.dll", &["GetSystemMetrics"]),
    ];
    let canonical = b"kernel32.getacp,kernel32.getoemcp,user32.getsystemmetrics";
    let md5_exact = imported_pe(imports, false);
    let single = |dll, function| imported_pe(&[(dll, &[function])], false);
    let md5_wild = single("KERNEL32.dll", "GetVersion");
    let sha1_exact = single("KERNEL32.dll", "GetLocaleInfoA");
    let sha1_wild = single("KERNEL32.dll", "GetSystemDefaultLCID");
    let sha256_exact = single("GDI32.dll", "GetDeviceCaps");
    let sha256_wild = single("GDI32.dll", "GetStockObject");
    let wrong = single("KERNEL32.dll", "GetUserDefaultLCID");
    let inactive = single("KERNEL32.dll", "GetThreadLocale");
    let unmatched = single("KERNEL32.dll", "GetSystemDefaultUILanguage");
    let pe64 = imported_pe(imports, true);
    let inactive_digest = hex(&Md5::digest(b"kernel32.getthreadlocale"));
    let digest_ignore = format!("{inactive_digest}:*:Import.DigestIgnored");
    let imp = format!(
        "{}:{}:Import.Md5Exact\n{}:*:Import.Md5Wildcard\n\
         {}:{}:Import.Sha1Exact\n{}:*:Import.Sha1Wildcard\n\
         {}:{}:Import.Sha256Exact\n{}:*:Import.Sha256Wildcard\n\
         {}:{}:Import.WrongSize\n\
         {inactive_digest}:*:Import.Future:214\n{inactive_digest}:*:Import.Expired:90:212\n\
         {inactive_digest}:*:Import.NameIgnored\n{digest_ignore}\n",
        hex(&Md5::digest(canonical)),
        canonical.len(),
        hex(&Md5::digest(b"kernel32.getversion")),
        hex(&Sha1::digest(b"kernel32.getlocaleinfoa")),
        b"kernel32.getlocaleinfoa".len(),
        hex(&Sha1::digest(b"kernel32.getsystemdefaultlcid")),
        hex(&Sha256::digest(b"gdi32.getdevicecaps")),
        b"gdi32.getdevicecaps".len(),
        hex(&Sha256::digest(b"gdi32.getstockobject")),
        hex(&Md5::digest(b"kernel32.getuserdefaultlcid")),
        b"kernel32.getuserdefaultlcid".len() + 1,
    );
    let ignore = format!(
        "Import.NameIgnored\nImport.DigestIgnored:{}\n",
        hex(&Md5::digest(digest_ignore.as_bytes()))
    );
    let mut body = md5_exact.clone();
    body[64..72].copy_from_slice(b"NoteBody");
    let mut whole = md5_exact.clone();
    whole[64..72].copy_from_slice(b"NoteHash");
    let mut section = md5_exact.clone();
    section[1020..].copy_from_slice(b"Note");
    let hdb = format!(
        "{}:{}:Import.Whole\n",
        hex(&Md5::digest(&whole)),
        whole.len()
    );
    let mdb = format!(
        "512:{}:Import.Section\n",
        hex(&Md5::digest(&section[512..]))
    );
    let ndb = "Import.Body:1:64:4e6f7465426f6479\n";
    let nested = zip::zip(&[("receipt.exe", &md5_exact)], true, false, false)?;
    let empty = pe::benign_pe();
    let extra = [
        ("receipt.ign2", ignore.as_str()),
        ("receipt.hdb", hdb.as_str()),
        ("receipt.mdb", mdb.as_str()),
        ("receipt.ndb", ndb),
    ];
    let root = tempfile::tempdir_in("/tmp")?;
    let (config, socket) = fixture(root.path(), &imp, &extra, "")?;
    let _daemon = Daemon::start(executable, &config, &socket)?;
    for (label, bytes, expected) in [
        (
            "MD5 exact and multiple libraries",
            md5_exact.as_slice(),
            Some("Import.Md5Exact"),
        ),
        (
            "MD5 wildcard without FLEVEL",
            &md5_wild,
            Some("Import.Md5Wildcard"),
        ),
        ("SHA1 exact", &sha1_exact, Some("Import.Sha1Exact")),
        ("SHA1 wildcard", &sha1_wild, Some("Import.Sha1Wildcard")),
        ("SHA256 exact", &sha256_exact, Some("Import.Sha256Exact")),
        (
            "SHA256 wildcard",
            &sha256_wild,
            Some("Import.Sha256Wildcard"),
        ),
        ("wrong exact size", &wrong, None),
        (
            "inactive functionality levels and ignored rows",
            &inactive,
            None,
        ),
        ("unmatched imports", &unmatched, None),
        ("no import directory", &empty, None),
        (
            "PE32+ has no import scanning stage in pinned stock",
            &pe64,
            None,
        ),
        ("ordinary ZIP member", &nested, Some("Import.Md5Exact")),
        ("body match precedes imports", &body, Some("Import.Body")),
        (
            "whole-file match precedes imports",
            &whole,
            Some("Import.Whole"),
        ),
        (
            "section match precedes imports",
            &section,
            Some("Import.Section"),
        ),
    ] {
        let expected = expected.map_or_else(
            || miss.to_owned(),
            |name| format!("{name}.UNOFFICIAL FOUND"),
        );
        assert_eq!(
            unix_request(&socket, &stream_frame(bytes)?)?,
            format!("stream: {expected}\0"),
            "{label}"
        );
    }
    drop(_daemon);
    let root = tempfile::tempdir_in("/tmp")?;
    let (config, socket) = fixture(root.path(), &imp, &extra, "ScanPE no\n")?;
    let _daemon = Daemon::start(executable, &config, &socket)?;
    assert_eq!(
        unix_request(&socket, &stream_frame(&md5_exact)?)?,
        format!("stream: {miss}\0")
    );
    drop(_daemon);
    let mut disabled = extra.to_vec();
    disabled.push(("daily.cfg", "PE:0x7ff7f\n"));
    let root = tempfile::tempdir_in("/tmp")?;
    let (config, socket) = fixture(root.path(), &imp, &disabled, "")?;
    let _daemon = Daemon::start(executable, &config, &socket)?;
    assert_eq!(
        unix_request(&socket, &stream_frame(&md5_exact)?)?,
        format!("stream: {miss}\0"),
        "disabled import-table module"
    );
    drop(_daemon);

    let valid_digest = hex(&Md5::digest(canonical));
    for invalid in [
        String::new(),
        "bad:*:Import.Bad\n".to_owned(),
        format!("{valid_digest}:0:Import.Bad\n"),
        format!("{valid_digest}:*\n"),
    ] {
        let root = tempfile::tempdir_in("/tmp")?;
        let (config, socket) = fixture(root.path(), &invalid, &[("receipt.ndb", ndb)], "")?;
        assert!(
            Daemon::start(executable, &config, &socket).is_err(),
            "invalid IMP: {invalid:?}"
        );
    }
    Ok(())
}

#[test]
fn barnacle_import_hashes() -> io::Result<()> {
    compare(
        Path::new(env!("CARGO_BIN_EXE_barnacle")),
        "Incomplete scan: unsupported detection coverage. ERROR",
    )
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_import_hashes() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare(Path::new("/usr/sbin/clamd"), "OK")
}

fn compare_dotted_import_libraries(executable: &Path, miss: &str) -> io::Result<()> {
    // Ordinary vendor-prefixed local library names in an inert receipt fixture.
    let receipt = imported_pe(
        &[
            ("Office.Receipts.DLL", &["ReceiptTotal", "ReceiptCount"]),
            ("KERNEL32.dll", &["GetACP"]),
        ],
        false,
    );
    let lowercase = imported_pe(
        &[
            ("office.receipts.dll", &["receipttotal", "receiptcount"]),
            ("kernel32.dll", &["getacp"]),
        ],
        false,
    );
    let stationery = imported_pe(&[("Office.Stationery.dll", &["ReceiptPageCount"])], false);
    let control = imported_pe(&[("Office.Stationery.dll", &["ReceiptNumber"])], false);
    let canonical =
        b"office.receipts.dll.receipttotal,office.receipts.dll.receiptcount,kernel32.getacp";
    let stationery_name = b"office.stationery.dll.receiptpagecount";
    let rules = format!(
        "{}:{}:Import.VendorReceipt\n{}:*:Import.VendorStationery\n",
        hex(&Md5::digest(canonical)),
        canonical.len(),
        hex(&Sha256::digest(stationery_name))
    );
    let nested = zip::zip(&[("receipt.exe", &receipt)], true, false, false)?;
    let root = tempfile::tempdir_in("/tmp")?;
    let (config, socket) = fixture(root.path(), &rules, &[], "")?;
    let _daemon = Daemon::start(executable, &config, &socket)?;
    for (label, bytes, name) in [
        (
            "dotted and ordinary libraries",
            receipt.as_slice(),
            Some("Import.VendorReceipt"),
        ),
        (
            "ordinary case normalization",
            &lowercase,
            Some("Import.VendorReceipt"),
        ),
        (
            "dotted library wildcard hash",
            &stationery,
            Some("Import.VendorStationery"),
        ),
        ("different ordinary named import", &control, None),
        ("ordinary ZIP member", &nested, Some("Import.VendorReceipt")),
    ] {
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

#[test]
fn barnacle_dotted_import_libraries() -> io::Result<()> {
    compare_dotted_import_libraries(
        Path::new(env!("CARGO_BIN_EXE_barnacle")),
        "Incomplete scan: unsupported detection coverage. ERROR",
    )
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_dotted_import_libraries() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare_dotted_import_libraries(Path::new("/usr/sbin/clamd"), "OK")
}
