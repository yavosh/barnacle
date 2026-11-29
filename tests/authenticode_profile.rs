//! Compare PE certificate decisions with the pinned stock daemon.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;
#[path = "common/zip.rs"]
mod zip;

use flate2::read::GzDecoder;
use std::{fs, io, io::Read, path::Path, process::Command};

// The signed fixtures use this ledger executable and local test certificates.
// OpenSSL generated the certificates. osslsigncode 2.9 signed the fixtures.
const UNSIGNED: &[u8] = include_bytes!("fixtures/upx/ledger.exe");
const TRUSTED: &str = include_str!("fixtures/authenticode/receipt.crb");
const ROOT: &str = include_str!("fixtures/authenticode/root.crb");
const RAW: &str = "Receipt.Raw.UNOFFICIAL FOUND";
const REVOKED: &str = "Receipt.Revoked FOUND";
const CATALOG: &str = concat!(
    "7f931c58cb8dce8a7f61ac286311df7b89d5cea470b3435c369fd4432dfe054c",
    ":2:Receipt.Catalog\n"
);

fn unpack(fixture: &[u8]) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    GzDecoder::new(fixture).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn compare(
    executable: &Path,
    crb: &str,
    sfp: &str,
    options: &str,
    cases: &[(&str, &[u8], &str)],
) -> io::Result<()> {
    let root = tempfile::tempdir_in("/tmp")?;
    let db = root.path().join("db");
    fs::create_dir(&db)?;
    fs::write(
        db.join("receipt.ndb"),
        "Receipt.Raw:1:0:4d5a90000300000004000000ffff0000\n",
    )?;
    for (name, data) in [("receipt.crb", crb), ("receipt.sfp", sfp)] {
        if !data.is_empty() {
            fs::write(db.join(name), data)?;
        }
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
    for &(label, bytes, expected) in cases {
        let reply = daemon::unix_request(&socket, &daemon::stream_frame(bytes)?)?;
        assert_eq!(reply, format!("stream: {expected}\0"), "{label}");
    }
    Ok(())
}

fn compare_certificates(executable: &Path) -> io::Result<()> {
    let signed = unpack(include_bytes!("fixtures/authenticode/signed.exe.gz"))?;
    let renewed = unpack(include_bytes!("fixtures/authenticode/renewed.exe.gz"))?;
    let mut changed = signed.clone();
    changed[1040] ^= 1;
    let mixed = zip::zip(
        &[
            ("trusted.exe", signed.as_slice()),
            ("unsigned.exe", UNSIGNED),
        ],
        true,
        false,
        false,
    )?;
    compare(
        executable,
        TRUSTED,
        "",
        "",
        &[
            ("trusted signature skips the raw match", &signed, "OK"),
            ("unsigned image reaches the raw matcher", UNSIGNED, RAW),
            ("changed image reaches the raw matcher", &changed, RAW),
            ("different serial reaches the raw matcher", &renewed, RAW),
            ("trusted child leaves the next child eligible", &mixed, RAW),
        ],
    )?;
    let revoked = TRUSTED.replacen("Receipt.Trusted;1;", "Receipt.Revoked;0;", 1);
    compare(
        executable,
        &revoked,
        CATALOG,
        "",
        &[
            (
                "revocation precedes raw and catalog matching",
                &signed,
                REVOKED,
            ),
            (
                "revocation applies even to a changed image",
                &changed,
                REVOKED,
            ),
            ("unsigned image still uses the catalog", UNSIGNED, "OK"),
        ],
    )?;
    compare(
        executable,
        TRUSTED,
        "",
        "ScanPE no\n",
        &[("ScanPE does not disable trust", &signed, "OK")],
    )?;
    compare(
        executable,
        &revoked,
        CATALOG,
        "DisableCertCheck yes\n",
        &[
            ("certificate checks disabled on signed image", &signed, RAW),
            (
                "certificate checks disabled on catalog image",
                UNSIGNED,
                RAW,
            ),
        ],
    )
}

fn compare_chain(executable: &Path) -> io::Result<()> {
    let omitted = unpack(include_bytes!(
        "fixtures/authenticode/chain-omits-root.exe.gz"
    ))?;
    let embedded = unpack(include_bytes!(
        "fixtures/authenticode/chain-includes-root.exe.gz"
    ))?;
    compare(
        executable,
        ROOT,
        "",
        "",
        &[
            ("configured root signs the embedded leaf", &omitted, "OK"),
            ("configured root also appears in the image", &embedded, "OK"),
        ],
    )?;
    let blocked = ROOT.replacen("Receipt.Root;1;", "Receipt.Revoked;0;", 1);
    compare(
        executable,
        &blocked,
        "",
        "",
        &[
            ("absent revoked root cannot match", &omitted, RAW),
            ("embedded revoked root matches", &embedded, REVOKED),
        ],
    )?;
    let mut fields: Vec<_> = blocked.trim_end().split(';').collect();
    fields[3] = "";
    let wildcard = fields.join(";");
    let renewed = unpack(include_bytes!("fixtures/authenticode/renewed.exe.gz"))?;
    compare(
        executable,
        &format!("{wildcard}\n{TRUSTED}"),
        "",
        "",
        &[(
            "stock carries the serial wildcard across rules",
            &renewed,
            "OK",
        )],
    )
}

fn compare_catalog(executable: &Path) -> io::Result<()> {
    let signed = unpack(include_bytes!("fixtures/authenticode/signed.exe.gz"))?;
    let mut changed = signed.clone();
    changed[1040] ^= 1;
    let mut aligned_headers = UNSIGNED.to_vec();
    aligned_headers[212..216].copy_from_slice(&1u32.to_le_bytes());
    let catalog = format!(
        "{CATALOG}f2b62686990494cff20ab3af753ea47e10c13abafeef772fdc4606f335f535e3:2:Receipt.Aligned\n"
    );
    compare(
        executable,
        "",
        &catalog,
        "",
        &[
            ("unsigned catalog image", UNSIGNED, "OK"),
            ("signed catalog image", &signed, "OK"),
            ("changed catalog image", &changed, RAW),
            ("stock rounds the image header size", &aligned_headers, "OK"),
        ],
    )
}

fn compare_certificate_dates(executable: &Path) -> io::Result<()> {
    let signed = unpack(include_bytes!("fixtures/authenticode/long-cert.exe.gz"))?;
    let trusted = include_str!("fixtures/authenticode/long-cert.crb");
    // The certificate expires in 2052. Stock reads that year as 2020.
    let cases = &[(
        "non-increasing stock validity dates",
        signed.as_slice(),
        RAW,
    )];
    compare(executable, trusted, "", "", cases)?;
    let revoked = trusted.replacen("Receipt.Date;1;", "Receipt.Revoked;0;", 1);
    compare(executable, &revoked, "", "", cases)
}

fn compare_legacy_timestamp(executable: &Path) -> io::Result<()> {
    let expired = unpack(include_bytes!(
        "fixtures/authenticode/expired-signature.exe.gz"
    ))?;
    let timestamped = unpack(include_bytes!(
        "fixtures/authenticode/legacy-timestamp.exe.gz"
    ))?;
    let trusted = include_str!("fixtures/authenticode/legacy-timestamp.crb");
    // The counterSignature OCTET STRING is the final DER field before zero padding.
    let mut tampered = timestamped.clone();
    let signature_byte = tampered.iter_mut().rfind(|byte| **byte != 0).unwrap();
    *signature_byte ^= 0x80;
    compare(
        executable,
        trusted,
        "",
        "",
        &[
            (
                "expired signing certificate without a timestamp",
                &expired,
                RAW,
            ),
            (
                "legacy timestamp from July 2020 within signer validity",
                &timestamped,
                "OK",
            ),
            (
                "modified timestamp signature leaves the raw finding",
                &tampered,
                RAW,
            ),
        ],
    )
}

fn compare_profile(executable: &Path) -> io::Result<()> {
    compare_certificates(executable)?;
    compare_chain(executable)?;
    compare_certificate_dates(executable)?;
    compare_legacy_timestamp(executable)?;
    compare_catalog(executable)
}

#[test]
fn barnacle_pe_certificates() -> io::Result<()> {
    compare_profile(Path::new(env!("CARGO_BIN_EXE_barnacle")))
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_clamd_pe_certificates() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare_profile(Path::new("/usr/sbin/clamd"))
}
