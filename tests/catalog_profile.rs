//! Compare signed Windows catalog decisions with the pinned stock daemon.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;

use flate2::read::GzDecoder;
use std::{
    fs, io,
    io::Read,
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};

const LEDGER: &[u8] = include_bytes!("fixtures/upx/ledger.exe");
const QUARTERLY: &[u8] = b"Barnacle quarterly receipt catalog control\n";
const ANNUAL: &[u8] = b"Barnacle annual receipt catalog control\n";
const PE_FOUND: &str = "Catalog.Pe.UNOFFICIAL FOUND";
const QUARTERLY_FOUND: &str = "Catalog.Quarterly.UNOFFICIAL FOUND";
const ANNUAL_FOUND: &str = "Catalog.Annual.UNOFFICIAL FOUND";
const INCOMPLETE: &str = "Incomplete scan: unsupported detection coverage. ERROR";
const TRUSTED: &[u8] = include_bytes!("fixtures/catalog/receipt.crb");
const MEMBERS: &[u8] = include_bytes!("fixtures/catalog/receipt.cat");
const UNRECOGNIZED: &[u8] = include_bytes!("fixtures/catalog/unknown-member.cat");
const PARTIAL: &[u8] = include_bytes!("fixtures/catalog/partial-members.cat");
const ENROLLMENT: &[u8] = include_bytes!("fixtures/catalog/enrollment.cat");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn compare(
    executable: &Path,
    databases: &[(&str, &[u8])],
    options: &str,
    cases: &[(&str, &[u8], &str)],
) -> io::Result<()> {
    with_daemon(executable, databases, options, |socket| {
        compare_cases(socket, cases)
    })
}

fn with_daemon(
    executable: &Path,
    databases: &[(&str, &[u8])],
    options: &str,
    run: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let root = tempfile::tempdir_in("/tmp")?;
    let db = root.path().join("db");
    fs::create_dir(&db)?;
    let signatures = format!(
        "Catalog.Pe:1:0:4d5a90000300000004000000ffff0000\nCatalog.Quarterly:0:0:{}\nCatalog.Annual:0:0:{}\n",
        hex(QUARTERLY),
        hex(ANNUAL)
    );
    fs::write(db.join("receipt.ndb"), signatures)?;
    for &(name, bytes) in databases {
        fs::write(db.join(name), bytes)?;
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
    run(&socket)
}

fn compare_cases(socket: &Path, cases: &[(&str, &[u8], &str)]) -> io::Result<()> {
    for &(label, input, expected) in cases {
        let reply = daemon::unix_request(socket, &daemon::stream_frame(input)?)?;
        assert_eq!(reply, format!("stream: {expected}\0"), "{label}");
    }
    Ok(())
}

fn compare_members(executable: &Path, raw_miss: &str) -> io::Result<()> {
    let mut changed = LEDGER.to_vec();
    changed[1040] ^= 1;
    let trusted = [("receipt.cat", MEMBERS), ("receipt.crb", TRUSTED)];
    compare(
        executable,
        &trusted,
        "",
        &[
            ("listed unsigned PE skips the raw match", LEDGER, "OK"),
            ("changed PE reaches the raw matcher", &changed, PE_FOUND),
            (
                "listed SHA-1 CAB digest suppresses a raw text hit",
                QUARTERLY,
                raw_miss,
            ),
            (
                "listed SHA-256 CAB digest lacks a raw hash trigger",
                ANNUAL,
                ANNUAL_FOUND,
            ),
        ],
    )?;

    // Stock checks the SHA-256 CAB digest only when a regular SHA-256 allowlist triggers hashing.
    let trigger = format!("{}:{}:Unrelated\n", "0".repeat(64), ANNUAL.len());
    compare(
        executable,
        &[trusted[0], trusted[1], ("sha256.sfp", trigger.as_bytes())],
        "",
        &[(
            "exact-size SHA-256 trigger enables a CAB digest",
            ANNUAL,
            raw_miss,
        )],
    )?;
    with_daemon(executable, &trusted, "DisableCertCheck yes\n", |socket| {
        compare_cases(
            socket,
            &[
                (
                    "disabled certificate checks suppress PE catalog trust",
                    LEDGER,
                    PE_FOUND,
                ),
                (
                    "disabled certificate checks keep SHA-1 CAB digests at startup",
                    QUARTERLY,
                    raw_miss,
                ),
            ],
        )?;
        assert_eq!(daemon::unix_request(socket, b"zRELOAD\0")?, "RELOADING\0");
        let scan = daemon::stream_frame(QUARTERLY)?;
        let finding = format!("stream: {QUARTERLY_FOUND}\0");
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if daemon::unix_request(socket, &scan)? == finding {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(50));
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "disabled certificate checks did not drop SHA-1 CAB digests after reload",
        ))
    })
}

fn compare_rejected_catalogs(executable: &Path) -> io::Result<()> {
    let cases = &[
        (
            "unaccepted catalog grants no PE allowlist",
            LEDGER,
            PE_FOUND,
        ),
        (
            "unaccepted catalog grants no SHA-1 CAB allowlist",
            QUARTERLY,
            QUARTERLY_FOUND,
        ),
    ];
    compare(executable, &[("receipt.cat", MEMBERS)], "", cases)?;
    let blocked =
        String::from_utf8_lossy(TRUSTED).replacen("Catalog.Trusted;1;", "Catalog.Blocked;0;", 1);
    compare(
        executable,
        &[
            ("receipt.cat", MEMBERS),
            ("receipt.crb", blocked.as_bytes()),
        ],
        "",
        cases,
    )?;

    let changed_signature = tampered_signature();
    for (name, catalog) in [
        ("damaged-signature.cat", changed_signature.as_slice()),
        ("truncated-der.cat", b"\x30\x05\x06"),
        ("unknown-member.cat", UNRECOGNIZED),
    ] {
        compare(
            executable,
            &[(name, catalog), ("receipt.crb", TRUSTED)],
            "",
            cases,
        )?;
    }
    Ok(())
}

fn tampered_signature() -> Vec<u8> {
    // The last byte belongs to the SignerInfo's RSA signature OCTET STRING.
    let mut changed = MEMBERS.to_vec();
    *changed.last_mut().unwrap() ^= 0x80;
    changed
}

fn enrolled_signer() -> io::Result<Vec<u8>> {
    let fixture = &include_bytes!("fixtures/catalog/enrolled-signer.exe.gz")[..];
    let mut bytes = Vec::new();
    GzDecoder::new(fixture).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn compare_enrollment(executable: &Path) -> io::Result<()> {
    let without_certificate = enrolled_signer()?;
    compare(
        executable,
        &[("receipt.crb", TRUSTED)],
        "",
        &[(
            "signer absent from the PE and from the catalog store",
            &without_certificate,
            PE_FOUND,
        )],
    )?;
    // The CAB-only catalog has no digest for either PE.
    compare(
        executable,
        &[("enrollment.cat", ENROLLMENT), ("receipt.crb", TRUSTED)],
        "",
        &[
            (
                "catalog enrolls the signer omitted from the PE",
                &without_certificate,
                "OK",
            ),
            (
                "catalog with no matching PE member preserves its finding",
                LEDGER,
                PE_FOUND,
            ),
        ],
    )
}

fn compare_supported_prefix(executable: &Path, raw_miss: &str) -> io::Result<()> {
    compare(
        executable,
        &[("partial-members.cat", PARTIAL), ("receipt.crb", TRUSTED)],
        "",
        &[
            (
                "PE member before an unsupported SHA-384 member remains active",
                LEDGER,
                "OK",
            ),
            (
                "SHA-1 CAB member before an unsupported SHA-384 member remains active",
                QUARTERLY,
                raw_miss,
            ),
            (
                "SHA-1 CAB member after an unsupported SHA-384 member is skipped",
                ANNUAL,
                ANNUAL_FOUND,
            ),
        ],
    )
}

fn compare_profile(executable: &Path, raw_miss: &str) -> io::Result<()> {
    compare_members(executable, raw_miss)?;
    compare_rejected_catalogs(executable)?;
    compare_enrollment(executable)?;
    compare_supported_prefix(executable, raw_miss)
}

#[test]
fn barnacle_catalog_profile() -> io::Result<()> {
    compare_profile(Path::new(env!("CARGO_BIN_EXE_barnacle")), INCOMPLETE)
}

#[test]
fn barnacle_rejects_enrollment_from_a_tampered_catalog() -> io::Result<()> {
    let changed_signature = tampered_signature();
    let without_certificate = enrolled_signer()?;
    // Stock enrolls certificates before signature verification. Barnacle requires authentication.
    compare(
        Path::new(env!("CARGO_BIN_EXE_barnacle")),
        &[
            ("receipt.cat", &changed_signature),
            ("receipt.crb", TRUSTED),
        ],
        "",
        &[(
            "failed catalog authentication grants no signer trust",
            &without_certificate,
            PE_FOUND,
        )],
    )
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_clamd_catalog_profile() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare_profile(Path::new("/usr/sbin/clamd"), "OK")
}
