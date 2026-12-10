//! Reload a verified FreshClam generation from CVD and CLD containers.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;

use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use md5::{Digest, Md5};
use sha2::Sha256;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const BEFORE: &[u8] = b"Quarterly stationery receipt A";
const AFTER: &[u8] = b"Quarterly stationery receipt B";
const LIMIT: &str = "stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND\0";
const VERSION: &str = "ClamAV 1.4.3/28187/Wed Nov 18 06:28:39 2026\0";
const PINNED_ARCHIVES: [(&str, u64, &str); 3] = [
    (
        "daily.cvd",
        23_450_852,
        "423f7774182bfbc82b50c7796c68a93f8b1817ef7ebbc88d7def444bc2c8f35b",
    ),
    (
        "main.cvd",
        89_072_577,
        "0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365",
    ),
    barnacle::bytecode::PINNED_ARCHIVE,
];

fn copy_verified(source: &Path, dest: &Path, length: u64, expected: &str) -> io::Result<()> {
    let mut input = File::open(source)?.take(length + 1);
    let mut output = File::create_new(dest)?;
    let mut hash = Sha256::new();
    let mut block = [0; 64 * 1024];
    loop {
        let count = input.read(&mut block)?;
        if count == 0 {
            break;
        }
        hash.update(&block[..count]);
        output.write_all(&block[..count])?;
    }
    assert_eq!(output.stream_position()?, length);
    let digest: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(digest, expected, "{}", source.display());
    Ok(())
}

fn cld(cvd: &Path, output: &Path, compressed: bool) -> io::Result<()> {
    let stem = cvd.file_stem().unwrap().to_str().unwrap();
    let manifest = format!("{stem}.info");
    let mut input = File::open(cvd)?;
    input.seek(SeekFrom::Start(512))?;
    let mut archive = tar::Archive::new(GzDecoder::new(&mut input));
    let mut header = [b' '; 512];
    let mut found = false;
    for entry in archive.entries()? {
        let entry = entry?;
        if entry.path()?.as_ref() == Path::new(&manifest) {
            let mut prefix = Vec::new();
            entry.take(512).read_to_end(&mut prefix)?;
            let newline = prefix
                .iter()
                .position(|&b| b == b'\n')
                .ok_or_else(|| io::Error::other("missing CLD header in signed manifest"))?;
            header[..newline].copy_from_slice(&prefix[..newline]);
            found = true;
            break;
        }
    }
    assert!(found, "missing {manifest}");
    input.seek(SeekFrom::Start(512))?;
    let mut target = File::create_new(output)?;
    target.write_all(&header)?;
    if compressed {
        io::copy(&mut input, &mut target)?;
    } else {
        io::copy(&mut GzDecoder::new(input), &mut target)?;
    }
    Ok(())
}

fn allow(db: &Path, bytes: &[u8]) -> io::Result<()> {
    let digest: String = Md5::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    fs::write(
        db.join("receipt.fp"),
        format!("{digest}:{}:OfficeReceipt\n", bytes.len()),
    )
}

fn select(dir: &Path, next: &Path) -> io::Result<()> {
    let replacement = dir.join("next");
    symlink(next, &replacement)?;
    fs::rename(replacement, dir.join("current"))
}

fn corrupt_daily(source: &Path, output: &Path) -> io::Result<()> {
    fs::copy(source, output)?;
    let mut file = File::options().read(true).write(true).open(output)?;
    file.seek(SeekFrom::Start(512))?;
    let mut archive = tar::Archive::new(&mut file);
    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry.path()?.as_ref() == Path::new("daily.cfg") {
            let offset = 512 + entry.raw_file_position();
            let mut prefix = [0; 2];
            entry.read_exact(&mut prefix)?;
            assert_eq!(&prefix, b"# ");
            file.seek(SeekFrom::Start(offset + 1))?;
            return file.write_all(b"!");
        }
    }
    Err(io::Error::other("missing daily.cfg"))
}

fn corrupt_historical_manifest(cld: &Path) -> io::Result<()> {
    let mut file = File::options().read(true).write(true).open(cld)?;
    file.seek(SeekFrom::Start(512))?;
    let mut archive = tar::Archive::new(&mut file);
    for entry in archive.entries()? {
        let entry = entry?;
        if entry.path()?.as_ref() == Path::new("bytecode.info") {
            let offset = 512 + entry.raw_file_position();
            let mut info = Vec::new();
            entry.take(1024).read_to_end(&mut info)?;
            let dsig = b"\nDSIG:";
            let index = info
                .windows(dsig.len())
                .position(|window| window == dsig)
                .ok_or_else(|| io::Error::other("missing historical manifest signature"))?
                + dsig.len();
            let replacement = if info[index] == b'a' { b'b' } else { b'a' };
            file.seek(SeekFrom::Start(offset + index as u64))?;
            return file.write_all(&[replacement]);
        }
    }
    Err(io::Error::other("missing bytecode.info"))
}

fn check_older_cvd(executable: &Path, root: &Path, older: &Path, newer: &Path) -> io::Result<()> {
    let db = root.join("older-cvd");
    fs::create_dir(&db)?;
    let cvd = db.join("bytecode.cvd");
    fs::copy(older, &cvd)?;
    cld(newer, &db.join("bytecode.cld"), true)?;
    // MD5 of the harmless text "abc".
    fs::write(
        db.join("receipt.hdb"),
        "900150983cd24fb0d6963f7d28e17f72:3:Receipt\n",
    )?;
    let config = root.join("older-cvd.conf");
    let socket = root.join("older-cvd.sock");
    fs::write(
        &config,
        format!(
            "Foreground yes\nDatabaseDirectory {}\nLocalSocket {}\nBytecode no\n",
            db.display(),
            socket.display()
        ),
    )?;
    drop(daemon::Daemon::start(executable, &config, &socket)?);
    if socket.exists() {
        fs::remove_file(&socket)?;
    }

    let mut archive = File::options().read(true).write(true).open(&cvd)?;
    let offset = archive.seek(SeekFrom::End(-1))?;
    assert!(offset >= 512);
    let mut last = [0];
    archive.read_exact(&mut last)?;
    archive.seek(SeekFrom::Start(offset))?;
    archive.write_all(&[last[0] ^ 1])?;
    drop(archive);
    let error = match daemon::Daemon::start(executable, &config, &socket) {
        Ok(_) => panic!("daemon accepted an older CVD with a corrupt payload"),
        Err(error) => error.to_string(),
    };
    assert!(
        error.contains("bytecode.cvd")
            && (error.contains("Can't verify database integrity")
                || error.contains("CVD payload MD5 differs from its header")),
        "{error}"
    );
    Ok(())
}

fn scan(socket: &Path, bytes: &[u8]) -> io::Result<String> {
    daemon::unix_request(socket, &daemon::stream_frame(bytes)?)
}

fn wait(message: &str, mut ready: impl FnMut() -> io::Result<bool>) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(180);
    while Instant::now() < deadline {
        if ready()? {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(200));
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, message.to_owned()))
}

fn compare(
    executable: &Path,
    historical: Option<&Path>,
    concurrent_reload: &str,
    check_rollback: bool,
) -> io::Result<()> {
    let snapshot = std::env::var_os("BARNACLE_CVD_DIR")
        .ok_or_else(|| io::Error::other("set BARNACLE_CVD_DIR to the verified snapshot"))?;
    let snapshot = Path::new(&snapshot).canonicalize()?;
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let root = root.path();
    let cvd = root.join("cvd");
    let replacement = root.join("replacement");
    let broken = root.join("broken");
    for dir in [&cvd, &replacement, &broken] {
        fs::create_dir(dir)?;
    }
    for (cvd_name, length, digest) in PINNED_ARCHIVES {
        let stem = cvd_name.strip_suffix(".cvd").unwrap();
        let source = cvd.join(cvd_name);
        copy_verified(&snapshot.join(cvd_name), &source, length, digest)?;
        if let Some(historical) = historical {
            if stem == "bytecode" {
                // ClamAV 1.4.3 unit_tests/input/bytecode_sigs/bytecode.cvd, version 19.
                let older = replacement.join(cvd_name);
                copy_verified(
                    historical,
                    &older,
                    60_449,
                    "fb1ae86172fe4a7d4c1952395b8f568112ca7862f013dbdfd211b29aeca1dcfc",
                )?;
                check_older_cvd(executable, root, &older, &source)?;
                let damaged = cvd.join("bytecode.cld");
                cld(&older, &damaged, false)?;
                corrupt_historical_manifest(&damaged)?;
                symlink(damaged, broken.join("bytecode.cld"))?;
            } else {
                symlink(&source, replacement.join(cvd_name))?;
                symlink(&source, broken.join(cvd_name))?;
            }
            continue;
        }
        let name = format!("{stem}.cld");
        let target = replacement.join(&name);
        cld(&source, &target, stem == "bytecode")?;
        if stem == "daily" {
            corrupt_daily(&target, &broken.join(name))?;
        } else {
            symlink(target, broken.join(name))?;
        }
    }
    allow(&cvd, BEFORE)?;
    allow(&replacement, AFTER)?;
    allow(&broken, BEFORE)?;
    select(root, &cvd)?;
    let socket = root.join("sock");
    let config = root.join("clamd.conf");
    let log = root.join("service.log");
    let bytecode = if historical.is_some() { "no" } else { "yes" };
    fs::write(
        &config,
        format!(
            "Foreground yes\nDisableCache yes\nSelfCheck 0\nConcurrentDatabaseReload {concurrent_reload}\n\
        DatabaseDirectory {}\nLocalSocket {}\nLogFile {}\n\
        MaxScanSize 20\nMaxFileSize 64\nAlertExceedsMax yes\nBytecode {bytecode}\n",
            root.join("current").display(),
            socket.display(),
            log.display()
        ),
    )?;
    {
        let _daemon = daemon::Daemon::start(executable, &config, &socket)?;
        assert_eq!(daemon::unix_request(&socket, b"zVERSION\0")?, VERSION);
        assert_eq!(scan(&socket, BEFORE)?, "stream: OK\0");
        assert_eq!(scan(&socket, AFTER)?, LIMIT);
        select(root, &replacement)?;
        assert_eq!(daemon::unix_request(&socket, b"zRELOAD\0")?, "RELOADING\0");
        wait("replacement did not become active", || {
            if let Some(failure) = fs::read_to_string(&log)?
                .lines()
                .find(|line| line.contains("Database reload failed"))
            {
                return Err(io::Error::other(failure.to_owned()));
            }
            match scan(&socket, AFTER) {
                Ok(reply) => Ok(reply == "stream: OK\0"),
                // Stock can defer requests during a serial reload.
                Err(error)
                    if concurrent_reload == "no"
                        && matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                {
                    Ok(false)
                }
                Err(error) => Err(error),
            }
        })?;
        assert_eq!(scan(&socket, BEFORE)?, LIMIT);
        assert_eq!(daemon::unix_request(&socket, b"zVERSION\0")?, VERSION);
    }
    if !check_rollback {
        return Ok(());
    }
    // The test harness kills the foreground daemon and can leave the socket on disk.
    if socket.exists() {
        fs::remove_file(&socket)?;
    }
    let _daemon = daemon::Daemon::start(executable, &config, &socket)?;
    assert_eq!(daemon::unix_request(&socket, b"zVERSION\0")?, VERSION);
    assert_eq!(scan(&socket, AFTER)?, "stream: OK\0");
    select(root, &broken)?;
    assert_eq!(daemon::unix_request(&socket, b"zRELOAD\0")?, "RELOADING\0");
    wait("corrupt CLD reload failure was not logged", || {
        Ok(fs::read_to_string(&log)?.contains("Database reload failed"))
    })?;
    assert_eq!(scan(&socket, BEFORE)?, LIMIT);
    assert_eq!(scan(&socket, AFTER)?, "stream: OK\0");
    assert_eq!(daemon::unix_request(&socket, b"zVERSION\0")?, VERSION);
    Ok(())
}

#[test]
#[ignore = "requires the verified archives in BARNACLE_CVD_DIR"]
fn barnacle_verified_archive_updates() -> io::Result<()> {
    compare(Path::new(env!("CARGO_BIN_EXE_barnacle")), None, "yes", true)
}

fn stock_daemon() -> io::Result<&'static Path> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    Ok(Path::new("/usr/sbin/clamd"))
}

fn verified_control_generations(
    root: &Path,
) -> io::Result<[(&'static str, PathBuf, &'static str); 2]> {
    let snapshot = std::env::var_os("BARNACLE_CVD_DIR")
        .ok_or_else(|| io::Error::other("set BARNACLE_CVD_DIR"))?;
    let (later, daily_name, length, digest) = match (
        std::env::var_os("BARNACLE_LATER_DAILY_CVD"),
        std::env::var_os("BARNACLE_LATER_DAILY_CLD"),
    ) {
        (Some(path), None) => (
            path,
            "daily.cvd",
            23_445_922,
            "10cace362f256252e103cf9f32ad2733fb6bdd8aaaa5ea3ae8d9a341c8a771a8",
        ),
        (None, Some(path)) => (
            path,
            "daily.cld",
            86_212_608,
            "616426628a8d10596e32fd3a392a1b70b8e5923fd3848636f221269664bb1084",
        ),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "set exactly one of BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD",
            ));
        }
    };
    let original = root.join("original");
    fs::create_dir(&original)?;
    for (name, length, digest) in PINNED_ARCHIVES {
        copy_verified(
            &Path::new(&snapshot).join(name),
            &original.join(name),
            length,
            digest,
        )?;
    }
    let later_directory = root.join("later");
    fs::create_dir(&later_directory)?;
    let later_daily = later_directory.join(daily_name);
    copy_verified(Path::new(&later), &later_daily, length, digest)?;
    println!("later daily archive: {daily_name}, {length} bytes, SHA-256 {digest}");
    let generations = [
        (
            "original",
            root.join("original-db"),
            original.join("daily.cvd"),
            VERSION,
        ),
        (
            "later",
            root.join("later-db"),
            later_daily,
            "ClamAV 1.4.3/28197/Mon Nov 30 06:27:54 2026\0",
        ),
    ];
    for (_, db, daily, _) in &generations {
        fs::create_dir(db)?;
        symlink(
            daily,
            db.join(daily.file_name().expect("daily archive filename")),
        )?;
        for name in ["main.cvd", "bytecode.cvd"] {
            symlink(original.join(name), db.join(name))?;
        }
    }
    Ok(generations.map(|(generation, db, _, version)| (generation, db, version)))
}

// Run the complete matrix before reporting expected-reply mismatches.
fn record_mismatch(mismatches: &mut Vec<String>, context: &str, expected: &str, actual: &str) {
    if actual != expected {
        mismatches.push(format!(
            "{context}: expected {expected:?}, observed {actual:?}"
        ));
    }
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1, BARNACLE_CVD_DIR and one of BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn verified_archive_root_limits_match_stock() -> io::Result<()> {
    let stock = stock_daemon()?;
    let candidate = Path::new(env!("CARGO_BIN_EXE_barnacle"));
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let root = root.path();

    // Ordinary text controls immediately below, at, and above each configured boundary.
    const ROOT_LIMIT: usize = 32;
    const STREAM_LIMIT: usize = 64;
    const RECEIPT: &str = "RootLimit.Receipt.UNOFFICIAL FOUND";
    const STREAM_ERROR: &str = "INSTREAM size limit exceeded. ERROR\0";
    let mut cases = Vec::new();
    let mut rules = String::new();
    for size in [
        5,
        ROOT_LIMIT - 1,
        ROOT_LIMIT,
        ROOT_LIMIT + 1,
        STREAM_LIMIT - 1,
        STREAM_LIMIT,
        STREAM_LIMIT + 1,
    ] {
        let bytes = if size == 5 {
            b"notes".to_vec()
        } else {
            let mut receipt = b"Office stationery receipt".to_vec();
            receipt.resize(size, b' ');
            receipt
        };
        let digest: String = Md5::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        rules.push_str(&format!("{digest}:{size}:RootLimit.Receipt\n"));
        let path = root.join(format!("receipt-{size}.txt"));
        fs::write(&path, &bytes)?;
        cases.push((path, bytes));
    }

    let mut mismatches = Vec::new();
    let mut pairs = 0;
    for (generation, db, version) in verified_control_generations(root)? {
        fs::write(db.join("receipt.hdb"), &rules)?;
        for (limit, max_file, max_scan) in [
            ("MaxFileSize", ROOT_LIMIT, ROOT_LIMIT * 4),
            ("MaxScanSize", ROOT_LIMIT * 4, ROOT_LIMIT),
        ] {
            for alert in [false, true] {
                let run = |executable: &Path, label: &str| -> io::Result<Vec<(String, String)>> {
                    let stem = format!("{generation}-{limit}-{alert}-{label}");
                    let config = root.join(format!("{stem}.conf"));
                    let socket = root.join(format!("{stem}.sock"));
                    fs::write(
                        &config,
                        format!(
                            "Foreground yes\nDisableCache yes\nSelfCheck 0\nDetectPUA no\n\
                             Bytecode yes\nBytecodeUnsigned no\nBytecodeMode ForceInterpreter\n\
                             DatabaseDirectory {}\nLocalSocket {}\nTemporaryDirectory {}\n\
                             MaxFileSize {max_file}\nMaxScanSize {max_scan}\nStreamMaxLength {STREAM_LIMIT}\n\
                             AlertExceedsMax {}\n",
                            db.display(),
                            socket.display(),
                            root.display(),
                            if alert { "yes" } else { "no" },
                        ),
                    )?;
                    let _daemon = daemon::Daemon::start(executable, &config, &socket)?;
                    assert_eq!(daemon::unix_request(&socket, b"zVERSION\0")?, version);
                    cases
                        .iter()
                        .map(|(path, bytes)| {
                            Ok((
                                daemon::unix_request(
                                    &socket,
                                    format!("zSCAN {}\0", path.display()).as_bytes(),
                                )?,
                                scan(&socket, bytes)?,
                            ))
                        })
                        .collect()
                };
                // Run each daemon separately under the same options and with the same inputs.
                let reference = run(stock, "stock")?;
                let actual = run(candidate, "barnacle")?;
                for (((path, bytes), (stock_path, stock_stream)), (actual_path, actual_stream)) in
                    cases.iter().zip(reference).zip(actual)
                {
                    let size = bytes.len();
                    let expected = if size <= 5 || (size > ROOT_LIMIT && !alert) {
                        "OK".to_owned()
                    } else if size <= ROOT_LIMIT {
                        RECEIPT.to_owned()
                    } else {
                        format!("Heuristics.Limits.Exceeded.{limit} FOUND")
                    };
                    let context = format!("{generation} {limit} alert={alert} size={size}");
                    let expected_path = format!("{}: {expected}\0", path.display());
                    let expected_stream = if size > STREAM_LIMIT {
                        STREAM_ERROR.to_owned()
                    } else {
                        format!("stream: {expected}\0")
                    };
                    println!(
                        "{context}: SCAN stock={stock_path:?} Barnacle={actual_path:?}; INSTREAM stock={stock_stream:?} Barnacle={actual_stream:?}"
                    );
                    for (mode, expected, reference, candidate) in [
                        ("SCAN", expected_path, stock_path, actual_path),
                        ("INSTREAM", expected_stream, stock_stream, actual_stream),
                    ] {
                        record_mismatch(
                            &mut mismatches,
                            &format!("stock {mode} {context}"),
                            &expected,
                            &reference,
                        );
                        record_mismatch(
                            &mut mismatches,
                            &format!("Barnacle {mode} {context}"),
                            &expected,
                            &candidate,
                        );
                        pairs += 1;
                    }
                }
            }
        }
    }
    println!(
        "Root limit matrix: {pairs} paired observations, {} reply mismatches",
        mismatches.len()
    );
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1, BARNACLE_CVD_DIR and one of BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn verified_archive_local_rules_match_stock() -> io::Result<()> {
    let stock = stock_daemon()?;
    let candidate = Path::new(env!("CARGO_BIN_EXE_barnacle"));
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let root = root.path();
    // Only the public, harmless antivirus test string and ordinary office notes.
    const EICAR: &[u8; 68] =
        br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    const COMPETING: &[u8] = b"Office stationery receipt for February";
    const WILDCARD: &[u8] = b"Office inventory receipt for March";
    const WRONG_SIZE: &[u8] = b"Office stationery receipt for April";
    const PRIMARY: &str = "stream: Eicar-Test-Signature FOUND\0";
    const SECONDARY: &str = "stream: Eicar-Signature FOUND\0";
    const MISS: &str = "stream: OK\0";
    const INCOMPLETE: &str = "stream: Incomplete scan: unsupported detection coverage. ERROR\0";
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(EICAR)?;
    let gzip = gzip.finish()?;
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let competing_hash = hex(&Sha256::digest(COMPETING));
    let wildcard_hash = hex(&Sha256::digest(WILDCARD));
    let wrong_size_hash = hex(&Sha256::digest(WRONG_SIZE));
    let rules = format!(
        "{competing_hash}:*:Office.Receipt.CompetingWildcard:73\n{competing_hash}:{}:Office.Receipt.Exact\n\
         {wildcard_hash}:*:Office.Receipt.Wildcard:73\n{wrong_size_hash}:{}:Office.Receipt.WrongSize\n",
        COMPETING.len(),
        WRONG_SIZE.len() + 1,
    );
    let fp = format!("{}:{}:TestFile\n", hex(&Md5::digest(EICAR)), EICAR.len());
    let sfp = format!("{}:{}:TestFile\n", hex(&Sha256::digest(EICAR)), EICAR.len());
    let mut mismatches = Vec::new();
    let mut pairs = 0;
    for (generation, db, version) in verified_control_generations(root)? {
        fs::write(db.join("receipt.hsb"), &rules)?;
        for (profile, extra, stock_eicar, candidate_eicar) in [
            ("baseline", None, PRIMARY, PRIMARY),
            ("md5", Some(("test.fp", fp.as_bytes())), MISS, INCOMPLETE),
            (
                "sha256",
                Some(("test.sfp", sfp.as_bytes())),
                MISS,
                INCOMPLETE,
            ),
            (
                "ignore",
                Some(("test.ign2", b"Eicar-Test-Signature\n".as_slice())),
                SECONDARY,
                SECONDARY,
            ),
        ] {
            if let Some((name, data)) = extra {
                fs::write(db.join(name), data)?;
            }
            const EXACT_HIT: &str = "stream: Office.Receipt.Exact.UNOFFICIAL FOUND\0";
            const WILDCARD_HIT: &str = "stream: Office.Receipt.Wildcard.UNOFFICIAL FOUND\0";
            let cases = [
                ("EICAR raw", EICAR.as_slice(), stock_eicar, candidate_eicar),
                ("EICAR gzip", gzip.as_slice(), stock_eicar, candidate_eicar),
                ("exact winner", COMPETING, EXACT_HIT, EXACT_HIT),
                ("wildcard alone", WILDCARD, WILDCARD_HIT, WILDCARD_HIT),
                ("wrong size", WRONG_SIZE, MISS, INCOMPLETE),
            ];
            let run = |executable: &Path, label: &str| -> io::Result<Vec<String>> {
                let stem = format!("{generation}-{profile}-{label}");
                let config = root.join(format!("{stem}.conf"));
                let socket = root.join(format!("{stem}.sock"));
                fs::write(
                    &config,
                    format!(
                        "Foreground yes\nDisableCache yes\nSelfCheck 0\nDetectPUA no\n\
                         Bytecode yes\nBytecodeUnsigned no\nBytecodeMode ForceInterpreter\nBytecodeTimeout 10000\n\
                         DatabaseDirectory {}\nLocalSocket {}\nTemporaryDirectory {}\n",
                        db.display(),
                        socket.display(),
                        root.display(),
                    ),
                )?;
                let _daemon = daemon::Daemon::start(executable, &config, &socket)?;
                assert_eq!(daemon::unix_request(&socket, b"zVERSION\0")?, version);
                cases
                    .iter()
                    .map(|(_, bytes, _, _)| scan(&socket, bytes))
                    .collect()
            };
            let reference = run(stock, "stock")?;
            let actual = run(candidate, "barnacle")?;
            for (((label, _, expected_stock, expected_candidate), stock_reply), actual_reply) in
                cases.iter().zip(reference).zip(actual)
            {
                let context = format!("{generation} {profile} {label}");
                println!("{context}: stock={stock_reply:?} Barnacle={actual_reply:?}");
                record_mismatch(
                    &mut mismatches,
                    &format!("stock {context}"),
                    expected_stock,
                    &stock_reply,
                );
                record_mismatch(
                    &mut mismatches,
                    &format!("Barnacle {context}"),
                    expected_candidate,
                    &actual_reply,
                );
                pairs += 1;
            }
            if let Some((name, _)) = extra {
                fs::remove_file(db.join(name))?;
            }
        }
    }
    println!(
        "Local rules matrix: {pairs} paired observations, {} reply mismatches",
        mismatches.len()
    );
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1 and BARNACLE_CVD_DIR"]
fn stock_verified_archive_updates() -> io::Result<()> {
    compare(stock_daemon()?, None, "yes", true)
}

#[test]
#[ignore = "requires the verified archives in BARNACLE_CVD_DIR"]
fn barnacle_serial_verified_archive_updates() -> io::Result<()> {
    compare(Path::new(env!("CARGO_BIN_EXE_barnacle")), None, "no", true)
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1 and BARNACLE_CVD_DIR"]
fn stock_serial_verified_archive_activation() -> io::Result<()> {
    compare(stock_daemon()?, None, "no", false)
}

fn historical_update(executable: &Path) -> io::Result<()> {
    let historical = std::env::var_os("BARNACLE_HISTORICAL_BYTECODE_CVD")
        .ok_or_else(|| io::Error::other("set BARNACLE_HISTORICAL_BYTECODE_CVD to bytecode v19"))?;
    compare(executable, Some(Path::new(&historical)), "yes", true)
}

#[test]
#[ignore = "requires BARNACLE_CVD_DIR and BARNACLE_HISTORICAL_BYTECODE_CVD"]
fn barnacle_historical_bytecode_update() -> io::Result<()> {
    historical_update(Path::new(env!("CARGO_BIN_EXE_barnacle")))
}

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and BARNACLE_HISTORICAL_BYTECODE_CVD"]
fn stock_historical_bytecode_update() -> io::Result<()> {
    historical_update(stock_daemon()?)
}
