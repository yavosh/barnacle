//! Run paired daemon scans against two pinned, private database generations.
#[path = "../../examples/compat_oracle/daemon.rs"]
pub(super) mod daemon;

use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const MISS: &str = "stream: OK\0";
pub const INCOMPLETE: &str = "stream: Incomplete scan: unsupported detection coverage. ERROR\0";

const PINNED: [(&str, u64, &str); 3] = [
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
    assert_eq!(output.metadata()?.len(), length);
    let digest: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(digest, expected, "{}", source.display());
    Ok(())
}

pub fn verified_generations(root: &Path) -> io::Result<[(&'static str, PathBuf, &'static str); 2]> {
    let package = Command::new("dpkg-query")
        .args(["-W", r"-f=${Version}\n", "clamav-daemon", "libclamav12"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1\n1.4.3+dfsg-1\n");
    let snapshot = std::env::var_os("BARNACLE_CVD_DIR")
        .ok_or_else(|| io::Error::other("set BARNACLE_CVD_DIR"))?;
    let (later, later_name, later_length, later_digest) = match (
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
            return Err(io::Error::other(
                "set exactly one of BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD",
            ));
        }
    };
    let original = root.join("original");
    fs::create_dir(&original)?;
    for (name, length, digest) in PINNED {
        copy_verified(
            &Path::new(&snapshot).join(name),
            &original.join(name),
            length,
            digest,
        )?;
    }
    let later_dir = root.join("later");
    fs::create_dir(&later_dir)?;
    let later_daily = later_dir.join(later_name);
    copy_verified(Path::new(&later), &later_daily, later_length, later_digest)?;
    eprintln!("Later verified daily archive: {later_name}");
    let generations = [
        (
            "original",
            root.join("original-db"),
            original.join("daily.cvd"),
            "ClamAV 1.4.3/28187/Wed Nov 18 06:28:39 2026\0",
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
        symlink(daily, db.join(daily.file_name().unwrap()))?;
        for name in ["main.cvd", "bytecode.cvd"] {
            symlink(original.join(name), db.join(name))?;
        }
    }
    Ok(generations.map(|(generation, db, _, version)| (generation, db, version)))
}

/// Run the daemons sequentially with the same signed archives, local rules, and scan options.
pub fn paired_scan(
    root: &Path,
    db: &Path,
    version: &str,
    profile: &str,
    options: &str,
    inputs: &[&[u8]],
) -> io::Result<Vec<(String, String)>> {
    let run = |executable: &Path| -> io::Result<Vec<String>> {
        let scratch = tempfile::tempdir_in(root)?;
        let config = scratch.path().join("config");
        let socket = scratch.path().join("sock");
        let bytecode_default = if options.lines().any(|line| line.starts_with("Bytecode ")) {
            ""
        } else {
            "Bytecode yes\n"
        };
        let unsigned_default = if options
            .lines()
            .any(|line| line.starts_with("BytecodeUnsigned "))
        {
            ""
        } else {
            "BytecodeUnsigned no\n"
        };
        let mode = if options
            .lines()
            .any(|line| line.starts_with("BytecodeMode "))
        {
            ""
        } else {
            "BytecodeMode ForceInterpreter\n"
        };
        fs::write(
            &config,
            format!(
                "Foreground yes\nDisableCache yes\nSelfCheck 0\nDetectPUA no\n\
                 {bytecode_default}{unsigned_default}{mode}\
                 DatabaseDirectory {}\nLocalSocket {}\nTemporaryDirectory {}\n{options}",
                db.display(),
                socket.display(),
                scratch.path().display(),
            ),
        )?;
        let _daemon = daemon::Daemon::start(executable, &config, &socket)?;
        assert_eq!(
            daemon::unix_request(&socket, b"zVERSION\0")?,
            version,
            "{profile}"
        );
        inputs
            .iter()
            .map(|bytes| {
                daemon::unix_request_with_timeout(
                    &socket,
                    &daemon::stream_frame(bytes)?,
                    std::time::Duration::from_secs(120),
                )
            })
            .collect()
    };
    let stock = run(Path::new("/usr/sbin/clamd"))?;
    let actual = run(Path::new(env!("CARGO_BIN_EXE_barnacle")))?;
    Ok(stock.into_iter().zip(actual).collect())
}
