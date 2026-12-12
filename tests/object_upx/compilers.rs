use super::{PACKED, RICH, UNRELATED, check_case, check_limits, hash};
use barnacle::objects::{Options, Verdict, scan};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::{fs, io, process::Command};

fn pin_stock() -> io::Result<()> {
    let packages = Command::new("dpkg-query")
        .args([
            "-W",
            r"-f=${Version}\n",
            "clamav",
            "clamav-daemon",
            "libclamav12",
        ])
        .output()?;
    assert!(packages.status.success());
    assert_eq!(
        packages.stdout,
        b"1.4.3+dfsg-1\n1.4.3+dfsg-1\n1.4.3+dfsg-1\n"
    );
    Ok(())
}

fn stock_child(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let root = super::private_dir()?;
    let input = root.path().join("input.exe");
    let db = root.path().join("unrelated.hdb");
    let path = root.path().join("children");
    fs::create_dir(&path)?;
    fs::write(&input, bytes)?;
    fs::write(&db, UNRELATED)?;
    let status = Command::new("/usr/bin/clamscan")
        .args(["--leave-temps=yes", "--disable-cache", "--quiet"])
        .arg("--database")
        .arg(db)
        .arg("--tempdir")
        .arg(&path)
        .arg(input)
        .status()?;
    assert!(status.success(), "stock extraction failed: {status}");
    fs::read(single_stock_file(&path)?)
}

fn single_stock_file(root: &Path) -> io::Result<PathBuf> {
    // Stock can leave empty directories alongside its reconstructed child.
    let mut pending = vec![root.to_owned()];
    let mut child = None;
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() && child.is_none() {
                child = Some(entry.path());
            } else {
                return Err(io::Error::other("expected only one regular stock child"));
            }
        }
    }
    child.ok_or_else(|| io::Error::other("missing stock child"))
}

#[test]
fn stock_output_requires_one_regular_file() -> io::Result<()> {
    let root = super::private_dir()?;
    let nested = root.path().join("nested");
    fs::create_dir_all(nested.join("empty"))?;
    assert!(single_stock_file(root.path()).is_err());
    let file = nested.join("child");
    fs::write(&file, b"child")?;
    assert_eq!(single_stock_file(root.path())?, file);
    fs::write(root.path().join("another"), b"another")?;
    assert!(single_stock_file(root.path()).is_err());

    let links = super::private_dir()?;
    std::os::unix::fs::symlink(file, links.path().join("link"))?;
    assert!(single_stock_file(links.path()).is_err());
    Ok(())
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn compare(name: &str, bytes: &[u8], subsystem: u16, method: u8) -> io::Result<()> {
    eprintln!("{name} packed SHA-256 {}", digest(bytes));
    let word = |offset: usize| {
        u32::from_le_bytes(
            *bytes
                .get(offset..)
                .and_then(|b| b.first_chunk())
                .expect("PE field"),
        )
    };
    let pe = word(0x3c) as usize;
    assert_eq!(bytes.get(pe..pe + 6), Some(b"PE\0\0\x4c\x01".as_slice()));
    let optional = pe + 24;
    assert_eq!(word(optional) & 0xffff, 0x10b);
    assert_eq!(word(optional + 68) & 0xffff, u32::from(subsystem));
    let sections = optional + (word(pe + 20) & 0xffff) as usize;
    let size = |offset| u64::from(word(offset)).next_multiple_of(4096);
    let buffer = usize::try_from(size(sections + 8) + size(sections + 48)).unwrap();
    let upx1 = word(sections + 40 + 20) as usize;
    // The MinGW controls have the UPX 4.2.4 version label 16 bytes before UPX1.
    let at = upx1.checked_sub(16).expect("UPX1 offset");
    assert_eq!(
        bytes.get(at..at + 11),
        Some(b"4.24\0UPX!\x0d\x09".as_slice())
    );
    assert_eq!(bytes.get(at + 11), Some(&method));

    let child = stock_child(bytes)?;
    let rules = hash(&child, "Unpacked")?;
    eprintln!("{name} child SHA-256 {}, rule {rules}", digest(&child));
    let temporary = super::private_dir()?;
    let verdict = scan(
        bytes,
        &Options::default(),
        temporary.path(),
        |object, _| {
            Ok(if object.parents.len() == 1 && object.bytes == child {
                Verdict::Found("Child".into())
            } else {
                Verdict::Miss
            })
        },
        || Ok(()),
    )?;
    assert_eq!(verdict, Verdict::Found("Child".into()), "{name}");
    for (exe, stock) in [
        ("/usr/sbin/clamd", true),
        (env!("CARGO_BIN_EXE_barnacle"), false),
    ] {
        let check = |options: &str, want: &str| {
            check_case(Path::new(exe), stock, bytes, &rules, "", options, want)
        };
        check("", "Unpacked")?;
        check("ScanPE no", "Miss")?;
        check_limits(bytes.len(), buffer, check)?;
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamscan and clamd"]
fn mingw_control() -> io::Result<()> {
    pin_stock()?;
    for ((name, bytes), method) in PACKED.iter().zip([2, 5, 8]) {
        compare(name, bytes, 3, method)?;
    }
    compare("rich-nrv2b", RICH, 2, 2)
}

#[test]
#[ignore = "requires pinned Debian clamscan, clamd and private MSVC and Delphi fixtures"]
fn windows_compilers() -> io::Result<()> {
    pin_stock()?;
    let root = PathBuf::from(
        std::env::var_os("BARNACLE_UPX_COMPILER_DIR").expect("set BARNACLE_UPX_COMPILER_DIR"),
    );
    let mut inputs = BTreeSet::new();
    for compiler in ["msvc", "delphi"] {
        for (program, subsystem) in [("ledger", 3), ("rich", 2)] {
            for (method, id) in [("nrv2b", 2), ("nrv2d", 5), ("nrv2e", 8)] {
                let name = format!("{compiler}-{program}-{method}.exe");
                let bytes = fs::read(root.join(&name))
                    .map_err(|error| io::Error::new(error.kind(), format!("{name}: {error}")))?;
                assert!(
                    inputs.insert(Sha256::digest(&bytes)),
                    "{name}: duplicate input"
                );
                compare(&name, &bytes, subsystem, id)?;
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamscan, clamd and the packed Inno Setup and 7-Zip programs"]
fn upstream_replay() -> io::Result<()> {
    pin_stock()?;
    let root = PathBuf::from(
        std::env::var_os("BARNACLE_UPX_UPSTREAM_DIR").expect("set BARNACLE_UPX_UPSTREAM_DIR"),
    );
    let mut cases = include_str!("../fixtures/upx/upstream.csv").lines().skip(1);
    for program in ["7z", "7zFM", "Compil32", "ISCC"] {
        for method in ["nrv2b", "nrv2d", "nrv2e"] {
            let row = cases.next().expect("missing upstream case");
            let columns: Vec<_> = row.split(',').collect();
            let [name, packed, stock_hash, buffer] = columns[..] else {
                panic!("invalid upstream case: {row}");
            };
            assert_eq!(name, format!("{program}-{method}.exe"));
            let bytes = fs::read(root.join(name))
                .map_err(|error| io::Error::new(error.kind(), format!("{name}: {error}")))?;
            assert_eq!(digest(&bytes), packed, "{name}");
            let child = stock_child(&bytes)?;
            assert_eq!(digest(&child), stock_hash, "{name}");
            eprintln!(
                "{name} stock child {} bytes, SHA-256 {stock_hash}",
                child.len()
            );
            check_upstream(name, &bytes, &child, buffer.parse().expect("buffer size"))?;
        }
    }
    assert!(cases.next().is_none());
    Ok(())
}

fn check_upstream(name: &str, bytes: &[u8], child: &[u8], buffer: usize) -> io::Result<()> {
    let temporary = super::private_dir()?;
    let mut other_child = None;
    let verdict = scan(
        bytes,
        &Options::default(),
        temporary.path(),
        |object, _| {
            if !object.parents.is_empty() && object.bytes == child {
                return Ok(Verdict::Found("Child".into()));
            }
            if object.parents.len() == 1 {
                other_child.get_or_insert_with(|| digest(object.bytes));
            }
            Ok(Verdict::Miss)
        },
        || Ok(()),
    )?;
    assert_ne!(
        verdict,
        Verdict::Found("Child".into()),
        "{name}: stock child now matches"
    );
    assert_eq!(other_child, None, "{name}: different direct child");
    let rules = hash(child, "Unpacked")?;
    let check = |options: &str, want: &str| {
        check_case(
            Path::new("/usr/sbin/clamd"),
            true,
            bytes,
            &rules,
            "",
            options,
            want,
        )?;
        // Only the two size alerts agree, with one exception in the recorded run.
        let expected = match want {
            "Heuristics.Limits.Exceeded.MaxFileSize" | "Heuristics.Limits.Exceeded.MaxScanSize"
                if name != "ISCC-nrv2e.exe" =>
            {
                want
            }
            _ => "Miss",
        };
        check_case(
            Path::new(env!("CARGO_BIN_EXE_barnacle")),
            false,
            bytes,
            &rules,
            "",
            options,
            expected,
        )
    };
    check("", "Unpacked")?;
    check("ScanPE no", "Miss")?;
    check_limits(bytes.len(), buffer, check)
}
