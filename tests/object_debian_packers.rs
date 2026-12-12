#[path = "common/pe.rs"]
mod pe;

use barnacle::objects::{Options, Verdict, scan};
use sha2::{Digest, Sha256};
use std::{fs, io, path::PathBuf};

const CHILDREN: &[(&str, &str, usize, &str)] = &[
    (
        "clam-mew.exe",
        "bfe7eeb1939e8bc16f90cb5d921437056e0e456a00a8ea3b31bd9754f6c89885",
        21504,
        "a8d63223f16a7f6b464b8c571e16b2f0fb33b0bc54a7d3697ef2262bd9b23eaf",
    ),
    (
        "clam-upack.exe",
        "80a03f1b06996e084f54e6218019e1f0e2c3e789c72a9264145c8e0602c84702",
        17408,
        "c0940fd8ead71e940ccf37ac7cbce0e2cc445e8da11efc813e6c03e68cf88267",
    ),
    (
        "clam-petite.exe",
        "f4091b710d78322370e849381cddedc878bbe580563d993f4195b2bcb1ffc5b8",
        6144,
        "fc4aa88e7deabd6109e8a172c6c17ec8b4f345de6699a5a5948ac8148b4e838b",
    ),
    (
        "clam-pespin.exe",
        "1dba66766f99bbd55c28113775a54a9cc22d93735494be96237a4081be89e82b",
        6656,
        "d44dfd164c9794faf43afbf5a87c5c10f2c68de20b32bbf29998dce18998084b",
    ),
    (
        "clam-yc.exe",
        "4ebe56972199136a749eca73eb221272cabf725436d6b939b8c1182383c562a9",
        3072,
        "7a12be4fc98081bdf9462181cce561635e4e78d3eb4fbffc75ebca0fe8b70abb",
    ),
    (
        "clam-wwpack.exe",
        "f8a027d8f09a8943c32e0cdee35fe0d4ce77da174c7773cafde752397d4a75f4",
        20480,
        "469ea1aa75b00d4f62b7f1963d2f3a1e9f5000ab05f366ebac4cc4ebc1f7cc3b",
    ),
    (
        "clam-aspack.exe",
        "fa2901d4e97497165ce275bd8a9e94fe5266ea7a0795d96e0e439da0c7645c36",
        17408,
        "73191b0a125435a3acd700fc548c02270a888a0303415966d245813f33ee3275",
    ),
];

// Each value is the first MaxFileSize at which stock reports the direct child hash.
// The first passing MaxScanSize also includes the packed file itself.
const WORKSPACES: [u64; 7] = [24576, 57344, 17408, 16384, 24576, 20480, 32768];

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
#[ignore = "requires the pinned Debian clamav-testfiles corpus"]
fn debian_pe_children_match_stock() -> io::Result<()> {
    let dir = PathBuf::from(
        std::env::var_os("BARNACLE_DEBIAN_CORPUS").expect("set BARNACLE_DEBIAN_CORPUS"),
    );
    let temporary = tempfile::tempdir()?;
    let mut missing = Vec::new();
    for &(name, input_digest, size, child_digest) in CHILDREN {
        let bytes = fs::read(dir.join(name))?;
        assert_eq!(digest(&bytes), input_digest, "{name}");
        let verdict = scan(
            &bytes,
            &Options::default(),
            temporary.path(),
            |object, _| {
                Ok(
                    if object.bytes.len() == size && digest(object.bytes) == child_digest {
                        Verdict::Found("Stock.Child".into())
                    } else {
                        Verdict::Miss
                    },
                )
            },
            || Ok(()),
        )?;
        if verdict != Verdict::Found("Stock.Child".into()) {
            missing.push(name);
        }
    }
    assert!(missing.is_empty(), "Missing stock children {missing:?}");
    Ok(())
}

#[test]
#[ignore = "requires the pinned Debian clamav-testfiles corpus"]
fn debian_pe_limits_and_dispatch() -> io::Result<()> {
    let dir = PathBuf::from(
        std::env::var_os("BARNACLE_DEBIAN_CORPUS").expect("set BARNACLE_DEBIAN_CORPUS"),
    );
    let temporary = tempfile::tempdir()?;
    for (&(name, input_digest, size, child_digest), workspace) in CHILDREN.iter().zip(WORKSPACES) {
        let bytes = fs::read(dir.join(name))?;
        assert_eq!(digest(&bytes), input_digest);
        let child = |object: barnacle::objects::Object<'_>,
                     _: &mut dyn FnMut() -> io::Result<()>| {
            Ok(
                if object.bytes.len() == size && digest(object.bytes) == child_digest {
                    Verdict::Found("Child".into())
                } else {
                    Verdict::Miss
                },
            )
        };
        let found = Verdict::Found("Child".into());
        let exact = Options {
            max_file_size: workspace,
            max_scan_size: bytes.len() as u64 + workspace,
            alert_exceeds_max: true,
            ..Options::default()
        };
        let checks = std::cell::Cell::new(0);
        assert_eq!(
            scan(&bytes, &exact, temporary.path(), child, || {
                checks.set(checks.get() + 1);
                Ok(())
            })?,
            found,
            "{name} at exact limits"
        );
        for (options, expected) in [
            (
                Options {
                    max_file_size: workspace - 1,
                    ..exact.clone()
                },
                "Heuristics.Limits.Exceeded.MaxFileSize",
            ),
            (
                Options {
                    max_scan_size: bytes.len() as u64 + workspace - 1,
                    ..exact.clone()
                },
                "Heuristics.Limits.Exceeded.MaxScanSize",
            ),
        ] {
            assert_eq!(
                scan(&bytes, &options, temporary.path(), child, || Ok(()))?,
                Verdict::Found(expected.into()),
                "{name}"
            );
        }
        let disabled = Options {
            scan_pe: false,
            ..exact.clone()
        };
        assert_ne!(
            scan(&bytes, &disabled, temporary.path(), child, || Ok(()))?,
            found,
            "{name} disabled"
        );
        for cut in [1, bytes.len() / 2] {
            assert_ne!(
                scan(&bytes[..cut], &exact, temporary.path(), child, || Ok(()))?,
                found,
                "{name} truncated at {cut}"
            );
        }
        for cancel_at in [1, checks.get() / 2, checks.get() - 1] {
            let mut visits = 0;
            let err = scan(&bytes, &exact, temporary.path(), child, || {
                visits += 1;
                if visits == cancel_at {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::Interrupted,
                "{name} at checkpoint {cancel_at}"
            );
        }
        let root = scan(
            &bytes,
            &exact,
            temporary.path(),
            |obj, check| {
                if obj.bytes == bytes {
                    Ok(Verdict::Found("Root".into()))
                } else {
                    child(obj, check)
                }
            },
            || Ok(()),
        )?;
        assert_eq!(
            root,
            Verdict::Found("Root".into()),
            "{name} competing findings"
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires the pinned Debian clamav-testfiles corpus"]
fn yc_scans_the_rebuilt_upx_child() -> io::Result<()> {
    let dir = PathBuf::from(
        std::env::var_os("BARNACLE_DEBIAN_CORPUS").expect("set BARNACLE_DEBIAN_CORPUS"),
    );
    let bytes = fs::read(dir.join("clam-yc.exe"))?;
    let temporary = tempfile::tempdir()?;
    let verdict = scan(
        &bytes,
        &Options::default(),
        temporary.path(),
        |object, _| {
            Ok(
                if object.bytes.len() == 20480
                    && digest(object.bytes)
                        == "4aae507af67d69f46276f0066b4674372b7c6d5657bb3ea0a3ce3786f09db6f0"
                {
                    Verdict::Found("UPX.Child".into())
                } else {
                    Verdict::Miss
                },
            )
        },
        || Ok(()),
    )?;
    assert_eq!(verdict, Verdict::Found("UPX.Child".into()));
    Ok(())
}

// A single literal run and an end marker in one WWPack control word.
#[test]
fn wwpack_scans_literals_and_rejects_an_invalid_backreference() -> io::Result<()> {
    let mut image = pe::benign_pe();
    image.resize(2048, 0);
    image[134..136].copy_from_slice(&2u16.to_le_bytes());
    image[168..172].copy_from_slice(&8192u32.to_le_bytes());
    image[208..212].copy_from_slice(&12288u32.to_le_bytes());
    let last = &mut image[416..456];
    last[..6].copy_from_slice(b".WWP32");
    for (offset, value) in [(8, 1024u32), (12, 8192), (16, 1024), (20, 1024)] {
        last[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    let raw = &mut image[512..1024];
    raw[..4].copy_from_slice(&0x1fff_8000u32.to_le_bytes());
    raw[4..7].copy_from_slice(b"ABC");
    let stub = &mut image[1024..];
    stub[..7].copy_from_slice(b"\x53\x55\x8b\xe8\x33\xdb\xeb");
    stub[0x68..0x7b]
        .copy_from_slice(b"\xe8\0\0\0\0\x58\x2d\x6d\0\0\0\x50\x60\x33\xc9\x50\x58\x50\x50");
    for (off, value) in [(0x2a1, 4096u32), (0x2a9, 2), (0x2ad, 4)] {
        stub[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }
    let temporary = tempfile::tempdir()?;
    let check = |bytes: &[u8]| {
        scan(
            bytes,
            &Options::default(),
            temporary.path(),
            |object, _| {
                Ok(
                    if object.bytes.len() == 8192
                        && object.bytes.get(4096..4104) == Some(b"ABC\xff\xff\xff\xff\xff")
                    {
                        Verdict::Found("WWPack.Child".into())
                    } else {
                        Verdict::Miss
                    },
                )
            },
            || Ok(()),
        )
    };
    assert_eq!(check(&image)?, Verdict::Found("WWPack.Child".into()));
    image[512..516].copy_from_slice(&0xbfff_ffffu32.to_le_bytes());
    assert_eq!(check(&image)?, Verdict::Incomplete);
    Ok(())
}
