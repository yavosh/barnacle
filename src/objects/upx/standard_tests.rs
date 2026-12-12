use super::{Method, Packed};
use crate::objects::{Options, Verdict, scan};
use sha2::{Digest, Sha256};
use std::{fs, io, path::PathBuf};

const FIXTURES: &[(&str, &str)] = &[
    (
        "ledger-3.96-default.exe",
        "00b37fab229d688e0c0bb04989da70e3d1b60c1c36204aef96d34a801ae0006e",
    ),
    (
        "ledger-3.96-nrv2b.exe",
        "9981a3381afebd4bf43d830f7b9baf60bd15ed24f56336a16fe0c8c0253bab1c",
    ),
    (
        "ledger-3.96-nrv2d.exe",
        "c0a506a603a1e5af1552ae009e6714ccf5c9f396b672f91182492177d98d3616",
    ),
    (
        "ledger-3.96-nrv2e.exe",
        "624db6d96af82b48d9ab5dbfd582d374c59b2ccd38e07e7956ef8f1f43f2b349",
    ),
    (
        "ledger-5.3.1-default.exe",
        "5702f251a3d4cb94dbe1aa77ef47eae471bf114d1a0cf7062c267cb4349de6be",
    ),
    (
        "ledger-5.3.1-nrv2b.exe",
        "f605420ea4bb884e2e2142c1f38b8b1cf95f6debf873d4bdf62daf2644be603e",
    ),
    (
        "ledger-5.3.1-nrv2d.exe",
        "e545363f46004b5198caf3506cca1d7a956bfce25f42dbf10786810acf47184d",
    ),
    (
        "ledger-5.3.1-nrv2e.exe",
        "cb5291f730edc74e4c534a776542e95f9b43c2f448c0f5c72fe1c37d0dc33890",
    ),
    (
        "rich-3.96-default.exe",
        "81ddc0b9ea5fca5c56c3a6ff87337e5ce93b13b09ccb12e9479b05b6fc8e11a9",
    ),
    (
        "rich-3.96-nrv2b.exe",
        "8c2e06f974b2c735a482587a8fb5bb11d9607bcedc3de44c22650c1293669d4e",
    ),
    (
        "rich-3.96-nrv2d.exe",
        "ad8f26409e3df5fa82e0ea529bd6ac08711a8d0363285622d5d3a780479edba7",
    ),
    (
        "rich-3.96-nrv2e.exe",
        "e211464a0d89aaaf5c493719d62fc13872e5c7950aa37dd3fc83729fecbfe377",
    ),
    (
        "rich-5.3.1-default.exe",
        "9b59b2b71df6d0d367915148ff4b2374641c12e74292c8c9a7047459a285316b",
    ),
    (
        "rich-5.3.1-nrv2b.exe",
        "613739cd7748ba232c566202bc2aa277565e9f371040e1f2c89f04809f16c77f",
    ),
    (
        "rich-5.3.1-nrv2d.exe",
        "3fdf3966266672e0b978fa422b5ce14562ad10686af3e5d5d220cae971423028",
    ),
    (
        "rich-5.3.1-nrv2e.exe",
        "a94b3c4321f3ce4c81237d4b51a3cdafbf8e54da0544f97345cd1a15ef8f8909",
    ),
];

#[test]
#[ignore = "requires the verified Debian clam-upx.exe fixture"]
fn legacy_upx_child_matches_stock() -> io::Result<()> {
    let path = std::env::var_os("BARNACLE_LEGACY_UPX_FIXTURE")
        .expect("set BARNACLE_LEGACY_UPX_FIXTURE to clam-upx.exe");
    let bytes = fs::read(path)?;
    let mut digest = [0; 32];
    crate::feed::decode_hex(
        "d1973ca87229f403ef214905c4a9c2f2a4cca73e1b5b0217eb3f7595e706e16f",
        &mut digest,
    )?;
    assert_eq!(Sha256::digest(&bytes).as_slice(), digest);

    let mut packed = Packed::recognize(&bytes).expect("recognize UPX 3.01 NRV2B");
    assert_eq!(packed.method, Method::Nrv2b);
    assert_eq!(packed.stream.as_ptr(), bytes[0x400..].as_ptr());
    assert_eq!(packed.buffer, 24576);
    let child = packed
        .unpack(24576, &mut || Ok(()))?
        .expect("rebuild the stock child");
    assert_eq!(child.len(), 20480);
    crate::feed::decode_hex(
        "4aae507af67d69f46276f0066b4674372b7c6d5657bb3ea0a3ce3786f09db6f0",
        &mut digest,
    )?;
    assert_eq!(Sha256::digest(&child).as_slice(), digest);

    packed.stream = &packed.stream[..packed.stream.len() - 1];
    assert!(packed.unpack(24576, &mut || Ok(()))?.is_none());

    let mut modern = bytes.clone();
    modern[0x3db..0x3e0].copy_from_slice(b"3.96\0");
    let packed = Packed::recognize(&modern).expect("recognize the newer label");
    assert!(packed.unpack(24576, &mut || Ok(()))?.is_none());

    let mut other_method = bytes;
    other_method[0x3e6] = 5; // NRV2D
    assert!(Packed::recognize(&other_method).is_none());
    Ok(())
}

#[test]
#[ignore = "requires private ordinary release fixtures and stock children"]
fn official_upx_release_children() -> io::Result<()> {
    let root = PathBuf::from(
        std::env::var_os("BARNACLE_UPX_REFERENCE_DIR").expect("set BARNACLE_UPX_REFERENCE_DIR"),
    );
    let temporary = tempfile::tempdir()?;
    for &(name, sha256) in FIXTURES {
        let bytes = fs::read(root.join("standard-fixtures").join(name))?;
        let mut digest = [0; 32];
        crate::feed::decode_hex(sha256, &mut digest)?;
        assert_eq!(Sha256::digest(&bytes).as_slice(), digest, "{name}");

        let stock = fs::read(root.join("stock-children").join(format!("{name}.child")))?;
        let (size, md5) = if name.starts_with("ledger-") {
            (69632, "52bd7b6f5b3a2c728c73c46d48c1ac51")
        } else {
            (40960, "5227c717e29ce74e7db2068fde9cadaf")
        };
        assert_eq!(stock.len(), size, "{name}");
        assert_eq!(
            crate::hash_reader(stock.as_slice())?.md5_hex(),
            md5,
            "{name}"
        );
        let packed = Packed::recognize(&bytes).unwrap_or_else(|| panic!("{name} unrecognized"));
        let child = packed
            .unpack(u64::MAX, &mut || Ok(()))?
            .unwrap_or_else(|| panic!("{name} incomplete"));
        assert_eq!(child.len(), size, "{name}");
        assert_eq!(
            crate::hash_reader(child.as_slice())?.md5_hex(),
            md5,
            "{name}"
        );
        assert!(child == stock, "{name}: child bytes differ");
        // Pinned clamd reports the child hash by default and these limit findings.
        let matcher = |object: crate::objects::Object<'_>,
                       _: &mut dyn FnMut() -> io::Result<()>| {
            Ok(if object.bytes == stock {
                Verdict::Found("Upx.Child".into())
            } else {
                Verdict::Miss
            })
        };
        for (options, expected) in [
            (Options::default(), "Upx.Child"),
            (
                Options {
                    max_file_size: 32768,
                    alert_exceeds_max: true,
                    ..Options::default()
                },
                "Heuristics.Limits.Exceeded.MaxFileSize",
            ),
            (
                Options {
                    max_scan_size: 32768,
                    alert_exceeds_max: true,
                    ..Options::default()
                },
                "Heuristics.Limits.Exceeded.MaxScanSize",
            ),
            (
                Options {
                    max_recursion: 1,
                    alert_exceeds_max: true,
                    ..Options::default()
                },
                "Heuristics.Limits.Exceeded.MaxRecursion",
            ),
            (
                Options {
                    max_files: 1,
                    alert_exceeds_max: true,
                    ..Options::default()
                },
                "Heuristics.Limits.Exceeded.MaxFiles",
            ),
        ] {
            let verdict = scan(&bytes, &options, temporary.path(), matcher, || Ok(()))?;
            assert_eq!(verdict, Verdict::Found(expected.into()), "{name}");
        }
    }
    Ok(())
}
