use super::*;
use flate2::read::GzDecoder;
use md5::{Digest, Md5};
use std::{
    fs::File,
    io::{Read, Seek},
    path::Path,
};

const INNER: &str = "ClamAV-VDB:18 Nov 2026 06-28 +0000:28187:355874:90:X:X:fixture:1794983319";

fn padded_header(text: &str) -> [u8; HEADER_BYTES] {
    let mut bytes = [b' '; HEADER_BYTES];
    bytes[..text.len()].copy_from_slice(text.as_bytes());
    bytes
}

#[test]
fn parses_freshclam_header_without_legacy_signature() -> io::Result<()> {
    let bytes = padded_header(INNER);
    let header = Header::parse(&bytes)?;
    assert_eq!(
        (
            header.version,
            header.signatures,
            header.functionality,
            header.timestamp
        ),
        (28187, 355874, 90, 1794983319),
    );
    assert!(header.verify_legacy(&[0; 16]).is_err());
    assert!(Header::parse(&bytes[..HEADER_BYTES - 1]).is_err());
    let invalid = padded_header(&INNER.replace(":90:", ":4294967296:"));
    assert!(Header::parse(&invalid).is_err());
    let invalid = padded_header(&INNER.replace(":90:", ":+90:"));
    assert!(Header::parse(&invalid).is_err());
    Ok(())
}

#[test]
fn bounds_the_little_endian_signature_encoding() -> io::Result<()> {
    assert_eq!(decode_signature::<1>("b")?, [1]);
    assert_eq!(decode_signature::<1>("ab")?, [64]);
    assert_eq!(decode_signature::<1>("/d")?, [255]);
    assert_eq!(decode_signature::<2>("/d")?, [0, 255]);
    for malformed in ["", "a", "/e", "/=", "bbb"] {
        assert!(decode_signature::<1>(malformed).is_err());
    }
    Ok(())
}

#[test]
fn signed_rows_require_unique_flat_names_exact_sizes_and_digests() -> io::Result<()> {
    let outer = Header::parse_line(INNER)?;
    let row = format!("daily.cfg:424:{}", "12".repeat(32));
    let valid = format!("{INNER}\n{row}\n");
    let manifest = Manifest::parse_signed(&valid, &outer)?;
    assert_eq!(
        manifest.members["daily.cfg"],
        Member {
            size: 424,
            sha256: [0x12; 32]
        }
    );
    for malformed in [
        format!("{valid}{row}\n"),
        valid.replace("daily.cfg", "nested/daily.cfg"),
        valid.replace(":424:", ":+424:"),
        valid.replace(":424:", ":18446744073709551616:"),
        valid.replace("1212", "zz12"),
        valid.replace(":355874:", ":355875:"),
    ] {
        assert!(Manifest::parse_signed(&malformed, &outer).is_err());
    }
    assert!(Manifest::verify(&vec![b' '; MAX_MANIFEST_BYTES + 1], &outer).is_err());
    Ok(())
}

#[test]
fn verifies_fixed_width_signature_from_daily_28197() -> io::Result<()> {
    // Public DSIG and SHA-256 of the signed daily.info bytes from FreshClam.
    const SIGNATURE: &str = concat!(
        "oMkY/I9l5wfu5aKUlhB54jm9rMr485NBY8M5Z5BLo/1OXDp6zOZsdtkElTzfFyKx9n3oIZUS",
        "qSFmvRM8Go/W4NqjmuyeD0UnL3CVTff/PP5nHTeoRCToRMJXIcTlwz6LHyVKMA1LZH72JjRd",
        "roxNlW3T9G1znVqUOEyh1b0IRfUB7PE3x0/ZT2dCfvwY+8wqNu405MEsgALtfSLnofLhXuWF",
        "qZTPIkF91gevLIMekjZlk+FTbBsYf3wzmwnmWVBAPyMQdEMbe9HrLrweYSNWEWhoAvjNnFkj",
        "eGuugBHM4EU3Q0hxTJxdHk04uwoYLSVsTvMCv1FuW5NIQcQayHdJkb",
    );
    let digest =
        hex_bytes("fa6a7eb85aa97f9bde7bc2786812050670baca85f6020e129714af1a092810c8").unwrap();
    let signature = decode_signature::<MANIFEST_SIGNATURE_BYTES>(SIGNATURE)?;
    assert!(manifest_signature_matches(&digest, &signature));

    let mut altered_signature = signature;
    altered_signature[MANIFEST_SIGNATURE_BYTES - 1] ^= 1;
    assert!(!manifest_signature_matches(&digest, &altered_signature));
    let mut altered_digest = digest;
    altered_digest[0] ^= 1;
    assert!(!manifest_signature_matches(&altered_digest, &signature));
    assert!(!manifest_signature_matches(
        &digest,
        &[0xff; MANIFEST_SIGNATURE_BYTES]
    ));
    Ok(())
}

#[test]
#[ignore = "requires the verified archives in BARNACLE_CVD_DIR"]
fn public_signatures_authenticate_the_pinned_archives() -> io::Result<()> {
    let directory = std::env::var_os("BARNACLE_CVD_DIR")
        .ok_or_else(|| io::Error::other("set BARNACLE_CVD_DIR to the verified snapshot"))?;
    for archive in ["main", "daily", "bytecode"] {
        let mut file = File::open(Path::new(&directory).join(format!("{archive}.cvd")))?;
        let mut header = [0; HEADER_BYTES];
        file.read_exact(&mut header)?;
        let mut outer = Header::parse(&header)?;
        let mut md5 = Md5::new();
        let mut block = [0; 64 * 1024];
        loop {
            let n = file.read(&mut block)?;
            if n == 0 {
                break;
            }
            md5.update(&block[..n]);
        }
        let actual: [u8; 16] = md5.finalize().into();
        outer.verify_legacy(&actual)?;
        let legacy = outer.legacy.as_mut().unwrap();
        legacy.signature[127] ^= 1;
        assert!(outer.verify_legacy(&actual).is_err(), "{archive}");

        file.seek(io::SeekFrom::Start(HEADER_BYTES as u64))?;
        let mut tar = tar::Archive::new(GzDecoder::new(file));
        let expected = format!("{archive}.info");
        let mut info = Vec::new();
        for entry in tar.entries()? {
            let entry = entry?;
            if entry.path_bytes().as_ref() == expected.as_bytes() {
                entry
                    .take((MAX_MANIFEST_BYTES + 1) as u64)
                    .read_to_end(&mut info)?;
                break;
            }
        }
        let manifest = Manifest::verify(&info, &outer)?;
        assert!(!manifest.members.is_empty(), "{archive}");
        let mut changed = info.clone();
        let index = changed.iter().position(|&byte| byte == b'\n').unwrap() + 1;
        changed[index] ^= 1;
        assert!(Manifest::verify(&changed, &outer).is_err(), "{archive}");
        let mut changed = info.clone();
        let digit = changed
            .iter_mut()
            .rfind(|&&mut byte| byte != b'\n')
            .unwrap();
        *digit = if *digit == b'b' { b'c' } else { b'b' };
        assert!(Manifest::verify(&changed, &outer).is_err(), "{archive}");

        outer.timestamp += 1;
        assert_eq!(
            Manifest::verify(&info, &outer).unwrap_err().to_string(),
            "ClamAV archive header differs from signed manifest",
            "{archive}",
        );
    }
    Ok(())
}
