use super::*;
use std::fs;

#[test]
fn final_masks_and_inclusive_level_bounds() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let local = dir.path().join("daily.cfg");
    fs::write(
        &local,
        b"# comment\n OTHER:bad\nFuture:bad\nPE:bad:214\nPE:bad:0:212\n\
        MAIL:bad:x:213\nOTHER:bad:213:x\nPE:bad:213::212\nSTATS:0x0\nELF:0x1\n\
        MACHO:0x1\nPCRE:0x7\nPHISHING:0x3\nBYTECODE:0x7\nPE:0xfff7f\n\
        ARCHIVE:0x3ffffffd:213:213\nDOCUMENT:0x7fb::213level:213:end\r\n",
    )?;
    let mut config = DynamicConfig::default();
    assert_eq!(
        config.validate()?,
        Settings {
            zip: true,
            pdf: true,
            imports: true,
        }
    );
    config.load(&local)?;
    assert_eq!(
        config.validate()?,
        Settings {
            zip: false,
            pdf: false,
            imports: true,
        }
    );
    let official = dir.path().join("official.cfg");
    fs::write(
        &official,
        b"DOCUMENT:0x7ff:213:\r\r\nARCHIVE:0x3fffffff:213:212\nPE:0x7ff7f\n",
    )?;
    config.load(&official)?;
    assert_eq!(
        config.validate()?,
        Settings {
            zip: false,
            pdf: true,
            imports: false,
        }
    );
    Ok(())
}

#[test]
fn only_the_final_applicable_override_can_be_unsupported() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("daily.cfg");
    fs::write(
        &path,
        "MAIL:0x0\nMAIL:0x3\nDOCUMENT:0x7fa\nDOCUMENT:0x7ff:214\n",
    )?;
    let mut config = DynamicConfig::default();
    config.load(&path)?;
    let err = config.validate().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    assert!(
        err.to_string()
            .contains("daily.cfg:3: unsupported DOCUMENT")
    );
    fs::write(&path, "DOCUMENT:0x7ff\n")?;
    config.load(&path)?;
    assert!(config.validate()?.pdf);
    Ok(())
}

#[test]
fn malformed_active_masks_are_located_even_if_later_replaced() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("daily.cfg");
    for value in ["0X7ff", " 0x7ff", "0x", "0xnohex"] {
        fs::write(
            &path,
            format!("unknown:bad\nDOCUMENT:{value}:213:213\nDOCUMENT:0x7ff\n"),
        )?;
        let err = DynamicConfig::default().load(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("daily.cfg:2: invalid DOCUMENT"));
    }
    fs::write(&path, vec![b' '; 8192])?;
    let err = DynamicConfig::default().load(&path).unwrap_err();
    assert!(
        err.to_string()
            .contains("daily.cfg:1: configuration line exceeds")
    );
    Ok(())
}

#[test]
fn stock_hex_conversion_accepts_a_numeric_prefix() {
    assert_eq!(mask(b"0x7ff trailing"), Some(0x7ff));
    assert_eq!(mask(b"0x +7FF::213"), Some(0x7ff));
    assert_eq!(mask(b"0x0x7ff"), Some(0x7ff));
    assert_eq!(mask(b"0x100000007ff"), Some(0x7ff));
    assert_eq!(mask(b"0x-1"), Some(u32::MAX));
}
