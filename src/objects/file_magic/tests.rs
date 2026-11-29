use super::*;
use std::fs;

#[test]
fn loader_distinguishes_ineligible_rows_empty_magic_and_empty_databases() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("receipt.ftm");
    fs::write(
        &path,
        concat!(
            "# stationery file types\n",
            "1:bad:bad:Future:unknown:unknown:214:bad\n",
            "4:bad:bad:Expired:unknown:unknown:1:212\n",
            "2:unused:unused:Unknown mode:CL_TYPE_ANY:CL_TYPE_GRAPHICS\n",
            "0:0::Blank pattern:CL_TYPE_ANY:CL_TYPE_GRAPHICS:213:213\n",
        ),
    )?;
    let table = FileMagic::load(&[&path], 213)?;
    assert_eq!(table.files.len(), 1);
    assert!(table.files[0].magic.is_empty());
    assert_eq!(table.files[0].destination.name, "CL_TYPE_GRAPHICS");

    fs::write(
        &path,
        "# harmless header\n1:0:52656365697074:Receipt:CL_TYPE_ANY:CL_TYPE_CRYPTFF\n",
    )?;
    let err = FileMagic::load(&[&path], 213).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    assert!(
        err.to_string()
            .contains("receipt.ftm:2: unsupported file type destination CL_TYPE_CRYPTFF")
    );

    fs::write(&path, "")?;
    let err = FileMagic::load(&[&path], 213).err().unwrap();
    assert!(
        err.to_string()
            .contains("receipt.ftm: no eligible file type rules")
    );
    Ok(())
}

#[test]
#[ignore = "requires the pinned daily.cvd in BARNACLE_CVD_DIR"]
fn pinned_daily_file_type_patterns_compile() -> io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};

    let directory = std::env::var_os("BARNACLE_CVD_DIR")
        .ok_or_else(|| io::Error::other("set BARNACLE_CVD_DIR to the pinned database directory"))?;
    let mut archive = fs::File::open(Path::new(&directory).join("daily.cvd"))?;
    archive.seek(SeekFrom::Start(512))?;
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    let mut source = String::new();
    for member in archive.entries()? {
        let mut member = member?;
        if member.path()?.as_os_str() == "daily.ftm" {
            member.read_to_string(&mut source)?;
            break;
        }
    }
    assert!(!source.is_empty());
    let mut table = FileMagic::default();
    let mut definitions = Vec::new();
    for line in source.lines().filter(|line| line.starts_with("1:")) {
        table.add(line, 213, &mut definitions)?;
    }
    assert_eq!(definitions.len(), 67);
    patterns::Patterns::build(definitions)?;
    Ok(())
}
