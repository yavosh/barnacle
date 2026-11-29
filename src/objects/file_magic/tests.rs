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
        "# harmless header\n1:0:aa:Receipt:CL_TYPE_ANY:CL_TYPE_GRAPHICS\n",
    )?;
    let err = FileMagic::load(&[&path], 213).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    assert!(
        err.to_string()
            .contains("receipt.ftm:2: unsupported file type mode 1")
    );

    fs::write(&path, "")?;
    let err = FileMagic::load(&[&path], 213).err().unwrap();
    assert!(
        err.to_string()
            .contains("receipt.ftm: no eligible file type rules")
    );
    Ok(())
}
