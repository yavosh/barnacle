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
            "0:bad:bad:Blank minimum:unknown:unknown::121\n",
            "0:bad:bad:Blank maximum:unknown:unknown:1:\n",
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
        "# harmless header\n1:0:52656365697074:Receipt:CL_TYPE_ANY:CL_TYPE_ANY\n",
    )?;
    let err = FileMagic::load(&[&path], 213).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    assert!(
        err.to_string()
            .contains("receipt.ftm:2: unsupported file type destination CL_TYPE_ANY")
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
fn fixed_executable_destinations_use_each_objects_layout() -> io::Result<()> {
    use std::io::Read;

    for (name, target, gzip, valid, invalid) in [
        (
            "CL_TYPE_ELF",
            Target::Elf,
            include_bytes!("../../../tests/fixtures/macho/elf.o.gz").as_slice(),
            Parser::Elf { has_layout: true },
            Parser::Elf { has_layout: false },
        ),
        (
            "CL_TYPE_MACHO",
            Target::MachO,
            include_bytes!("../../../tests/fixtures/macho/arm64.o.gz").as_slice(),
            Parser::ThinMachO,
            Parser::None,
        ),
    ] {
        let destination = Destination::new(name)?;
        let mut object = Vec::new();
        flate2::read::GzDecoder::new(gzip).read_to_end(&mut object)?;
        for (bytes, expected) in [(object.as_slice(), valid), (&object[..4], invalid)] {
            let selected = destination.classify(bytes);
            assert_eq!(selected.context.target(), target);
            assert!(
                selected.parser == expected,
                "{name} with {} bytes",
                bytes.len()
            );
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires the pinned daily.cvd in BARNACLE_CVD_DIR"]
fn pinned_daily_file_type_rules_load() -> io::Result<()> {
    use sha2::{Digest, Sha256};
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
    let mut expected = [0; 32];
    decode_hex(
        "00379b155cdeba4232217203b29e5696f6a1e04543bc055d07b15244a4713992",
        &mut expected,
    )?;
    assert_eq!(Sha256::digest(source.as_bytes()).as_slice(), expected);
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("daily.ftm");
    fs::write(&path, source)?;
    let table = FileMagic::load(&[&path], crate::PINNED_FLEVEL)?;
    assert_eq!(table.files.len(), 187);
    assert_eq!(table.patterns.unwrap().len(), 67);
    assert_eq!(table.partitions.len(), 2);
    Ok(())
}
