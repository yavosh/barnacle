use super::*;
use std::fs;

#[test]
fn source_state_and_first_duplicate_survive_level_filtering() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let first = dir.path().join("first.crb");
    let second = dir.path().join("second.crb");
    let subject = "11".repeat(20);
    let serial = "22".repeat(20);
    fs::write(
        &first,
        format!(
            "# only eligible rows change the source state\n\n\
         Future;x;;;;;x;x;x;;comment;214;bad\n\
         Exact;0;{subject};{serial};000abc;;1;0;0;7;comment;;213\n\
         Duplicate;0;{subject};{serial};abc;;0;1;1;8;comment\n\
         All;0;{subject};;abc;;1;0;0;9;comment\n\
         Later;0;{subject};{serial};1;;1;0;0;;comment\n\
         Old;x;;;;;x;x;x;;comment;;\n"
        ),
    )?;
    fs::write(
        &second,
        format!(";0;{subject};{serial};02;;1;0;0;;comment\n"),
    )?;
    let db = CertificateRules::load(&[&first, &second], 213)?;
    let names: Vec<_> = db.rules.iter().map(|r| r.name.as_ref()).collect();
    assert_eq!(names, ["(unnamed CRB rule)", "Later", "All", "Exact"]);
    assert!(!db.rules[0].ignore_serial);
    assert_eq!(db.rules[0].not_before, 0);
    assert_eq!(db.rules[1].serial, Some([0x22; 20]));
    assert!(db.rules[1].ignore_serial);
    assert_eq!(db.rules[1].not_before, 9);
    assert_eq!(db.rules[2].serial, None);
    assert_eq!(db.rules[3].modulus.as_ref(), &[0x0a, 0xbc]);
    assert!(!db.rules[3].ignore_serial);
    Ok(())
}

#[test]
fn only_existing_trust_rules_with_all_requested_usages_cover_duplicates() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("rules.crb");
    let subject = "11".repeat(20);
    fs::write(
        &path,
        format!(
            "Code;1;{subject};;abc;;1;0;0;4;\n\
         Same;1;{subject};;abc;;1;0;0;5;\n\
         Earlier;1;{subject};;abc;;1;0;0;3;\n\
         Signing;1;{subject};;abc;;1;1;1;4;\n\
         Block;0;{subject};;abc;;1;0;0;4;\n"
        ),
    )?;
    let db = CertificateRules::load(&[&path], 213)?;
    let names: Vec<_> = db.rules.iter().map(|r| r.name.as_ref()).collect();
    assert_eq!(names, ["Block", "Signing", "Earlier", "Code"]);
    assert!(db.rules[0].blocked);
    assert!(!db.rules[1].blocked);
    Ok(())
}

#[test]
#[ignore = "requires the pinned daily.cvd and main.cvd in BARNACLE_CVD_DIR"]
fn pinned_certificate_members_load() -> io::Result<()> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Seek, SeekFrom};

    let directory = std::env::var_os("BARNACLE_CVD_DIR").expect("set BARNACLE_CVD_DIR");
    let scratch = tempfile::tempdir()?;
    for (stem, hash) in [
        (
            "daily",
            "ae2eb743397fae48cfb34b963dd4217cdc21f97c722068dcbc42532751f039f0",
        ),
        (
            "main",
            "0748b843a1cea3242d70531083b84f877d8de398cfefe65509b5d3bb1e3bcb57",
        ),
    ] {
        let mut cvd = fs::File::open(Path::new(&directory).join(format!("{stem}.cvd")))?;
        cvd.seek(SeekFrom::Start(512))?;
        let name = format!("{stem}.crb");
        for entry in tar::Archive::new(flate2::read::GzDecoder::new(cvd)).entries()? {
            let mut entry = entry?;
            if entry.path()?.as_ref() != Path::new(&name) {
                continue;
            }
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            let mut expected = [0; 32];
            decode_hex(hash, &mut expected)?;
            assert_eq!(Sha256::digest(&bytes).as_slice(), expected);
            fs::write(scratch.path().join(&name), bytes)?;
            break;
        }
    }
    let db = CertificateRules::load(
        &[
            &scratch.path().join("daily.crb"),
            &scratch.path().join("main.crb"),
        ],
        crate::PINNED_FLEVEL,
    )?;
    assert_eq!(db.rules.len(), 30);
    assert_eq!(db.rules.iter().filter(|r| r.blocked).count(), 22);
    assert_eq!(db.rules.iter().filter(|r| r.serial.is_none()).count(), 1);
    assert_eq!(db.rules.iter().filter(|r| r.ignore_serial).count(), 29);
    Ok(())
}
