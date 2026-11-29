use super::*;
use std::io::Read;

fn compare(profile: Profile<'_>) -> io::Result<()> {
    let gzip = include_bytes!("../fixtures/macho/elf.o.gz").as_slice();
    let mut elf = Vec::new();
    flate2::read::GzDecoder::new(gzip).read_to_end(&mut elf)?;
    let mut mach = Vec::new();
    flate2::read::GzDecoder::new(include_bytes!("../fixtures/macho/arm64.o.gz").as_slice())
        .read_to_end(&mut mach)?;
    let rules = concat!(
        "0:0:7f454c46:ELF:CL_TYPE_ANY:CL_TYPE_ELF\n",
        "0:0:cffaedfe:Mach:CL_TYPE_ANY:CL_TYPE_MACHO\n",
        "0:0:4c6564676572:Ledger:CL_TYPE_ANY:CL_TYPE_INTERNAL\n",
        "0:0:1f8b:Gzip:CL_TYPE_ANY:CL_TYPE_GZ\n",
        "0:0:4c696e6b:Link:CL_TYPE_ANY:CL_TYPE_LNK\n",
        "0:0:5072696e74:Print:CL_TYPE_ANY:CL_TYPE_PS\n",
    );
    let elf_hit = "FileMagic.ElfSection.UNOFFICIAL FOUND";
    profile.scan(
        Some(rules),
        &[RECEIPT],
        &[
            ("ELF section", &elf, elf_hit),
            ("ELF section inside gzip", gzip, elf_hit),
            ("thin Mach-O", &mach, "FileMagic.MachNote.UNOFFICIAL FOUND"),
            (
                "internal target",
                b"Ledger receipt",
                "FileMagic.Internal.UNOFFICIAL FOUND",
            ),
            (
                "link raw matcher",
                b"Link Body pattern winner",
                "FileMagic.Body.UNOFFICIAL FOUND",
            ),
            (
                "PostScript raw matcher",
                b"Print Body pattern winner",
                "FileMagic.Body.UNOFFICIAL FOUND",
            ),
        ],
    )?;
    profile.scan_with_options(
        Some(rules),
        &[RECEIPT],
        &[("gzip extraction disabled", gzip, profile.miss)],
        None,
        "ScanArchive no\n",
    )
}

#[test]
fn barnacle_fixed_destinations() -> io::Result<()> {
    compare(Profile {
        executable: Path::new(env!("CARGO_BIN_EXE_barnacle")),
        miss: INCOMPLETE,
    })
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_clamd_fixed_destinations() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare(Profile {
        executable: Path::new("/usr/sbin/clamd"),
        miss: "OK",
    })
}
