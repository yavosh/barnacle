//! Compare ZIP header CRC rules on both pinned feeds.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;
#[path = "common/zip.rs"]
mod zip;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const COVER: &[u8] = b"Warehouse inventory for December.";
const RECEIPT: &[u8; 35] = b"Please count the blue paper boxes.\n";
const OTHER: &[u8; 35] = b"Please count the gray paper boxes.\n";
const LEGACY: &str = "stream: CoverageGate.ZipHeaderCrc.Legacy.UNOFFICIAL FOUND\0";
const MODERN: &str = "stream: CoverageGate.ZipHeaderCrc.Modern.UNOFFICIAL FOUND\0";
const ENVELOPE: &str = "stream: CoverageGate.ZipHeaderCrc.Envelope.UNOFFICIAL FOUND\0";
const MAX_FILES: &str = "stream: Heuristics.Limits.Exceeded.MaxFiles FOUND\0";

fn crc(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}

fn envelope(bytes: &[u8]) -> io::Result<String> {
    Ok(format!(
        "{}:{}:CoverageGate.ZipHeaderCrc.Envelope\n",
        barnacle::hash_reader(bytes)?.md5_hex(),
        bytes.len()
    ))
}

fn metadata_inventory(path: &Path) -> io::Result<(usize, usize)> {
    let mut file = fs::File::open(path)?;
    file.seek(SeekFrom::Start(512))?;
    let mut input = BufReader::new(file);
    let source: Box<dyn Read> = if input.fill_buf()?.starts_with(&[0x1f, 0x8b]) {
        Box::new(flate2::read::GzDecoder::new(input))
    } else {
        Box::new(input)
    };
    let mut archive = tar::Archive::new(source);
    let (mut zip, mut rar) = (0, 0);
    for entry in archive.entries()? {
        let entry = entry?;
        let name = entry.path()?;
        let Some(extension) = name.extension().and_then(|part| part.to_str()) else {
            continue;
        };
        assert!(
            !["zmd", "rmd"]
                .iter()
                .any(|kind| extension.eq_ignore_ascii_case(kind)),
            "unexpected legacy metadata member in {}",
            path.display()
        );
        assert!(
            !extension.eq_ignore_ascii_case("pwdb"),
            "unexpected password database member in {}",
            path.display()
        );
        if !extension.eq_ignore_ascii_case("cdb") {
            continue;
        }
        assert!(entry.header().entry_type().is_file());
        for line in BufReader::new(entry).lines() {
            let line = line?;
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match line.split(':').nth(1) {
                Some("CL_TYPE_ZIP") => zip += 1,
                Some("CL_TYPE_RAR") => rar += 1,
                _ => panic!("unexpected metadata container type in {}", path.display()),
            }
        }
    }
    Ok((zip, rar))
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_metadata_excludes_wildcard_rules() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    for (generation, db, _) in verified_generations(root.path())? {
        let main = metadata_inventory(&db.join("main.cvd"))?;
        let daily_cvd = db.join("daily.cvd");
        let daily = metadata_inventory(&if daily_cvd.exists() {
            daily_cvd
        } else {
            db.join("daily.cld")
        })?;
        let bytecode = metadata_inventory(&db.join("bytecode.cvd"))?;
        assert_eq!(main, (116, 14), "{generation} main");
        assert_eq!(daily, (5, 0), "{generation} daily");
        assert_eq!(bytecode, (0, 0), "{generation} bytecode");
        eprintln!("{generation}: 121 exact ZIP and 14 exact RAR records before ignores");
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_zip_header_crc_matches_stock() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let make_zip = |receipt: &[u8], descriptor| {
        zip::zip(
            &[("cover.txt", COVER), ("receipt.txt", receipt)],
            descriptor,
            descriptor,
            false,
        )
    };
    let stored = make_zip(RECEIPT, false)?;
    let streamed = make_zip(RECEIPT, true)?;
    let other = make_zip(OTHER, true)?;
    let expected_crc = crc(RECEIPT);
    let wrong_crc = crc(COVER);
    assert_ne!(expected_crc, wrong_crc);
    assert_ne!(crc(OTHER), expected_crc);
    assert_ne!(crc(OTHER), wrong_crc);

    let size = RECEIPT.len();
    let zmd = format!(
        "CoverageGate.ZipHeaderCrc.Legacy:0:^receipt[.]txt$:{size}:*:{expected_crc:08x}:*:2:*\n\
         CoverageGate.ZipHeaderCrc.Wrong:0:^receipt[.]txt$:{size}:*:{wrong_crc:08x}:*:2:*\n"
    );
    let cdb = format!(
        "CoverageGate.ZipHeaderCrc.Modern:CL_TYPE_ZIP:*:^receipt[.]txt$:*:{size}:0:2:{wrong_crc:08x}:*\n"
    );
    let competing_hashes = envelope(&stored)? + &envelope(&streamed)?;
    let mut pairs = 0;
    for (generation, db, version) in verified_generations(root.path())? {
        let mut compare = |profile: &str, options: &str, cases: &[(&str, &[u8], &str, &str)]| {
            let profile = format!("{generation} {profile}");
            let inputs: Vec<_> = cases.iter().map(|(_, input, _, _)| *input).collect();
            let results = paired_scan(root.path(), &db, version, &profile, options, &inputs)?;
            assert_eq!(results.len(), cases.len(), "{profile}");
            for ((label, _, want_stock, want_candidate), (stock, candidate)) in
                cases.iter().zip(results)
            {
                eprintln!("{profile} {label}: stock {stock:?}, candidate {candidate:?}");
                assert_eq!(
                    (stock.as_str(), candidate.as_str()),
                    (*want_stock, *want_candidate),
                    "{profile} {label}"
                );
                pairs += 1;
            }
            Ok::<_, io::Error>(())
        };
        let zmd_path = db.join("crc.zmd");
        fs::write(&zmd_path, &zmd)?;
        let hdb_path = db.join("envelopes.hdb");
        fs::write(&hdb_path, &competing_hashes)?;
        compare(
            "legacy header CRC",
            "",
            &[
                ("stored", &stored, LEGACY, LEGACY),
                ("deflated with a data descriptor", &streamed, LEGACY, LEGACY),
                ("equal length and different CRC", &other, MISS, INCOMPLETE),
            ],
        )?;
        compare(
            "archive parsing disabled",
            "ScanArchive no\n",
            &[("stored", &stored, ENVELOPE, ENVELOPE)],
        )?;
        fs::remove_file(hdb_path)?;
        compare(
            "file cap before receipt header",
            "MaxFiles 1\nAlertExceedsMax yes\n",
            &[("stored", &stored, MAX_FILES, INCOMPLETE)],
        )?;
        fs::remove_file(zmd_path)?;
        fs::write(db.join("reserved-crc.cdb"), &cdb)?;
        compare(
            "reserved CDB CRC",
            "",
            &[
                ("stored", &stored, MODERN, MODERN),
                ("deflated with a data descriptor", &streamed, MODERN, MODERN),
                ("equal length and different CRC", &other, MODERN, MODERN),
            ],
        )?;
    }
    assert_eq!(pairs, 16);
    Ok(())
}
