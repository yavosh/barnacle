//! Compare object-specific limits on ordinary local detection controls.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;
#[allow(dead_code)]
#[path = "object_partition/fixtures.rs"]
mod partitions;
#[path = "common/pe.rs"]
mod pe;
#[allow(dead_code)]
#[path = "common/pe_icons.rs"]
mod pe_icons;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use std::{fs, io, io::Write};

const ATTACHMENT: &[u8] = b"An ordinary second attachment, stored separately.";
const PE_HIT: &str = "stream: Gate.EmbeddedPE.UNOFFICIAL FOUND\0";
const PARTITION_HIT: &str = "stream: Gate.Partition.UNOFFICIAL FOUND\0";
const ICON_HIT: &str = "stream: Gate.Icon.UNOFFICIAL FOUND\0";
const HWP_HIT: &str = "stream: Gate.Hwp3.UNOFFICIAL FOUND\0";

// Use the ordinary paragraph and information-record layout from object_hwp/v3.rs.
fn hwp3_receipt() -> io::Result<Vec<u8>> {
    let text: Vec<_> = "Ordinary paragraph\r".encode_utf16().collect();
    let mut paragraph = [0; 230];
    paragraph[1..3].copy_from_slice(&(text.len() as u16).to_le_bytes());
    paragraph[3] = 1;
    let mut body = vec![0; 16];
    body.extend(paragraph);
    body.extend([0; 14]);
    for character in text {
        body.extend(character.to_le_bytes());
    }
    body.extend([0; 43]);
    body.extend(2u32.to_le_bytes());
    body.extend((ATTACHMENT.len() as u32).to_le_bytes());
    body.extend(ATTACHMENT);
    body.extend([0; 8]);

    let mut document = vec![0; 30 + 128 + 1008];
    document[..30].copy_from_slice(b"HWP Document File V3.00 \x1a\x01\x02\x03\x04\x05");
    document[30 + 124] = 1;
    let mut compressed =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    compressed.write_all(&body)?;
    document.extend(compressed.finish()?);
    Ok(document)
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_object_limits_match_stock() -> io::Result<()> {
    let temp = tempfile::tempdir_in("/tmp")?;
    let root = temp.path();
    let pe = pe::benign_pe();
    let embedded_pe = [pe.as_slice(), pe.as_slice()].concat();
    let partition = partitions::note(partitions::FIRST, partitions::S);
    let disk = partitions::mbr(&[(0x83, 8, 1), (0x83, 4, 1)]);
    let both_icons = pe_icons::image(
        &[pe_icons::Drawing::Document, pe_icons::Drawing::Diamond],
        true,
    );
    let diamond = pe_icons::image(&[pe_icons::Drawing::Diamond], true);
    let hwp = hwp3_receipt()?;
    let cases: &[(&str, &[u8])] = &[
        ("embedded PE", &embedded_pe),
        ("standalone PE", &pe),
        ("disk", &disk),
        ("standalone partition note", &partition),
        ("two icon resources", &both_icons),
        ("one icon resource", &diamond),
        ("HWP3 receipt", &hwp),
        ("standalone attachment", ATTACHMENT),
    ];
    let inputs: Vec<_> = cases.iter().map(|&(_, input)| input).collect();
    let mut hashes = String::new();
    for (name, bytes) in [
        ("Gate.EmbeddedPE", pe.as_slice()),
        ("Gate.Partition", partition.as_slice()),
        ("Gate.Hwp3", ATTACHMENT),
    ] {
        hashes.push_str(&format!(
            "{}:{}:{name}\n",
            barnacle::hash_reader(bytes)?.md5_hex(),
            bytes.len()
        ));
    }
    let icons = format!(
        "GateDocument:GatePaper:GateOffice:{}\nGateDiamond:GateArt:GateShapes:{}\n",
        pe_icons::DOCUMENT,
        pe_icons::DIAMOND
    );
    let mut pairs = 0;
    let mut mismatches = Vec::new();
    for (generation, db, version) in verified_generations(root)? {
        fs::write(db.join("gate-object-limits.hdb"), &hashes)?;
        fs::write(db.join("gate-object-limits.idb"), &icons)?;
        fs::write(
            db.join("gate-object-limits.ldb"),
            "Gate.Icon;Engine:81-255,Target:1,IconGroup2:GateShapes;0;4d5a\n",
        )?;
        for (profile, options, winners) in [
            (
                "boundary",
                "MaxEmbeddedPE 1024\nMaxPartitions 1\nMaxIconsPE 2\nMaxRecHWP3 16\nAlertExceedsMax yes\n",
                [
                    PE_HIT,
                    PE_HIT,
                    PARTITION_HIT,
                    PARTITION_HIT,
                    ICON_HIT,
                    ICON_HIT,
                    HWP_HIT,
                    HWP_HIT,
                ],
            ),
            (
                "limited",
                "MaxEmbeddedPE 1023\nMaxPartitions 0\nMaxIconsPE 1\nMaxRecHWP3 0\nAlertExceedsMax yes\n",
                [
                    MISS,
                    PE_HIT,
                    MISS,
                    PARTITION_HIT,
                    MISS,
                    ICON_HIT,
                    MISS,
                    HWP_HIT,
                ],
            ),
            (
                "zero",
                "MaxEmbeddedPE 0\nMaxPartitions 0\nMaxIconsPE 0\nMaxRecHWP3 0\nAlertExceedsMax yes\n",
                [
                    PE_HIT,
                    PE_HIT,
                    MISS,
                    PARTITION_HIT,
                    MISS,
                    ICON_HIT,
                    MISS,
                    HWP_HIT,
                ],
            ),
        ] {
            let replies = paired_scan(
                root,
                &db,
                version,
                &format!("{generation}-{profile}"),
                options,
                &inputs,
            )?;
            assert_eq!(replies.len(), cases.len());
            for (((label, _), expected_stock), (stock, candidate)) in
                cases.iter().zip(winners).zip(replies)
            {
                let context = format!("{generation} {profile} {label}");
                let expected_candidate = if expected_stock == MISS {
                    INCOMPLETE
                } else {
                    expected_stock
                };
                println!("{context}: stock={stock:?} Barnacle={candidate:?}");
                for (daemon, expected, actual) in [
                    ("stock", expected_stock, stock),
                    ("Barnacle", expected_candidate, candidate),
                ] {
                    if actual != expected {
                        mismatches.push(format!(
                            "{daemon} {context}: expected {expected:?}, observed {actual:?}"
                        ));
                    }
                }
                pairs += 1;
            }
        }
    }
    println!(
        "Object-specific limit matrix: {pairs} paired observations, {} reply mismatches",
        mismatches.len()
    );
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    Ok(())
}
