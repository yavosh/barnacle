//! Compare fixed, harmless receipts with a private bytecode and hash database.
use super::{
    CBC, PARTIAL_MISS, PDF_ATTACHMENT, STOCK_MISS, pe, receipt_pdf_with_label, scalar, start,
    stream_frame, unix_request, verify_stock, zip,
};
use sha2::Digest;
use std::{fs, io, path::Path};

fn compare(executable: &Path, miss: &str) -> io::Result<()> {
    let pe_miss = pe::benign_pe();
    let mut pe_hit = pe_miss.clone();
    pe_hit[536..543].copy_from_slice(b"receipt");
    let pdf = |label| {
        let mut bytes = receipt_pdf_with_label(false, Some(label)).0;
        let offset = bytes
            .windows(PDF_ATTACHMENT.len())
            .position(|window| window == PDF_ATTACHMENT)
            .expect("receipt PDF attachment");
        // A neutral attachment leaves the label as the only receipt marker.
        bytes[offset..offset + PDF_ATTACHMENT.len()]
            .copy_from_slice(b"Invoice for ordinary office stationery");
        bytes
    };
    let pdf_hit = pdf("ordinary receipt note");
    let pdf_miss = pdf("ordinary invoice note");
    let zip_hit = zip::zip(
        &[("note.txt", b"ordinary receipt note")],
        true,
        false,
        false,
    )?;
    let zip_miss = zip::zip(
        &[("note.txt", b"ordinary invoice note")],
        true,
        false,
        false,
    )?;
    let cases: &[(&str, &[u8], bool)] = &[
        ("text positive", b"ordinary receipt note", true),
        ("text negative", b"ordinary invoice note", false),
        (
            "HTML positive",
            b"<html><body><p>receipt</p></body></html>",
            true,
        ),
        (
            "HTML negative",
            b"<html><body><p>invoice</p></body></html>",
            false,
        ),
        ("PE positive", &pe_hit, true),
        ("PE negative", &pe_miss, false),
        ("PDF positive", &pdf_hit, true),
        ("PDF negative", &pdf_miss, false),
        ("ZIP positive", &zip_hit, true),
        ("ZIP negative", &zip_miss, false),
    ];
    let hash_cases: &[(&str, &[u8])] = &[
        ("hash only", b"ordinary inventory note"),
        (
            "competing hash and bytecode",
            b"receipt and inventory control",
        ),
    ];
    let hashes: String = hash_cases
        .iter()
        .map(|&(_, bytes)| {
            let digest: String = md5::Md5::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            format!("{digest}:{}:Receipt.MatrixHash\n", bytes.len())
        })
        .collect();
    let found = format!("stream: {} FOUND\0", scalar::NAME);
    let hash_found = "stream: Receipt.MatrixHash.UNOFFICIAL FOUND\0";
    for (options, enabled) in [
        (
            "Bytecode yes\nBytecodeUnsigned yes\nBytecodeMode ForceInterpreter\n",
            true,
        ),
        ("Bytecode yes\nBytecodeUnsigned no\n", false),
        ("Bytecode no\nBytecodeUnsigned yes\n", false),
    ] {
        let dir = tempfile::tempdir_in("/tmp")?;
        let db = dir.path().join("db");
        fs::create_dir(&db)?;
        fs::write(db.join(CBC), scalar::scalar_widths())?;
        fs::write(db.join("matrix.hdb"), &hashes)?;
        let (_daemon, socket) = start(dir.path(), executable, options)?;
        for &(name, bytes, detects) in cases {
            let expected = if enabled && detects { &found } else { miss };
            assert_eq!(
                unix_request(&socket, &stream_frame(bytes)?)?,
                expected,
                "{options}{name}"
            );
        }
        for &(name, bytes) in hash_cases {
            assert_eq!(
                unix_request(&socket, &stream_frame(bytes)?)?,
                hash_found,
                "{options}{name}"
            );
        }
    }
    Ok(())
}

#[test]
fn barnacle_local_receipt_matrix() -> io::Result<()> {
    compare(Path::new(env!("CARGO_BIN_EXE_barnacle")), PARTIAL_MISS)
}

#[test]
#[ignore = "requires pinned Debian clamd"]
fn stock_local_receipt_matrix() -> io::Result<()> {
    verify_stock()?;
    compare(Path::new("/usr/sbin/clamd"), STOCK_MISS)
}
