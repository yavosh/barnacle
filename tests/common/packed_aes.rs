//! Physical and decoded views of the ordinary packed qpdf document.
use std::io::{self, Read};

pub const R6: &[u8] = include_bytes!("../fixtures/pdf/open/r6-packed.pdf");
pub const PAGE: &[u8] = b"[(Quarterly REPORT)] TJ\n";
pub const CARRIER: &[u8] = b"3 0 4 32 5 88 6 132\n\
        << /Title (Quarterly report) >>\n\
        << /EF << /F 7 0 R >> /F (notes.txt) /Type /Filespec >>\n\
        << /Count 1 /Kids [ 6 0 R ] /Type /Pages >>\n\
        << /Contents 8 0 R /MediaBox [ 0 0 100 100 ] /Parent 5 0 R /Resources << >> /Type /Page >>\n";

// Keep the encrypted bytes and cross-reference offsets intact.
pub fn compact(file: &[u8]) -> Vec<u8> {
    let mut compact = file.to_vec();
    let spelling = b"/Type /ObjStm";
    let at = memchr::memmem::find(file, spelling).unwrap();
    compact[at..at + spelling.len()].copy_from_slice(b"/Type/ObjStm ");
    compact
}

pub fn physical_stream<'a>(bytes: &'a [u8], object: &[u8]) -> &'a [u8] {
    let start = memchr::memmem::find(bytes, object).unwrap();
    let start = start + memchr::memmem::find(&bytes[start..], b"stream\n").unwrap() + 7;
    let end = start + memchr::memmem::find(&bytes[start..], b"endstream").unwrap();
    &bytes[start..end]
}

pub fn predictor_rows() -> io::Result<Vec<u8>> {
    predictor_rows_for(R6)
}

pub fn predictor_rows_for(file: &[u8]) -> io::Result<Vec<u8>> {
    let xref = physical_stream(file, b"\n10 0 obj\n");
    let stored_xref = xref.strip_suffix(b"\n").unwrap();
    let mut predictor_rows = Vec::new();
    flate2::read::ZlibDecoder::new(stored_xref).read_to_end(&mut predictor_rows)?;
    assert_eq!(predictor_rows.len(), 55);
    Ok(predictor_rows)
}
