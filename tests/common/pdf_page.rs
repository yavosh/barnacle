//! Build a one-page PDF with an ordinary content stream.
use flate2::{Compression, write::ZlibEncoder};
use std::io::{self, Write};

// Reuse the text array from object_pdf.rs with a font and text position.
pub const ORDINARY_PAGE_CONTENT: &[u8] =
    b"BT\n/F1 12 Tf\n10 20 Td\n[(Ordinary )(PAGE TEXT)] TJ\nET";
pub const ORDINARY_PAGE_TEXT: &[u8] = b"ordinary page text";

pub fn flate_page(content: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(content)?;
    let compressed = encoder.finish()?;
    page(&compressed, Some("FlateDecode"))
}

pub fn page(content: &[u8], filter: Option<&str>) -> io::Result<Vec<u8>> {
    let mut stream = format!("<< /Length {}", content.len()).into_bytes();
    if let Some(filter) = filter {
        write!(stream, " /Filter /{filter}")?;
    }
    stream.extend_from_slice(b" >>\nstream\n");
    stream.extend_from_slice(content);
    stream.extend_from_slice(b"\nendstream");
    let objects: &[&[u8]] = &[
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Contents 4 0 R \
          /Resources << /Font << /F1 5 0 R >> >> >>",
        &stream,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ];
    document(objects)
}

pub fn document(objects: &[&[u8]]) -> io::Result<Vec<u8>> {
    let mut pdf = b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets = Vec::new();
    for (index, object) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        writeln!(pdf, "{} 0 obj", index + 1)?;
        pdf.extend_from_slice(object);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref = pdf.len();
    let size = objects.len() + 1;
    writeln!(pdf, "xref\n0 {size}\n0000000000 65535 f ")?;
    for offset in offsets {
        writeln!(pdf, "{offset:010} 00000 n ")?;
    }
    writeln!(
        pdf,
        "trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF"
    )?;
    Ok(pdf)
}
