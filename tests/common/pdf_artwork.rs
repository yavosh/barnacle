//! A passive image or attachment on a one-page PDF.
use super::pdf_page::{ORDINARY_PAGE_CONTENT, document};
use std::io;

pub const ARTWORK: &[u8] = b"artwork-grid";

pub fn artwork_page(image: bool) -> io::Result<Vec<u8>> {
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    let flate_stream = |header: &str, data: &[u8]| -> io::Result<Vec<u8>> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data)?;
        let encoded = encoder.finish()?;
        let mut stream = format!(
            "<< {header} /Length {} /Filter /FlateDecode >>\nstream\n",
            encoded.len(),
        )
        .into_bytes();
        stream.extend(encoded);
        stream.extend_from_slice(b"\nendstream");
        Ok(stream)
    };
    let content = flate_stream("", ORDINARY_PAGE_CONTENT)?;
    let (catalog, extra) = if image {
        (
            b"<< /Type /Catalog /Pages 2 0 R >>".as_slice(),
            "/Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceRGB /BitsPerComponent 8",
        )
    } else {
        (
            b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(artwork.bin) 7 0 R] >> >> >>".as_slice(),
            "/Type /EmbeddedFile",
        )
    };
    let auxiliary = flate_stream(extra, ARTWORK)?;
    let resources = if image {
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> /XObject << /Tile 6 0 R >> >> >>".as_slice()
    } else {
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>".as_slice()
    };
    let mut objects = vec![
        catalog,
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        resources,
        &content,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        &auxiliary,
    ];
    if !image {
        objects.push(b"<< /Type /Filespec /F (artwork.bin) /EF << /F 6 0 R >> >>");
    }
    document(&objects)
}
