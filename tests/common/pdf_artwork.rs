//! A passive image or attachment on a one-page PDF.
use super::pdf_page::{ORDINARY_PAGE_CONTENT, document};
use std::io;

pub const ARTWORK: &[u8] = b"artwork-grid";
pub const BLUE: &[u8] = include_bytes!("../fixtures/images/blue.jpg");

fn deflate(data: &[u8]) -> io::Result<Vec<u8>> {
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data)?;
    encoder.finish()
}

fn flate_stream(header: &str, data: &[u8]) -> io::Result<Vec<u8>> {
    let encoded = deflate(data)?;
    let mut stream = format!(
        "<< {header} /Length {} /Filter /FlateDecode >>\nstream\n",
        encoded.len(),
    )
    .into_bytes();
    stream.extend(encoded);
    stream.extend_from_slice(b"\nendstream");
    Ok(stream)
}

#[allow(dead_code)]
pub fn image_and_attachment(
    filter: Option<&str>,
    image_first: bool,
    note: &[u8],
) -> io::Result<Vec<u8>> {
    let (size, data) = match filter {
        None => (2, ARTWORK.to_vec()),
        Some("FlateDecode") => (2, deflate(ARTWORK)?),
        Some("DCTDecode" | "DCT") => (16, BLUE.to_vec()),
        _ => panic!("unsupported image filter"),
    };
    let filter = filter.map_or_else(String::new, |name| format!(" /Filter /{name}"));
    let mut image = format!(
        "<< /Type /XObject /Subtype /Image /Width {size} /Height {size} /ColorSpace /DeviceRGB /BitsPerComponent 8{filter} /Length {}\n>>\nstream\n",
        data.len()
    ).into_bytes();
    image.extend(data);
    image.extend_from_slice(b"\nendstream");
    let attachment = flate_stream("/Type /EmbeddedFile", note)?;
    let (id, first, second) = if image_first {
        (4, image, attachment)
    } else {
        (5, attachment, image)
    };
    let page = format!(
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Resources << /XObject << /Tile {id} 0 R >> >> >>"
    );
    document(&[
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        page.as_bytes(),
        &first,
        &second,
    ])
}

pub fn artwork_page(image: bool) -> io::Result<Vec<u8>> {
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
