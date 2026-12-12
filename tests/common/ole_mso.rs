use flate2::{Compression, write::ZlibEncoder};
use std::io::{self, Cursor, Write};

pub fn mso(text: &[u8]) -> io::Result<Vec<u8>> {
    let length = u32::try_from(text.len()).expect("ordinary text fixture fits in u32");
    mso_with_size(text, length)
}

pub fn mso_with_size(text: &[u8], declared_size: u32) -> io::Result<Vec<u8>> {
    let mut encoder =
        ZlibEncoder::new(declared_size.to_le_bytes().to_vec(), Compression::default());
    encoder.write_all(text)?;
    let stream = encoder.finish()?;
    assert_eq!(&stream[4..6], b"\x78\x9c");
    Ok(stream)
}

pub fn compound(stream: &[u8]) -> io::Result<Vec<u8>> {
    let mut document =
        cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(Vec::new()))?;
    document.create_stream("/Notes")?.write_all(stream)?;
    Ok(document.into_inner().into_inner())
}
