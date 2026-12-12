use std::io::{self, Cursor, Write};

pub fn compound(streams: &[(&str, &[u8])]) -> io::Result<Vec<u8>> {
    let mut document =
        cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(Vec::new()))?;
    for &(stream, content) in streams {
        document.create_stream(stream)?.write_all(content)?;
    }
    Ok(document.into_inner().into_inner())
}

pub fn package_document(note: &[u8]) -> io::Result<Vec<u8>> {
    let size = u32::try_from(note.len()).expect("ordinary text fixture fits in u32");
    package_document_with_size(note, size)
}

pub fn package_document_with_size(note: &[u8], declared_size: u32) -> io::Result<Vec<u8>> {
    // Use the ordinary text-file Package layout from object_ole.rs.
    let mut native = b"\x02\0note.txt\0note.txt\0\0\0\0\0\0\0\0\0note.txt\0".to_vec();
    native.extend(declared_size.to_le_bytes());
    native.extend(note);
    let mut stream = (native.len() as u32).to_le_bytes().to_vec();
    stream.extend(native);
    compound(&[("/\x01Ole10Native", &stream)])
}

pub fn ordinary_workbook() -> Vec<u8> {
    // BIFF8 workbook globals, followed by an empty worksheet.
    let mut globals = vec![
        9, 8, 16, 0, 0, 6, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 0,
    ];
    let mut sheet = globals.clone();
    sheet[6] = 0x10;
    globals.splice(20..20, [0x85, 0, 9, 0, 37, 0, 0, 0, 0, 0, 1, 0, b'A']);
    globals.extend(sheet);
    globals
}
