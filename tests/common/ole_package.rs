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

// The modern table fields alias a legacy WordBasic offset at or beyond EOF.
pub fn modern_word(year: u16) -> Vec<u8> {
    let (pairs, words, version): (u8, u16, u16) = match year {
        1997 => (0x5d, 0, 0xc1),
        2000 => (0x6c, 2, 0xd9),
        2002 => (0x88, 2, 0x101),
        2003 => (0xa4, 2, 0x10c),
        2007 => (0xb7, 5, 0x112),
        _ => panic!("unsupported Word version {year}"),
    };
    let tail = 0x9a + 8 * usize::from(pairs);
    let mut fib = vec![0; tail + 2 + 2 * usize::from(words)];
    fib[..4].copy_from_slice(&[0xec, 0xa5, 0xc1, 0]);
    fib[0x20] = 14;
    fib[0x3e] = 22;
    fib[0x98] = pairs;
    fib[tail..tail + 2].copy_from_slice(&words.to_le_bytes());
    if words != 0 {
        fib[tail + 2..tail + 4].copy_from_slice(&version.to_le_bytes());
    }
    if year == 2007 {
        // After skipping the first byte, stock attempts one read past EOF.
        let eof = u32::try_from(fib.len()).unwrap();
        fib[0x118..0x11c].copy_from_slice(&eof.to_le_bytes());
        fib[0x11c] = 2;
    } else {
        fib[0x11a] = 1;
        fib[0x11c] = 1;
    }
    fib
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

pub fn workbook_with_picture(image: &[u8]) -> io::Result<Vec<u8>> {
    compound(&[("/Workbook", &picture_workbook(&[image]))])
}

pub fn picture_sheets(image: &[u8], count: usize) -> Vec<u8> {
    // Repeat the empty worksheet with a distinct BOUNDSHEET name and offset per copy.
    let names = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz._";
    assert!((1..=names.len()).contains(&count));
    let mut workbook = picture_workbook(&[image]);
    let sheet = workbook.split_off(workbook.len() - 24);
    let mut entry = workbook[20..33].to_vec();
    let mut offset = workbook.len() + (count - 1) * entry.len();
    let mut directory = Vec::new();
    for &name in &names[..count] {
        entry[4..8].copy_from_slice(&u32::try_from(offset).unwrap().to_le_bytes());
        entry[12] = name;
        directory.extend_from_slice(&entry);
        offset += sheet.len();
    }
    workbook.splice(20..33, directory);
    workbook.extend(sheet.repeat(count));
    workbook
}

pub fn picture_workbook(images: &[&[u8]]) -> Vec<u8> {
    fn art(kind: u16, flags: u16, data: &[u8]) -> Vec<u8> {
        let mut bytes = flags.to_le_bytes().to_vec();
        bytes.extend(kind.to_le_bytes());
        bytes.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
        bytes.extend(data);
        bytes
    }

    let mut entries = Vec::new();
    for image in images {
        // Inline JPEG with one identifier and a bitmap tag.
        let mut bitmap = vec![0; 16];
        bitmap.push(255);
        bitmap.extend_from_slice(image);
        let blip = art(0xf01d, 0x46a0, &bitmap);
        let mut entry = vec![0; 36];
        entry[..2].fill(5);
        entry[20..24].copy_from_slice(&u32::try_from(blip.len()).unwrap().to_le_bytes());
        entry[24] = 1;
        entry.extend(blip);
        entries.extend(art(0xf007, 0x52, &entry));
    }
    let count = u16::try_from(images.len()).unwrap();
    let store = art(0xf001, count << 4 | 15, &entries);
    let group = art(0xf000, 15, &store);
    assert!(group.len() <= 8224);
    let mut drawing = 0xebu16.to_le_bytes().to_vec();
    drawing.extend(u16::try_from(group.len()).unwrap().to_le_bytes());
    drawing.extend(group);

    // Insert the drawing before the globals EOF and update the worksheet offset.
    let mut workbook = ordinary_workbook();
    let sheet = 37 + u32::try_from(drawing.len()).unwrap();
    workbook[24..28].copy_from_slice(&sheet.to_le_bytes());
    workbook.splice(33..33, drawing);
    workbook
}
