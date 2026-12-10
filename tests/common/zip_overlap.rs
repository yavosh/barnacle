/// A classic ZIP of stored members whose declared data runs past the next local header.
/// Each start places one local header. A repeated start gives an exact duplicate entry.
pub fn overlapping(starts: &[usize], span: usize) -> Vec<u8> {
    overlapping_with_flags(starts, span, 0)
}

/// Like `overlapping`, with general-purpose flags on every member.
/// The data-descriptor flag (8) leaves local sizes and checksums empty.
pub fn overlapping_with_flags(starts: &[usize], span: usize, flags: u16) -> Vec<u8> {
    let names: Vec<_> = (0..starts.len())
        .map(|index| format!("r{index}.txt"))
        .collect();
    let longest = names.iter().map(String::len).max().unwrap();
    let end = starts.iter().max().unwrap() + 30 + longest + span;
    let mut archive = b"ordinary receipt ".repeat(end / 17 + 1);
    archive.truncate(end);
    let local_size = if flags & 8 == 0 { span as u32 } else { 0 };
    for (&start, name) in starts.iter().zip(&names) {
        let mut local = b"PK\x03\x04\x14\0".to_vec();
        local.extend(flags.to_le_bytes());
        local.extend([0; 6]);
        local.extend([0; 4]);
        local.extend(local_size.to_le_bytes());
        local.extend(local_size.to_le_bytes());
        local.extend((name.len() as u16).to_le_bytes());
        local.extend([0; 2]);
        local.extend(name.as_bytes());
        archive[start..start + local.len()].copy_from_slice(&local);
    }
    // Member data contains later headers. Checksum from the last header backwards so each
    // member covers the final bytes of every header after it.
    let mut order: Vec<_> = starts.iter().zip(&names).collect();
    order.sort_by_key(|&(&start, _)| std::cmp::Reverse(start));
    let mut crcs = std::collections::HashMap::new();
    for (&start, name) in order {
        let data = start + 30 + name.len();
        let mut crc = flate2::Crc::new();
        crc.update(&archive[data..data + span]);
        if flags & 8 == 0 {
            archive[start + 14..start + 18].copy_from_slice(&crc.sum().to_le_bytes());
        }
        crcs.insert(start, crc.sum());
    }
    let mut directory = Vec::new();
    for (&start, name) in starts.iter().zip(&names) {
        let crc = crcs[&start];
        let mut central = b"PK\x01\x02\x14\0\x14\0".to_vec();
        central.extend(flags.to_le_bytes());
        central.extend([0; 6]);
        central.extend(crc.to_le_bytes());
        central.extend((span as u32).to_le_bytes());
        central.extend((span as u32).to_le_bytes());
        central.extend((name.len() as u16).to_le_bytes());
        central.extend([0; 12]);
        central.extend((start as u32).to_le_bytes());
        central.extend(name.as_bytes());
        directory.extend(central);
    }
    let directory_offset = archive.len() as u32;
    let count = (starts.len() as u16).to_le_bytes();
    archive.extend(&directory);
    archive.extend(b"PK\x05\x06\0\0\0\0");
    archive.extend(count);
    archive.extend(count);
    archive.extend((directory.len() as u32).to_le_bytes());
    archive.extend(directory_offset.to_le_bytes());
    archive.extend([0; 2]);
    archive
}

/// An end record after the real one. Stock reads its offset even without a central header.
pub fn trailing_end(archive: &[u8], directory_offset: u32) -> Vec<u8> {
    let mut bytes = archive.to_vec();
    bytes.extend(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    bytes.extend(46u32.to_le_bytes());
    bytes.extend(directory_offset.to_le_bytes());
    bytes.extend([0; 2]);
    bytes
}

/// The end record moved before the central directory, declaring `declared` records.
/// The last central record then ends at the end of the file.
pub fn end_before_directory(archive: &[u8], declared: u16) -> Vec<u8> {
    let end = archive.len() - 22;
    let directory = u32::from_le_bytes(archive[end + 16..end + 20].try_into().unwrap()) as usize;
    let mut bytes = archive[..directory].to_vec();
    bytes.extend(b"PK\x05\x06\0\0\0\0");
    bytes.extend(declared.to_le_bytes());
    bytes.extend(declared.to_le_bytes());
    bytes.extend(((end - directory) as u32).to_le_bytes());
    bytes.extend(((directory + 22) as u32).to_le_bytes());
    bytes.extend([0; 2]);
    bytes.extend(&archive[directory..end]);
    bytes
}
