/// A classic ZIP of stored members whose declared data runs past the next local header.
/// Each start places one local header. A repeated start gives an exact duplicate entry.
pub fn overlapping(starts: &[usize], span: usize) -> Vec<u8> {
    let end = starts.iter().max().unwrap() + 36 + span;
    let mut archive = b"ordinary receipt ".repeat(end / 17 + 1);
    archive.truncate(end);
    let names: Vec<_> = (0..starts.len())
        .map(|index| format!("r{index}.txt"))
        .collect();
    for (&start, name) in starts.iter().zip(&names) {
        let mut local = b"PK\x03\x04\x14\0\0\0\0\0\0\0\0\0".to_vec();
        local.extend([0; 4]);
        local.extend((span as u32).to_le_bytes());
        local.extend((span as u32).to_le_bytes());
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
        archive[start + 14..start + 18].copy_from_slice(&crc.sum().to_le_bytes());
        crcs.insert(start, crc.sum());
    }
    let mut directory = Vec::new();
    for (&start, name) in starts.iter().zip(&names) {
        let crc = crcs[&start];
        let mut central = b"PK\x01\x02\x14\0\x14\0\0\0\0\0\0\0\0\0".to_vec();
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
