use super::{ChildSink, Handling, put32, scan_child};
use std::io;

pub(super) struct Section<'a> {
    pub rva: u32,
    pub virtual_size: u32,
    pub data: &'a [u8],
}

/// Reconstruct the synthetic PE32 layout used when the packer discarded the original header.
pub(super) fn scan(
    sections: &[Section<'_>],
    base: u32,
    entry: u32,
    resources: (u32, u32),
    sink: &mut dyn ChildSink,
) -> io::Result<Handling> {
    if sections.is_empty() || sections.len() > 96 || sections[0].rva != 4096 {
        return Ok(Handling::Incomplete);
    }
    let header_size = (0x1c8 + sections.len() * 40).next_multiple_of(512);
    let mut image = vec![0u8; header_size];
    let (dos, h) = image.split_at_mut(0xd0);
    dos.copy_from_slice(super::super::upx::DOS_HEADER);
    h[..4].copy_from_slice(b"PE\0\0");
    h[4..6].copy_from_slice(&0x14cu16.to_le_bytes());
    h[6..8].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    h[8..12].copy_from_slice(b"CLAM");
    h[20..22].copy_from_slice(&224u16.to_le_bytes());
    h[22..24].copy_from_slice(&0x8f83u16.to_le_bytes());
    h[24..26].copy_from_slice(&0x10bu16.to_le_bytes());
    for (at, value) in [
        (28, 4096),
        (32, 4096),
        (40, entry),
        (44, 4096),
        (48, 4096),
        (52, base),
        (56, 4096),
        (60, 512),
        (64, 1),
        (72, 0xa0003),
        (84, header_size as u32),
        (92, 2),
        (96, 1 << 20),
        (100, 4096),
        (104, 1 << 20),
        (108, 4096),
        (116, 16),
        (136, resources.0),
        (140, resources.1),
    ] {
        put32(h, at, value).unwrap();
    }
    let mut virtual_size = (header_size as u32).next_multiple_of(4096);
    let mut raw = header_size;
    for (i, s) in sections.iter().enumerate() {
        let header = &mut h[248 + 40 * i..][..40];
        header[..7].copy_from_slice(format!(".clam{:02}", i + 1).as_bytes());
        let Ok(raw_len) = u32::try_from(s.data.len()) else {
            return Ok(Handling::Incomplete);
        };
        let Ok(raw_pos) = u32::try_from(raw) else {
            return Ok(Handling::Incomplete);
        };
        for (off, value) in [
            (8, s.virtual_size),
            (12, s.rva),
            (16, raw_len),
            (20, raw_pos),
            (36, u32::MAX),
        ] {
            put32(header, off, value).unwrap();
        }
        let Some(next) = s
            .virtual_size
            .checked_next_multiple_of(4096)
            .and_then(|len| virtual_size.checked_add(len))
        else {
            return Ok(Handling::Incomplete);
        };
        virtual_size = next;
        raw += s.data.len().next_multiple_of(512);
    }
    put32(h, 80, virtual_size).unwrap();
    if sink.skip_declared_size(raw as u64) {
        return Ok(Handling::Complete);
    }
    if raw > super::MAX_ALLOCATION || image.try_reserve_exact(raw - header_size).is_err() {
        return Ok(Handling::Incomplete);
    }
    for s in sections {
        for chunk in s.data.chunks(65536) {
            sink.check()?;
            image.extend_from_slice(chunk);
        }
        image.resize(image.len().next_multiple_of(512), 0);
    }
    scan_child(Some(image), sink)
}
