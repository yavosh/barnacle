//! Unpack qualified UPX NRV2B, NRV2D, and NRV2E PE32 files and rebuild them as stock does.
//! Other UPX versions, methods, stubs, and PE32+ files stay unrecognized.
use super::{ChildSink, Handling};
use std::io;

// Qualified releases write a five-byte version label before the 32-byte pack header.
// The header starts with its magic, format version 13, and format 9 (Win32 PE).
const VERSION_LABEL_SIZE: usize = 5;
const PACK_HEADER: &[u8] = b"UPX!\x0d\x09";
const PACK_HEADER_SIZE: usize = 32;
const ALIGNMENT: u32 = 0x1000;
// Stock read UPX1 from offset 0x200 when its raw pointer was 0x201.
// The tests verify only this file alignment and raw pointers aligned to it.
const FILE_ALIGNMENT: u32 = 0x200;
// Stock writes the first section at offset 0x1000 and each later section right after it.
const FIRST_SECTION: usize = 0x1000;
// Stock's fallback path decoded newer releases at this offset within UPX1.
const FALLBACK_STREAM_START: u32 = 0x15;
const CHECK_BLOCK: usize = 64 * 1024;

// Stock writes this DOS header and stub before the original PE header.
pub(super) const DOS_HEADER: &[u8; 0xd0] = b"\
    MZ\x90\0\x02\0\0\0\x04\0\x0f\0\xff\xff\0\0\xb0\0\0\0\0\0\0\0@\0\x1a\0\0\0\0\0\
    \0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\xd0\0\0\0\
    \x0e\x1f\xb4\x09\xba\x0d\0\xcd\x21\xb4\x4c\xcd\x21\
    This file was created by ClamAV for internal use and should not be run.\r\n\
    ClamAV - A GPL virus scanner - http://www.clamav.net\r\n$\0\0\0";

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn aligned(size: u32) -> u64 {
    u64::from(size).next_multiple_of(ALIGNMENT.into())
}

pub(super) fn extract(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let Some(packed) = Packed::recognize(bytes) else {
        return Ok(Handling::Unrecognized);
    };
    // Stock checks its decompression buffer against the limits before it decodes.
    if sink.skip_declared_size(packed.buffer) {
        return Ok(Handling::Complete);
    }
    let limit = sink.remaining();
    let Some(image) = packed.unpack(limit, &mut || sink.check())? else {
        return Ok(Handling::Incomplete);
    };
    Ok(if sink.child_bytes(&image, None)? {
        Handling::Stopped
    } else {
        Handling::Complete
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Method {
    Nrv2b,
    Nrv2d,
    Nrv2e,
}

struct Section {
    size: u32,
    rva: u32,
    raw_size: u32,
    raw: u32,
}

impl Section {
    fn read(table: &[u8], at: usize) -> Option<Self> {
        Some(Self {
            size: le32(table, at + 8)?,
            rva: le32(table, at + 12)?,
            raw_size: le32(table, at + 16)?,
            raw: le32(table, at + 20)?,
        })
    }

    fn raw_bytes<'a>(&self, bytes: &'a [u8], delta: u32, size: u32) -> Option<&'a [u8]> {
        if delta.checked_add(size)? > self.raw_size {
            return None;
        }
        let start = (self.raw as usize).checked_add(delta as usize)?;
        bytes.get(start..start.checked_add(size as usize)?)
    }
}

struct Packed<'a> {
    method: Method,
    stream_at_expected_offset: bool,
    stream: &'a [u8],
    // The stream and the rest of the file. Stock reads the rest of UPX1.
    // A longer input only lets more decoders reach an end marker.
    rest: &'a [u8],
    unpacked: usize,
    buffer: u64,
    rva: usize,
}

impl<'a> Packed<'a> {
    fn recognize(bytes: &'a [u8]) -> Option<Self> {
        let header = bytes.get(le32(bytes, 0x3c)? as usize..)?;
        let optional = header.get(24..)?;
        if !bytes.starts_with(b"MZ")
            || !header.starts_with(b"PE\0\0")
            || le16(header, 4)? != 0x14c
            || le16(header, 6)? < 2
            || le16(optional, 0)? != 0x10b
            || le32(optional, 32)? != ALIGNMENT
            || le32(optional, 36)? != FILE_ALIGNMENT
        {
            return None;
        }
        let entry = le32(optional, 16)?;
        let image_base = le32(optional, 28)?;
        let table = 24 + le16(header, 20)? as usize;
        let upx0 = Section::read(header, table)?;
        let upx1 = Section::read(header, table + 40)?;
        if upx0.raw_size != 0
            || upx0.size == 0
            || upx1.raw_size == 0
            || upx1.size == 0
            || upx1.raw % FILE_ALIGNMENT != 0
        {
            return None;
        }
        // The stub starts with pushad, mov esi, stream and lea edi, [esi + disp].
        let stub = if entry == 0 {
            // yC clears the entry RVA. Stock tries NRV2B at the start of UPX1.
            // Verify the UPX 3.01 loader at the aligned end of the declared stream.
            let offset = upx1.raw as usize;
            let pack = bytes.get(offset.checked_sub(PACK_HEADER_SIZE)?..offset)?;
            let label = offset.checked_sub(PACK_HEADER_SIZE + VERSION_LABEL_SIZE)?;
            if bytes.get(label..label + VERSION_LABEL_SIZE)? != b"3.01\0"
                || !pack.starts_with(PACK_HEADER)
                || pack.get(6)? != &2
            {
                return None;
            }
            le32(pack, 20)?.checked_next_multiple_of(16)?
        } else {
            entry.checked_sub(upx1.rva)?
        };
        let code = upx1.raw_bytes(bytes, stub, 12)?;
        let esi = le32(code, 2)?;
        if code[..2] != [0x60, 0xbe]
            || code[6..8] != [0x8d, 0xbe]
            || esi.wrapping_add(le32(code, 8)?) != image_base.wrapping_add(upx0.rva)
        {
            return None;
        }
        let start = esi.checked_sub(image_base)?.checked_sub(upx1.rva)?;
        // The pack header ends where the compressed stream starts.
        let offset = (upx1.raw as usize).checked_add(start as usize)?;
        let pack = bytes.get(offset.checked_sub(PACK_HEADER_SIZE)?..offset)?;
        let version = bytes.get(
            offset.checked_sub(PACK_HEADER_SIZE + VERSION_LABEL_SIZE)?..offset - PACK_HEADER_SIZE,
        )?;
        if !pack.starts_with(PACK_HEADER) {
            return None;
        }
        let method = match pack[6] {
            2 => Method::Nrv2b,
            5 => Method::Nrv2d,
            8 => Method::Nrv2e,
            _ => return None,
        };
        let stream_at_expected_offset = match (version, method, start) {
            (b"3.01\0", Method::Nrv2b, 0) | (b"4.24\0", _, 0) => true,
            (b"3.96\0" | b"4.24\0" | b"5.31\0", _, _) => start == FALLBACK_STREAM_START,
            _ => return None,
        };
        Some(Self {
            method,
            stream_at_expected_offset,
            stream: upx1.raw_bytes(bytes, start, le32(pack, 20)?)?,
            rest: bytes.get(offset..)?,
            unpacked: le32(pack, 16)? as usize,
            // Stock rounds each section size up before it sizes its decompression buffer.
            buffer: aligned(upx0.size) + aligned(upx1.size),
            rva: upx0.rva as usize,
        })
    }

    /// Return the rebuilt image, or None when stock's result is uncertain.
    fn unpack(
        &self,
        limit: u64,
        check: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<Option<Vec<u8>>> {
        if self.rva != FIRST_SECTION
            || !self.stream_at_expected_offset
            || self.unpacked as u64 > self.buffer
        {
            return Ok(None);
        }
        let Ok(buffer) = usize::try_from(self.buffer) else {
            return Ok(None);
        };
        for method in [Method::Nrv2b, Method::Nrv2d, Method::Nrv2e] {
            // Stock ignores the declared sizes. It tries a recognized stub's decoder
            // first, then the others, and keeps the first one that reaches its end
            // marker. Another such decoder makes its choice uncertain.
            if method != self.method && ends(method, self.rest, buffer, check)? {
                return Ok(None);
            }
        }
        // Keep room for the headers below UPX0, so the image reuses this buffer.
        let Some(data) = decode(self.method, self.stream, self.unpacked, self.rva, check)? else {
            return Ok(None);
        };
        Ok(rebuild(data, self.rva, limit))
    }
}

// UPX stores the original PE header after the image. Stock uses the last
// "PE\0\0" in the decompressed data. The tests verify only contiguous sections
// from UPX0's RVA. There, stock's sequential layout matches the RVA layout.
fn rebuild(mut data: Vec<u8>, rva: usize, limit: u64) -> Option<Vec<u8>> {
    let at = memchr::memmem::rfind(&data, b"PE\0\0")?;
    let header = &data[at..];
    let count = le16(header, 6)? as usize;
    let header = header.get(..24 + 0xe0 + 40 * count)?;
    let size = le32(header, 24 + 56)?;
    let end = DOS_HEADER.len() + header.len();
    if le16(header, 4)? != 0x14c
        || le16(header, 20)? != 0xe0
        || le16(header, 24)? != 0x10b
        || count == 0
        || le32(header, 24 + 32)? != ALIGNMENT
        || end > rva
        || u64::from(size) > limit
    {
        return None;
    }
    let mut image_end = rva as u64;
    for section in header[24 + 0xe0..].as_chunks::<40>().0 {
        let virtual_size = le32(section, 8)?;
        if virtual_size == 0 || u64::from(le32(section, 12)?) != image_end {
            return None;
        }
        image_end += aligned(virtual_size);
    }
    if image_end != u64::from(size) || image_end > (rva + at) as u64 {
        return None;
    }
    let header = header.to_vec();
    let size = size as usize;
    // The stored header lies past the image. Move the image to UPX0's RVA in place.
    data.resize(size, 0);
    data.copy_within(..size - rva, rva);
    data[..DOS_HEADER.len()].copy_from_slice(DOS_HEADER);
    data[end..rva].fill(0);
    let pe = &mut data[DOS_HEADER.len()..end];
    pe.copy_from_slice(&header);
    // Stock stamps "CLAM" as the time and maps each section at its RVA.
    pe[8..12].copy_from_slice(b"CLAM");
    pe[24 + 36..24 + 40].copy_from_slice(&ALIGNMENT.to_le_bytes());
    for section in pe[24 + 0xe0..].as_chunks_mut::<40>().0 {
        // Each aligned section ends inside the image, so its size fits in 32 bits.
        let size = (aligned(le32(section, 8)?) as u32).to_le_bytes();
        section[8..12].copy_from_slice(&size);
        section[16..20].copy_from_slice(&size);
        section.copy_within(12..16, 20);
    }
    Some(data)
}

struct Bits<'a> {
    input: &'a [u8],
    pos: usize,
    word: u32,
    count: u32,
}

impl Bits<'_> {
    // Control bits come from little-endian 32-bit words, most significant bit first.
    fn bit(&mut self) -> Option<u32> {
        if self.count == 0 {
            self.word = le32(self.input, self.pos)?;
            self.pos += 4;
            self.count = 32;
        }
        self.count -= 1;
        Some((self.word >> self.count) & 1)
    }

    fn byte(&mut self) -> Option<u8> {
        let byte = *self.input.get(self.pos)?;
        self.pos += 1;
        Some(byte)
    }

    // Each value bit is followed by a stop bit. Overflow marks a corrupt stream.
    fn gamma(&mut self, mut value: u32) -> Option<u32> {
        loop {
            value = value.checked_mul(2)? | self.bit()?;
            if self.bit()? == 1 {
                return Some(value);
            }
        }
    }
}

struct Decoder<'a> {
    method: Method,
    bits: Bits<'a>,
    // None when only the output length matters.
    out: Option<Vec<u8>>,
    len: usize,
    size: usize,
    last: u32,
}

enum Step {
    Literal(u8),
    Match { distance: usize, count: usize },
    End,
}

impl<'a> Decoder<'a> {
    fn new(method: Method, input: &'a [u8], size: usize, out: Option<Vec<u8>>) -> Self {
        Self {
            method,
            bits: Bits {
                input,
                pos: 0,
                word: 0,
                count: 0,
            },
            out,
            len: 0,
            size,
            last: 1,
        }
    }

    /// Decode until the end marker. Return false for a corrupt stream.
    fn run(&mut self, check: &mut dyn FnMut() -> io::Result<()>) -> io::Result<bool> {
        let mut next_check = 0;
        loop {
            if self.len >= next_check {
                check()?;
                next_check = self.len.saturating_add(CHECK_BLOCK);
            }
            match self.step() {
                Some(Step::Literal(byte)) => {
                    if let Some(out) = &mut self.out {
                        out.push(byte);
                    }
                    self.len += 1;
                }
                Some(Step::Match { distance, count }) => {
                    if let Some(out) = &mut self.out {
                        copy_match(out, distance, count, &mut next_check, check)?;
                    }
                    self.len += count;
                }
                Some(Step::End) => return Ok(true),
                None => return Ok(false),
            }
        }
    }

    /// Read one token and validate its output bounds.
    fn step(&mut self) -> Option<Step> {
        let nrv2b = self.method == Method::Nrv2b;
        let bits = &mut self.bits;
        if bits.bit()? == 1 {
            let byte = bits.byte()?;
            if self.len == self.size {
                return None;
            }
            return Some(Step::Literal(byte));
        }
        let offset = if nrv2b {
            bits.gamma(1)?
        } else {
            let mut value = 1u32;
            loop {
                value = value.checked_mul(2)? | bits.bit()?;
                if bits.bit()? == 1 {
                    break value;
                }
                value = (value - 1).checked_mul(2)? | bits.bit()?;
            }
        };
        let (offset, low) = if offset == 2 {
            (self.last, if nrv2b { 0 } else { bits.bit()? })
        } else {
            let offset = (offset - 3).checked_mul(256)? | u32::from(bits.byte()?);
            if offset == u32::MAX {
                return Some(Step::End);
            }
            // NRV2D and NRV2E keep the inverted first length bit in the lowest offset bit.
            let (offset, low) = if nrv2b {
                (offset, 0)
            } else {
                (offset >> 1, !offset & 1)
            };
            self.last = offset + 1;
            (self.last, low)
        };
        // NRV2B reads its first length bit after the offset.
        let low = if nrv2b { bits.bit()? } else { low };
        let length = if self.method != Method::Nrv2e {
            match low * 2 + bits.bit()? {
                0 => bits.gamma(1)?.checked_add(2)?,
                length => length,
            }
        } else if low == 1 {
            1 + bits.bit()?
        } else if bits.bit()? == 1 {
            3 + bits.bit()?
        } else {
            bits.gamma(1)?.checked_add(3)?
        };
        let far = if nrv2b { 0xd00 } else { 0x500 };
        let count = (length as usize).checked_add(1 + usize::from(offset > far))?;
        let distance = offset as usize;
        if distance > self.len || count > self.size - self.len {
            return None;
        }
        Some(Step::Match { distance, count })
    }
}

fn copy_match(
    out: &mut Vec<u8>,
    distance: usize,
    count: usize,
    next_check: &mut usize,
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<()> {
    let end = out.len() + count;
    while out.len() < end {
        let chunk = end.min(*next_check) - out.len();
        let start = out.len() - distance;
        // A match may read bytes it appended earlier in the same chunk.
        for at in start..start + chunk {
            out.push(out[at]);
        }
        if out.len() < end {
            check()?;
            *next_check = out.len().saturating_add(CHECK_BLOCK);
        }
    }
    Ok(())
}

/// Decode exactly `size` bytes from the whole input.
/// The buffer reserves `spare` more bytes, so the caller can grow it in place.
/// Return None for a corrupt stream or a failed allocation.
fn decode(
    method: Method,
    input: &[u8],
    size: usize,
    spare: usize,
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    let Some(capacity) = size.checked_add(spare) else {
        return Ok(None);
    };
    if out.try_reserve_exact(capacity).is_err() {
        return Ok(None);
    }
    let mut decoder = Decoder::new(method, input, size, Some(out));
    if !decoder.run(check)? || decoder.len != size || decoder.bits.pos != input.len() {
        return Ok(None);
    }
    Ok(decoder.out)
}

/// Return whether the stream reaches its end marker within `size` output bytes.
/// The bits never depend on the output bytes, so this counts them without storing them.
fn ends(
    method: Method,
    input: &[u8],
    size: usize,
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<bool> {
    Decoder::new(method, input, size, None).run(check)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod standard_tests;
