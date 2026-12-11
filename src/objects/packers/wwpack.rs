use super::{ChildSink, Handling, Pe, put32, scan_child, u16_at, u32_at};
use std::io;

pub(super) fn extract(pe: &Pe<'_>, sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let (last, sections) = pe.sections.split_last().unwrap();
    let Some(stub) = pe.raw(last) else {
        return Ok(Handling::Unrecognized);
    };
    if Some(pe.entry) != u32_at(last, 12)
        || !stub.starts_with(b"\x53\x55\x8b\xe8\x33\xdb\xeb")
        || stub.get(0x68..0x7b)
            != Some(b"\xe8\0\0\0\0\x58\x2d\x6d\0\0\0\x50\x60\x33\xc9\x50\x58\x50\x50")
    {
        return Ok(Handling::Unrecognized);
    }
    let Some(size) = sections
        .iter()
        .map(|s| u32_at(s, 12)?.checked_add(u32_at(s, 8)?.checked_next_multiple_of(4096)?))
        .try_fold(0, |end, next| Some(end.max(next?)))
    else {
        return Ok(Handling::Incomplete);
    };
    if sink.skip_declared_size(size.into()) {
        return Ok(Handling::Complete);
    }
    let Some(head) = pe.sections.iter().filter_map(|s| u32_at(s, 20)).min() else {
        return Ok(Handling::Incomplete);
    };
    if head == 0 || head > size || size as usize > super::MAX_ALLOCATION {
        return Ok(Handling::Incomplete);
    }
    let mut image = Vec::new();
    if image.try_reserve_exact(size as usize).is_err() {
        return Ok(Handling::Incomplete);
    }
    while image.len() < size as usize {
        sink.check()?;
        image.resize((image.len() + 65536).min(size as usize), 0);
    }
    let Some(headers) = pe.file.get(..head as usize) else {
        return Ok(Handling::Incomplete);
    };
    for (dst, src) in image[..headers.len()]
        .chunks_mut(65536)
        .zip(headers.chunks(65536))
    {
        sink.check()?;
        dst.copy_from_slice(src);
    }
    for s in sections {
        let start = u32_at(s, 12).unwrap() as usize;
        let Some(raw) = pe.raw(s) else {
            return Ok(Handling::Incomplete);
        };
        let Some(dest) = image.get_mut(start..).and_then(|b| b.get_mut(..raw.len())) else {
            return Ok(Handling::Incomplete);
        };
        for (src, dst) in raw.chunks(65536).zip(dest.chunks_mut(65536)) {
            sink.check()?;
            dst.copy_from_slice(src);
        }
    }

    let mut at = 0x2a1;
    let mut decoded_ranges = Vec::new();
    loop {
        sink.check()?;
        let Some(record) = stub.get(at..).and_then(|b| b.first_chunk::<17>()) else {
            return Ok(Handling::Incomplete);
        };
        let Some((start, end)) = compressed_range(record, pe.entry) else {
            return Ok(Handling::Incomplete);
        };
        // Each directory record describes a separate compressed region.
        if decoded_ranges.len() >= sections.len()
            || decoded_ranges
                .iter()
                .any(|&(first, last)| start < last && first < end)
        {
            return Ok(Handling::Incomplete);
        }
        let Some(data) = image.get_mut(start..end) else {
            return Ok(Handling::Incomplete);
        };
        let mut packed = Vec::with_capacity(data.len());
        for chunk in data.chunks_mut(65536) {
            sink.check()?;
            packed.extend_from_slice(chunk);
            chunk.fill(0xff);
        }
        let Some(mut stream) = Stream::new(&packed) else {
            return Ok(Handling::Incomplete);
        };
        let mut cursor = start;
        loop {
            let Some(token) = stream.token() else {
                return Ok(Handling::Incomplete);
            };
            match token {
                Token::End => break,
                Token::Literal(b) => {
                    let Some(dst) = image.get_mut(cursor) else {
                        return Ok(Handling::Incomplete);
                    };
                    *dst = b;
                    cursor += 1;
                }
                Token::Copy(distance, len) => {
                    if len == 0 || distance > cursor || cursor + len > image.len() {
                        return Ok(Handling::Incomplete);
                    }
                    for _ in 0..len {
                        image[cursor] = image[cursor - distance];
                        cursor += 1;
                    }
                }
            }
            if stream.next_check <= cursor {
                sink.check()?;
                stream.next_check = cursor + 16384;
            }
        }
        if decoded_ranges
            .iter()
            .any(|&(first, last)| start < last && first < cursor)
        {
            return Ok(Handling::Incomplete);
        }
        decoded_ranges.push((start, end.max(cursor)));
        if record[16] == 0 {
            break;
        }
        at += 17;
    }
    let child = (|| {
        let h = image.get_mut(pe.header..)?;
        h.get_mut(6..8)?
            .copy_from_slice(&(sections.len() as u16).to_le_bytes());
        put32(
            h,
            40,
            pe.entry
                .wrapping_add(0x299)
                .wrapping_add(u32_at(stub, 0x295)?),
        )?;
        let reduced =
            u32_at(h, 80)?.checked_sub(u32_at(last, 8)?.checked_next_multiple_of(4096)?)?;
        put32(h, 80, reduced)?;
        let table = 24 + usize::from(u16_at(h, 20)?);
        for (i, s) in sections.iter().enumerate() {
            let off = table + 40 * i;
            let vs = u32_at(s, 8)?.checked_next_multiple_of(4096)?;
            put32(h, off + 8, vs)?;
            put32(h, off + 16, vs)?;
            put32(h, off + 20, u32_at(s, 12)?)?;
        }
        h.get_mut(table + sections.len() * 40..)?
            .get_mut(..40)?
            .fill(0);
        Some(image)
    })();
    scan_child(child, sink)
}

fn compressed_range(rec: &[u8], rva: u32) -> Option<(usize, usize)> {
    let end = rva
        .checked_sub(u32_at(rec, 0)?)?
        .checked_add(u32_at(rec, 12)?)?
        .checked_add(4)?;
    let len = u32_at(rec, 8)?.checked_mul(4)?;
    (len != 0).then_some((end.checked_sub(len)? as usize, end as usize))
}

enum Token {
    Literal(u8),
    Copy(usize, usize),
    End,
}

struct Stream<'a> {
    unread: &'a [u8],
    bits: u32,
    left: usize,
    next_check: usize,
}

impl<'a> Stream<'a> {
    fn new(data: &'a [u8]) -> Option<Self> {
        Some(Self {
            bits: u32_at(data, 0)?,
            unread: data.get(4..)?,
            left: 32,
            next_check: 0,
        })
    }

    // Control words are little-endian. The decoder takes their highest bit first.
    // The following word is consumed immediately after the final bit of each word.
    fn read(&mut self, n: usize) -> Option<usize> {
        let mut value = 0;
        for _ in 0..n {
            value = (value << 1) | (self.bits >> 31) as usize;
            self.bits <<= 1;
            self.left -= 1;
            if self.left == 0 {
                self.bits = u32_at(self.unread, 0)?;
                self.unread = self.unread.get(4..)?;
                self.left = 32;
            }
        }
        Some(value)
    }

    fn token(&mut self) -> Option<Token> {
        if self.read(1)? == 0 {
            let (byte, rest) = self.unread.split_first()?;
            self.unread = rest;
            return Some(Token::Literal(*byte));
        }
        let kind = self.read(2)?;
        if kind == 3 {
            let group = self.read(2)?;
            let d = self.read([5, 6, 8, 9][group])?;
            return Some(if d == 511 {
                Token::End
            } else {
                Token::Copy([1, 33, 97, 353][group] + d, 2)
            });
        }
        let width = match self.read(3)? {
            n @ 0..=2 => n + 5,
            3 => 8 + self.read(1)?,
            4 => 10 + self.read(1)?,
            5 => 12,
            6 => 14,
            _ => 15,
        };
        let base = match width {
            14 => 0x1fe1,
            15 => 0x5fe1,
            _ => (1 << width) - 31,
        };
        let distance = base + self.read(width)?;
        let len = if kind == 0 {
            self.copy_len()?
        } else {
            kind + 2
        };
        Some(Token::Copy(distance, len))
    }

    fn copy_len(&mut self) -> Option<usize> {
        if self.read(1)? == 0 {
            return Some(5 + self.read(1)?);
        }
        let n = self.read(3)?;
        if n != 0 {
            return Some(6 + n);
        }
        let n = self.read(4)?;
        if n != 0 {
            return Some(13 + n);
        }
        for (width, base) in [(5, 29), (6, 61), (7, 125)] {
            if self.read(1)? != 0 {
                return Some(base + self.read(width)?);
            }
        }
        self.read(14)
    }
}
