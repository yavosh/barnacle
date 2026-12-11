use super::{ChildSink, Handling, Pe, rebuild, u32_at};
use std::io;

pub(super) fn extract(pe: &Pe<'_>, sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let [first, second] = pe.sections else {
        return Ok(Handling::Unrecognized);
    };
    let Some(raw) = pe.raw(second) else {
        return Ok(Handling::Unrecognized);
    };
    let rva = u32_at(first, 12).unwrap();
    let packed_rva = u32_at(second, 12).unwrap();
    let Some(entry) = pe
        .entry
        .checked_sub(packed_rva)
        .and_then(|v| raw.get(v as usize..))
    else {
        return Ok(Handling::Unrecognized);
    };
    if u32_at(first, 16) != Some(0) || entry.first() != Some(&0xe9) {
        return Ok(Handling::Unrecognized);
    }
    let Some(jump) = u32_at(entry, 1) else {
        return Ok(Handling::Unrecognized);
    };
    let stub_off = pe.entry.wrapping_add(jump).wrapping_add(5);
    if !matches!(stub_off, 0x154 | 0x158) {
        return Ok(Handling::Unrecognized);
    }
    let Some(stub) = pe.file.get(stub_off as usize..).and_then(|s| s.get(..0xb0)) else {
        return Ok(Handling::Incomplete);
    };
    if stub[0x7b] == 0xe8 {
        return Ok(Handling::Incomplete);
    }
    let base = u32_at(&pe.file[pe.header..], 52).unwrap();
    let Some(off) = u32_at(stub, 1).and_then(|v| v.checked_sub(base)?.checked_sub(packed_rva))
    else {
        return Ok(Handling::Incomplete);
    };
    // Stock takes the MEW descriptor only from the beginning of the populated section.
    if off == 0
        || !u32_at(second, 20)
            .unwrap()
            .checked_sub(4)
            .is_some_and(|end| off < end)
    {
        return Ok(Handling::Incomplete);
    }
    let Some(header) = raw.get(off as usize..) else {
        return Ok(Handling::Incomplete);
    };
    let Some(entry) = u32_at(header, 4).and_then(|v| v.checked_sub(base)) else {
        return Ok(Handling::Incomplete);
    };
    let Some(mut address) = u32_at(header, 8) else {
        return Ok(Handling::Incomplete);
    };
    let size = u32_at(first, 8).unwrap();
    let Some(total) = size.checked_add(u32_at(second, 8).unwrap()) else {
        return Ok(Handling::Incomplete);
    };
    if !size.is_multiple_of(4096)
        || !u32_at(second, 8).unwrap().is_multiple_of(4096)
        || u32_at(first, 12).unwrap().checked_add(size) != Some(packed_rva)
    {
        return Ok(Handling::Incomplete);
    }
    if sink.skip_declared_size(total.into()) {
        return Ok(Handling::Complete);
    }
    if total as usize > super::MAX_ALLOCATION {
        return Ok(Handling::Incomplete);
    }
    let mut source = &header[12..];
    let mut image = Vec::new();
    let mut ranges = Vec::new();
    loop {
        if ranges.len() >= 96 {
            return Ok(Handling::Incomplete);
        }
        let Some(start) = address
            .checked_sub(base)
            .and_then(|v| v.checked_sub(rva))
            .map(|v| v as usize)
        else {
            return Ok(Handling::Incomplete);
        };
        if start < image.len() || start >= size as usize {
            return Ok(Handling::Incomplete);
        }
        let section_start = image.len();
        while image.len() < start {
            sink.check()?;
            image.resize(start.min(image.len() + 65536), 0);
        }
        let Some(rest) = decode_stream(source, &mut image, size as usize, sink)? else {
            return Ok(Handling::Incomplete);
        };
        let end = image.len().next_multiple_of(4096);
        if end > size as usize {
            return Ok(Handling::Incomplete);
        }
        image.resize(end, 0);
        ranges.push(section_start..end);
        let Some(next) = u32_at(rest, 0) else {
            return Ok(Handling::Incomplete);
        };
        if next == 0 {
            break;
        }
        address = next;
        source = &rest[4..];
    }
    let sections = ranges
        .iter()
        .map(|r| rebuild::Section {
            rva: rva + r.start as u32,
            virtual_size: r.len() as u32,
            data: &image[r.clone()],
        })
        .collect::<Vec<_>>();
    rebuild::scan(&sections, base, entry, (0, 0), sink)
}

pub(super) fn decode_stream<'a>(
    source: &'a [u8],
    image: &mut Vec<u8>,
    max_size: usize,
    sink: &mut dyn ChildSink,
) -> io::Result<Option<&'a [u8]>> {
    let start = image.len();
    if start >= max_size {
        return Ok(None);
    }
    let Some(mut decoder) = Decoder::new(source) else {
        return Ok(None);
    };
    let Some(first) = decoder.byte() else {
        return Ok(None);
    };
    image.push(first);
    let mut next_check = start;
    loop {
        let Some(token) = decoder.token() else {
            return Ok(None);
        };
        match token {
            Token::End => break,
            Token::Byte(value) => {
                if image.len() >= max_size {
                    return Ok(None);
                }
                image.push(value);
            }
            Token::Copy(distance, len) => {
                if distance == 0 || distance > image.len() - start || len > max_size - image.len() {
                    return Ok(None);
                }
                for _ in 0..len {
                    if image.len() >= next_check {
                        sink.check()?;
                        next_check = image.len() + 16384;
                    }
                    image.push(image[image.len() - distance]);
                }
            }
        }
        if image.len() >= next_check {
            sink.check()?;
            next_check = image.len() + 16384;
        }
    }
    Ok(Some(decoder.data))
}

enum Token {
    Byte(u8),
    Copy(usize, usize),
    End,
}

struct Decoder<'a> {
    data: &'a [u8],
    bits: u8,
    left: u8,
    previous: usize,
    after_literal: bool,
}

impl<'a> Decoder<'a> {
    fn new(data: &'a [u8]) -> Option<Self> {
        (!data.is_empty()).then_some(Self {
            data,
            bits: 0,
            left: 0,
            previous: 0,
            after_literal: true,
        })
    }

    fn byte(&mut self) -> Option<u8> {
        let (b, rest) = self.data.split_first()?;
        self.data = rest;
        Some(*b)
    }

    fn bit(&mut self) -> Option<usize> {
        if self.left == 0 {
            self.bits = self.byte()?;
            self.left = 8;
        }
        let bit = self.bits >> 7;
        self.bits <<= 1;
        self.left -= 1;
        Some(bit.into())
    }

    fn number(&mut self) -> Option<usize> {
        let mut n = 1usize;
        loop {
            n = n.checked_mul(2)?.checked_add(self.bit()?)?;
            if self.bit()? == 0 {
                return Some(n);
            }
        }
    }

    fn token(&mut self) -> Option<Token> {
        if self.bit()? == 0 {
            self.after_literal = true;
            return Some(Token::Byte(self.byte()?));
        }
        if self.bit()? == 0 {
            let high = self
                .number()?
                .checked_sub(1 + usize::from(self.after_literal))?;
            self.after_literal = false;
            if high == 0 {
                return Some(Token::Copy(self.previous, self.number()?));
            }
            let distance = (high - 1)
                .checked_mul(256)?
                .checked_add(self.byte()? as usize)?;
            let extra = usize::from(distance >= 32000)
                + usize::from(distance >= 1280)
                + 2 * usize::from(distance <= 127);
            self.previous = distance;
            return Some(Token::Copy(distance, self.number()?.checked_add(extra)?));
        }
        if self.bit()? == 0 {
            let n = self.byte()? as usize;
            if n < 2 {
                return Some(Token::End);
            }
            self.after_literal = false;
            self.previous = n >> 1;
            return Some(Token::Copy(self.previous, 2 + (n & 1)));
        }
        self.after_literal = true;
        let mut d = 0;
        for _ in 0..4 {
            d = 2 * d + self.bit()?;
        }
        Some(if d == 0 {
            Token::Byte(0)
        } else {
            Token::Copy(d, 1)
        })
    }
}
