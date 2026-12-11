use super::{ChildSink, Handling, Pe, rebuild, u32_at};
use std::io;

struct Section {
    rva: usize,
    raw_len: usize,
    virtual_size: usize,
}

struct Entry {
    encoded: u32,
    imports: usize,
    mangled: bool,
}

pub(super) fn extract(pe: &Pe<'_>, sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let last = pe.sections.last().unwrap();
    let last_rva = u32_at(last, 12).unwrap();
    let base = u32_at(&pe.file[pe.header..], 52).unwrap();
    let Some(stub) = pe.raw(last) else {
        return Ok(Handling::Unrecognized);
    };
    let Some(ep) = pe
        .entry
        .checked_sub(last_rva)
        .and_then(|d| stub.get(d as usize..))
    else {
        return Ok(Handling::Unrecognized);
    };
    if ep.len() < 200 || ep[0] != 0xb8 || u32_at(ep, 1) != last_rva.checked_add(base) {
        return Ok(Handling::Unrecognized);
    }
    if u32_at(ep, 128) == Some(0x163c988d) {
        return Ok(Handling::Incomplete);
    }
    let min = pe
        .sections
        .iter()
        .filter_map(|s| u32_at(s, 12))
        .min()
        .unwrap();
    let Some(end) = pe
        .sections
        .iter()
        .map(|s| u32_at(s, 12)?.checked_add(u32_at(s, 16)?))
        .try_fold(0, |v, next| Some(v.max(next?)))
    else {
        return Ok(Handling::Incomplete);
    };
    if min != 4096 || end <= min {
        return Ok(Handling::Incomplete);
    }
    if sink.skip_declared_size(u64::from(end - min)) {
        return Ok(Handling::Complete);
    }
    let mut image = Vec::new();
    if end as usize > super::MAX_ALLOCATION || image.try_reserve_exact(end as usize).is_err() {
        return Ok(Handling::Incomplete);
    }
    while image.len() < end as usize {
        sink.check()?;
        image.resize((image.len() + 65536).min(end as usize), 0);
    }
    for s in pe.sections {
        let start = u32_at(s, 12).unwrap() as usize;
        let Some(raw) = pe.raw(s) else {
            return Ok(Handling::Incomplete);
        };
        let Some(dst) = image.get_mut(start..).and_then(|b| b.get_mut(..raw.len())) else {
            return Ok(Handling::Incomplete);
        };
        for (src, dst) in raw.chunks(65536).zip(dst.chunks_mut(65536)) {
            sink.check()?;
            dst.copy_from_slice(src);
        }
    }
    let mut sections = Vec::new();
    let mut entry = None;
    let mut bottom = 0;
    let mut first = true;
    let mut table = last_rva as usize + 0x1b8;
    let mut work = 0usize;
    loop {
        sink.check()?;
        let Some(source) = u32_at(&image, table) else {
            return Ok(Handling::Incomplete);
        };
        if source == 0 {
            break;
        }
        let Some(second) = u32_at(&image, table + 4).map(|v| v as usize) else {
            return Ok(Handling::Incomplete);
        };
        let Some(third) = u32_at(&image, table + 8).map(|v| v as usize) else {
            return Ok(Handling::Incomplete);
        };
        if source >> 31 != 0 {
            let count = (source & 0x7fff_ffff) as usize * 4;
            if count == 0
                || second + 4 < count
                || third + 4 < count
                || second + 4 > image.len()
                || third + 4 > image.len()
            {
                return Ok(Handling::Incomplete);
            }
            bottom = third + 4;
            work = work.saturating_add(count);
            if work > image.len() * 2 {
                return Ok(Handling::Incomplete);
            }
            // Copy backwards when the destination overlaps later bytes of the source.
            let (src, dst) = (second + 4 - count, third + 4 - count);
            if dst > src {
                for high in (0..count).rev().step_by(65536) {
                    sink.check()?;
                    let low = (high + 1).saturating_sub(65536);
                    image.copy_within(src + low..src + high + 1, dst + low);
                }
            } else {
                for low in (0..count).step_by(65536) {
                    sink.check()?;
                    image.copy_within(src + low..src + (low + 65536).min(count), dst + low);
                }
            }
            first = true;
            table += 12;
            continue;
        }
        let (size, dst) = (second, third);
        if sections.len() >= 96 || size == 0 || dst + size > image.len() {
            return Ok(Handling::Incomplete);
        }
        work = work.saturating_add(size);
        if work > image.len() * 2 {
            return Ok(Handling::Incomplete);
        }
        let vsize = bottom.checked_sub(dst).filter(|n| *n != 0).unwrap_or(size);
        let Some(owner) = pe.sections.iter().find(|h| {
            let start = u32_at(*h, 12).unwrap() as usize;
            let vs = (u32_at(*h, 8).unwrap() as usize).next_multiple_of(4096);
            start <= dst && dst + vsize <= start + vs
        }) else {
            return Ok(Handling::Incomplete);
        };
        let rva = if first {
            u32_at(owner, 12).unwrap() as usize
        } else {
            dst
        };
        let mut section = Section {
            rva,
            raw_len: dst - rva + size,
            virtual_size: vsize,
        };
        if !decode(&mut image, source as usize, dst, size, sink)? {
            return Ok(Handling::Incomplete);
        }
        if let Some((length, stub_entry)) = trailer(&image[section.rva..dst + size]) {
            if entry.is_some() {
                return Ok(Handling::Incomplete);
            }
            section.raw_len -= length;
            entry = Some(stub_entry);
        }
        sections.push(section);
        table += 16;
        first = false;
    }
    let Some(entry) = entry else {
        return Ok(Handling::Incomplete);
    };
    let Some(ep) = entry.resolve(pe, &image, base, last_rva, sink)? else {
        return Ok(Handling::Incomplete);
    };
    sections.sort_by_key(|s| s.rva);
    for i in 1..sections.len() {
        let len = sections[i].rva - sections[i - 1].rva;
        if len < sections[i - 1].raw_len {
            return Ok(Handling::Incomplete);
        }
        sections[i - 1].virtual_size = len;
    }
    let sections = sections
        .iter()
        .map(|s| rebuild::Section {
            rva: s.rva as u32,
            virtual_size: s.virtual_size as u32,
            data: &image[s.rva..s.rva + s.raw_len],
        })
        .collect::<Vec<_>>();
    let h = &pe.file[pe.header..];
    let (Some(rrva), Some(rsize)) = (u32_at(h, 136), u32_at(h, 140)) else {
        return Ok(Handling::Incomplete);
    };
    rebuild::scan(&sections, base, ep, (rrva, rsize), sink)
}

fn trailer(section: &[u8]) -> Option<(usize, Entry)> {
    for length in [0x355, 0x38a] {
        let Some(stub) = section
            .len()
            .checked_sub(length)
            .and_then(|i| section.get(i..))
        else {
            continue;
        };
        if stub.get(0x54..0x5c)? != b"\x33\xc0\x5e\x64\x8b\x18\x8b\x1b" {
            continue;
        }
        let key = u32_at(stub, 7)? ^ 0x9d6661aa;
        if key != u32_at(stub, 11)? ^ 0xe908c483 {
            return None;
        }
        return Some((
            length,
            Entry {
                encoded: u32_at(stub, 15)? ^ key,
                imports: u32_at(stub, 0x121)? as usize,
                mangled: u32_at(stub, 0x1c0)? != 0x90909090,
            },
        ));
    }
    None
}

impl Entry {
    fn resolve(
        self,
        pe: &Pe<'_>,
        image: &[u8],
        base: u32,
        last_rva: u32,
        sink: &mut dyn ChildSink,
    ) -> io::Result<Option<u32>> {
        let mut thunk = self.imports;
        let mut decoded = self.encoded;
        let mut address = pe.entry.wrapping_add(5).wrapping_add(base);
        let mut skip = 0;
        let mut words = 0;
        loop {
            let Some(mut slot) = u32_at(image, thunk).map(|n| n as usize) else {
                return Ok(None);
            };
            if slot == 0 {
                return Ok(Some(pe.entry.wrapping_add(5).wrapping_add(decoded)));
            }
            thunk += 4;
            loop {
                if words % 4096 == 0 {
                    sink.check()?;
                }
                words += 1;
                if words > image.len() / 4 {
                    return Ok(None);
                }
                let Some(import) = u32_at(image, slot) else {
                    return Ok(None);
                };
                if import == 0 {
                    break;
                }
                slot += 4;
                let api = if import >> 31 == 0 && self.mangled {
                    if skip == 0 {
                        let a = address;
                        address = address.wrapping_add(5);
                        skip = address & 7;
                        a
                    } else {
                        skip -= 1;
                        0xbff01337
                    }
                } else {
                    0xbff01337
                };
                decoded = decoded
                    .wrapping_sub(
                        u32::from(api > last_rva.wrapping_add(base)) + u32::from(api < address),
                    )
                    .rotate_right(3);
            }
        }
    }
}

struct Bits {
    source: usize,
    bits: u8,
    left: u8,
}

impl Bits {
    fn byte(&mut self, data: &[u8]) -> Option<u8> {
        let b = *data.get(self.source)?;
        self.source += 1;
        Some(b)
    }
    fn bit(&mut self, data: &[u8]) -> Option<usize> {
        if self.left == 0 {
            self.bits = self.byte(data)?;
            self.left = 8;
        }
        let n = self.bits >> 7;
        self.bits <<= 1;
        self.left -= 1;
        Some(n.into())
    }
    fn number(&mut self, data: &[u8]) -> Option<usize> {
        let mut n = 1usize;
        loop {
            n = n.checked_mul(2)?.checked_add(self.bit(data)?)?;
            if self.bit(data)? == 0 {
                return Some(n);
            }
        }
    }
    fn take(&mut self, data: &[u8], n: usize) -> Option<usize> {
        let mut value = 0;
        for _ in 0..n {
            value = (value << 1) + self.bit(data)?;
        }
        Some(value)
    }
}

fn decode(
    data: &mut [u8],
    source: usize,
    start: usize,
    size: usize,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    let mut bits = Bits {
        source,
        bits: 0,
        left: 0,
    };
    let Some(first) = bits.byte(data) else {
        return Ok(false);
    };
    data[start] = first;
    let (width, first_limit, second_limit) = match size {
        0..65536 => (5, 0x3a0, 0x3fa0),
        65536..262144 => (7, 0x680, 0x7e80),
        _ => (8, 0x500, 0x7d00),
    };
    let end = start + size;
    let mut pos = start + 1;
    let mut distance = 0;
    let mut next = pos;
    while pos < end {
        if pos >= next {
            sink.check()?;
            next = pos + 16384;
        }
        let Some(control) = bits.bit(data) else {
            return Ok(false);
        };
        if control == 0 {
            let Some(b) = bits.byte(data) else {
                return Ok(false);
            };
            data[pos] = b ^ (end - pos) as u8;
            pos += 1;
        } else {
            let Some(group) = bits.number(data) else {
                return Ok(false);
            };
            let extra = if group >= 3 {
                let Some(d) = (group - 3)
                    .checked_mul(1 << width)
                    .and_then(|n| n.checked_add(bits.take(data, width)?)?.checked_add(1))
                else {
                    return Ok(false);
                };
                distance = d;
                1 + usize::from(d > first_limit) + usize::from(d > second_limit)
            } else {
                0
            };
            let Some(mut length) = bits.take(data, 2) else {
                return Ok(false);
            };
            if length == 0 {
                let Some(n) = bits.number(data).and_then(|n| n.checked_add(2)) else {
                    return Ok(false);
                };
                length = n;
            }
            let Some(length) = length.checked_add(extra) else {
                return Ok(false);
            };
            if distance == 0 || distance > pos || length > end - pos {
                return Ok(false);
            }
            for _ in 0..length {
                if pos >= next {
                    sink.check()?;
                    next = pos + 16384;
                }
                data[pos] = data[pos - distance];
                pos += 1;
            }
        }
    }
    Ok(true)
}
