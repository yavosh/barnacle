//! Decode ASPack 2.12 blocks using the code lengths and distance tables in its stub.
use super::{ChildSink, Handling, Pe, rebuild, u32_at};
use std::io;

struct Bits<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl Bits<'_> {
    fn read(&mut self, width: u8) -> Option<usize> {
        if width > 24 {
            return None;
        }
        let mut value = 0;
        for _ in 0..width {
            let byte = *self.bytes.get(self.position / 8)?;
            value = (value << 1) | usize::from((byte >> (7 - self.position % 8)) & 1);
            self.position += 1;
        }
        Some(value)
    }
}

struct Huffman {
    count: [usize; 16],
    symbols: Vec<usize>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Option<Self> {
        let mut count = [0; 16];
        for &len in lengths.iter().filter(|&&len| len != 0) {
            *count.get_mut(usize::from(len))? += 1;
        }
        let mut free = 1usize;
        let mut symbols = Vec::with_capacity(lengths.len());
        for (len, &n) in count.iter().enumerate().skip(1) {
            free = (2 * free).checked_sub(n)?;
            symbols.extend((0..lengths.len()).filter(|&i| usize::from(lengths[i]) == len));
        }
        (free == 0).then_some(Self { count, symbols })
    }

    fn symbol(&self, bits: &mut Bits<'_>) -> Option<usize> {
        let mut code = 0usize;
        let mut offset = 0;
        for &n in &self.count[1..] {
            code = 2 * code + bits.read(1)?;
            if code < n {
                return self.symbols.get(offset + code).copied();
            }
            code -= n;
            offset += n;
        }
        None
    }
}

struct Tables {
    literal: Huffman,
    length: Huffman,
    distance: Huffman,
    coded_distance: bool,
}

impl Tables {
    fn read(bits: &mut Bits<'_>, lengths: &mut [u8; 757]) -> Option<Self> {
        if bits.read(1)? == 0 {
            lengths.fill(0);
        }
        let mut alphabet = [0; 19];
        for len in &mut alphabet {
            *len = bits.read(4)? as u8;
        }
        let codes = Huffman::new(&alphabet)?;
        let mut pos = 0;
        let mut previous = 0;
        while pos < lengths.len() {
            let (value, repeat) = match codes.symbol(bits)? {
                16 => (previous, 3 + bits.read(2)?),
                17 => (0, 3 + bits.read(3)?),
                18 => (0, 11 + bits.read(7)?),
                delta => ((lengths[pos] + delta as u8) & 15, 1),
            };
            let end = (pos + repeat).min(lengths.len());
            lengths[pos..end].fill(value);
            previous = value;
            pos = end;
        }
        Some(Self {
            literal: Huffman::new(&lengths[..721])?,
            length: Huffman::new(&lengths[721..749])?,
            distance: Huffman::new(&lengths[749..])?,
            coded_distance: lengths[749..].iter().any(|&width| width != 3),
        })
    }
}

struct Block<'a> {
    bits: Bits<'a>,
    lengths: [u8; 757],
    tables: Tables,
    history: [usize; 3],
    bases: [usize; 58],
    parameters: &'a [u8],
}

impl<'a> Block<'a> {
    fn new(input: &'a [u8], parameters: &'a [u8]) -> Option<Self> {
        let mut bits = Bits {
            bytes: input,
            position: 0,
        };
        let mut lengths = [0; 757];
        let tables = Tables::read(&mut bits, &mut lengths)?;
        let mut bases = [0; 58];
        let mut base = 0usize;
        for (slot, &width) in bases.iter_mut().zip(&parameters[56..114]) {
            *slot = base;
            if width > 24 {
                return None;
            }
            base = base.checked_add(1 << width)?;
        }
        Some(Self {
            bits,
            lengths,
            tables,
            history: [0; 3],
            bases,
            parameters,
        })
    }

    fn token(&mut self, out: &mut [u8], pos: usize) -> Option<usize> {
        let symbol = self.tables.literal.symbol(&mut self.bits)?;
        if symbol < 256 {
            out[pos] = symbol as u8;
            return Some(pos + 1);
        }
        if symbol == 720 {
            self.tables = Tables::read(&mut self.bits, &mut self.lengths)?;
            return Some(pos);
        }
        let slot = (symbol - 256) / 8;
        let mut len = 2 + symbol % 8;
        if len == 9 {
            let code = self.tables.length.symbol(&mut self.bits)?;
            let width = self.parameters[28 + code];
            if width > 8 {
                return None;
            }
            len += usize::from(self.parameters[code]) + self.bits.read(width)?;
        }
        let width = self.parameters[56 + slot];
        let extra = if width >= 3 && self.tables.coded_distance {
            (self.bits.read(width - 3)? << 3) + self.tables.distance.symbol(&mut self.bits)?
        } else {
            self.bits.read(width)?
        };
        let distance = self.bases[slot] + extra;
        if distance < 3 {
            self.history.swap(0, distance);
        } else {
            self.history.rotate_right(1);
            self.history[0] = distance - 3;
        }
        let back = self.history[0] + 1;
        let end = pos.checked_add(len)?;
        if back > pos || end > out.len() {
            return None;
        }
        for i in pos..end {
            out[i] = out[i - back];
        }
        Some(end)
    }
}

fn decode_block(out: &mut [u8], parameters: &[u8], sink: &mut dyn ChildSink) -> io::Result<bool> {
    let mut input = Vec::new();
    if input.try_reserve_exact(out.len()).is_err() {
        return Ok(false);
    }
    for chunk in out.chunks(65536) {
        sink.check()?;
        input.extend_from_slice(chunk);
    }
    let Some(mut block) = Block::new(&input, parameters) else {
        return Ok(false);
    };
    let mut pos = 0;
    while pos < out.len() {
        sink.check()?;
        for _ in 0..256 {
            let Some(next) = block.token(out, pos) else {
                return Ok(false);
            };
            pos = next;
            if pos == out.len() {
                break;
            }
        }
    }
    Ok(true)
}

fn restore_branches(bytes: &mut [u8], marker: u8, sink: &mut dyn ChildSink) -> io::Result<()> {
    let end = bytes.len().saturating_sub(6);
    let mut pos = 0;
    while pos < end {
        sink.check()?;
        let stop = (pos + 65536).min(end);
        while pos < stop {
            if matches!(bytes[pos], 0xe8 | 0xe9) && bytes[pos + 1] == marker {
                let operand = &mut bytes[pos + 1..pos + 5];
                let target = u32::from_le_bytes((&*operand).try_into().unwrap()) >> 8;
                operand.copy_from_slice(&target.wrapping_sub(pos as u32).to_le_bytes());
                pos += 4;
            }
            pos += 1;
        }
    }
    Ok(())
}

pub(super) fn extract(pe: &Pe<'_>, sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let count = pe.sections.len();
    let stub_section = &pe.sections[count - 2];
    let stub_rva = u32_at(stub_section, 12).unwrap();
    let Some(stub) = pe.raw(stub_section) else {
        return Ok(Handling::Unrecognized);
    };
    if stub_rva.checked_add(1) != Some(pe.entry)
        || !stub
            .get(1..)
            .is_some_and(|s| s.starts_with(b"\x60\xe8\x03\0\0\0\xe9\xeb"))
        || stub.get(0x3ba..0x3c0) != Some(b"\x68\0\0\0\0\xc3")
    {
        return Ok(Handling::Unrecognized);
    }
    if count <= 2 || u32_at(&pe.sections[count - 1], 16) != Some(0) {
        return Ok(Handling::Incomplete);
    }
    let Some(parameters) = stub.get(0x6d6..0x748) else {
        return Ok(Handling::Incomplete);
    };
    let entry = u32_at(stub, 0x39b).unwrap();
    let marker = stub[0x148];
    let mut size = 0;
    for section in pe.sections {
        let Some(end) = u32_at(section, 8)
            .and_then(|n| n.checked_next_multiple_of(4096))
            .and_then(|n| n.checked_add(u32_at(section, 12)?))
        else {
            return Ok(Handling::Incomplete);
        };
        size = size.max(end);
    }
    if sink.skip_declared_size(u64::from(size)) {
        return Ok(Handling::Complete);
    }
    if size > 1 << 29 {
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
    for section in pe.sections {
        let Some(raw) = pe.raw(section) else {
            return Ok(Handling::Incomplete);
        };
        let rva = u32_at(section, 12).unwrap() as usize;
        let Some(dest) = image.get_mut(rva..).and_then(|s| s.get_mut(..raw.len())) else {
            return Ok(Handling::Incomplete);
        };
        for (dst, src) in dest.chunks_mut(65536).zip(raw.chunks(65536)) {
            sink.check()?;
            dst.copy_from_slice(src);
        }
    }
    let mut first = true;
    let mut expanded = 0usize;
    let mut records = stub[0x57c..].as_chunks::<8>().0.iter();
    loop {
        sink.check()?;
        let Some(record) = records.next() else {
            return Ok(Handling::Incomplete);
        };
        let rva = u32_at(record, 0).unwrap() as usize;
        if rva == 0 {
            break;
        }
        let len = u32_at(record, 4).unwrap() as usize;
        if len == 0 || len > image.len() - expanded {
            return Ok(Handling::Incomplete);
        }
        expanded += len;
        let Some(out) = image.get_mut(rva..).and_then(|s| s.get_mut(..len)) else {
            return Ok(Handling::Incomplete);
        };
        if !decode_block(out, parameters, sink)? {
            return Ok(Handling::Incomplete);
        }
        if first {
            restore_branches(out, marker, sink)?;
            first = false;
        }
    }
    let mut sections = Vec::new();
    for section in &pe.sections[..count - 2] {
        let rva = u32_at(section, 12).unwrap();
        let virtual_size = u32_at(section, 8)
            .unwrap()
            .checked_next_multiple_of(4096)
            .unwrap();
        let data = &image[rva as usize..(rva + virtual_size) as usize];
        sections.push(rebuild::Section {
            rva,
            virtual_size,
            data,
        });
    }
    let base = u32_at(pe.file, pe.header + 52).unwrap();
    rebuild::scan(&sections, base, entry, (0, 0), sink)
}
