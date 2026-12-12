//! ZIP method 6 (PKWARE APPNOTE §5.3).
use std::io::{self, Read};

#[derive(Clone, Copy)]
struct Bits<'a> {
    input: &'a [u8],
    buffer: u16,
    available: u8,
}

impl Bits<'_> {
    fn take(&mut self, count: u8) -> Option<u16> {
        if self.available < count {
            let (&byte, rest) = self.input.split_first()?;
            self.input = rest;
            self.buffer |= u16::from(byte) << self.available;
            self.available += 8;
        }
        let value = self.buffer & ((1 << count) - 1);
        self.buffer >>= count;
        self.available -= count;
        Some(value)
    }
}

struct Tree {
    counts: [u16; 17],
    symbols: Vec<u8>,
}

impl Tree {
    fn read(input: &mut &[u8], size: usize) -> Option<Self> {
        let (&last, rest) = input.split_first()?;
        let (runs, rest) = rest.split_at_checked(usize::from(last) + 1)?;
        let mut lengths = Vec::with_capacity(size);
        let mut counts = [0; 17];
        for &run in runs {
            let width = (run & 15) + 1;
            let count = (run >> 4) + 1;
            let end = lengths.len() + usize::from(count);
            if end > size {
                return None;
            }
            lengths.resize(end, width);
            counts[usize::from(width)] += u16::from(count);
        }
        // Every possible 16-bit prefix must name exactly one leaf.
        let coverage: u32 = (1..=16).map(|w| u32::from(counts[w]) << (16 - w)).sum();
        if lengths.len() != size || coverage != 1 << 16 {
            return None;
        }
        let mut symbols: Vec<_> = (0..size).map(|i| i as u8).collect();
        symbols.sort_by_key(|&symbol| lengths[usize::from(symbol)]);
        *input = rest;
        Some(Self { counts, symbols })
    }

    fn symbol(&self, bits: &mut Bits<'_>) -> Option<u8> {
        let mut code = 0u32;
        let mut index = 0;
        for &count in &self.counts[1..] {
            // Implode assigns the largest code to the shortest, first symbol.
            code = 2 * code + u32::from(bits.take(1)? ^ 1);
            if code < u32::from(count) {
                return self.symbols.get(index + code as usize).copied();
            }
            code -= u32::from(count);
            index += usize::from(count);
        }
        None
    }
}

pub(super) struct Implode<'a> {
    compressed_size: usize,
    bits: Bits<'a>,
    literals: Option<Tree>,
    lengths: Tree,
    distances: Tree,
    low_bits: u8,
    window: Box<[u8; 8192]>,
    next: usize,
    distance: usize,
    copy: usize,
    remaining: u32,
}

impl<'a> Implode<'a> {
    pub(super) fn new(mut input: &'a [u8], flags: u16, size: u32) -> Option<Self> {
        let compressed_size = input.len();
        let literals = if flags & 4 != 0 {
            Some(Tree::read(&mut input, 256)?)
        } else {
            None
        };
        let lengths = Tree::read(&mut input, 64)?;
        let distances = Tree::read(&mut input, 64)?;
        Some(Self {
            compressed_size,
            bits: Bits {
                input,
                buffer: 0,
                available: 0,
            },
            literals,
            lengths,
            distances,
            low_bits: if flags & 2 == 0 { 6 } else { 7 },
            window: Box::new([0; 8192]),
            next: 0,
            distance: 0,
            copy: 0,
            remaining: size,
        })
    }

    pub(super) fn total_in(&self) -> u64 {
        (self.compressed_size - self.bits.input.len()) as u64
    }

    fn byte(&mut self) -> Option<u8> {
        if self.copy == 0 {
            if self.bits.take(1)? != 0 {
                return match &self.literals {
                    Some(tree) => tree.symbol(&mut self.bits),
                    None => Some(self.bits.take(8)? as u8),
                };
            }
            let low = self.bits.take(self.low_bits)?;
            let high = u16::from(self.distances.symbol(&mut self.bits)?);
            self.distance = usize::from((high << self.low_bits) | low) + 1;
            let length = usize::from(self.lengths.symbol(&mut self.bits)?);
            self.copy = length + 2 + usize::from(self.literals.is_some());
            if length == 63 {
                self.copy += usize::from(self.bits.take(8)?);
            }
        }
        self.copy -= 1;
        Some(self.window[(self.next + self.window.len() - self.distance) % self.window.len()])
    }
}

impl Read for Implode<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        // Yield to the scan budget and cancellation checks at least once per ZIP block.
        let n = out.len().min(self.remaining as usize).min(8192);
        for slot in &mut out[..n] {
            let byte = self.byte().ok_or(io::ErrorKind::UnexpectedEof)?;
            self.window[self.next] = byte;
            self.next = (self.next + 1) % self.window.len();
            *slot = byte;
        }
        self.remaining -= n as u32;
        if self.remaining == 0 {
            // Stock decodes to the end of the compressed span. A declared
            // size cannot cut a match short or hide another complete token.
            let mut padding = self.bits;
            let extra_literal = padding.take(1) == Some(1)
                && self
                    .literals
                    .as_ref()
                    .is_some_and(|tree| tree.symbol(&mut padding).is_some());
            if self.copy != 0 || !self.bits.input.is_empty() || extra_literal {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests;
