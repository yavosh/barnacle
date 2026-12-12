//! Identify ordinary records that can proceed directly to the reference raw-stream pass.
use super::{ChildSink, Document, Input, Inventory, Stage, StageOutcome, Stream};
use std::collections::HashSet;
use std::io::{self, Read, Seek, SeekFrom};

pub(super) enum Kind {
    Ordinary,
    Unverified,
    ModernWord { excluded: bool },
    Pictures { verified: bool },
    Unsupported,
}

pub(super) fn is_workbook(entry: &Stream) -> bool {
    entry.name.eq_ignore_ascii_case("book") || entry.name.eq_ignore_ascii_case("workbook")
}

fn plain_text(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| matches!(b, b' '..=b'~' | b'\r' | b'\n' | b'\t'))
}

// cli_vba_readdir first reads the entire 34-byte header. Its project marker
// starts with a non-ASCII byte. Limit this exclusion to complete plain text.
pub(super) fn plain_project(
    doc: &mut Document,
    directory: &Inventory,
    entry: &Stream,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    const HEADER_SIZE: u64 = 2 + 4 + 28;
    let mut input = Input::open(doc, directory, entry)?;
    if input.len() != entry.size || input.len() < HEADER_SIZE {
        return Ok(false);
    }
    let mut block = [0; 8192];
    let mut remaining = input.len();
    while remaining > 0 {
        sink.check()?;
        let n = remaining.min(block.len() as u64) as usize;
        input.read_exact(&mut block[..n])?;
        if !plain_text(&block[..n]) {
            return Ok(false);
        }
        remaining -= n as u64;
    }
    Ok(true)
}

// ClamAV 1.4.3 scanners.c:1631 discards a rejected directory before scanning
// its report. Check the complete plain stream before counting reads.
pub(super) fn directory_reader_excluded(
    doc: &mut Document,
    directory: &Inventory,
    entry: &Stream,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    const WINDOW: usize = 4096;
    let mut input = Input::open(doc, directory, entry)?;
    if input.len() != entry.size || !(6..WINDOW as u64).contains(&input.len()) {
        return Ok(false);
    }
    sink.check()?;
    let mut block = [0; WINDOW];
    let bytes = &mut block[..input.len() as usize];
    input.read_exact(bytes)?;
    if !plain_text(bytes) {
        return Ok(false);
    }

    // cli_vba_inflate (vba_extract.c:1625–1673) skips three bytes. Track
    // lengths only within its first window. Later windows add boundary reads.
    let mut position = 0usize;
    let mut data = &bytes[3..];
    while let Some((&flags, rest)) = data.split_first() {
        data = rest;
        for bit in 0..8 {
            if flags & (1 << bit) != 0 {
                let Some((token, rest)) = data.split_first_chunk::<2>() else {
                    // The reader requires a complete word here.
                    return Ok(true);
                };
                data = rest;
                // Stock reserves four distance bits, then one more above each power of two.
                let width = position.next_power_of_two().trailing_zeros().max(4);
                position += usize::from(u16::from_le_bytes(*token) & (u16::MAX >> width)) + 3;
            } else if let Some((_, rest)) = data.split_first() {
                data = rest;
                position += 1;
            }
            if position >= WINDOW {
                return Ok(false);
            }
        }
    }
    // vba_extract.c:462–487 requires a two-byte id and a four-byte size
    // before processing the first record. Empty output skips this check.
    if position < 6 {
        return Ok(position != 0);
    }
    // Only leading literals are known. Zero the unknown high bytes to get
    // a lower bound on the little-endian size without expanding any copies.
    let literals = &bytes[4..];
    let known = (bytes[3].trailing_zeros() as usize)
        .min(literals.len())
        .min(6);
    let Some(size) = literals[..known].get(2..) else {
        return Ok(false);
    };
    let mut minimum = [0; 4];
    minimum[..size.len()].copy_from_slice(size);
    Ok(u32::from_le_bytes(minimum) as usize > position - 6)
}

fn word_kind(mut data: Input<'_>, declared_size: u64) -> io::Result<Kind> {
    let mut header = [0; 0x120];
    let size = data.len().min(header.len() as u64) as usize;
    data.read_exact(&mut header[..size])?;
    let field = |at| u16::from_le_bytes([header[at], header[at + 1]]);
    let modern = header[..4] == [0xec, 0xa5, 0xc1, 0];
    if modern && (size < header.len() || field(10) & 0x8100 != 0) {
        return Ok(Kind::Unsupported); // Truncated, encrypted, or obfuscated.
    }
    if size < header.len() {
        return Ok(Kind::Unverified);
    }
    let macro_len = u32::from_le_bytes(header[0x11c..].try_into().unwrap());
    if macro_len == 0 {
        return Ok(if field(10) & 0x8100 == 0 {
            Kind::Ordinary
        } else {
            Kind::Unverified
        });
    }
    // Word 6 stores its WordBasic length at 0x11c. In Word 97 and later,
    // the same bytes are inside FibRgFcLcb. Validate the FIB before taking that path.
    if !modern || field(0x20) != 14 || field(0x3e) != 22 {
        return Ok(Kind::Unsupported);
    }
    // Stock also probes the legacy offset in modern documents. Keep a readable
    // macro candidate incomplete until that parser is supported.
    let macro_offset = u32::from_le_bytes(header[0x118..0x11c].try_into().unwrap());
    if u64::from(macro_offset) < data.len() {
        return Ok(Kind::Unsupported);
    }
    let pairs = field(0x98);
    let (version, words) = match pairs {
        0x5d => (0xc1, 0),
        0x6c => (0xd9, 2),
        0x88 => (0x101, 2),
        0xa4 => (0x10c, 2),
        0xb7 => (0x112, 5),
        _ => return Ok(Kind::Unsupported),
    };
    let tail = 0x9a + 8 * u64::from(pairs);
    if tail + 2 + 2 * u64::from(words) > data.len() {
        return Ok(Kind::Unsupported);
    }
    data.seek(SeekFrom::Start(tail))?;
    let mut word = [0; 2];
    data.read_exact(&mut word)?;
    if u16::from_le_bytes(word) != words {
        return Ok(Kind::Unsupported);
    }
    if words != 0 {
        data.read_exact(&mut word)?;
        if u16::from_le_bytes(word) != version {
            return Ok(Kind::Unsupported);
        }
    }
    // cli_wm_readdir computes both positions in 32 bits. With the start
    // beyond EOF it cannot read a record before the end of the section.
    if macro_offset.checked_add(1).is_none() {
        return Ok(Kind::Unverified);
    }
    Ok(Kind::ModernWord {
        excluded: data.len() == declared_size && macro_offset.checked_add(macro_len).is_some(),
    })
}

pub(super) fn kind(
    doc: &mut Document,
    directory: &Inventory,
    entry: &Stream,
    sink: &mut dyn ChildSink,
) -> io::Result<Kind> {
    if is_workbook(entry) {
        let survey = Input::open(doc, directory, entry)
            .and_then(|input| survey_workbook(input, entry.size, sink));
        sink.record_native_stage(
            Stage::OleWorkbookSurvey,
            if matches!(&survey, Ok((_, true))) {
                StageOutcome::Returned
            } else {
                StageOutcome::Incomplete
            },
        );
        return survey.map(|(kind, _)| kind);
    }
    if entry.name.eq_ignore_ascii_case("worddocument") {
        return word_kind(Input::open(doc, directory, entry)?, entry.size);
    }
    Ok(Kind::Ordinary)
}

fn survey_workbook(
    mut data: Input<'_>,
    declared_size: u64,
    sink: &mut dyn ChildSink,
) -> io::Result<(Kind, bool)> {
    let mut pictures = false;
    let mut passive = true;
    let mut complete = data.len() == declared_size;
    let mut ordinary = true;
    let mut globals = false;
    let mut active = false;
    let mut worksheet = false;
    let mut sheets = HashSet::new();
    let mut remaining = data.len();
    let mut block = [0; 8192];
    while remaining >= 4 {
        sink.check()?;
        let position = data.len() - remaining;
        let mut header = [0; 4];
        data.read_exact(&mut header)?;
        let opcode = u16::from_le_bytes([header[0], header[1]]);
        let len = u16::from_le_bytes([header[2], header[3]]);
        remaining -= 4;
        if opcode == 0x002f {
            return Ok((Kind::Unsupported, false)); // Encrypted workbook.
        }
        // Stock checks the BOUNDSHEET prefix even when the record body is short.
        let mut prefix = [0; 8];
        let first = u64::from(len).min(remaining).min(prefix.len() as u64) as usize;
        data.read_exact(&mut prefix[..first])?;
        if opcode == 0x0085 && first >= 6 && prefix[5] == 1 {
            return Ok((Kind::Unsupported, false));
        }
        // Qualify only BIFF8 globals with one drawing group and ordinary worksheets.
        passive &= match opcode {
            0x0809 => len == 16 && prefix[..2] == [0, 6],
            0x0085 => {
                prefix[4] <= 2
                    && (1..=31).contains(&prefix[6])
                    && prefix[7] == 0
                    && len == 8 + u16::from(prefix[6])
            }
            0x00eb => active && !worksheet && !pictures && (1..=8224).contains(&len),
            0x000a => true,
            _ => false,
        };
        pictures |= opcode == 0x00eb && len > 0;
        if u64::from(len) > remaining {
            complete = false;
            break;
        }
        // Stock carries its BIFF state across sector boundaries. Consume every body.
        let mut rest = usize::from(len) - first;
        while rest != 0 {
            sink.check()?;
            let n = rest.min(block.len());
            data.read_exact(&mut block[..n])?;
            rest -= n;
        }
        remaining -= u64::from(len);
        match opcode {
            0x0809 => {
                // BIFF5 or BIFF8 BOF, workbook globals followed by worksheets.
                let version = u16::from_le_bytes([prefix[0], prefix[1]]);
                let kind = u16::from_le_bytes([prefix[2], prefix[3]]);
                ordinary &= !active
                    && matches!((version, len), (0x0500, 8) | (0x0600, 16))
                    && kind == if globals { 0x10 } else { 5 };
                worksheet = globals;
                if worksheet {
                    ordinary &= sheets.remove(&position);
                }
                globals = true;
                active = true;
            }
            0x000a => {
                ordinary &= active && len == 0;
                active = false;
            }
            0x0085 => {
                // A worksheet must have a unique directory entry and a matching BOF.
                complete &= len >= 6;
                let offset = u32::from_le_bytes(prefix[..4].try_into().unwrap());
                ordinary &= active
                    && !worksheet
                    && len >= 8
                    && prefix[5] == 0
                    && sheets.len() < usize::from(u16::MAX)
                    && sheets.insert(u64::from(offset));
            }
            // Some writers pad the workbook with whole zero records after EOF.
            0 if len == 0 && globals && !active => {}
            _ => ordinary &= active,
        }
    }
    complete &= remaining == 0;
    let verified = complete && ordinary && globals && !active && sheets.is_empty();
    let kind = if pictures {
        Kind::Pictures {
            verified: verified && passive && worksheet,
        }
    } else if verified {
        Kind::Ordinary
    } else {
        Kind::Unverified
    };
    Ok((kind, complete))
}
