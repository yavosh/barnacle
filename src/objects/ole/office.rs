//! Identify ordinary records that can proceed directly to the reference raw-stream pass.
use super::{ChildSink, Document, Input, Inventory, Stage, StageOutcome, Stream};
use std::io::{self, Read, Seek, SeekFrom};

pub(super) enum Kind {
    Ordinary,
    Pictures,
    Unsupported,
}

pub(super) fn is_workbook(entry: &Stream) -> bool {
    entry.name.eq_ignore_ascii_case("book") || entry.name.eq_ignore_ascii_case("workbook")
}

fn word_kind(mut data: Input<'_>) -> io::Result<Kind> {
    let mut header = [0; 0x120];
    let size = data.len().min(header.len() as u64) as usize;
    data.read_exact(&mut header[..size])?;
    let field = |at| u16::from_le_bytes([header[at], header[at + 1]]);
    let modern = header[..4] == [0xec, 0xa5, 0xc1, 0];
    if modern && (size < header.len() || field(10) & 0x8100 != 0) {
        return Ok(Kind::Unsupported); // Truncated, encrypted, or obfuscated.
    }
    if size < header.len() || header[0x11c..] == [0; 4] {
        return Ok(Kind::Ordinary);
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
    Ok(Kind::Ordinary)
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
        return word_kind(Input::open(doc, directory, entry)?);
    }
    Ok(Kind::Ordinary)
}

fn survey_workbook(
    mut data: Input<'_>,
    declared_size: u64,
    sink: &mut dyn ChildSink,
) -> io::Result<(Kind, bool)> {
    let mut pictures = false;
    let mut complete = data.len() == declared_size;
    let mut pos = 0u64;
    while data.len().saturating_sub(pos) >= 4 {
        sink.check()?;
        let mut buf = [0; 4];
        data.read_exact(&mut buf)?;
        let kind = u16::from_le_bytes([buf[0], buf[1]]);
        let len = u16::from_le_bytes([buf[2], buf[3]]);
        if kind == 0x00eb && len > 0 {
            pictures = true;
        }
        if kind == 0x002f {
            return Ok((Kind::Unsupported, false)); // FILEPASS marks an encrypted workbook.
        }
        if kind == 0x0085 {
            if len >= 6 && data.len().saturating_sub(pos + 4) >= 6 {
                let mut sheet = [0; 6];
                data.read_exact(&mut sheet)?;
                if sheet[5] == 1 {
                    return Ok((Kind::Unsupported, false));
                } // BOUNDSHEET marks an Excel 4 macro sheet.
            } else {
                complete = false;
            }
        }
        pos += 4 + u64::from(len);
        if pos >= data.len() {
            break;
        }
        data.seek(SeekFrom::Start(pos))?;
    }
    let kind = if pictures {
        Kind::Pictures
    } else {
        Kind::Ordinary
    };
    // The survey reads record headers and the sheet-type prefix. It only bounds other bodies.
    Ok((kind, complete && pos == data.len()))
}
