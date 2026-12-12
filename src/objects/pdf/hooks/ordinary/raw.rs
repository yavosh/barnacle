//! Direct-length streams with an unfiltered /W [1 4 2] cross-reference stream.
use super::{Carrier, Entry, MAX_ENTRIES, decimal, number};

fn length(header: &[u8]) -> Option<usize> {
    decimal(header.strip_prefix(b" /Length ")?.strip_suffix(b">>")?).filter(|&n| n != 0)
}

pub(super) fn xref_header(mut header: &[u8]) -> Option<(usize, usize, usize, usize)> {
    let size = number(&mut header, b"<< /Type /XRef /Size ")?;
    let root = number(&mut header, b" /Root ")?;
    let info = number(&mut header, b" 0 R /Info ")?;
    let length = length(header.strip_prefix(b" 0 R /W [1 4 2]")?)?;
    ((2..=MAX_ENTRIES).contains(&size)
        && (1..size).contains(&root)
        && (1..size).contains(&info)
        && info != root)
        .then_some((length, info, root, size))
}

pub(super) fn entries(bytes: &[u8], size: usize) -> Option<Vec<Entry>> {
    let (rows, remainder) = bytes.as_chunks::<7>();
    if !remainder.is_empty() || rows.len() != size {
        return None;
    }
    let mut entries = Vec::with_capacity(size);
    for (id, &[kind, a, b, c, d, e, f]) in rows.iter().enumerate() {
        let value = usize::try_from(u32::from_be_bytes([a, b, c, d])).ok()?;
        let generation = u16::from_be_bytes([e, f]);
        entries.push(match (kind, generation) {
            (0, u16::MAX) if id == 0 && value == 0 => Entry::Free,
            (1, 0) if id != 0 => Entry::Physical(value),
            (2, index) if id != 0 => Entry::Packed(value, usize::from(index)),
            _ => return None,
        });
    }
    Some(entries)
}

pub(super) fn object_header(header: &[u8]) -> Option<Carrier> {
    let (mut rest, compact) = if let Some(rest) = header.strip_prefix(b"<< /Type/ObjStm") {
        (rest, true)
    } else {
        (header.strip_prefix(b"<< /Type /ObjStm")?, false)
    };
    let first = number(&mut rest, b" /First ")?;
    let count = number(&mut rest, b" /N ")?;
    let (rest, flate) = if let Some(rest) = rest.strip_prefix(b" /Filter /FlateDecode") {
        (rest, true)
    } else {
        (rest.strip_prefix(b" ")?, false)
    };
    (first > 0 && (1..MAX_ENTRIES).contains(&count)).then_some(Carrier {
        length: length(rest)?,
        count,
        first,
        compact,
        flate,
    })
}

pub(super) fn plain_header(header: &[u8]) -> Option<usize> {
    let rest = header.strip_prefix(b"<< ")?;
    length(rest.strip_prefix(b"/Type /EmbeddedFile").unwrap_or(rest))
}
