//! Bounded proof of the ordinary qpdf 1.5 stream layout used by the PDF hook metadata.
use super::{Id, Tokens};
use flate2::{Decompress, FlushDecompress, Status};
use std::{collections::HashMap, io, ops::Range};

const MAX_BYTES: usize = 64 * 1024;
const MAX_ENTRIES: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Object,
    Xref,
}

pub(super) struct Metadata {
    pub(super) kind: Kind,
    pub(super) body: usize,
    pub(super) header_end: usize,
    pub(super) encoded: Range<usize>,
}

struct Physical {
    id: usize,
    offset: usize,
    body: usize,
    end: usize,
    header_end: usize,
}

pub(super) struct Layout {
    pub(super) object: Metadata,
    pub(super) xref: Metadata,
    physical: Vec<Physical>,
}

impl Layout {
    pub(super) fn matches_physical(&self, inventory: &HashMap<Id, Option<usize>>) -> bool {
        self.physical.len() == inventory.len()
            && self
                .physical
                .iter()
                .all(|object| inventory.get(&(object.id, 0)) == Some(&Some(object.offset)))
    }

    pub(super) fn metadata(&self, body: usize) -> Option<&Metadata> {
        [&self.object, &self.xref]
            .into_iter()
            .find(|m| m.body == body)
    }

    pub(super) fn header_end(&self, body: usize, end: usize) -> Option<usize> {
        self.physical
            .iter()
            .find(|stream| stream.body == body && stream.end == end)
            .map(|stream| stream.header_end)
    }
}

fn decimal(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty()
        || bytes.len() > 5
        || !bytes.iter().all(u8::is_ascii_digit)
        || bytes.len() > 1 && bytes[0] == b'0'
    {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

fn number(input: &mut &[u8], prefix: &[u8]) -> Option<usize> {
    let rest = input.strip_prefix(prefix)?;
    let end = rest.iter().position(|&b| b == b' ')?;
    *input = &rest[end..];
    decimal(&rest[..end])
}

fn object_header(header: &[u8]) -> Option<(usize, usize, usize, bool)> {
    let (mut header, compact) = if let Some(rest) = header.strip_prefix(b"<< /Type /ObjStm ") {
        (rest, false)
    } else {
        let rest = header.strip_prefix(b"<< ")?;
        let rest = rest
            .strip_prefix(b" ")
            .unwrap_or(rest)
            .strip_prefix(b"/Type/ObjStm ")?;
        (rest.strip_prefix(b" ").unwrap_or(rest), true)
    };
    let length = number(&mut header, b"/Length ")?;
    let count = number(&mut header, b" /Filter /FlateDecode /N ")?;
    let first = number(&mut header, b" /First ")?;
    (header == b" >>" && count > 0 && count < MAX_ENTRIES && first > 0)
        .then_some((length, count, first, compact))
}

fn xref_header(mut header: &[u8]) -> Option<(usize, usize, usize, usize)> {
    let length = number(&mut header, b"<< /Type /XRef /Length ")?;
    let info = number(
        &mut header,
        b" /Filter /FlateDecode /DecodeParms << /Columns 4 /Predictor 12 >> /W [ 1 2 1 ] /Info ",
    )?;
    let root = number(&mut header, b" 0 R /Root ")?;
    let size = number(&mut header, b" 0 R /Size ")?;
    let ids = header.strip_prefix(b" /ID [<")?.strip_suffix(b">] >>")?;
    let (a, b) = ids.split_at_checked(32)?;
    let b = b.strip_prefix(b"><")?;
    (b.len() == 32
        && a.iter().chain(b).all(u8::is_ascii_hexdigit)
        && (2..=MAX_ENTRIES).contains(&size)
        && (1..size).contains(&info)
        && (1..size).contains(&root))
    .then_some((length, info, root, size))
}

// Other physical objects are ordinary direct Flate streams, with no extra dictionary fields.
fn plain_header(header: &[u8]) -> Option<usize> {
    let body = header.strip_prefix(b"<< ")?.strip_suffix(b" >>")?;
    let mut fields = body.split(|&byte| byte == b' ');
    let (mut length, mut filter, mut embedded) = (None, false, false);
    while let Some(key) = fields.next() {
        match key {
            b"/Length" if length.is_none() => length = Some(decimal(fields.next()?)?),
            b"/Filter" if !filter && fields.next()? == b"/FlateDecode" => filter = true,
            b"/Type" if !embedded && fields.next()? == b"/EmbeddedFile" => embedded = true,
            _ => return None,
        }
    }
    length.filter(|_| filter)
}

struct Stream<'a> {
    body: usize,
    header: &'a [u8],
    payload: usize,
}

impl<'a> Stream<'a> {
    fn at(data: &'a [u8], offset: usize, id: usize) -> Option<Self> {
        let rest = data.get(offset..)?;
        let line = rest.iter().position(|&b| b == b'\n')?;
        let object = rest[..line].strip_suffix(b" 0 obj")?;
        if decimal(object)? != id {
            return None;
        }
        let body = offset.checked_add(line)?;
        let rest = &rest[line + 1..];
        let end = rest.iter().take(1024).position(|&b| b == b'\n')?;
        let header = &rest[..end];
        rest[end + 1..].strip_prefix(b"stream\n")?;
        let payload = body.checked_add(end + 2 + b"stream\n".len())?;
        Some(Self {
            body,
            header,
            payload,
        })
    }

    fn encoded(
        &self,
        data: &'a [u8],
        length: usize,
        line_break: bool,
    ) -> Option<(Range<usize>, usize)> {
        let end = self.payload.checked_add(length)?;
        let range = self.payload..end;
        let encoded = data.get(range.clone())?;
        // The normal parser must see the very same physical stream boundary.
        if memchr::memmem::find(encoded, b"endstream").is_some()
            || memchr::memmem::find(encoded, b"endobj").is_some()
        {
            return None;
        }
        let suffix: &[u8] = if line_break {
            b"\nendstream\nendobj\n"
        } else {
            b"endstream\nendobj\n"
        };
        data.get(end..)?.strip_prefix(suffix)?;
        Some((range, end.checked_add(suffix.len())?))
    }

    fn physical(&self, id: usize, offset: usize, end: usize) -> Physical {
        Physical {
            id,
            offset,
            body: self.body,
            end: end - 1,
            header_end: self.payload - b"stream\n".len(),
        }
    }

    fn metadata(&self, kind: Kind, range: Range<usize>) -> Metadata {
        Metadata {
            kind,
            body: self.body,
            header_end: self.payload - b"stream\n".len(),
            encoded: range.start..range.end + usize::from(kind == Kind::Xref),
        }
    }
}

fn decoded(
    encoded: &[u8],
    budget: &mut usize,
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<Option<Vec<u8>>> {
    let mut decoder = Decompress::new(true);
    let mut bytes = Vec::new();
    let mut block = [0; 8192];
    loop {
        check()?;
        let input_before = decoder.total_in();
        let output_before = decoder.total_out();
        let Ok(status) = decoder.decompress(
            &encoded[input_before as usize..],
            &mut block,
            FlushDecompress::None,
        ) else {
            return Ok(None);
        };
        let count = (decoder.total_out() - output_before) as usize;
        if count > *budget {
            return Ok(None);
        }
        *budget -= count;
        bytes.extend_from_slice(&block[..count]);
        if status == Status::StreamEnd {
            return Ok(
                (decoder.total_in() == encoded.len() as u64 && !bytes.is_empty()).then_some(bytes),
            );
        }
        if input_before == decoder.total_in() && count == 0 {
            return Ok(None);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Entry {
    Free,
    Physical(usize),
    Packed(usize, usize),
}

fn entries(bytes: &[u8], size: usize) -> Option<Vec<Entry>> {
    let (rows, remainder) = bytes.as_chunks::<5>();
    if !remainder.is_empty() || rows.len() != size {
        return None;
    }
    let mut prior = [0u8; 4];
    let mut entries = Vec::with_capacity(size);
    for (id, row) in rows.iter().enumerate() {
        // Predictor 12 uses the PNG Up filter and the declared four columns.
        if row[0] != 2 {
            return None;
        }
        for (byte, delta) in prior.iter_mut().zip(&row[1..]) {
            *byte = byte.wrapping_add(*delta);
        }
        let field = usize::from(u16::from_be_bytes([prior[1], prior[2]]));
        entries.push(match prior {
            [0, 0, 0, 0] if id == 0 => Entry::Free,
            [1, _, _, 0] if id != 0 => Entry::Physical(field),
            [2, _, _, index] if id != 0 => Entry::Packed(field, usize::from(index)),
            _ => return None,
        });
    }
    Some(entries)
}

fn packed_directory(
    bytes: &[u8],
    count: usize,
    first: usize,
    stream: usize,
    entries: &[Entry],
    compact: bool,
) -> Option<()> {
    let directory = bytes.get(..first)?.strip_suffix(b"\n")?;
    let body = bytes.get(first..)?;
    let mut fields = directory.split(|&byte| byte == b' ');
    let mut offsets = Vec::with_capacity(count);
    let mut seen = vec![false; entries.len()];
    for index in 0..count {
        let id = decimal(fields.next()?)?;
        let offset = decimal(fields.next()?)?;
        if *entries.get(id)? != Entry::Packed(stream, index)
            || std::mem::replace(seen.get_mut(id)?, true)
            || offset >= body.len()
            || offsets.last().map_or(offset != 0, |prior| *prior >= offset)
        {
            return None;
        }
        offsets.push(offset);
    }
    if fields.next().is_some()
        || entries
            .iter()
            .enumerate()
            .any(|(id, entry)| matches!(entry, Entry::Packed(_, _)) && !seen[id])
    {
        return None;
    }
    offsets.push(body.len());
    // This ordinary profile packs dictionaries, not streams.
    for ends in offsets.windows(2) {
        let dictionary = body[ends[0]..ends[1]].trim_ascii();
        if !dictionary.starts_with(b"<<") || !dictionary.ends_with(b">>") {
            return None;
        }
        if compact {
            passive_member(dictionary, stream, entries)?;
        }
    }
    Some(())
}

// pdf_find_and_parse_objs_in_objstm appends compact members in directory
// order. Permit only non-dumps and direct references to physical page streams.
fn passive_member(data: &[u8], carrier: usize, entries: &[Entry]) -> Option<()> {
    if memchr::memchr3(b'%', b'#', 0, data).is_some() {
        return None;
    }
    let mut input = Tokens { data, pos: 0 };
    let mut closing: Vec<&[u8]> = Vec::new();
    let mut prior = [None, None];
    let mut contents = false;
    while let Some(token) = input.next() {
        match token {
            b"<<" => closing.push(b">>"),
            b"[" => closing.push(b"]"),
            b">>" | b"]" => {
                if closing.pop()? != token || closing.is_empty() && input.pos != data.len() {
                    return None;
                }
            }
            b"R" => {
                let [Some(id), Some(0)] = prior else {
                    return None;
                };
                if id == 0 || id >= entries.len() {
                    return None;
                }
            }
            b"/Contents" if !contents && closing.len() == 1 => {
                let (id, generation) = input.reference()?;
                if generation != 0
                    || id == carrier
                    || id == entries.len() - 1
                    || !matches!(entries.get(id)?, Entry::Physical(_))
                    || !super::direct_contents(&data[input.pos..])
                {
                    return None;
                }
                contents = true;
            }
            b"/EmbeddedFile" | b"stream" | b"endstream" | b"endobj" => return None,
            _ if super::passive_token(token) => (),
            _ => return None,
        }
        prior = [prior[1], decimal(token)];
    }
    closing.is_empty().then_some(())
}

/// Prove the complete ordinary qpdf layout before granting any metadata exception.
pub(super) fn verify(
    data: &[u8],
    remaining: u64,
    mut check: impl FnMut() -> io::Result<()>,
) -> io::Result<Option<Layout>> {
    if data.len() > MAX_BYTES {
        return Ok(None);
    }
    macro_rules! require {
        ($value:expr) => {
            match $value {
                Some(value) => value,
                None => return Ok(None),
            }
        };
    }
    let header = require!(data.get(..15));
    if !header.starts_with(b"%PDF-1.5\n%")
        || !header[10..14].iter().all(|&b| b >= 128)
        || header[14] != b'\n'
    {
        return Ok(None);
    }
    let trailer = require!(memchr::memmem::rfind(data, b"\nstartxref\n")) + 1;
    let tail = require!(data.get(trailer..))
        .strip_prefix(b"startxref\n")
        .and_then(|tail| tail.strip_suffix(b"\n%%EOF\n"));
    let xref_offset = require!(tail.and_then(decimal));
    let rest = require!(data.get(xref_offset..));
    let id_end = require!(rest.iter().position(|&b| b == b' '));
    let xref_id = require!(decimal(&rest[..id_end]));
    let xref = require!(Stream::at(data, xref_offset, xref_id));
    let (length, info, root, size) = require!(xref_header(xref.header));
    let (range, end) = require!(xref.encoded(data, length, true));
    if xref_id != size - 1 || end != trailer {
        return Ok(None);
    }
    let mut budget = remaining.min(MAX_BYTES as u64) as usize;
    let bytes = require!(decoded(&data[range.clone()], &mut budget, &mut check)?);
    let entries = require!(entries(&bytes, size));
    if entries[xref_id] != Entry::Physical(xref_offset)
        || !matches!(entries[info], Entry::Packed(_, _))
        || !matches!(entries[root], Entry::Packed(_, _))
    {
        return Ok(None);
    }

    let mut next = 15;
    let mut object = None;
    let mut physical = Vec::new();
    for (id, entry) in entries.iter().enumerate() {
        let Entry::Physical(offset) = *entry else {
            continue;
        };
        check()?;
        if offset != next {
            return Ok(None);
        }
        if id == xref_id {
            physical.push(xref.physical(id, offset, end));
            next = end;
            continue;
        }
        let stream = require!(Stream::at(data, offset, id));
        if let Some((length, count, first, compact)) = object_header(stream.header) {
            if object.is_some()
                || compact
                    && (!physical.is_empty() || memchr::memmem::find(data, b"/Encrypt").is_some())
            {
                return Ok(None);
            }
            let (range, end) = require!(stream.encoded(data, length, false));
            let bytes = require!(decoded(&data[range.clone()], &mut budget, &mut check)?);
            require!(packed_directory(
                &bytes, count, first, id, &entries, compact
            ));
            object = Some(stream.metadata(Kind::Object, range));
            next = end;
        } else {
            let length = require!(plain_header(stream.header));
            let (range, end) = require!(stream.encoded(data, length, false));
            require!(decoded(&data[range], &mut budget, &mut check)?);
            next = end;
        }
        physical.push(stream.physical(id, offset, next));
    }
    if next != trailer {
        return Ok(None);
    }
    Ok(Some(Layout {
        object: require!(object),
        xref: xref.metadata(Kind::Xref, range),
        physical,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_members_require_passive_dictionaries_and_resolved_streams() {
        let entries = [
            Entry::Free,
            Entry::Physical(15),
            Entry::Packed(1, 0),
            Entry::Physical(260),
            Entry::Physical(340),
        ];
        let accepted = |body: &[u8]| passive_member(body, 1, &entries).is_some();
        assert!(accepted(b"<< /Type /Page /Contents 3 0 R >>"));
        assert!(accepted(b"<< /Title (Monthly report) >>"));
        assert!(!accepted(b"<< /Contents [] >>"));
        assert!(!accepted(b"<< /Contents 1 0 R >>"));
        assert!(!accepted(b"<< /Contents 2 0 R >>"));
        assert!(!accepted(b"<< /Contents 3 1 R >>"));
        assert!(!accepted(b"<< /Contents 4 0 R >>"));
        assert!(!accepted(b"<< /Parent 5 0 R >>"));
        assert!(!accepted(b"<< /Type /EmbeddedFile >>"));
    }

    #[test]
    fn ordinary_qpdf_layouts() -> io::Result<()> {
        for data in [
            include_bytes!("../../../../tests/fixtures/pdf/qpdf-object-stream.pdf").as_slice(),
            include_bytes!("../../../../tests/fixtures/pdf/qpdf-object-stream-generated.pdf")
                .as_slice(),
        ] {
            assert!(verify(data, MAX_BYTES as u64, || Ok(()))?.is_some());
            assert!(verify(data, 1, || Ok(()))?.is_none());
            let cancelled = verify(data, MAX_BYTES as u64, || {
                Err(io::ErrorKind::Interrupted.into())
            });
            assert!(matches!(cancelled, Err(error) if error.kind() == io::ErrorKind::Interrupted));
        }
        let other = include_bytes!("../../../../tests/fixtures/pdf/open/ordinary.pdf");
        assert!(verify(other, MAX_BYTES as u64, || Ok(()))?.is_none());
        Ok(())
    }
}
