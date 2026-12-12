//! Bounded proof of ordinary packed PDF stream layouts.
use super::{Id, Tokens};
use flate2::{Decompress, FlushDecompress, Status};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    io,
    ops::Range,
};

pub(super) mod encrypted;
mod raw;

const MAX_BYTES: usize = 64 * 1024;
const MAX_ENTRIES: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Object,
    Xref,
}

pub(super) struct Metadata {
    pub(super) kind: Kind,
    pub(super) flate: bool,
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

struct Carrier {
    length: usize,
    count: usize,
    first: usize,
    compact: bool,
    flate: bool,
}

fn object_header(header: &[u8], flate: bool) -> Option<Carrier> {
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
    if flate {
        header = header.strip_prefix(b" /Filter /FlateDecode")?;
    } else if compact {
        return None;
    }
    let count = number(&mut header, b" /N ")?;
    let first = number(&mut header, b" /First ")?;
    (header == b" >>" && count > 0 && count < MAX_ENTRIES && first > 0).then_some(Carrier {
        length,
        count,
        first,
        compact,
        flate,
    })
}

fn xref_header(
    mut header: &[u8],
    security: Option<Id>,
    flate: bool,
) -> Option<(usize, usize, usize, usize)> {
    let length = number(&mut header, b"<< /Type /XRef /Length ")?;
    if flate {
        header = header
            .strip_prefix(b" /Filter /FlateDecode /DecodeParms << /Columns 4 /Predictor 12 >>")?;
    }
    let info = number(&mut header, b" /W [ 1 2 1 ] /Info ")?;
    let root = number(&mut header, b" 0 R /Root ")?;
    let size = number(&mut header, b" 0 R /Size ")?;
    let ids = header.strip_prefix(b" /ID [<")?;
    let ids = if let Some((id, 0)) = security {
        ids.strip_suffix(format!(">] /Encrypt {id} 0 R >>").as_bytes())?
    } else {
        ids.strip_suffix(b">] >>")?
    };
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

    fn metadata(&self, kind: Kind, end: usize, flate: bool) -> Metadata {
        Metadata {
            kind,
            flate,
            body: self.body,
            header_end: self.payload - b"stream\n".len(),
            // read_stream includes the optional newline before endstream.
            encoded: self.payload..end - b"endstream\nendobj\n".len(),
        }
    }
}

fn decoded<'a>(
    encoded: &'a [u8],
    flate: bool,
    budget: &mut usize,
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<Option<Cow<'a, [u8]>>> {
    if !flate {
        let Some(remaining) = budget.checked_sub(encoded.len()) else {
            return Ok(None);
        };
        *budget = remaining;
        return Ok(Some(Cow::Borrowed(encoded)));
    }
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
                (decoder.total_in() == encoded.len() as u64 && !bytes.is_empty())
                    .then_some(Cow::Owned(bytes)),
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

fn entries(bytes: &[u8], size: usize, flate: bool) -> Option<Vec<Entry>> {
    let rows = bytes.chunks_exact(if flate { 5 } else { 4 });
    if !rows.remainder().is_empty() || rows.len() != size {
        return None;
    }
    let mut prior = [0u8; 4];
    let mut entries = Vec::with_capacity(size);
    for (id, row) in rows.enumerate() {
        if flate {
            // Predictor 12 uses the PNG Up filter and the declared four columns.
            let delta = row.strip_prefix(&[2])?;
            for (byte, delta) in prior.iter_mut().zip(delta) {
                *byte = byte.wrapping_add(*delta);
            }
        } else {
            prior.copy_from_slice(row);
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
    carrier: &Carrier,
    stream: usize,
    entries: &[Entry],
    encrypted: bool,
) -> Option<HashSet<Id>> {
    let [directory @ .., b'\n' | b' '] = bytes.get(..carrier.first)? else {
        return None;
    };
    let body = bytes.get(carrier.first..)?;
    let mut fields = directory.split(|&byte| byte == b' ');
    let mut offsets = Vec::with_capacity(carrier.count);
    let mut seen = vec![false; entries.len()];
    for index in 0..carrier.count {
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
    let mut targets = HashSet::new();
    // This ordinary profile packs dictionaries, not streams.
    for ends in offsets.windows(2) {
        let member = &body[ends[0]..ends[1]];
        // pdf_parseobj needs more than two bytes after the opening pair or
        // previous close to start its next search. Check before trimming.
        if carrier.compact && (member.ends_with(b"<<>>") || member.ends_with(b">>>>")) {
            return None;
        }
        let dictionary = member.trim_ascii();
        if !dictionary.starts_with(b"<<") || !dictionary.ends_with(b">>") {
            return None;
        }
        if carrier.compact || encrypted {
            passive_member(
                dictionary,
                stream,
                entries,
                encrypted,
                (encrypted && carrier.compact).then_some(&mut targets),
            )?;
        }
    }
    Some(targets)
}

// pdf_find_and_parse_objs_in_objstm appends compact members in directory
// order. Permit only non-dumps and direct references to physical page streams.
fn passive_member(
    data: &[u8],
    carrier: usize,
    entries: &[Entry],
    encrypted: bool,
    targets: Option<&mut HashSet<Id>>,
) -> Option<()> {
    if memchr::memchr3(b'%', b'#', 0, data).is_some() {
        return None;
    }
    let mut input = Tokens { data, pos: 0 };
    let mut closing: Vec<&[u8]> = Vec::new();
    let mut prior = [None, None];
    let mut contents = None;
    let mut kind = None;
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
            b"/Type" if targets.is_some() && closing.len() == 1 => {
                if kind.replace(input.clone().next()?).is_some() {
                    return None;
                }
            }
            b"/Contents" if contents.is_none() && closing.len() == 1 => {
                let (id, generation) = input.reference()?;
                if generation != 0
                    || id == carrier
                    || id == entries.len() - 1
                    || !matches!(entries.get(id)?, Entry::Physical(_))
                    || !super::direct_contents(&data[input.pos..])
                {
                    return None;
                }
                contents = Some((id, generation));
            }
            b"/EmbeddedFile" | b"stream" | b"endstream" | b"endobj" => return None,
            // A Unicode filename is data, never a new dump.
            b"/UF" if encrypted => (),
            _ if super::passive_token(token) => (),
            _ => return None,
        }
        prior = [prior[1], decimal(token)];
    }
    if let (Some(targets), Some(id)) = (targets, contents) {
        if kind != Some(b"/Page") {
            return None;
        }
        targets.insert(id);
    }
    closing.is_empty().then_some(())
}

fn xref_stream(data: &[u8]) -> Option<(usize, usize, usize, Stream<'_>)> {
    let trailer = memchr::memmem::rfind(data, b"\nstartxref\n")? + 1;
    let tail = data
        .get(trailer..)?
        .strip_prefix(b"startxref\n")?
        .strip_suffix(b"\n%%EOF\n")?;
    let offset = decimal(tail)?;
    let rest = data.get(offset..)?;
    let id = decimal(&rest[..rest.iter().position(|&b| b == b' ')?])?;
    Some((trailer, offset, id, Stream::at(data, offset, id)?))
}

/// Prove the complete ordinary layout before granting any metadata exception.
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
    let (trailer, xref_offset, xref_id, xref) = require!(xref_stream(data));
    let raw = xref.header.starts_with(b"<< /Type /XRef /Size ");
    let (length, info, root, size) = require!(if raw {
        raw::xref_header(xref.header)
    } else {
        xref_header(xref.header, None, true)
    });
    let (range, end) = require!(xref.encoded(data, length, true));
    if xref_id != size - 1 || end != trailer {
        return Ok(None);
    }
    let mut budget = remaining.min(MAX_BYTES as u64) as usize;
    let bytes = require!(decoded(&data[range], !raw, &mut budget, &mut check)?);
    let entries = if raw {
        require!(raw::entries(&bytes, size))
    } else {
        require!(entries(&bytes, size, true))
    };
    if entries[xref_id] != Entry::Physical(xref_offset)
        || !matches!(entries[info], Entry::Packed(_, _))
        || !matches!(entries[root], Entry::Packed(_, _))
    {
        return Ok(None);
    }

    let mut next = 15;
    let mut object = None;
    let mut physical = Vec::new();
    // The carrier can have a higher object number than the page it precedes.
    // Require every physical row to match the next byte in discovery order.
    let mut order: Vec<_> = entries
        .iter()
        .enumerate()
        .filter_map(|(id, entry)| match entry {
            Entry::Physical(offset) => Some((*offset, id)),
            _ => None,
        })
        .collect();
    if raw {
        order.sort_unstable();
    }
    for (offset, id) in order {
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
        let carrier = if raw {
            raw::object_header(stream.header)
        } else {
            object_header(stream.header, true)
        };
        if let Some(carrier) = carrier {
            if object.is_some()
                || (raw || carrier.compact)
                    && (!physical.is_empty() || memchr::memmem::find(data, b"/Encrypt").is_some())
            {
                return Ok(None);
            }
            let (range, end) = require!(stream.encoded(data, carrier.length, raw));
            let bytes = require!(decoded(
                &data[range],
                carrier.flate,
                &mut budget,
                &mut check
            )?);
            require!(packed_directory(&bytes, &carrier, id, &entries, false));
            object = Some(stream.metadata(Kind::Object, end, carrier.flate));
            next = end;
        } else {
            let length = require!(if raw {
                raw::plain_header(stream.header)
            } else {
                plain_header(stream.header)
            });
            let (range, end) = require!(stream.encoded(data, length, raw));
            require!(decoded(&data[range], !raw, &mut budget, &mut check)?);
            next = end;
        }
        physical.push(stream.physical(id, offset, next));
    }
    if next != trailer {
        return Ok(None);
    }
    Ok(Some(Layout {
        object: require!(object),
        xref: xref.metadata(Kind::Xref, end, !raw),
        physical,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_members_need_room_for_the_last_dictionary_close() {
        let entries = [
            Entry::Free,
            Entry::Physical(15),
            Entry::Packed(1, 0),
            Entry::Physical(260),
            Entry::Physical(340),
        ];
        let complete = b"2 0\n<< /Type /Page /Contents 3 0 R /Resources << >>>>\n";
        for encrypted in [false, true] {
            let targets = |bytes: &[u8]| {
                let carrier = Carrier {
                    length: bytes.len(),
                    count: 1,
                    first: 4,
                    compact: true,
                    flate: false,
                };
                packed_directory(bytes, &carrier, 1, &entries, encrypted)
            };
            let resolved = targets(complete).unwrap();
            if encrypted {
                assert_eq!(resolved, HashSet::from([(3, 0)]));
            }
            assert!(targets(b"2 0\n<< /Type /Page >>").is_some());
            assert!(targets(b"2 0\n<< /Resources << >> >>").is_some());
            assert!(targets(complete.strip_suffix(b"\n").unwrap()).is_none());
            assert!(targets(b"2 0\n<<>>").is_none());
        }
    }

    #[test]
    fn compact_members_require_passive_dictionaries_and_resolved_streams() {
        let entries = [
            Entry::Free,
            Entry::Physical(15),
            Entry::Packed(1, 0),
            Entry::Physical(260),
            Entry::Physical(340),
        ];
        let accepted = |body: &[u8]| passive_member(body, 1, &entries, false, None).is_some();
        assert!(accepted(b"<< /Type /Page /Contents 3 0 R >>"));
        assert!(accepted(b"<< /Title (Monthly report) >>"));
        assert!(!accepted(b"<< /Contents [] >>"));
        assert!(!accepted(b"<< /Contents 1 0 R >>"));
        assert!(!accepted(b"<< /Contents 2 0 R >>"));
        assert!(!accepted(b"<< /Contents 3 1 R >>"));
        assert!(!accepted(b"<< /Contents 4 0 R >>"));
        assert!(!accepted(b"<< /Parent 5 0 R >>"));
        assert!(!accepted(b"<< /Type /EmbeddedFile >>"));

        let mut targets = HashSet::new();
        let mut page =
            |body: &[u8]| passive_member(body, 1, &entries, true, Some(&mut targets)).is_some();
        assert!(!page(b"<< /Contents 3 0 R >>"));
        assert!(!page(b"<< /Type /Filespec /Contents 3 0 R >>"));
        assert!(!page(b"<< /Type /Page /Type /Page /Contents 3 0 R >>"));
        assert!(!page(b"<< /Type /Page /Contents 3 0 R /Contents 3 0 R >>"));
        assert!(page(b"<< /Contents 3 0 R /Type /Page >>"));
        assert!(page(b"<< /Type /Page /Contents 3 0 R >>"));
        assert_eq!(targets, HashSet::from([(3, 0)]));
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
