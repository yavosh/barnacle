//! One qpdf AES carrier. Only contiguous /Type/ObjStm appends members and
//! resolves packed Contents before the carrier dump.
use super::{
    Carrier, Entry, MAX_BYTES, Stream, decoded, entries, number, object_header, packed_directory,
    xref_header, xref_stream,
};
use crate::objects::pdf::{
    ChildSink, Filter, Id, ObjectBytes, Output, Pdf, filters::Retain, precedence, security,
    trim_eol, xref,
};
use memchr::memmem;
use std::{
    collections::{HashMap, HashSet},
    io,
};

pub(in crate::objects::pdf) enum Layout {
    Spaced,
    Stored(HashMap<Id, usize>),
    Compact {
        bytes: ObjectBytes<'static>,
        contents: HashSet<Id>,
    },
}

// The physical catalog may name packed filespecs and a packed page tree.
// No actions, direct stream references, or other metadata are admitted.
fn catalog(body: &[u8], entries: &[Entry]) -> Option<()> {
    let mut rest = body.strip_prefix(b"<< ")?;
    if let Some(ext) =
        rest.strip_prefix(b"/Extensions << /ADBE << /BaseVersion /1.7 /ExtensionLevel ")
    {
        rest = ext
            .strip_prefix(b"3 ")
            .or_else(|| ext.strip_prefix(b"8 "))?
            .strip_prefix(b">> >> ")?;
    }
    rest = rest.strip_prefix(b"/Names << /EmbeddedFiles << /Names [ ")?;
    let mut count = 0;
    while let Some(name) = rest.strip_prefix(b"<") {
        let end = name.iter().position(|&b| b == b'>')?;
        if end < 64 || !end.is_multiple_of(32) || !name[..end].iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        rest = &name[end..];
        let id = number(&mut rest, b"> ")?;
        if !matches!(entries.get(id)?, Entry::Packed(_, _)) {
            return None;
        }
        rest = rest.strip_prefix(b" 0 R ")?;
        count += 1;
    }
    rest = rest.strip_prefix(b"] >> >> ")?;
    rest = rest
        .strip_prefix(b"/PageMode /UseAttachments ")
        .unwrap_or(rest);
    let pages = number(&mut rest, b"/Pages ")?;
    (count > 0
        && matches!(entries.get(pages)?, Entry::Packed(_, _))
        && rest == b" 0 R /Type /Catalog >>")
        .then_some(())
}

// Walk the physical rows in order and require every byte up to startxref
// to belong to the same objects as the normal PDF parser.
fn physical(
    data: &[u8],
    pdf: &Pdf<'_>,
    rows: &[Entry],
    root: usize,
    trailer: usize,
    flate: bool,
) -> Option<Carrier> {
    let filters: &[Filter] = if flate { &[Filter::Flate] } else { &[] };
    let security = pdf.security.as_ref()?.dictionary_id;
    let mut next = 15;
    let mut streams = pdf.objects.iter();
    let mut carrier = None;
    let mut count = 0;
    for (id, row) in rows.iter().enumerate() {
        let Entry::Physical(offset) = *row else {
            continue;
        };
        if offset != next || pdf.object_ids.get(&(id, 0)) != Some(&Some(offset)) {
            return None;
        }
        count += 1;
        if id == root || (id, 0) == security {
            let rest = data
                .get(offset..)?
                .strip_prefix(format!("{id} 0 obj\n").as_bytes())?;
            let end = memmem::find(rest, b"\nendobj\n")?;
            let body = &rest[..end];
            if id == root {
                catalog(body, rows)?;
            } else if !precedence::standard_aes(body) {
                return None;
            }
            next = data.len() - rest.len() + end + b"\nendobj\n".len();
            continue;
        }
        let obj = streams.next()?;
        let stream = Stream::at(data, offset, id)?;
        if obj.id != (id, 0)
            || obj.start != stream.body
            || obj.filters != filters
            || obj.unsupported
            || obj.extra_stream_lf
            || !obj.object_stream && obj.directory.is_some()
            || obj.xref != (id == rows.len() - 1)
            || obj.object_stream != carrier.is_none()
        {
            return None;
        }
        let bytes = obj.stream_bytes()?;
        let length = bytes.len().checked_sub(usize::from(obj.xref))?;
        let (_, end) = stream.encoded(data, length, obj.xref)?;
        if !std::ptr::eq(bytes.as_ptr(), data[stream.payload..].as_ptr()) {
            return None;
        }
        next = end;
        if obj.xref {
            continue;
        }
        let body = &data[obj.start..end - b"endobj\n".len()];
        let cipher = security::ciphertext(body, bytes, &pdf.lengths)?;
        if length < 32
            || !length.is_multiple_of(16)
            || cipher.bytes.len() != length
            || cipher.filters_visible != flate
        {
            return None;
        }
        if obj.object_stream {
            let header = object_header(stream.header, flate)?;
            if header.length != length
                || header.compact != obj.directory.is_some()
                || obj
                    .directory
                    .is_some_and(|d| !d.matches(header.first, header.count))
            {
                return None;
            }
            carrier = Some(header);
        } else if !precedence::stream(body, memmem::find(body, b"stream")?, obj, pdf) {
            return None;
        }
    }
    if streams.next().is_some() || next != trailer || count != pdf.count {
        return None;
    }
    carrier
}

// In these direct headers, a space after the length makes stock try an
// indirect reference, then fall back to an object-relative EOL probe.
// Keep the full AES bounds separate from each raw matcher view.
fn stored_views(data: &[u8], pdf: &Pdf<'_>) -> Option<Layout> {
    let mut lengths = HashMap::new();
    for obj in &pdf.objects {
        if obj.length.is_some() || obj.length_ref.is_some() {
            return None;
        }
        let bytes = obj.stream_bytes()?;
        let probe = data.get(obj.start..)?.get(..bytes.len())?;
        let length = trim_eol(probe).len();
        // Keep the entire carrier and the xref rows including their final LF.
        if (obj.object_stream || obj.xref) && length != bytes.len() {
            return None;
        }
        lengths.insert(obj.id, length);
    }
    Some(Layout::Stored(lengths))
}

pub(in crate::objects::pdf) fn verify(
    data: &[u8],
    pdf: &Pdf<'_>,
    sink: &mut dyn ChildSink,
) -> io::Result<Option<Layout>> {
    let Some(handler) = &pdf.security else {
        return Ok(None);
    };
    if data.len() > MAX_BYTES
        || data.len() < 15
        || !matches!(&data[..10], b"%PDF-1.6\n%" | b"%PDF-1.7\n%")
        || !data[10..14].iter().all(|&b| b >= 128)
        || data[14] != b'\n'
        || pdf.packed_carriers != 1
        || pdf.undumped_objects != Some(2)
        || pdf.locked
        || pdf.obfuscated_name
        || !pdf.contents.is_empty()
        || handler.dictionary_id.1 != 0
        || sink.child_limit().is_some()
        || memmem::find_iter(data, b"/Encrypt").count() != 1
        || memmem::find_iter(data, b"/ID").count() != 1
        || memmem::find_iter(data, b"%%EOF").count() != 1
    {
        return Ok(None);
    }
    let Some((trailer, offset, id, xref)) = xref_stream(data) else {
        return Ok(None);
    };
    let Some(first) = pdf.objects.first() else {
        return Ok(None);
    };
    let flate = !first.filters.is_empty();
    let Some((length, info, root, size)) =
        xref_header(xref.header, Some(handler.dictionary_id), flate)
    else {
        return Ok(None);
    };
    let Some((range, end)) = xref.encoded(data, length, true) else {
        return Ok(None);
    };
    // pdf_parse_trailer reads the ID and Encrypt reference from the last 2048 bytes.
    if id != size - 1
        || end != trailer
        || offset < data.len().saturating_sub(xref::TRAILER_LOOKBACK)
        || root == handler.dictionary_id.0
    {
        return Ok(None);
    }
    let mut budget = sink.remaining().min(MAX_BYTES as u64) as usize;
    let Some(bytes) = decoded(&data[range], flate, &mut budget, &mut || sink.check())? else {
        return Ok(None);
    };
    let Some(rows) = entries(&bytes, size, flate) else {
        return Ok(None);
    };
    if rows[id] != Entry::Physical(offset)
        || !matches!(rows[info], Entry::Packed(_, _))
        || !matches!(rows[root], Entry::Physical(_))
        || !matches!(rows.get(handler.dictionary_id.0), Some(Entry::Physical(_)))
    {
        return Ok(None);
    }
    sink.check()?;
    let Some(carrier) = physical(data, pdf, &rows, root, trailer, flate) else {
        return Ok(None);
    };
    sink.check()?;
    let Some(cipher) = first.stream_bytes() else {
        return Ok(None);
    };
    let (Output::Decoded(file), true) =
        handler.decode(first, None, cipher, Retain::Directory, sink)?
    else {
        return Ok(None);
    };
    let bytes = file.into_bytes()?;
    let Some(contents) = packed_directory(bytes.as_ref(), &carrier, first.id.0, &rows, true) else {
        return Ok(None);
    };
    if !flate {
        return Ok(stored_views(data, pdf));
    }
    if !carrier.compact {
        return Ok(Some(Layout::Spaced));
    }
    // Each distinct page target must be an upcoming physical data stream.
    let resolved = pdf.objects[1..]
        .iter()
        .filter(|obj| !obj.xref && !obj.embedded && !obj.metadata && contents.contains(&obj.id))
        .count();
    Ok((resolved == contents.len()).then_some(Layout::Compact { bytes, contents }))
}
