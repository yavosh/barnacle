//! Physical traversal evidence for ClamAV 1.4.3's pdf_find_and_extract_objs.
//! Stock finds objects by raw markers, sets indirect flags, then extracts in
//! discovery order. Only an immediate stop can tolerate a shifted table start.
use super::{Filter, Object, Pdf, TOKEN_BLOCK, Tokens, hooks, number, read_name, xref};
use memchr::memmem;

/// Identify the physical table and count proved non-dumps. An inline Contents
/// object after the last stream stays pending and disqualifies a full return.
pub(super) fn inventory(data: &[u8], pdf: &Pdf<'_>) -> Option<(usize, usize)> {
    if data.len() > TOKEN_BLOCK
        || !matches!(
            data.strip_prefix(b"%PDF-1.")?,
            [b'1'..=b'9', b'\r' | b'\n', ..]
        )
        || !pdf.qualified_physical_ids
        || pdf.locked
        || pdf.packed_carriers != 0
        || pdf.obfuscated_name
        || pdf.objects.is_empty()
        || memmem::find_iter(data, b"/Encrypt").count() != usize::from(pdf.security.is_some())
        || memmem::find_iter(data, b"%%EOF").count() != 1
        || !data.trim_ascii_end().ends_with(b"%%EOF")
    {
        return None;
    }
    let mut at = 0;
    let mut streams = pdf.objects.iter().peekable();
    let mut passive = 0;
    let mut pending = 0;
    let mut contents = 0;
    for _ in 0..pdf.count {
        // Require simple decimal headers and the same first raw endobj as stock.
        let marker = at + memmem::find(&data[at..], b"obj")?;
        let head = &data[at..marker];
        let mut tokens = Tokens { data: head, pos: 0 };
        let first = tokens.next()?;
        let offset = tokens.pos - first.len();
        let id = (number(first)?, number(tokens.next()?)?);
        if pdf.object_ids.get(&id) != Some(&Some(at + offset))
            || offset == 0
            || !head[offset - 1].is_ascii_whitespace()
            || at != 0 && !head[..offset].iter().all(u8::is_ascii_whitespace)
            || !head[offset..]
                .iter()
                .all(|b| b.is_ascii_digit() || b" \t\r\n".contains(b))
            || !head.last()?.is_ascii_whitespace()
            || tokens.next().is_some()
        {
            return None;
        }
        let start = marker + 3;
        let end = start + memmem::find(&data[start..], b"endobj")?;
        let body = &data[start..end];
        if !body.first()?.is_ascii_whitespace() || !body.last()?.is_ascii_whitespace() {
            return None;
        }
        at = end + 6;
        if let Some(pos) = memmem::find(body, b"stream") {
            let obj = streams.next()?;
            if obj.id != id || obj.start != start || !stream(body, pos, obj, pdf) {
                return None;
            }
            continue;
        }
        if pdf
            .security
            .as_ref()
            .is_some_and(|handler| handler.dictionary_id == id)
        {
            if !standard_aes(body) {
                return None;
            }
            passive += 1;
            continue;
        }
        if let Some(&size) = pdf.lengths.get(&id) {
            if number(body.trim_ascii()) != Some(size) {
                return None;
            }
            passive += 1;
            continue;
        }
        // pdf_parseobj reads raw slash names even inside strings. Reject any
        // possible dump action or state change outside the direct Contents case.
        let mut has_contents = false;
        let mut inline = false;
        for slash in memchr::memchr_iter(b'/', body) {
            let rest = &body[slash + 1..];
            let mut name = [0; 63];
            let (used, len, _) = read_name(rest, &mut name);
            if name[..len].contains(&0) || len == name.len() {
                return None;
            }
            match &name[..len] {
                b"JavaScript" | b"OpenAction" | b"Launch" | b"EmbeddedFile" | b"Filter"
                | b"Linearized" | b"S" | b"ObjStm" | b"XRef" => return None,
                b"Contents" if !has_contents => {
                    has_contents = true;
                    let value = &rest[used..];
                    if hooks::direct_contents(value) {
                        let target = (Tokens {
                            data: value,
                            pos: 0,
                        })
                        .reference()?;
                        if !pdf.contents.contains(&target) || !plain_dictionary(body) {
                            return None;
                        }
                        contents += 1;
                    } else if streams.peek().is_none() && inline_hex(value) {
                        // An inline string may itself cause a dump. It cannot
                        // change an earlier object's flags through a reference.
                        pending += 1;
                        inline = true;
                    } else {
                        return None;
                    }
                }
                b"Contents" => return None,
                _ => (),
            }
        }
        if body.contains(&b'#') || body.contains(&b'%') || !references_exist(body, pdf) {
            return None;
        }
        passive += usize::from(!inline);
    }
    let tail = data[at..].trim_ascii_start();
    if streams.next().is_some()
        || contents != pdf.contents.len()
        || pdf
            .objects
            .iter()
            .filter(|o| pdf.contents.contains(&o.id))
            .count()
            != contents
        || pdf.undumped_objects? != passive + pending
        || !tail.starts_with(b"xref")
        || pdf.security.as_ref().is_some_and(|handler| {
            !xref::visible_security(data, data.len() - tail.len(), handler.dictionary_id)
        })
        || memmem::find(tail, b"obj").is_some()
        || memmem::find(tail, b"/Prev").is_some()
        || memmem::find(tail, b"/XRefStm").is_some()
    {
        return None;
    }
    Some((data.len() - tail.len(), passive))
}

// Include indirect references outside Contents, such as a page's parent.
fn references_exist(body: &[u8], pdf: &Pdf<'_>) -> bool {
    let mut tokens = Tokens { data: body, pos: 0 };
    let mut last = [None, None];
    while let Some(token) = tokens.next() {
        if token == b"R" {
            let [Some(id), Some(generation)] = last else {
                return false;
            };
            if !pdf.object_ids.contains_key(&(id, generation)) {
                return false;
            }
        }
        last = [last[1], number(token)];
    }
    true
}

fn inline_hex(value: &[u8]) -> bool {
    let Some(hex) = value.trim_ascii_start().strip_prefix(b"<") else {
        return false;
    };
    let Some(end) = memchr::memchr(b'>', hex) else {
        return false;
    };
    end > 0 && hex[..end].iter().all(u8::is_ascii_hexdigit)
}

// With no strings, comments or escapes, stock and the tokenizer observe the
// same nested dictionary boundaries and the same indirect Contents name.
fn plain_dictionary(body: &[u8]) -> bool {
    if !body
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || b" \t\r\n/[]<>.-+".contains(b))
    {
        return false;
    }
    let mut tokens = Tokens { data: body, pos: 0 };
    if tokens.next() != Some(b"<<") {
        return false;
    }
    let mut depth = 1;
    while let Some(token) = tokens.next() {
        match token {
            b"<<" => depth += 1,
            b">>" if depth == 1 => return tokens.next().is_none(),
            b">>" => depth -= 1,
            [b'<' | b'>', ..] => return false,
            _ => (),
        }
    }
    false
}

pub(super) fn stream(body: &[u8], pos: usize, obj: &Object<'_>, pdf: &Pdf<'_>) -> bool {
    if obj.unsupported
        || obj.raw_destination
        || obj.extra_stream_lf
        || obj.xref
        || obj.object_stream
        || obj.directory.is_some()
    {
        return false;
    }
    let Some(encoded) = obj.encoded else {
        return false;
    };
    let rest = &body[pos + 6..];
    let Some(payload) = rest
        .strip_prefix(b"\r\n")
        .or_else(|| rest.strip_prefix(b"\n"))
    else {
        return false;
    };
    if !std::ptr::eq(payload.as_ptr(), encoded.as_ptr())
        || !payload
            .get(encoded.len()..)
            .is_some_and(|tail| tail.trim_ascii() == b"endstream")
    {
        return false;
    }
    let header = &body[..pos];
    if !header
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || b" \t\n\r/<>()_.-".contains(b))
        || !header.trim_ascii_start().starts_with(b"<<")
        || !header.trim_ascii_end().ends_with(b">>")
    {
        return false;
    }
    if obj.image {
        return pdf.security.is_none()
            && !pdf.contents.contains(&obj.id)
            && image(header, obj, encoded);
    }
    let mut tokens = Tokens {
        data: header,
        pos: 0,
    };
    tokens.next();
    let mut length = None;
    let mut flate = false;
    let mut parameters = false;
    let (mut typed, mut subtype, mut sized) = (false, false, false);
    loop {
        match tokens.next() {
            Some(b"/Type")
                if !typed && matches!(tokens.next(), Some(b"/EmbeddedFile" | b"/Metadata")) =>
            {
                typed = true
            }
            Some(b"/Subtype") if !subtype => {
                subtype = true;
                match tokens.next() {
                    Some(b"/Type1C" | b"/XML") => (),
                    Some([b'(', text @ .., b')'])
                        if text
                            .iter()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b)) => {}
                    _ => return false,
                }
            }
            Some(b"/Size") if !sized && tokens.next().and_then(number).is_some() => sized = true,
            Some(b"/Filter") if !flate && tokens.next() == Some(b"/FlateDecode") => flate = true,
            // The filter must precede the nested attachment metadata. Stock
            // stops looking for stream filters at the first closing dictionary.
            Some(b"/Params") if pdf.security.is_some() && flate && !parameters => {
                if tokens.next() != Some(b"<<") {
                    return false;
                }
                for name in [b"/CheckSum".as_slice(), b"/CreationDate", b"/ModDate"] {
                    if tokens.next() != Some(name)
                        || !matches!(tokens.next(),
                        Some([b'<', value @ .., b'>']) if !value.is_empty()
                            && value.len() <= 256 && value.len().is_multiple_of(2)
                            && value.iter().all(u8::is_ascii_hexdigit))
                    {
                        return false;
                    }
                }
                if tokens.next() != Some(b"/Size")
                    || tokens.next().and_then(number).is_none()
                    || tokens.next() != Some(b">>")
                {
                    return false;
                }
                parameters = true;
            }
            Some(b"/Length") if length.is_none() => {
                let value = &header[tokens.pos..];
                let Some(n) = tokens.next().and_then(number) else {
                    return false;
                };
                if let Some(id) = obj.length_ref {
                    if n != id.0
                        || tokens.next().and_then(number) != Some(id.1)
                        || tokens.next() != Some(b"R")
                        || !hooks::direct_contents(value)
                    {
                        return false;
                    }
                    let Some(&size) = pdf.lengths.get(&id) else {
                        return false;
                    };
                    length = Some(size);
                } else {
                    length = Some(n);
                }
            }
            Some(b">>") if tokens.next().is_none() => break,
            _ => return false,
        }
    }
    let Some(length) = length else { return false };
    if pdf.security.is_some() {
        if obj.length_ref.is_some() {
            return false;
        }
        if !flate {
            // Unfiltered AES needs a complete IV and whole ciphertext blocks.
            // Require the declared length to reach the raw endstream marker.
            return !subtype
                && !sized
                && (!typed || obj.embedded)
                && obj.filters.is_empty()
                && length >= 32
                && length.is_multiple_of(16)
                && length == encoded.len();
        }
    }
    length > 0
        && matches!(encoded.get(length..), Some(b"" | b"\n" | b"\r\n"))
        && (flate && obj.filters == [Filter::Flate]
            || !flate
                && obj.filters.is_empty()
                && (obj.length == Some(length) || obj.length_ref.is_some()))
}

// Stock sets OBJ_IMAGE only in the initial name state. A preceding Filter
// can change that state, so require Image first and exactly one direct filter
// for compressed images. Non-DCT images never enter the decoder.
fn image(header: &[u8], obj: &Object<'_>, encoded: &[u8]) -> bool {
    if obj.length_ref.is_some() || obj.embedded || obj.metadata {
        return false;
    }
    let mut tokens = Tokens {
        data: header,
        pos: 0,
    };
    if tokens.next() != Some(b"<<") {
        return false;
    }
    let (mut typed, mut image, mut eight_bit) = (false, false, false);
    let (mut width, mut height, mut channels) = (None, None, None);
    let mut filter = None;
    let mut length = None;
    loop {
        let Some(key) = tokens.next() else {
            return false;
        };
        if key == b">>" && tokens.next().is_none() {
            break;
        }
        let Some(value) = tokens.next() else {
            return false;
        };
        match key {
            b"/Type" if !typed && value == b"/XObject" => typed = true,
            b"/Subtype" if !image && value == b"/Image" => image = true,
            b"/Width" if width.is_none() => width = Some(value),
            b"/Height" if height.is_none() => height = Some(value),
            b"/ColorSpace" if channels.is_none() => {
                channels = Some(match value {
                    b"/DeviceRGB" => 3,
                    b"/DeviceGray" => 1,
                    _ => return false,
                })
            }
            b"/BitsPerComponent" if !eight_bit && value == b"8" => eight_bit = true,
            b"/Filter" if image && filter.is_none() => {
                filter = Some(match value {
                    b"/FlateDecode" => Filter::Flate,
                    b"/DCTDecode" | b"/DCT" => Filter::Jpeg,
                    _ => return false,
                })
            }
            b"/Length" if length.is_none() => length = Some(value),
            _ => return false,
        }
    }
    let (Some(width), Some(height), Some(channels), Some(length)) = (
        width.and_then(number),
        height.and_then(number),
        channels,
        length.and_then(number),
    ) else {
        return false;
    };
    if !typed
        || !image
        || !eight_bit
        || length == 0
        || !matches!(encoded.get(length..), Some(b"\n" | b"\r\n"))
        || obj.filters != filter.as_slice()
    {
        return false;
    }
    let Some(size) = width
        .checked_mul(height)
        .and_then(|n| n.checked_mul(channels))
    else {
        return false;
    };
    if !(1..=TOKEN_BLOCK).contains(&size) {
        return false;
    }
    match filter {
        None => length == size,
        Some(Filter::Flate) => true,
        // A space after the integer sends find_length down its indirect path.
        // Require the direct length that stock passes unchanged to the matcher.
        Some(Filter::Jpeg) => {
            obj.length == Some(length)
                && bounded(&encoded[..length], false)
                && encoded.starts_with(&[0xff, 0xd8, 0xff])
                && encoded[..length].ends_with(&[0xff, 0xd9])
        }
        _ => false,
    }
}

// Match the direct Standard dictionary used by qpdf. Stock scans raw names,
// so duplicate, escaped, or reordered selectors cannot use this proof.
pub(super) fn standard_aes(body: &[u8]) -> bool {
    let Some(rest) = body
        .trim_ascii()
        .strip_prefix(b"<< /CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV")
    else {
        return false;
    };
    let (modern, rest) = if let Some(rest) =
        rest.strip_prefix(b"2 /Length 16 >> >> /Filter /Standard /Length 128 /O ")
    {
        (false, rest)
    } else if let Some(rest) =
        rest.strip_prefix(b"3 /Length 32 >> >> /Filter /Standard /Length 256 /O ")
    {
        (true, rest)
    } else {
        return false;
    };
    let mut fields = rest.split(|&b| b == b' ');
    let hex = |field: Option<&[u8]>, len: usize| {
        field.is_some_and(|s| {
            s.len() == len + 2
                && s[0] == b'<'
                && s[len + 1] == b'>'
                && s[1..len + 1].iter().all(u8::is_ascii_hexdigit)
        })
    };
    let sizes = if modern { (96, 64) } else { (64, 0) };
    if !hex(fields.next(), sizes.0)
        || fields.next() != Some(b"/OE")
        || !hex(fields.next(), sizes.1)
        || fields.next() != Some(b"/P")
    {
        return false;
    }
    let permissions = fields.next();
    if modern && (fields.next() != Some(b"/Perms") || !hex(fields.next(), 32)) {
        return false;
    }
    if fields.next() != Some(b"/R") {
        return false;
    }
    // R6 also permits opening the document with extraction restricted.
    matches!(
        (modern, fields.next(), permissions),
        (true, Some(b"6"), Some(b"-4" | b"-20"))
            | (true, Some(b"5"), Some(b"-4"))
            | (false, Some(b"4"), Some(b"-4"))
    ) && fields.next() == Some(b"/StmF")
        && fields.next() == Some(b"/StdCF")
        && fields.next() == Some(b"/StrF")
        && fields.next() == Some(b"/StdCF")
        && fields.next() == Some(b"/U")
        && hex(fields.next(), sizes.0)
        && fields.next() == Some(b"/UE")
        && hex(fields.next(), sizes.1)
        && fields.next() == Some(b"/V")
        && fields.next() == Some(if modern { b"5" } else { b"4" })
        && fields.next() == Some(b">>")
        && fields.next().is_none()
}

pub(super) fn bounded(decoded: &[u8], contents: bool) -> bool {
    (6..=TOKEN_BLOCK).contains(&decoded.len()) && (!contents || decoded.len() < 8192)
}

/// A bounded, complete zlib stream must exactly reproduce the bytes presented
/// to the matcher. The contents pass must fit stock's single BUFSIZ read.
pub(super) fn complete(input: &[u8], decoded: &[u8], flate: bool, contents: bool) -> bool {
    if !bounded(decoded, contents) {
        return false;
    }
    if !flate {
        return input == decoded;
    }
    let mut decoder = flate2::Decompress::new(true);
    let mut output = vec![0; decoded.len() + 1];
    matches!(
        decoder.decompress(input, &mut output, flate2::FlushDecompress::Finish),
        Ok(flate2::Status::StreamEnd)
    ) && decoder.total_out() == decoded.len() as u64
        && &output[..decoded.len()] == decoded
        && matches!(
            input.get(decoder.total_in() as usize..),
            Some(b"" | b"\n" | b"\r\n")
        )
}
