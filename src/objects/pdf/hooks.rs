//! Metadata attached to one PDF parser invocation, independent of its current input map.
use super::{
    ChildSink, Dictionary, Filter, Handling, HookControl, Id, MAX_OBJECTS, Stage, StageOutcome,
    TOKEN_BLOCK, Tokens, number, white,
};
use crate::bytecode::{PdfHookContext, PdfHookObject, PdfPhase};
use memchr::memmem;
use std::{collections::HashMap, io};

mod ordinary;
pub(super) use ordinary::encrypted::{Layout as EncryptedLayout, verify as verify_encrypted};

pub(super) fn verify_cross_reference_layout(
    parent: &[u8],
    inventory: &HashMap<Id, Option<usize>>,
    hooks: Option<&Hooks<'_>>,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    if let Some(hooks) = hooks {
        return Ok(hooks
            .ordinary
            .as_ref()
            .is_some_and(|layout| layout.matches_physical(inventory)));
    }
    Ok(ordinary::verify(parent, sink.remaining(), || sink.check())?
        .is_some_and(|layout| layout.matches_physical(inventory)))
}

pub(super) struct Hooks<'a> {
    parent: &'a [u8],
    start: usize,
    objects: Option<Vec<PdfHookObject>>,
    physical_end: usize,
    continued: std::cell::Cell<bool>,
    flags: Option<u32>,
    known_nonzero: bool,
    image_names: bool,
    ordinary: Option<ordinary::Layout>,
}

impl<'a> Hooks<'a> {
    pub fn new(parent: &'a [u8], start: usize) -> Self {
        let flags = header_flags(parent, start);
        Self {
            parent,
            start,
            objects: Some(Vec::new()),
            physical_end: 0,
            continued: std::cell::Cell::new(true),
            flags,
            known_nonzero: flags.is_some_and(|v| v != 0),
            image_names: false,
            ordinary: None,
        }
    }

    /// Recognize ordinary object and cross-reference streams only after proving their layout.
    pub fn qualify_ordinary(&mut self, sink: &mut dyn ChildSink) -> io::Result<()> {
        if self.start == 0 && self.flags == Some(0) {
            self.ordinary = ordinary::verify(self.parent, sink.remaining(), || sink.check())?;
        }
        Ok(())
    }

    pub fn ordinary_header_end(&self, body: usize) -> Option<usize> {
        Some(self.ordinary.as_ref()?.metadata(body)?.header_end)
    }

    pub fn ordinary_stream(&self, object: &super::Object<'_>) -> bool {
        let Some(metadata) = self
            .ordinary
            .as_ref()
            .and_then(|layout| layout.metadata(object.start))
        else {
            return false;
        };
        if !self.can_verify_object()
            || (object.object_stream, object.xref)
                != match metadata.kind {
                    ordinary::Kind::Object => (true, false),
                    ordinary::Kind::Xref => (false, true),
                }
            || object.extra_stream_lf
        {
            return false;
        }
        let (Some(encoded), Some(expected)) = (
            object.stream_bytes(),
            self.parent.get(metadata.encoded.clone()),
        ) else {
            return false;
        };
        std::ptr::eq(encoded, expected)
            && if metadata.flate {
                object.filters == [Filter::Flate]
            } else {
                object.filters.is_empty()
                    && object.length_ref.is_none()
                    && object
                        .length
                        .is_some_and(|length| encoded.get(length..) == Some(b"\n"))
            }
    }

    pub fn run(
        &self,
        phase: PdfPhase,
        input: &[u8],
        sink: &mut dyn ChildSink,
    ) -> io::Result<HookControl> {
        sink.check()?;
        let result = sink.run_pdf_hooks(
            input,
            PdfHookContext {
                phase,
                flags: self.flags,
                objects: self.objects.as_deref(),
                start: self.start,
                size: self.parent.len() - self.start,
            },
        )?;
        if !matches!(result, HookControl::Continue) {
            self.continued.set(false);
        }
        let stage = match phase {
            PdfPhase::Pre => Stage::PdfHookPre,
            PdfPhase::Parsed => Stage::PdfHookParsed,
            PdfPhase::PostDump => Stage::PdfHookPostDump,
            PdfPhase::End => Stage::PdfHookEnd,
        };
        sink.record_native_stage(
            stage,
            match result {
                HookControl::Continue => StageOutcome::Returned,
                HookControl::Break | HookControl::Found => StageOutcome::Stopped,
            },
        );
        Ok(result)
    }

    // The supported PDF bytecode API is read-only. Missing metadata fails on
    // access. A break or hook finding never proves a physical child stop.
    pub fn continued(&self) -> bool {
        self.continued.get() && self.objects.is_some()
    }

    // cli_pdf runs END after successful extraction only for a nonzero flag word.
    pub fn end_excluded(&self) -> bool {
        self.continued() && self.flags == Some(0) && !self.known_nonzero
    }

    // Called after finish. A nonzero flag requires END even if other flags are unknown.
    pub fn end_returned(&self) -> bool {
        self.continued() && self.known_nonzero
    }

    pub fn parent_phase(
        &self,
        phase: PdfPhase,
        sink: &mut dyn ChildSink,
    ) -> io::Result<Option<Handling>> {
        Ok(match self.run(phase, self.parent, sink)? {
            HookControl::Continue => None,
            HookControl::Break => Some(Handling::Complete),
            HookControl::Found => Some(Handling::Stopped),
        })
    }

    pub fn finish(&self, sink: &mut dyn ChildSink) -> io::Result<Option<Handling>> {
        if self.known_nonzero {
            return self.parent_phase(PdfPhase::End, sink);
        }
        Ok(self.flags.is_none().then_some(Handling::Incomplete))
    }

    pub fn obfuscated_name(&mut self) {
        self.set_flag(1 << 11);
    }

    pub fn flate_decoded(&mut self, start: FlateStart) {
        let bits = (u32::from(start.lone_cr) << 7) | (u32::from(start.retry) << 6);
        if bits == 0 {
            return;
        }
        // Stock clears both Flate start flags before END on encrypted documents.
        if self.objects.is_some() && self.flags.is_some_and(|bits| bits & (1 << 17) == 0) {
            self.set_flag(bits);
        } else {
            self.unknown_flags();
        }
    }

    fn set_flag(&mut self, bit: u32) {
        self.known_nonzero = true;
        if let Some(flags) = &mut self.flags {
            *flags |= bit;
        }
    }

    pub fn filter_dictionary(&mut self, body: &[u8], dictionary: &Dictionary) {
        // A positive bit proves END is needed even when the full word is unknown.
        if self.objects.is_some() && many_filters(body, dictionary) {
            self.set_flag(1 << 14);
        }
    }

    // Defer image names only until the complete physical layout is available.
    pub fn check_name(&mut self, token: &[u8]) {
        if matches!(
            token,
            b"/XObject"
                | b"/Tile"
                | b"/Image"
                | b"/Width"
                | b"/Height"
                | b"/ColorSpace"
                | b"/DeviceRGB"
                | b"/DeviceGray"
                | b"/BitsPerComponent"
        ) {
            self.image_names = true;
        } else {
            self.unknown_flags();
        }
    }

    pub fn validate_images(&mut self, verified: bool) {
        if self.image_names && !verified {
            self.unknown_flags();
        }
    }

    pub fn image_flags(&self, dct: bool) -> bool {
        self.continued() && self.flags == Some(u32::from(dct) << 14) && self.known_nonzero == dct
    }

    pub fn unknown_flags(&mut self) {
        self.flags = None;
    }

    pub fn can_verify_object(&self) -> bool {
        self.flags.is_some() && self.objects.is_some()
    }

    pub fn validate_contents(
        &mut self,
        pdf: &super::Pdf<'_>,
        sink: &mut dyn ChildSink,
    ) -> io::Result<()> {
        if self.flags.is_none() || pdf.contents.is_empty() {
            return Ok(());
        }
        let mut streams = std::collections::HashSet::new();
        for (index, object) in pdf.objects.iter().enumerate() {
            if index % 1024 == 0 {
                sink.check()?;
            }
            if object.flate_start.is_some() && pdf.contents.contains(&object.id) {
                streams.insert(((object.id.0 << 8) | object.id.1) as u32);
            }
        }
        // Stock resolves the packed ID against every physical object. An absent,
        // aliased or non-stream target needs its own flag or extraction behavior.
        let mut matches = 0;
        for (index, object) in self.objects.iter().flatten().enumerate() {
            if index % 1024 == 0 {
                sink.check()?;
            }
            matches += usize::from(streams.contains(&object.id));
        }
        if streams.len() != pdf.contents.len() || matches != streams.len() {
            self.unknown_flags();
        }
        Ok(())
    }

    pub fn unknown_objects(&mut self) {
        self.objects = None;
    }

    pub fn add_object(&mut self, id: Id, start: usize) {
        if let Some(list) = &mut self.objects {
            if let (Ok(n), Ok(start)) = (u32::try_from(id.0), u32::try_from(start))
                && list.len() < MAX_OBJECTS
            {
                list.push(PdfHookObject {
                    id: (n << 8) | (id.1 as u32 & 255),
                    start,
                });
            } else {
                self.objects = None;
            }
        }
    }

    pub fn physical(
        &mut self,
        id: Id,
        start: usize,
        end: usize,
        sink: &mut dyn ChildSink,
    ) -> io::Result<()> {
        let data = &self.parent[self.start..];
        // Stock scans for raw object and end markers. The tokenizer can skip these
        // inside comments, strings and stream content. Keep only identical boundaries.
        let head = &data[self.physical_end..start - 3];
        let suffix = &head[head.len().saturating_sub(96)..];
        let mut p = suffix.len();
        let field = |pos: &mut usize| {
            let end = *pos;
            while *pos != 0 && white(suffix[*pos - 1]) {
                *pos -= 1;
            }
            let digits_end = *pos;
            while *pos != 0 && suffix[*pos - 1].is_ascii_digit() {
                *pos -= 1;
            }
            (digits_end < end && *pos != digits_end && *pos > 0 && white(suffix[*pos - 1]))
                .then(|| number(&suffix[*pos..digits_end]))
                .flatten()
        };
        let generation = field(&mut p);
        let object = field(&mut p);
        if generation != Some(id.1)
            || object != Some(id.0)
            || contains(head, b"obj", || sink.check())?
            || contains(&data[start..end - 6], b"endobj", || sink.check())?
        {
            self.unknown_objects();
            self.unknown_flags();
        }
        // The tokenizer skips comments. Stock's raw dictionary scan can still
        // recognize names in those bytes, so the exact flags are unknown.
        // For a proved ordinary stream, the complete dictionary ends before
        // its validated binary payload. Other objects retain the conservative check.
        let comment_end = self
            .ordinary
            .as_ref()
            .and_then(|layout| layout.header_end(start, end))
            .unwrap_or(end - 6);
        if self.flags.is_some() && contains(&data[start..comment_end], b"%", || sink.check())? {
            self.unknown_flags();
        }
        self.physical_end = end;
        self.add_object(id, start);
        Ok(())
    }

    pub fn finish_discovery(&mut self, sink: &mut dyn ChildSink) -> io::Result<()> {
        if contains(
            &self.parent[self.start + self.physical_end..],
            b"obj",
            || sink.check(),
        )? {
            self.unknown_objects();
            self.unknown_flags();
        }
        Ok(())
    }
}

// Stock counts the names registered for each distinct filter family. DCT has
// three names. Each other stream filter modeled here has two.
fn many_filters(body: &[u8], dictionary: &Dictionary) -> bool {
    let Some(range) = dictionary.range() else {
        return false;
    };
    // Limit extra work per physical object. Stock also needs a raw opening and
    // closing pair; comments, strings and nested dictionaries can change them.
    if range.end > TOKEN_BLOCK
        || !body[..range.start]
            .strip_suffix(b"<<")
            .is_some_and(|prefix| prefix.iter().all(|b| b" \t\r\n".contains(b)))
    {
        return false;
    }
    let dict = &body[range];
    if !dict
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || b" \t\r\n/[]".contains(b))
    {
        return false;
    }
    let mut tokens = Tokens { data: dict, pos: 0 };
    let mut first = None;
    let mut many = false;
    while let Some(key) = tokens.next() {
        let Some(value) = tokens.next() else {
            return false;
        };
        if key != b"/Filter" {
            if !matches!(
                key,
                b"/Type"
                    | b"/Subtype"
                    | b"/ColorSpace"
                    | b"/BitsPerComponent"
                    | b"/Width"
                    | b"/Height"
                    | b"/Length"
            ) || !(value.iter().all(u8::is_ascii_digit)
                || matches!(
                    value,
                    b"/XObject"
                        | b"/Image"
                        | b"/DeviceGray"
                        | b"/DeviceRGB"
                        | b"/DeviceCMYK"
                        | b"/EmbeddedFile"
                ))
            {
                return false;
            }
            continue;
        }
        if first.is_some() {
            return false;
        }
        let array = value == b"[";
        let mut token = value;
        loop {
            if array {
                let Some(next) = tokens.next() else {
                    return false;
                };
                if next == b"]" {
                    if first.is_none() {
                        return false;
                    }
                    break;
                }
                token = next;
            }
            let filter = Filter::parse(token);
            if matches!(filter, Filter::Crypt | Filter::Unsupported) {
                return false;
            }
            many |= *first.get_or_insert(filter) != filter || filter == Filter::Jpeg;
            if !array {
                break;
            }
        }
    }
    many
}

pub(super) fn direct_contents(rest: &[u8]) -> bool {
    let mut fields = rest[..rest.len().min(32)].splitn(4, |&b| b == b' ');
    matches!(fields.next(), Some(b""))
        && fields
            .next()
            .and_then(number)
            .is_some_and(|id| id <= 0xff_ffff)
        && fields
            .next()
            .and_then(number)
            .is_some_and(|generation| generation <= 255)
        && fields
            .next()
            .is_some_and(|tail| matches!(tail, [b'R', b' ' | b'\r' | b'\n' | b'\t' | b'>', ..]))
}

#[derive(Clone, Copy)]
pub(super) struct FlateStart {
    lone_cr: bool,
    pub retry: bool,
    pub direct_trim: Option<u8>,
}

impl FlateStart {
    pub const DIRECT: Self = Self {
        lone_cr: false,
        retry: false,
        direct_trim: None,
    };
}

// Stock measures from the first raw "stream" in the object's body.
pub(super) fn flate_start(body: &[u8], encoded: &[u8]) -> Option<FlateStart> {
    let at = memmem::find(&body[..body.len().min(TOKEN_BLOCK)], b"stream")?;
    let header = &body[..at];
    if !header
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || b" \r\t\n/<>".contains(b))
    {
        return None;
    }
    let mut tokens = Tokens {
        data: header,
        pos: 0,
    };
    if tokens.next() != Some(b"<<") {
        return None;
    }
    let mut filtered = false;
    let mut embedded = false;
    let mut length = None;
    loop {
        match tokens.next() {
            Some(b"/Filter")
                if !filtered && matches!(tokens.next(), Some(b"/FlateDecode" | b"/Fl")) =>
            {
                filtered = true
            }
            Some(b"/Type") if !embedded && tokens.next() == Some(b"/EmbeddedFile") => {
                embedded = true
            }
            Some(b"/Length") if length.is_none() => {
                let value = number(tokens.next()?)?;
                // Both parsers try an indirect length after a literal space.
                // This dictionary permits only a following key or closing pair.
                length = Some((value, header.get(tokens.pos) == Some(&b' ')));
            }
            Some(b">>") if tokens.next().is_none() => break,
            _ => return None,
        }
    }
    let (length, full_stream) = length.filter(|&(n, _)| n > 0)?;
    let (lone_cr, payload) = match &body[at + 6..] {
        [b'\r', b'\n', b'\n', rest @ ..] => (false, rest),
        [b'\r', b'\n', rest @ ..] | [b'\n', rest @ ..] => (false, rest),
        [b'\r', rest @ ..] if encoded.len() > 2 => (true, rest),
        _ => return None,
    };
    // Stock counts the CR against the direct length before Flate removes it.
    // Three extra raw bytes select the whole stream instead of the direct length.
    let direct_trim = if lone_cr && !full_stream {
        match encoded.len().checked_add(1)?.saturating_sub(length) {
            n @ 0..=2 => Some(n as u8),
            3 => Some(0),
            _ => return None,
        }
    } else {
        None
    };
    let retry = super::filters::invalid_zlib_header(encoded);
    if !filtered
        || matches!(encoded.first(), None | Some(b'\r'))
        || !std::ptr::eq(encoded.as_ptr(), payload.as_ptr())
        || !(direct_trim.is_some()
            || matches!(encoded.get(length..), Some(b"" | b"\r\n" | b"\n"))
            || retry && !full_stream && encoded.get(length..).is_some_and(|tail| tail.len() <= 2))
        || encoded.starts_with(b"\n") && !retry
    {
        return None;
    }
    payload
        .get(encoded.len()..)
        .and_then(|tail| tail.strip_prefix(b"endstream"))
        .is_some_and(|tail| {
            tail.len() <= TOKEN_BLOCK && tail.iter().all(|b| b" \r\n\t".contains(b))
        })
        .then_some(FlateStart {
            lone_cr,
            retry,
            direct_trim,
        })
}

pub(super) fn direct_flate_end(
    bytes: &[u8],
    trim: u8,
    aligned: bool,
    check: impl FnMut() -> io::Result<()>,
) -> io::Result<Option<usize>> {
    // Stock's first raw endobj can shorten the stream before the declared length applies.
    if !aligned && contains(bytes, b"endobj", check)? {
        return Ok(None);
    }
    Ok(bytes.len().checked_sub(usize::from(trim)))
}

pub(super) fn contains(
    data: &[u8],
    pattern: &[u8],
    mut check: impl FnMut() -> io::Result<()>,
) -> io::Result<bool> {
    let finder = memmem::Finder::new(pattern);
    for start in (0..data.len()).step_by(TOKEN_BLOCK) {
        check()?;
        if finder
            .find(&data[start..data.len().min(start + TOKEN_BLOCK + pattern.len() - 1)])
            .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn header_flags(parent: &[u8], start: usize) -> Option<u32> {
    let data = &parent[start..];
    let version = data.get(5..8)?;
    let mut flags =
        u32::from(!(version[0] == b'1' && version[1] == b'.' && matches!(version[2], b'1'..=b'9')));
    flags |= u32::from(start != 0) << 1;
    let tail = &parent[parent.len().saturating_sub(2048)..];
    let xref = memmem::rfind(tail, b"%%EOF")
        .filter(|&n| n > 0)
        .and_then(|n| memmem::rfind(&tail[..n], b"startxref"))
        .filter(|&n| n > 0);
    let Some(xref) = xref else {
        return Some(flags | 4);
    };
    if memmem::find(tail, b"/Encrypt").is_some() {
        flags |= 1 << 17;
    }
    let arg = tail[xref + 9..].trim_ascii_start();
    let n = arg.iter().take_while(|b| b.is_ascii_digit()).count();
    if n == 0 {
        return None;
    }
    let offset = number(&arg[..n])?;
    let span = data.get(offset..).unwrap_or_default();
    let span = &span[..span.len().min(4096)];
    let p = span
        .iter()
        .position(|b| !matches!(b, b' ' | b'\r' | b'\n'))
        .unwrap_or(span.len());
    let span = &span[p..];
    if span.len() <= 4
        || (!span.starts_with(b"xref") && memmem::find(&span[..span.len() - 1], b"/XRef").is_none())
    {
        flags |= 4;
    }
    Some(flags)
}

/// These physical object tokens do not set flags during stock name parsing.
/// Other dictionaries can still use the phase, file and object APIs.
pub(super) fn passive_token(token: &[u8]) -> bool {
    if let Some(text) = token
        .strip_prefix(b"(")
        .and_then(|value| value.strip_suffix(b")"))
    {
        return text.len() <= TOKEN_BLOCK
            && text
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(b))
            && memmem::find(text, b"stream").is_none();
    }
    if token.starts_with(b"/") && token.len() <= 64 && token.contains(&b'#') {
        return matches!(
            super::escaped_token(token, &mut [0; 63]),
            Some(b"Type" | b"Page")
        );
    }
    matches!(
        token,
        b"<<"
            | b">>"
            | b"["
            | b"]"
            | b"R"
            | b"endobj"
            | b"stream"
            | b"endstream"
            | b"/Type"
            | b"/Catalog"
            | b"/Pages"
            | b"/Page"
            | b"/Kids"
            | b"/Count"
            | b"/Parent"
            | b"/MediaBox"
            | b"/Length"
            | b"/EmbeddedFile"
            | b"/Names"
            | b"/EmbeddedFiles"
            | b"/Title"
            | b"/Filespec"
            | b"/EF"
            | b"/F"
            | b"/Resources"
            // These font names have no entry in stock's pdfname_actions.
            | b"/Font"
            | b"/F1"
            | b"/Subtype"
            | b"/Type1"
            | b"/BaseFont"
            | b"/Helvetica"
    ) || token.len() <= 20
        && token.first().is_some_and(u8::is_ascii_digit)
        && token.iter().all(u8::is_ascii_digit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dictionary(body: &[u8]) -> Dictionary {
        let mut dict = Dictionary::default();
        let mut tokens = Tokens { data: body, pos: 0 };
        while let Some(token) = tokens.next() {
            dict.observe(token, tokens.pos);
        }
        dict
    }

    #[test]
    fn direct_length_requires_an_aligned_physical_end() -> io::Result<()> {
        let mut bytes = vec![b' '; TOKEN_BLOCK - 2];
        bytes.extend_from_slice(b"endobj");
        assert_eq!(direct_flate_end(&bytes, 2, false, || Ok(()))?, None);
        assert_eq!(direct_flate_end(b"receipt", 2, false, || Ok(()))?, Some(5));
        let err = direct_flate_end(&bytes, 2, false, || Err(io::ErrorKind::Interrupted.into()))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        Ok(())
    }

    #[test]
    fn many_filters_counts_distinct_families_in_a_direct_dictionary() {
        for (body, expected) in [
            (b"<< /Filter /DCTDecode >>".as_slice(), true),
            (b"<</Filter/DCT>>", true),
            (b"<< /ColorSpace /DeviceRGB /Filter /DCT >>", true),
            (b"<< /ColorSpace /DeviceCMYK /Filter /DCT >>", true),
            (b"<< /Filter [/AHx /LZW] >>", true),
            (b"<< /Filter /LZW >>", false),
            (b"<< /Filter [/LZW /LZWDecode] >>", false),
            (b"<< /Filter [/Crypt /DCT] >>", false),
            (b"<< /Type /DCT >>", false),
            (b"<< /Length 1 >> << /Filter /DCT >>", false),
            (b"<< /Title (>>) /Filter /DCT >>", false),
            (b"<< /Filter % comment\n/DCT >>", false),
        ] {
            assert_eq!(many_filters(body, &dictionary(body)), expected);
        }
        let mut long = vec![b' '; TOKEN_BLOCK];
        long.extend_from_slice(b"<< /Filter /DCT >>");
        assert!(!many_filters(&long, &dictionary(&long)));
    }

    #[test]
    fn a_proven_filter_flag_preserves_unknown_metadata() {
        let body = b"<< /Filter /DCT >>";
        let dict = dictionary(body);
        let header = b"%PDF-1.5\nxref\nstartxref\n9\n%%EOF";
        let mut hooks = Hooks::new(header, 0);
        assert_eq!(hooks.flags, Some(0));
        assert!(!hooks.known_nonzero);
        assert!(hooks.end_excluded());
        hooks.unknown_flags();
        assert!(!hooks.end_excluded());
        hooks.filter_dictionary(body, &dict);
        assert!(hooks.known_nonzero);
        assert_eq!(hooks.flags, None);

        let mut hooks = Hooks::new(header, 0);
        hooks.filter_dictionary(body, &dict);
        assert_eq!(hooks.flags, Some(1 << 14));
        assert!(!hooks.end_excluded());
    }
}
