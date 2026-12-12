//! Scan PDF streams after the raw PDF matcher, in physical indirect-object order.
use super::{ChildSink, Handling, HookControl, Limit, ObjectBytes, Snapshot, Stage, StageOutcome};
use crate::bytecode::PdfPhase;
use std::collections::{HashMap, HashSet};
use std::io::{self, Write};

mod destination;
mod filters;
mod hooks;
use hooks::{FlateStart, Hooks};
mod object_stream;
mod precedence;
mod security;
mod xref;
use filters::{Filter, Output};

type Id = (usize, usize);
const MAX_OBJECTS: usize = 65_536;
const MAX_FILTERS: usize = 64;

#[derive(Clone)]
struct Tokens<'a> {
    data: &'a [u8],
    pos: usize,
}

fn white(b: u8) -> bool {
    b == 0 || b.is_ascii_whitespace()
}

fn delimiter(b: u8) -> bool {
    white(b) || b"()<>[]{}/%".contains(&b)
}

// Each chunk is borrowed from the PDF. Check within long tokens as well as
// between tokens, including skipped comments and nested literal strings.
const TOKEN_BLOCK: usize = 64 * 1024;

#[derive(Default)]
struct TokenBudget(usize);

impl TokenBudget {
    fn charge(
        &mut self,
        bytes: usize,
        check: &mut (impl FnMut() -> io::Result<()> + ?Sized),
    ) -> io::Result<()> {
        self.0 += bytes;
        if self.0 >= TOKEN_BLOCK {
            self.0 -= TOKEN_BLOCK;
            check()?;
        }
        Ok(())
    }
}

impl<'a> Tokens<'a> {
    fn skip_while(
        &mut self,
        mut predicate: impl FnMut(u8) -> bool,
        charge: &mut impl FnMut(usize) -> io::Result<()>,
    ) -> io::Result<()> {
        for chunk in self.data[self.pos..].chunks(TOKEN_BLOCK) {
            let n = chunk
                .iter()
                .position(|&b| !predicate(b))
                .unwrap_or(chunk.len());
            self.pos += n;
            charge(n)?;
            if n != chunk.len() {
                break;
            }
        }
        Ok(())
    }

    fn next_with(
        &mut self,
        charge: &mut impl FnMut(usize) -> io::Result<()>,
    ) -> io::Result<Option<&'a [u8]>> {
        while let Some(&b) = self.data.get(self.pos) {
            if b == b'%' {
                self.skip_while(|c| !matches!(c, b'\n' | b'\r'), charge)?;
            } else if white(b) {
                self.skip_while(white, charge)?;
            } else {
                break;
            }
        }
        let at = self.pos;
        let Some(&b) = self.data.get(at) else {
            return Ok(None);
        };
        self.pos += 1;
        charge(1)?;
        match b {
            b'(' => {
                let mut depth = 1usize;
                let mut escaped_at = None;
                'literal: for chunk in self.data[self.pos..].chunks(TOKEN_BLOCK) {
                    for i in memchr::memchr3_iter(b'(', b')', b'\\', chunk) {
                        let at = self.pos + i;
                        if escaped_at == Some(at) {
                            continue;
                        }
                        match chunk[i] {
                            b'\\' => escaped_at = Some(at + 1),
                            b'(' => depth += 1,
                            _ => {
                                depth -= 1;
                                if depth == 0 {
                                    self.pos = at + 1;
                                    charge(i + 1)?;
                                    break 'literal;
                                }
                            }
                        }
                    }
                    self.pos += chunk.len();
                    charge(chunk.len())?;
                }
            }
            b'<' | b'>' if self.data.get(self.pos) == Some(&b) => self.pos += 1,
            b'<' => {
                self.skip_while(|c| c != b'>', charge)?;
                self.pos += usize::from(self.pos < self.data.len());
            }
            b'>' | b'[' | b']' | b'{' | b'}' | b')' => (),
            _ => self.skip_while(|c| !delimiter(c), charge)?,
        }
        Ok(Some(&self.data[at..self.pos]))
    }

    fn next(&mut self) -> Option<&'a [u8]> {
        self.next_with(&mut |_| Ok(()))
            .expect("unchecked PDF token")
    }

    fn next_checked(
        &mut self,
        budget: &mut TokenBudget,
        sink: &mut dyn ChildSink,
    ) -> io::Result<Option<&'a [u8]>> {
        self.next_with(&mut |n| budget.charge(n, &mut || sink.check()))
    }

    fn integer_checked(
        &mut self,
        budget: &mut TokenBudget,
        sink: &mut dyn ChildSink,
    ) -> io::Result<Option<usize>> {
        let Some(token) = self.next_checked(budget, sink)? else {
            return Ok(None);
        };
        number_with(token, &mut |n| budget.charge(n, &mut || sink.check()))
    }

    fn reference_checked(
        &self,
        budget: &mut TokenBudget,
        sink: &mut dyn ChildSink,
    ) -> io::Result<Option<Id>> {
        let mut copy = self.clone();
        let Some(id) = copy.integer_checked(budget, sink)? else {
            return Ok(None);
        };
        let Some(generation) = copy.integer_checked(budget, sink)? else {
            return Ok(None);
        };
        Ok((copy.next_checked(budget, sink)? == Some(b"R")).then_some((id, generation)))
    }

    fn reference(&self) -> Option<Id> {
        let mut input = self.clone();
        let id = (number(input.next()?)?, number(input.next()?)?);
        (input.next()? == b"R").then_some(id)
    }

    fn skip_value(&mut self) -> bool {
        let Some(token) = self.next() else {
            return false;
        };
        let mut depth = usize::from(matches!(token, b"[" | b"<<"));
        while depth != 0 {
            match self.next() {
                Some(b"[" | b"<<") => depth += 1,
                Some(b"]" | b">>") => depth -= 1,
                Some(_) => (),
                None => return false,
            }
        }
        true
    }
}

fn number_with(
    token: &[u8],
    charge: &mut impl FnMut(usize) -> io::Result<()>,
) -> io::Result<Option<usize>> {
    if !token.first().is_some_and(u8::is_ascii_digit) {
        return Ok(None);
    }
    let mut value = 0usize;
    for chunk in token.chunks(TOKEN_BLOCK) {
        charge(chunk.len())?;
        for &b in chunk {
            if !b.is_ascii_digit() {
                return Ok(None);
            }
            let Some(n) = value
                .checked_mul(10)
                .and_then(|n| n.checked_add((b - b'0') as usize))
            else {
                return Ok(None);
            };
            value = n;
        }
    }
    Ok(Some(value))
}

fn number(token: &[u8]) -> Option<usize> {
    number_with(token, &mut |_| Ok(())).expect("unchecked PDF integer")
}

#[derive(Default)]
struct Object<'a> {
    id: Id,
    start: usize,
    length: Option<usize>,
    length_ref: Option<Id>,
    raw_destination: bool,
    encoded: Option<&'a [u8]>,
    extra_stream_lf: bool,
    filters: Vec<Filter>,
    flate_start: Option<FlateStart>,
    image: bool,
    embedded: bool,
    metadata: bool,
    object_stream: bool,
    xref: bool,
    directory: Option<object_stream::Directory>,
    unsupported: bool,
}

impl<'a> Object<'a> {
    fn stream_bytes(&self) -> Option<&'a [u8]> {
        let bytes = self.encoded?;
        if self.extra_stream_lf {
            bytes.strip_prefix(b"\n")
        } else {
            Some(bytes)
        }
    }
}

struct Pdf<'a> {
    objects: Vec<Object<'a>>,
    count: usize,
    undumped_objects: Option<usize>,
    object_ids: HashMap<Id, Option<usize>>,
    qualified_physical_ids: bool,
    packed_carriers: usize,
    obfuscated_name: bool,
    lengths: HashMap<Id, usize>,
    contents: HashSet<Id>,
    security: Option<security::Security>,
    /// Stock reads a locked document's streams without decrypting them.
    locked: bool,
}

impl Pdf<'_> {
    fn record_object_id(&mut self, id: Id, physical_offset: Option<usize>) -> bool {
        // Stock stores a 24-bit object number and an 8-bit generation in pdf_obj.id.
        let (number, generation) = id;
        let std::collections::hash_map::Entry::Vacant(entry) = self.object_ids.entry(id) else {
            return false;
        };
        entry.insert(physical_offset);
        let stock_number =
            u32::try_from(number).is_ok_and(|number| number != 0 && number <= u32::MAX >> u8::BITS);
        stock_number && generation <= usize::from(u8::MAX)
    }
}

fn stream_start(input: &mut Tokens<'_>) -> Option<usize> {
    while matches!(input.data.get(input.pos), Some(b' ' | b'\t')) {
        input.pos += 1;
    }
    match input.data.get(input.pos..)? {
        [b'\r', b'\n', ..] => Some(input.pos + 2),
        [b'\n' | b'\r', ..] => Some(input.pos + 1),
        _ => None,
    }
}

fn read_stream<'a>(
    input: &mut Tokens<'a>,
    check: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<Option<&'a [u8]>> {
    let Some(start) = stream_start(input) else {
        return Ok(None);
    };
    let rest = &input.data[start..];
    let marker = b"endstream";
    let finder = memchr::memmem::Finder::new(marker);
    for at in (0..rest.len()).step_by(TOKEN_BLOCK) {
        check()?;
        let end = rest
            .len()
            .min(at.saturating_add(TOKEN_BLOCK + marker.len() - 1));
        if let Some(offset) = finder.find(&rest[at..end]) {
            let position = at + offset;
            input.pos = start + position + marker.len();
            return Ok(Some(&rest[..position]));
        }
    }
    Ok(None)
}

// Use the first complete dictionary in an object. Positions are relative to its body.
#[derive(Default)]
struct Dictionary {
    start: usize,
    depth: usize,
    end: Option<usize>,
}

impl Dictionary {
    fn observe(&mut self, token: &[u8], pos: usize) {
        if self.end.is_some() {
            return;
        }
        match token {
            b"<<" => {
                if self.depth == 0 {
                    self.start = pos;
                }
                self.depth += 1;
            }
            b">>" if self.depth > 0 => {
                self.depth -= 1;
                if self.depth == 0 {
                    self.end = Some(pos - 2);
                }
            }
            _ => {}
        }
    }

    fn range(&self) -> Option<std::ops::Range<usize>> {
        Some(self.start..self.end?)
    }
}

#[derive(Default)]
struct NameFlags {
    embedded: bool,
    obfuscated: bool,
    escaped_child_structure: bool,
}

fn obfuscated_dictionary(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<bool> {
    for chunk in bytes.chunks(TOKEN_BLOCK) {
        sink.check()?;
        if memchr::memchr(b'#', chunk).is_some() {
            return Ok(name_flags(bytes, Some(0..bytes.len()), &mut || sink.check())?.obfuscated);
        }
    }
    Ok(false)
}

fn read_name(bytes: &[u8], output: &mut [u8; 63]) -> (usize, usize, bool) {
    let (mut at, mut len, mut escaped) = (0, 0, false);
    while len < output.len() && at < bytes.len() {
        let b = bytes[at];
        if b == b'#' {
            let Some(byte) = bytes
                .get(at + 1..at + 3)
                .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
                .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok())
            else {
                break;
            };
            output[len] = byte;
            at += 3;
            escaped = true;
        } else if b" \t\r\n/>[]<(".contains(&b) {
            break;
        } else {
            output[len] = b;
            at += 1;
        }
        len += 1;
    }
    (at, len, escaped)
}

fn escaped_token<'a>(token: &[u8], output: &'a mut [u8; 63]) -> Option<&'a [u8]> {
    let bytes = token.strip_prefix(b"/")?;
    let (used, len, escaped) = read_name(bytes, output);
    (escaped && used == bytes.len()).then_some(&output[..len])
}

// Stock reads every `/` in a dictionary through a small name state machine.
// `/EmbeddedFile` sets its flag only in the idle state. `/Filter` keeps the
// filter state until `/Length` or `/Crypt`, so a later type name is ignored.
fn name_flags(
    dict: &[u8],
    heuristic_range: Option<std::ops::Range<usize>>,
    check: &mut impl FnMut() -> io::Result<()>,
) -> io::Result<NameFlags> {
    #[derive(PartialEq)]
    enum State {
        Idle,
        S,
        Filter,
        Launch,
    }
    const IDLE_NAMES: &[&[u8]] = &[
        b"EmbeddedFile",
        b"Image",
        b"Type",
        b"Page",
        b"Author",
        b"Producer",
        b"CreationDate",
        b"ModDate",
        b"Creator",
        b"Title",
        b"Keywords",
        b"Subject",
        b"Pages",
        b"Colors",
        b"RichMedia",
        b"AcroForm",
        b"XFA",
        b"Linearized",
        b"Contents",
        b"S",
    ];
    const FILTER_NAMES: &[&[u8]] = &[
        b"ASCIIHexDecode",
        b"ASCII85Decode",
        b"A85",
        b"AHx",
        b"FlateDecode",
        b"Fl",
        b"LZWDecode",
        b"LZW",
        b"RunLengthDecode",
        b"RL",
        b"CCITTFaxDecode",
        b"CCF",
        b"JBIG2Decode",
        b"DCTDecode",
        b"DCT",
        b"JPXDecode",
        b"Standard",
        b"Crypt",
        b"Length",
    ];
    let mut state = State::Idle;
    let mut flags = NameFlags::default();
    let mut at = 0;
    let mut next_check = 0;
    let mut name = [0; 63];
    while at < dict.len() {
        if at >= next_check {
            check()?;
            next_check = at.saturating_add(TOKEN_BLOCK);
        }
        let end = dict.len().min(next_check);
        let Some(slash) = memchr::memchr(b'/', &dict[at..end]) else {
            at = end;
            continue;
        };
        at += slash + 1;
        let start = at - 1;
        let (used, len, escaped) = read_name(&dict[at..], &mut name);
        at += used;
        let name = &name[..len];
        if escaped && heuristic_range.as_ref().is_some_and(|r| r.contains(&start)) {
            let common = name.split(|&b| b == 0).next().unwrap_or_default();
            // Packed action, content and filter layouts need their own child scheduling.
            flags.escaped_child_structure |= FILTER_NAMES.contains(&common)
                || matches!(
                    common,
                    b"Contents"
                        | b"OpenAction"
                        | b"JavaScript"
                        | b"JS"
                        | b"Launch"
                        | b"Filter"
                        | b"Linearized"
                        | b"Image"
                        | b"Catalog"
                );
            flags.obfuscated |= FILTER_NAMES.contains(&common)
                || matches!(
                    common,
                    b"EmbeddedFile"
                        | b"Image"
                        | b"Type"
                        | b"Page"
                        | b"Linearized"
                        | b"Contents"
                        | b"S"
                        | b"Filter"
                        | b"Launch"
                        | b"Sig"
                        | b"V"
                        | b"R"
                        | b"JavaScript"
                        | b"OpenAction"
                );
        }
        state = match name {
            b"Filter" => State::Filter,
            b"Launch" => State::Launch,
            b"Sig" | b"V" | b"R" | b"JavaScript" | b"OpenAction" => State::Idle,
            _ if IDLE_NAMES.contains(&name) && state == State::Idle => {
                flags.embedded |= name == b"EmbeddedFile";
                if name == b"S" { State::S } else { State::Idle }
            }
            _ if FILTER_NAMES.contains(&name) && state == State::Filter => {
                if matches!(name, b"Crypt" | b"Length") {
                    State::Idle
                } else {
                    State::Filter
                }
            }
            // A known name from another state resets only the `/S` state.
            _ if (IDLE_NAMES.contains(&name) || FILTER_NAMES.contains(&name))
                && state == State::S =>
            {
                State::Idle
            }
            _ => state,
        };
    }
    Ok(flags)
}

fn trim_eol(bytes: &[u8]) -> &[u8] {
    bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .or_else(|| bytes.strip_suffix(b"\r"))
        .unwrap_or(bytes)
}

fn parse<'a>(
    data: &'a [u8],
    heuristic_alerts: bool,
    mut hooks: Option<&mut Hooks<'_>>,
    sink: &mut dyn ChildSink,
) -> io::Result<Option<Pdf<'a>>> {
    let mut input = Tokens { data, pos: 0 };
    let mut token_budget = TokenBudget::default();
    let mut pdf = Pdf {
        objects: Vec::new(),
        count: 0,
        undumped_objects: None,
        object_ids: HashMap::new(),
        qualified_physical_ids: true,
        packed_carriers: 0,
        obfuscated_name: false,
        lengths: HashMap::new(),
        contents: HashSet::new(),
        security: None,
        locked: false,
    };
    let mut trailer = None;
    let mut standard = None;
    let mut encrypted = false;
    let mut ambiguous = false;
    let mut requests = Vec::new();
    let mut count = 0usize;
    let mut undumped_objects = 0usize;
    let mut last = [None, None];
    while let Some(tok) = input.next_checked(&mut token_budget, sink)? {
        if tok == b"trailer" {
            ambiguous |= trailer.replace(input.pos).is_some();
        } else if tok == b"/Encrypt" {
            if trailer.is_none() || encrypted {
                return Ok(None);
            }
            encrypted = true;
        }
        if tok != b"obj" {
            last = [last[1], number(tok).map(|id| (id, input.pos - tok.len()))];
            continue;
        }
        sink.check()?;
        count += 1;
        if count > MAX_OBJECTS {
            return Ok(None);
        }
        let [Some((id, offset)), Some((gen_id, _))] = last else {
            return Ok(None);
        };
        let mut obj = Object {
            id: (id, gen_id),
            start: input.pos,
            ..Object::default()
        };
        pdf.qualified_physical_ids &= pdf.record_object_id(obj.id, Some(offset));
        let ordinary_header_end = hooks
            .as_ref()
            .and_then(|hooks| hooks.ordinary_header_end(obj.start));
        let mut has_opening = false;
        let mut standard_filter = false;
        let mut saw_filter = false;
        let mut lone_cr_opening = false;
        let mut escaped_name = None;
        let mut dictionary = Dictionary::default();
        let mut passive_escape = false;
        let mut encrypt_entry = false;
        let mut copy = input.clone();
        if let Some(n) = copy.next_checked(&mut token_budget, sink)?.and_then(number)
            && copy.next_checked(&mut token_budget, sink)? == Some(b"endobj".as_slice())
        {
            pdf.lengths.insert(obj.id, n);
        }
        loop {
            let Some(tok) = input.next_checked(&mut token_budget, sink)? else {
                return Ok(None);
            };
            dictionary.observe(tok, input.pos - obj.start);
            if let Some(hooks) = hooks.as_deref_mut()
                && !matches!(tok, b"/Filter" | b"/Contents")
                && !hooks::passive_token(tok)
                && !ordinary_header_end.is_some_and(|end| input.pos <= end)
            {
                hooks.check_name(tok);
            }

            match tok {
                b"endobj" => {
                    if obj.encoded.is_none()
                        && heuristic_alerts
                        && !pdf.obfuscated_name
                        && let Some(r) = dictionary.range()
                    {
                        let bytes = &data[obj.start + r.start..obj.start + r.end];
                        pdf.obfuscated_name = obfuscated_dictionary(bytes, sink)?;
                    }
                    obj.unsupported |= passive_escape && (obj.encoded.is_some() || has_opening);
                    if let Some(name) = escaped_name {
                        obj.unsupported |= obj.encoded.is_none()
                            || !security::embedded_mime(&data[obj.start..input.pos], name);
                    }
                    if standard_filter {
                        let body = &data[obj.start..input.pos - 6];
                        ambiguous |= standard.replace((obj.id, body)).is_some();
                    }
                    if has_opening {
                        let body = &data[obj.start..input.pos - 6];
                        match destination::catalog(body, &mut || sink.check())? {
                            Some(destination::Destination::Inline) if obj.encoded.is_none() => {
                                obj.raw_destination = true;
                                obj.encoded = Some(body);
                            }
                            Some(value) if obj.encoded.is_none() => {
                                requests.push((pdf.objects.len(), value))
                            }
                            _ => obj.unsupported = true,
                        }
                    }
                    break;
                }
                b"stream" => {
                    let flags = name_flags(
                        &data[obj.start..input.pos],
                        dictionary
                            .range()
                            .filter(|_| heuristic_alerts && !pdf.obfuscated_name),
                        &mut || sink.check(),
                    )?;
                    obj.embedded = flags.embedded;
                    pdf.obfuscated_name |= flags.obfuscated;
                    obj.directory = object_stream::Directory::read(&data[obj.start..input.pos]);
                    lone_cr_opening =
                        matches!(&data[input.pos..], [b'\r', next, ..] if *next != b'\n');
                    // Stock uses the first raw marker. A complete endstream supplies
                    // its minimum remaining span even when the payload is empty.
                    obj.extra_stream_lf = data[input.pos..].starts_with(b"\r\n\n")
                        && !hooks::contains(&data[obj.start..input.pos - 6], b"stream", || {
                            sink.check()
                        })?;
                    let Some(encoded) = read_stream(&mut input, &mut || sink.check())? else {
                        return Ok(None);
                    };
                    obj.encoded = Some(encoded);
                }
                b"/Contents" => {
                    if let Some(hooks) = hooks.as_deref_mut()
                        && (dictionary.depth != 1
                            || dictionary.end.is_some()
                            || !hooks::direct_contents(&data[input.pos..]))
                    {
                        hooks.unknown_flags();
                    }
                    if let Some(id) = input.reference() {
                        pdf.contents.insert(id);
                        if pdf.contents.len() > MAX_OBJECTS {
                            return Ok(None);
                        }
                    }
                }
                b"/Length" => {
                    obj.length_ref = input.reference();
                    let mut look = input.clone();
                    let candidate = look.next().and_then(number);
                    if input.data.get(look.pos) != Some(&b' ') {
                        obj.length = candidate;
                    }
                }
                b"/Filter" => {
                    saw_filter = true;
                    if !obj.filters.is_empty() {
                        return Ok(None);
                    }
                    let Some(first) = input.next() else {
                        return Ok(None);
                    };
                    standard_filter |= first == b"/Standard";
                    if first == b"[" {
                        loop {
                            let Some(name) = input.next() else {
                                return Ok(None);
                            };
                            if name == b"]" {
                                break;
                            }
                            if obj.filters.len() >= MAX_FILTERS {
                                return Ok(None);
                            }
                            obj.filters.push(Filter::parse(name));
                        }
                    } else {
                        obj.filters.push(Filter::parse(first));
                    }
                }
                b"/Image" => obj.image = true,
                b"/Metadata" => obj.metadata = true,
                b"/ObjStm" => obj.object_stream = true,
                b"/XRef" => obj.xref = true,
                b"/OpenAction" => {
                    obj.unsupported |= has_opening;
                    has_opening = true;
                }
                b"/JS" | b"/JavaScript" | b"/Launch" => obj.unsupported = true,
                // The sampled filters use their defaults even with explicit decode parameters.
                b"/DecodeParms" | b"/DP" => {
                    if !input.skip_value() {
                        return Ok(None);
                    }
                }
                b"/Encrypt" if !encrypt_entry => encrypt_entry = true,
                b"/Encrypt" => return Ok(None),
                n if n.first() == Some(&b'/') && n.contains(&b'#') => {
                    // These names alone add no child to an ordinary non-stream object.
                    if matches!(escaped_token(n, &mut [0; 63]), Some(b"Type" | b"Page")) {
                        passive_escape = true;
                    } else {
                        obj.unsupported |= escaped_name.replace(n).is_some();
                    }
                }
                _ => (),
            }
        }
        if let Some(hooks) = hooks.as_deref_mut() {
            hooks.physical(obj.id, obj.start, input.pos, sink)?;
        }
        let ordinary_metadata = hooks
            .as_ref()
            .is_some_and(|hooks| hooks.ordinary_stream(&obj));
        if saw_filter
            && obj.filters.as_slice() == [Filter::Flate]
            && let Some(encoded) = obj.stream_bytes()
            && (hooks.as_deref().is_some_and(Hooks::can_verify_object)
                || lone_cr_opening
                || filters::invalid_zlib_header(encoded))
        {
            obj.flate_start = ordinary_metadata
                .then_some(FlateStart::DIRECT)
                .or_else(|| hooks::flate_start(&data[obj.start..input.pos - 6], encoded));
        }
        if let Some(hooks) = hooks.as_deref_mut() {
            if saw_filter && !obj.image && (obj.flate_start.is_none() || !hooks.can_verify_object())
            {
                hooks.unknown_flags();
            }
            if obj.filters.contains(&Filter::Jpeg) || obj.filters.len() > 1 {
                hooks.filter_dictionary(&data[obj.start..input.pos], &dictionary);
            }
            if obj.unsupported
                || (obj.object_stream || obj.xref || ordinary_header_end.is_some())
                    && !ordinary_metadata
                || standard_filter
                || encrypt_entry
                || dictionary.depth != 0
            {
                hooks.unknown_flags();
            }
        }
        if encrypt_entry {
            // A cross-reference stream dictionary holds the trailer entries.
            if !obj.xref || encrypted {
                return Ok(None);
            }
            encrypted = true;
            ambiguous |= trailer.replace(obj.start).is_some();
        }
        pdf.packed_carriers += usize::from(obj.object_stream || obj.directory.is_some());
        if obj.encoded.is_some() || obj.unsupported || has_opening {
            pdf.objects.push(obj);
        } else {
            undumped_objects += 1;
        }
        last = [None, None];
    }
    if encrypted {
        let (Some(at), Some((id, dict))) = (trailer, standard) else {
            return Ok(None);
        };
        if ambiguous
            || dict.len() > security::MAX_METADATA
            || !requests.is_empty()
            || pdf.objects.iter().any(|o| o.raw_destination)
        {
            return Ok(None);
        }
        let access = security::Security::open(id, dict, &data[at..]);
        sink.record_native_stage(
            Stage::PdfSecurity,
            if matches!(&access, Some(security::Access::Open(_))) {
                StageOutcome::Returned
            } else {
                StageOutcome::Incomplete
            },
        );
        match access {
            Some(security::Access::Open(handler)) => pdf.security = Some(*handler),
            Some(security::Access::Locked) => pdf.locked = true,
            None => return Ok(None),
        }
    }
    let retained = pdf.objects.len();
    if !destination::resolve(data, &mut pdf.objects, &requests, sink)? {
        return Ok(None);
    }
    // Resolving a destination can promote a previously undumped physical object.
    pdf.undumped_objects = pdf
        .objects
        .len()
        .checked_sub(retained)
        .and_then(|promoted| undumped_objects.checked_sub(promoted))
        .filter(|&undumped| {
            pdf.objects.len() + undumped == count
                && pdf
                    .objects
                    .windows(2)
                    .all(|pair| pair[0].start < pair[1].start)
        });
    if let Some(hooks) = hooks {
        hooks.finish_discovery(sink)?;
        hooks.validate_contents(&pdf, sink)?;
        if pdf.obfuscated_name {
            hooks.obfuscated_name();
        }
        if encrypted {
            hooks.unknown_flags();
        }
    }
    pdf.count = count;
    Ok(Some(pdf))
}

pub(super) fn header_type(data: &[u8]) -> bool {
    data[..data.len().min(1024)]
        .windows(7)
        .any(|w| (w.starts_with(b"%PDF-") || w.starts_with(b"%pdf-")) && w[6] == b'.')
}

pub(super) fn extract(
    data: &[u8],
    options: &super::Options,
    sink: &mut dyn ChildSink,
) -> io::Result<Handling> {
    let Some(start) = data[..data.len().min(1032)]
        .windows(5)
        .position(|w| w == b"%PDF-")
    else {
        return Ok(Handling::Complete);
    };
    let mut hooks = sink.pdf_hooks_enabled().then(|| Hooks::new(data, start));
    if let Some(hooks) = &hooks {
        if data.len().min(1032) - start < 8 {
            return Ok(Handling::Incomplete);
        }
        if let Some(result) = hooks.parent_phase(PdfPhase::Pre, sink)? {
            return Ok(result);
        }
    }
    if let Some(hooks) = &mut hooks {
        hooks.qualify_ordinary(sink)?;
    }
    let data = &data[start..];

    let parsed = parse(
        data,
        options.heuristic_alerts || hooks.is_some(),
        hooks.as_mut(),
        sink,
    )?;
    sink.record_native_stage(
        Stage::PdfInventory,
        if parsed
            .as_ref()
            .is_some_and(|pdf| pdf.undumped_objects.is_some() && pdf.qualified_physical_ids)
        {
            StageOutcome::Returned
        } else {
            StageOutcome::Incomplete
        },
    );
    let Some(mut pdf) = parsed else {
        sink.record_native_stage(Stage::PdfCrossReference, StageOutcome::Incomplete);
        return Ok(Handling::Incomplete);
    };
    let mut encrypted_layout = None;
    let cross_reference_verified = start == 0
        && pdf.qualified_physical_ids
        && pdf.undumped_objects.is_some()
        && if pdf.packed_carriers == 0 {
            xref::verify_classic(data, &pdf.object_ids, xref::Table::Declared, sink)?
        } else if pdf.security.is_some() {
            encrypted_layout = hooks::verify_encrypted(data, &pdf, sink)?;
            let verified = encrypted_layout.is_some();
            sink.record_native_stage(
                Stage::PdfEncryptedDirectory,
                if verified {
                    StageOutcome::Returned
                } else {
                    StageOutcome::Incomplete
                },
            );
            verified
        } else {
            hooks::verify_cross_reference_layout(data, &pdf.object_ids, hooks.as_ref(), sink)?
        };
    sink.record_native_stage(
        Stage::PdfCrossReference,
        if cross_reference_verified {
            StageOutcome::Returned
        } else {
            StageOutcome::Incomplete
        },
    );
    sink.check()?;
    if pdf.locked
        && options.alert_encrypted_doc
        && sink.report_heuristic("Heuristics.Encrypted.PDF")
    {
        return Ok(Handling::Stopped);
    }
    let classic = if start == 0
        && (cross_reference_verified || pdf.security.is_none())
        && hooks.as_ref().is_none_or(Hooks::continued)
    {
        precedence::inventory(data, &pdf)
    } else {
        None
    };
    let images = pdf.objects.iter().any(|obj| obj.image);
    let dct = images
        && pdf
            .objects
            .iter()
            .any(|obj| obj.image && obj.filters == [Filter::Jpeg]);
    let verified_images = images
        && cross_reference_verified
        && classic.is_some_and(|(table, _)| xref::declared_at(data, table))
        && hooks.as_ref().is_none_or(|hooks| hooks.image_flags(dct));
    if let Some(hooks) = &mut hooks {
        hooks.validate_images(verified_images);
    }
    if let Some(hooks) = &hooks
        && let Some(result) = hooks.parent_phase(PdfPhase::Parsed, sink)?
    {
        return Ok(result);
    }
    let directories = pdf
        .objects
        .iter()
        .filter(|obj| obj.directory.is_some())
        .take(2)
        .count();
    let mut uninspected_carriers = pdf.packed_carriers;
    let mut retained = None;
    let locked = pdf.locked;
    let mut packed = (directories != 0).then(|| {
        object_stream::Packed::new(
            sink.temporary_directory(),
            sink.remaining(),
            pdf.count,
            options.heuristic_alerts || hooks.is_some(),
            pdf.objects
                .iter()
                .filter(|obj| obj.unsupported || obj.encoded.is_some() && !obj.raw_destination)
                .map(|obj| obj.id),
        )
    });
    // The packed verifier checks every physical stream, the directory,
    // its xref rows and the exact startxref before any child can win.
    let ordinary_packed = cross_reference_verified
        && pdf.packed_carriers == 1
        && pdf.objects.first().is_some_and(|obj| obj.object_stream)
        && pdf.undumped_objects == Some(0)
        && pdf.security.is_none()
        && !pdf.locked
        && memchr::memmem::find(data, b"/Encrypt").is_none()
        && hooks.as_ref().is_none_or(Hooks::end_excluded);
    let encrypted_packed = cross_reference_verified
        && pdf.packed_carriers == 1
        && pdf.security.is_some()
        && hooks.as_ref().is_none_or(Hooks::continued);
    let compact_encrypted = matches!(
        encrypted_layout,
        Some(hooks::EncryptedLayout::Compact { .. })
    );
    let mut require_zero_flags = ordinary_packed;
    let (passive, exact_startxref) = if encrypted_packed {
        (pdf.undumped_objects, true)
    } else if ordinary_packed {
        (Some(0), true)
    } else if let Some((table, count)) = classic {
        let exact = xref::declared_at(data, table);
        require_zero_flags = !cross_reference_verified
            && exact
            && pdf.undumped_objects == Some(count)
            && hooks.as_ref().is_some_and(Hooks::end_excluded);
        let table = if require_zero_flags {
            xref::Table::PhysicalOrder(table)
        } else {
            xref::Table::SameHeader(table)
        };
        let valid = xref::verify_classic(data, &pdf.object_ids, table, sink)?;
        (valid.then_some(count), exact)
    } else {
        (None, false)
    };
    let mut verified = passive.is_some() && (!images || verified_images);
    if verified && !cross_reference_verified {
        sink.record_native_stage(Stage::PdfPhysicalOrder, StageOutcome::Returned);
    }
    let mut text_complete = true;
    let no_dump = if hooks.is_some() && !verified {
        // Stock PDF bytecode can override the native dump policy.
        Handling::Incomplete
    } else {
        Handling::Unrecognized
    };
    let mut accounted = passive.or(pdf.undumped_objects).unwrap_or(0);
    for _ in 0..accounted {
        sink.record_native_handling(Stage::PdfPhysicalObject, no_dump);
    }
    for mut obj in std::mem::take(&mut pdf.objects) {
        sink.check()?;
        if verified && obj.image && !obj.filters.contains(&Filter::Jpeg) {
            sink.record_native_stage(Stage::PdfImage, StageOutcome::Unrecognized);
            sink.record_native_stage(Stage::PdfPhysicalObject, StageOutcome::Unrecognized);
            accounted += 1;
            continue;
        }
        let mut verified_stream = false;
        let outcome = 'object: {
            if obj.unsupported {
                return Ok(incomplete_physical_object(sink));
            }
            if obj.object_stream
                && obj.directory.is_none()
                && !encrypted_packed
                && let Some(hooks) = &mut hooks
                && !hooks.ordinary_stream(&obj)
            {
                hooks.unknown_objects();
            }
            let Some(bytes) = obj.stream_bytes() else {
                break 'object if obj.encoded.is_some() {
                    Handling::Incomplete
                } else {
                    no_dump
                };
            };
            if obj.raw_destination {
                // Stock checks file count, then dictionary bytes, then recursion.
                if sink.child_limit() != Some(Limit::MaxFiles)
                    && sink.skip_declared_size(bytes.len() as u64)
                {
                    sink.record_native_stage(Stage::PdfStream, StageOutcome::Incomplete);
                    break 'object Handling::Incomplete;
                }
                break 'object visit_dump(bytes, hooks.as_ref(), sink)?;
            }
            let content = pdf.contents.contains(&obj.id);
            let unsupported_filter = obj.filters.contains(&Filter::Unsupported);
            if obj.image && !obj.filters.contains(&Filter::Jpeg)
                || !obj.filters.is_empty()
                    && !obj.embedded
                    && !content
                    && !obj.filters.iter().any(Filter::dumped)
            {
                break 'object if unsupported_filter {
                    Handling::Incomplete
                } else {
                    no_dump
                };
            }
            if unsupported_filter {
                return Ok(incomplete_physical_object(sink));
            }
            // Stock leaves cross-reference streams unencrypted.
            let encrypted = if let Some(handler) = &pdf.security
                && !obj.xref
            {
                let Some(stream) = security::ciphertext(&data[obj.start..], bytes, &pdf.lengths)
                else {
                    return Ok(incomplete_physical_object(sink));
                };
                // The pinned stream parser stops collecting filters at the first closing dictionary.
                if !stream.filters_visible {
                    obj.filters.clear();
                }
                Some((handler, stream))
            } else {
                None
            };
            let length = obj
                .length_ref
                .and_then(|id| pdf.lengths.get(&id).copied())
                .or(obj.length)
                .unwrap_or(0)
                .min(bytes.len());
            // The pinned fallback determines EOL width relative to the indirect object header.
            let visible_flate =
                obj.filters.first() != Some(&Filter::Crypt) && obj.filters.contains(&Filter::Flate);
            let clear_flate = obj
                .flate_start
                .filter(|_| !locked && pdf.security.is_none());
            let end = if let Some(trim) = clear_flate.and_then(|start| start.direct_trim) {
                let aligned = hooks.as_ref().is_some_and(Hooks::can_verify_object);
                let Some(end) = hooks::direct_flate_end(bytes, trim, aligned, || sink.check())?
                else {
                    return Ok(incomplete_physical_object(sink));
                };
                end
            } else if length == 0 && !visible_flate {
                trim_eol(&data[obj.start..obj.start + bytes.len()]).len()
            } else if bytes.len().saturating_sub(length) > 2 {
                bytes.len()
            } else {
                length
            };
            let stored_packed =
                if let Some(hooks::EncryptedLayout::Stored(lengths)) = &encrypted_layout {
                    verified &= lengths.get(&obj.id) == Some(&end);
                    true
                } else {
                    false
                };
            let mut decoded: Option<Snapshot> = None;
            let mut complete_carrier = false;
            if let Some((handler, stream)) = encrypted {
                if encrypted_packed && obj.object_stream && obj.directory.is_none() {
                    // The spaced carrier is dumped without parsing packed members.
                    sink.record_native_stage(Stage::PdfPackedDirectory, StageOutcome::Unrecognized);
                    uninspected_carriers -= 1;
                }
                let mut name = None;
                if obj.filters.first() == Some(&Filter::Crypt) {
                    // Stock's explicit Crypt stage consumes the stream without running subsequent filters.
                    obj.filters.clear();
                    name = stream.explicit.filter(|v| *v != b"Identity");
                }
                // A leading DCT stage stops stock's chain before the decrypted bytes are kept.
                if name.is_none() && matches!(obj.filters.as_slice(), [] | [Filter::Jpeg]) {
                    // Without a successful explicit filter, stock dumps the original bytes.
                    // In one read, process() only opens a text array at a line start.
                    let raw = &bytes[..end];
                    verified_stream = verified
                        && cross_reference_verified
                        && !stream.filters_visible
                        && obj.filters.is_empty()
                        && bytes.len() == stream.bytes.len()
                        && (stored_packed || end == bytes.len())
                        && sink.child_limit().is_none()
                        && raw.len() as u64 <= sink.remaining()
                        && precedence::bounded(raw, content)
                        && (!content
                            || !raw.starts_with(b"[")
                                && memchr::memmem::find(raw, b"\n[").is_none());
                    let (outcome, text) = physical_stream(raw, content, hooks.as_ref(), sink)?;
                    text_complete &= !content || text == Some(Handling::Unrecognized);
                    break 'object outcome;
                }
                if !obj.filters.iter().all(|f| {
                    matches!(
                        f,
                        Filter::Flate
                            | Filter::Hex
                            | Filter::Ascii85
                            | Filter::RunLength
                            | Filter::Lzw
                    )
                }) {
                    return Ok(incomplete_physical_object(sink));
                }
                if obj.directory.is_some() {
                    // Only the sampled carrier layouts keep output past the scan budget.
                    if !matches!(obj.filters.as_slice(), [] | [Filter::Flate]) {
                        return Ok(incomplete_physical_object(sink));
                    }
                    // The decoded carrier continues through the unencrypted object-stream path.
                    let (output, complete) =
                        handler.decode(&obj, name, stream.bytes, filters::Retain::Carrier, sink)?;
                    complete_carrier = complete;
                    match output {
                        Output::Decoded(file) => decoded = Some(file),
                        Output::StageLimit(0, required) => {
                            sink.skip_declared_size(required);
                            let (fallback, _) =
                                physical_stream(&bytes[..end], content, hooks.as_ref(), sink)?;
                            break 'object after_denied_decode(fallback);
                        }
                        _ => return Ok(incomplete_physical_object(sink)),
                    }
                    obj.filters.clear();
                } else if obj.filters.contains(&Filter::Lzw) {
                    // Decrypt first, then decode the plaintext with the unencrypted LZW rules.
                    let chain = std::mem::take(&mut obj.filters);
                    let (plain, _) =
                        handler.decode(&obj, name, stream.bytes, filters::Retain::Carrier, sink)?;
                    obj.filters = chain;
                    let Output::Decoded(plain) = plain else {
                        return Ok(incomplete_physical_object(sink));
                    };
                    decoded = Some(plain);
                } else {
                    let mut retain = if sink.child_limit().is_some() {
                        filters::Retain::Count
                    } else {
                        filters::Retain::Verify
                    };
                    let mut truncated_filters = false;
                    let outcome = loop {
                        let (output, complete) =
                            handler.decode(&obj, name, stream.bytes, retain, sink)?;
                        let outcome = match output {
                            Output::Decoded(file) => file.with_bytes(|b| {
                                verified_stream = verified
                                    && cross_reference_verified
                                    && complete
                                    && !truncated_filters
                                    && sink.child_limit().is_none()
                                    && b.len() as u64 <= sink.remaining()
                                    && precedence::bounded(b, content);
                                if compact_encrypted && verified_stream {
                                    record_packed_contents(content, sink);
                                }
                                let (outcome, text) =
                                    visit_stream_stages(b, content, hooks.as_ref(), sink)?;
                                text_complete &= !content || text == Some(Handling::Complete);
                                Ok(outcome)
                            })?,
                            Output::Counted(_) if retain == filters::Retain::Verify => {
                                retain = filters::Retain::Keep;
                                continue;
                            }
                            Output::Counted(size) => record_unretained_stream(size, sink),
                            Output::TooLarge(size) => {
                                sink.skip_declared_size(size);
                                sink.record_native_stage(
                                    Stage::PdfStream,
                                    StageOutcome::Incomplete,
                                );
                                Handling::Incomplete
                            }
                            Output::StageLimit(index, required) => {
                                sink.skip_declared_size(required);
                                if index == 0 {
                                    let (fallback, _) = physical_stream(
                                        &bytes[..end],
                                        content,
                                        hooks.as_ref(),
                                        sink,
                                    )?;
                                    after_denied_decode(fallback)
                                } else {
                                    // The last successful filter output becomes the child on an allocation failure.
                                    obj.filters.truncate(index);
                                    truncated_filters = true;
                                    continue;
                                }
                            }
                            Output::Malformed | Output::UseInput => {
                                return Ok(incomplete_physical_object(sink));
                            }
                        };
                        break if truncated_filters {
                            after_denied_decode(outcome)
                        } else {
                            outcome
                        };
                    };
                    break 'object outcome;
                }
            }
            if obj.filters.contains(&Filter::Crypt) {
                return Ok(incomplete_physical_object(sink));
            }
            if let Some(hooks) = &mut hooks
                && ((!obj.filters.is_empty()
                    && obj.flate_start.is_none()
                    && !(verified_images && obj.image))
                    || (length > 0 && bytes.len() > length.saturating_add(20)))
            {
                hooks.unknown_flags();
            }
            let input_bytes = ObjectBytes::Borrowed(&bytes[..end]);
            let mut directory = obj.directory;
            let mut filters = obj
                .filters
                .into_iter()
                .take_while(|f| *f != Filter::Jpeg)
                .peekable();
            let mut denied_carrier_decode = false;
            while let Some(filter) = filters.next() {
                let retain =
                    filters.peek().is_some() || directory.is_some() || sink.child_limit().is_none();
                let first_stage = decoded.is_none();
                let limit = if obj.object_stream && filter == Filter::Flate {
                    // Stock inflates the first 256 KiB before checking its next allocation.
                    (sink.remaining() / (256 << 10)).max(1) * (256 << 10)
                } else if matches!(filter, Filter::Hex | Filter::Ascii85)
                    && filters.peek().is_some()
                {
                    // These stock decoders check no limit. Only the final output is counted.
                    u64::MAX
                } else {
                    sink.remaining()
                };
                let mut input_verdict = None;
                let mut next = |data: &[u8]| {
                    let result = if clear_flate.is_some_and(|start| start.retry) {
                        filters::retry_flate(data, limit, retain, sink)?
                    } else {
                        let cropped_flate =
                            clear_flate.is_some_and(|start| start.direct_trim.unwrap_or(0) != 0);
                        filter.decode(data, limit, retain, cropped_flate, sink)?
                    };
                    let result = match result {
                        // Ciphertext fails stock's Flate stage before any output.
                        Output::Malformed
                            if locked
                                && first_stage
                                && filter == Filter::Flate
                                && filters::flate_fails_at_start(data, || sink.check())? =>
                        {
                            Output::UseInput
                        }
                        result => result,
                    };
                    if obj.flate_start.is_some()
                        && !matches!(result, Output::Decoded(_))
                        && let Some(hooks) = &mut hooks
                    {
                        hooks.unknown_flags();
                    }
                    if let Output::UseInput = result {
                        // The current stage still owns this borrowed input, including earlier filters' output.
                        input_verdict = Some(visit_stream(data, content, hooks.as_ref(), sink)?);
                    }
                    Ok(result)
                };
                let result = match decoded.take() {
                    Some(last) => last.with_bytes(next),
                    None => next(input_bytes.as_ref()),
                };
                match result? {
                    Output::Counted(size) => {
                        break 'object record_unretained_stream(size, sink);
                    }
                    Output::Malformed | Output::StageLimit(_, _) => {
                        return Ok(incomplete_physical_object(sink));
                    }
                    Output::Decoded(output) => decoded = Some(output),
                    Output::UseInput => {
                        break 'object after_denied_decode(
                            input_verdict.expect("fallback visited the input"),
                        );
                    }
                    Output::TooLarge(required) => {
                        sink.skip_declared_size(required);
                        sink.record_native_stage(Stage::PdfStream, StageOutcome::Incomplete);
                        if obj.object_stream && filter == Filter::Flate && first_stage {
                            directory = None;
                            denied_carrier_decode = true;
                            break;
                        }
                        break 'object Handling::Incomplete;
                    }
                }
            }
            let encoded = &bytes[..end];
            let flate = decoded.is_some();
            let source = match decoded {
                Some(s) => s.into_bytes()?,
                None => input_bytes,
            };
            let data = source.as_ref();
            if let Some(start) = obj.flate_start
                && let Some(hooks) = &mut hooks
            {
                if data.is_empty()
                    || data.len() > TOKEN_BLOCK
                    || sink.child_limit().is_some()
                    || data.len() as u64 > sink.remaining()
                    || data.len() as u64 > sink.max_file_size()
                {
                    hooks.unknown_flags();
                } else if !locked && pdf.security.is_none() {
                    hooks.flate_decoded(start);
                }
            }
            let (retain, skipped) = if let (Some(directory), Some(packed)) =
                (directory, packed.as_mut())
            {
                let inspection = packed.inspect(
                    directory,
                    directories == 1,
                    &source,
                    &mut pdf,
                    hooks.as_mut(),
                    sink,
                )?;
                verified &= !(ordinary_packed || encrypted_packed) || inspection.passive;
                if let Some(hooks::EncryptedLayout::Compact { bytes, contents }) = &encrypted_layout
                {
                    verified &=
                        complete_carrier && bytes.as_ref() == data && contents == &pdf.contents;
                }
                uninspected_carriers -= 1;
                (
                    inspection.retain,
                    sink.skip_declared_size(data.len() as u64),
                )
            } else {
                if ordinary_packed && obj.object_stream && obj.directory.is_none() {
                    // Stock's pdf_getdict searches for the contiguous
                    // /Type/ObjStm bytes. A spaced carrier is only a dump.
                    sink.record_native_stage(Stage::PdfPackedDirectory, StageOutcome::Unrecognized);
                    uninspected_carriers -= 1;
                }
                (false, false)
            };
            verified_stream = verified
                && uninspected_carriers == 0
                && !skipped
                && sink.child_limit().is_none()
                && data.len() as u64 <= sink.remaining()
                && if compact_encrypted && obj.object_stream {
                    precedence::bounded(data, content)
                } else {
                    precedence::complete(encoded, data, flate, content)
                };
            let outcome = if skipped {
                sink.record_native_stage(Stage::PdfStream, StageOutcome::Incomplete);
                Handling::Incomplete
            } else {
                if compact_encrypted && verified_stream {
                    record_packed_contents(content, sink);
                }
                if verified_stream && obj.image {
                    sink.record_native_stage(Stage::PdfImage, StageOutcome::Returned);
                }
                let (outcome, text) = visit_stream_stages(data, content, hooks.as_ref(), sink)?;
                text_complete &= !content || text == Some(Handling::Complete);
                outcome
            };
            if outcome == Handling::Stopped {
                break 'object outcome;
            }
            if retain {
                retained = Some(source);
            }
            if denied_carrier_decode {
                after_denied_decode(outcome)
            } else {
                outcome
            }
        };
        sink.record_native_handling(Stage::PdfPhysicalObject, outcome);
        verified = verified_stream
            && sink.recorded_limit().is_none()
            && hooks.as_ref().is_none_or(|hooks| {
                if images {
                    hooks.image_flags(dct)
                } else if require_zero_flags {
                    hooks.end_excluded()
                } else {
                    hooks.continued()
                }
            });
        if outcome == Handling::Stopped {
            if verified {
                sink.record_native_stage(Stage::PdfPrecedence, StageOutcome::Stopped);
            }
            return Ok(Handling::Stopped);
        }
        verified &= outcome == Handling::Complete && text_complete;
        accounted += 1;
    }
    if accounted != pdf.count {
        sink.record_native_stage(Stage::PdfPhysicalObject, StageOutcome::Incomplete);
    }
    // A successful stream dump can still leave its packed directory unread.
    for _ in 0..uninspected_carriers {
        sink.record_native_stage(Stage::PdfPackedDirectory, StageOutcome::Incomplete);
    }
    if (ordinary_packed || encrypted_packed) && uninspected_carriers == 0 && packed.is_none() {
        sink.record_native_stage(Stage::PdfPackedMembers, StageOutcome::Unrecognized);
    }
    if let Some(packed) = packed {
        if packed.obfuscated_name
            && let Some(hooks) = &mut hooks
        {
            hooks.obfuscated_name();
        }
        pdf.obfuscated_name |= packed.obfuscated_name;
        let result = packed.finish(retained.as_ref().map(AsRef::as_ref), hooks.as_ref(), sink)?;
        if result != Handling::Complete {
            return Ok(result);
        }
    }
    if let Some(hooks) = &hooks
        && let Some(result) = hooks.finish(sink)?
    {
        return Ok(result);
    }
    if options.heuristic_alerts
        && pdf.obfuscated_name
        && sink.report_heuristic("Heuristics.PDF.ObfuscatedNameObject")
    {
        return Ok(Handling::Stopped);
    }
    // Stock checks the table marker, then discovers objects in physical order.
    // A stale row still needs an exact table start and complete zero-flag hooks.
    if verified
        && exact_startxref
        && (cross_reference_verified || hooks.is_some())
        && accounted == pdf.count
        && text_complete
        && sink.recorded_limit().is_none()
        && hooks.as_ref().is_none_or(|hooks| {
            if pdf.security.is_some() || dct {
                hooks.end_returned()
            } else {
                hooks.end_excluded()
            }
        })
    {
        if hooks.is_some() && pdf.security.is_none() && !dct {
            sink.record_native_stage(Stage::PdfHookEnd, StageOutcome::Unrecognized);
        }
        sink.record_native_stage(Stage::PdfPrecedence, StageOutcome::Returned);
    }
    Ok(Handling::Complete)
}

fn record_packed_contents(content: bool, sink: &mut dyn ChildSink) {
    sink.record_native_stage(
        Stage::PdfPackedContents,
        if content {
            StageOutcome::Returned
        } else {
            StageOutcome::Unrecognized
        },
    );
}

fn incomplete_physical_object(sink: &mut dyn ChildSink) -> Handling {
    sink.record_native_stage(Stage::PdfPhysicalObject, StageOutcome::Incomplete);
    Handling::Incomplete
}

fn after_denied_decode(fallback: Handling) -> Handling {
    if fallback == Handling::Stopped {
        Handling::Stopped
    } else {
        Handling::Incomplete
    }
}

fn physical_stream(
    data: &[u8],
    content: bool,
    hooks: Option<&Hooks<'_>>,
    sink: &mut dyn ChildSink,
) -> io::Result<(Handling, Option<Handling>)> {
    if sink.skip_declared_size(data.len() as u64) {
        sink.record_native_stage(Stage::PdfStream, StageOutcome::Incomplete);
        return Ok((Handling::Incomplete, None));
    }
    visit_stream_stages(data, content, hooks, sink)
}

fn record_unretained_stream(size: u64, sink: &mut dyn ChildSink) -> Handling {
    let outcome = if size > 5 || sink.child_limit() == Some(Limit::MaxFiles) {
        sink.can_enter_child();
        Handling::Incomplete
    } else {
        Handling::Unrecognized
    };
    sink.record_native_handling(Stage::PdfStream, outcome);
    outcome
}

fn visit_stream(
    data: &[u8],
    content: bool,
    hooks: Option<&Hooks<'_>>,
    sink: &mut dyn ChildSink,
) -> io::Result<Handling> {
    Ok(visit_stream_stages(data, content, hooks, sink)?.0)
}

fn visit_stream_stages(
    data: &[u8],
    content: bool,
    hooks: Option<&Hooks<'_>>,
    sink: &mut dyn ChildSink,
) -> io::Result<(Handling, Option<Handling>)> {
    if sink.child_limit().is_some() {
        return Ok((record_unretained_stream(data.len() as u64, sink), None));
    }
    let dump = visit_dump(data, hooks, sink)?;
    if dump == Handling::Stopped || !content {
        return Ok((dump, None));
    }
    let text = scan_page_text(data, sink)?;
    let outcome = match (dump, text) {
        (_, Handling::Stopped) => Handling::Stopped,
        (Handling::Incomplete, _) => Handling::Incomplete,
        (_, Handling::Unrecognized) => dump,
        _ => text,
    };
    Ok((outcome, Some(text)))
}

fn visit_dump(
    data: &[u8],
    hooks: Option<&Hooks<'_>>,
    sink: &mut dyn ChildSink,
) -> io::Result<Handling> {
    let denied = sink.child_limit().is_some() || data.len() as u64 > sink.remaining();
    let post = hooks.filter(|_| !denied && !data.is_empty());
    let stopped = sink.child_bytes(data, None)?;
    let handling = if stopped {
        Handling::Stopped
    } else if denied {
        Handling::Incomplete
    } else if data.len() <= 5 {
        Handling::Unrecognized
    } else {
        Handling::Complete
    };
    sink.record_native_handling(Stage::PdfStream, handling);
    if stopped {
        return Ok(Handling::Stopped);
    }
    if let Some(hooks) = post
        && matches!(
            hooks.run(PdfPhase::PostDump, data, sink)?,
            HookControl::Found
        )
    {
        return Ok(Handling::Stopped);
    }
    Ok(handling)
}

// The normalized text cannot be longer than its source. When that bound fits,
// an admitted child needs only one pass. Otherwise count before opening a spool.
fn scan_page_text(data: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let remaining = sink.remaining();
    let denied = sink.child_limit().is_some();
    let may_exceed_size = data.len() as u64 > remaining;
    if denied || may_exceed_size {
        let stop_after = if may_exceed_size { remaining.max(5) } else { 5 };
        let size = page_text(data, sink, None, stop_after)?;
        if size <= 5 {
            sink.record_native_stage(Stage::PdfText, StageOutcome::Unrecognized);
            return Ok(Handling::Unrecognized);
        }
        if sink.skip_declared_size(size) || !sink.can_enter_child() {
            sink.record_native_stage(Stage::PdfText, StageOutcome::Incomplete);
            return Ok(Handling::Incomplete);
        }
    }
    let mut snapshot = Snapshot::new(sink.temporary_directory());
    let size = page_text(data, sink, Some(&mut snapshot), u64::MAX)?;
    if size <= 5 {
        sink.record_native_stage(Stage::PdfText, StageOutcome::Unrecognized);
        return Ok(Handling::Unrecognized);
    }
    let handling = if sink.visit_snapshot(snapshot, None, None)? {
        Handling::Stopped
    } else {
        Handling::Complete
    };
    sink.record_native_handling(Stage::PdfText, handling);
    Ok(handling)
}

// The pinned contents pass reads parenthesized strings from arrays starting a line.
fn page_text(
    data: &[u8],
    sink: &mut dyn ChildSink,
    mut snapshot: Option<&mut Snapshot>,
    stop_after: u64,
) -> io::Result<u64> {
    let mut written = 0u64;
    let mut at_line_start = true;
    let mut array = false;
    let mut literal = false;
    let mut space = false;
    let mut out = [0; 8192];
    let mut used = 0;
    for chunk in data.chunks(out.len()) {
        sink.check()?;
        for &b in chunk {
            if !array {
                array = at_line_start && b == b'[';
                at_line_start = b == b'\n';
            } else if !literal {
                literal = b == b'(';
            } else if b == b')' {
                literal = false;
            } else if used == out.len() {
                // Stock consumes this literal byte while flushing the full block.
                // Whitespace state starts fresh in the next output block.
                if let Some(file) = &mut snapshot {
                    file.write_all(&out)?;
                }
                written += used as u64;
                used = 0;
                space = false;
            } else {
                let normalized = match b {
                    9..=13 | b' ' if !space => b' ',
                    0x21..=0x7f => b.to_ascii_lowercase(),
                    _ => continue,
                };
                space = normalized == b' ';
                out[used] = normalized;
                used += 1;
            }
        }
        if written + used as u64 > stop_after {
            return Ok(written + used as u64);
        }
    }
    if let Some(file) = snapshot {
        file.write_all(&out[..used])?;
    }
    Ok(written + used as u64)
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    #[test]
    fn physical_and_packed_ids_share_the_stock_identity_domain() {
        let mut pdf = Pdf {
            objects: Vec::new(),
            count: 0,
            undumped_objects: None,
            object_ids: HashMap::new(),
            qualified_physical_ids: true,
            packed_carriers: 0,
            obfuscated_name: false,
            lengths: HashMap::new(),
            contents: HashSet::new(),
            security: None,
            locked: false,
        };

        assert!(pdf.record_object_id((1, 0), Some(11)));
        assert!(pdf.record_object_id((1, 1), Some(30)));
        assert!(!pdf.record_object_id((1, 0), None));
        assert_eq!(pdf.object_ids[&(1, 0)], Some(11));
        assert!(pdf.record_object_id((2, 0), None));
        assert!(!pdf.record_object_id((2, 0), None));
        assert!(pdf.record_object_id((0xff_ffff, 255), Some(40)));
        assert!(!pdf.record_object_id((0x100_0000, 0), None));
        assert!(!pdf.record_object_id((3, 256), Some(50)));
        assert!(!pdf.record_object_id((0, 0), None));
    }
}

#[cfg(test)]
mod token_tests {
    use super::*;

    #[test]
    fn stream_terminator_across_chunks_and_cancellation() -> io::Result<()> {
        for size in TOKEN_BLOCK - 9..TOKEN_BLOCK + 2 {
            let mut stream = vec![b'x'; size + 1];
            stream[0] = b'\n';
            stream.extend_from_slice(b"endstream endobj");
            let mut tokens = Tokens {
                data: &stream,
                pos: 0,
            };
            assert_eq!(
                read_stream(&mut tokens, &mut || Ok(()))?,
                Some(&stream[1..size + 1])
            );
            assert_eq!(tokens.next(), Some(b"endobj".as_slice()));
        }
        let mut stream = vec![0; 16 << 20];
        stream[0] = b'\n';
        let mut tokens = Tokens {
            data: &stream,
            pos: 0,
        };
        let mut checks = 0;
        let error = read_stream(&mut tokens, &mut || {
            checks += 1;
            if checks == 3 {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "cancel stream"));
            }
            Ok(())
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(checks, 3);
        Ok(())
    }

    #[test]
    fn literal_escapes_across_chunks() -> io::Result<()> {
        for prefix in [0, 3, TOKEN_BLOCK - 2, TOKEN_BLOCK - 1, TOKEN_BLOCK] {
            let mut data = vec![b'('];
            data.resize(1 + prefix, b'a');
            data.extend_from_slice(br"\)\(\\(nested) tail)");
            let end = data.len();
            data.extend_from_slice(b" /Next");
            let mut tokens = Tokens {
                data: &data,
                pos: 0,
            };
            assert_eq!(tokens.next(), Some(&data[..end]));
            assert_eq!(tokens.next(), Some(b"/Next".as_slice()));
        }
        // Report a cancellation from the middle of a single large string.
        let mut data = vec![b'x'; 4 * TOKEN_BLOCK];
        data[0] = b'(';
        *data.last_mut().unwrap() = b')';
        let mut tokens = Tokens {
            data: &data,
            pos: 0,
        };
        let mut budget = TokenBudget::default();
        let error = tokens
            .next_with(&mut |n| {
                budget.charge(n, &mut || Err(io::Error::other("receipt scan cancelled")))
            })
            .unwrap_err();
        assert_eq!(error.to_string(), "receipt scan cancelled");
        assert_eq!(tokens.pos, 1 + TOKEN_BLOCK);
        Ok(())
    }
}
