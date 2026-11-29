//! Link fields collected from a decoded mail body before scanning its children.
use super::{ChildSink, entities, is_dot, name_byte};
use crate::phishing::LinkKind;
use std::borrow::Cow;
use std::io;
use std::rc::Rc;

const FIELD_LIMIT: usize = 1024;

struct Link<'a> {
    real: Rc<Cow<'a, [u8]>>,
    displayed: Cow<'a, [u8]>,
    kind: LinkKind,
}

#[derive(Default)]
struct Links<'a> {
    values: Vec<Link<'a>>,
    anchor: Option<usize>,
    form_action: Option<Rc<Cow<'a, [u8]>>>,
}

impl<'a> Links<'a> {
    fn push(&mut self, real: Rc<Cow<'a, [u8]>>, displayed: Cow<'a, [u8]>, kind: LinkKind) {
        self.values.push(Link {
            real,
            displayed,
            kind,
        });
    }

    fn text(&mut self, bytes: &[u8]) {
        let Some(index) = self.anchor else { return };
        let text = self.values[index].displayed.to_mut();
        let mut bytes = bytes;
        while !bytes.is_empty() && text.len() < FIELD_LIMIT {
            let group = bytes.iter().take(3).take_while(|b| !b.is_ascii()).count();
            let take = group.max(1);
            let value = &bytes[..take];
            let value = if is_dot(value) { b"." } else { value };
            let left = FIELD_LIMIT - text.len();
            text.extend_from_slice(&value[..value.len().min(left)]);
            bytes = &bytes[take..];
        }
    }

    fn form_link(&mut self, displayed: Cow<'a, [u8]>) {
        if let Some(action) = &self.form_action {
            self.push(Rc::clone(action), displayed, LinkKind::Other);
        }
    }

    fn tag(&mut self, tag: Tag<'a>) {
        if tag.closes {
            if tag.name.eq_ignore_ascii_case(b"a") {
                self.anchor = None;
            }
            if tag.name.eq_ignore_ascii_case(b"form") {
                self.form_action = None;
            }
            return;
        }
        if tag.name.eq_ignore_ascii_case(b"a") {
            let Some(real) = tag.attribute(b"href").filter(|value| !value.is_empty()) else {
                return;
            };
            let real = Rc::new(real);
            if let Some(title) = tag.attribute(b"title") {
                self.push(Rc::clone(&real), title, LinkKind::Other);
            }
            if self.form_action.is_some() {
                self.form_link(real.as_ref().clone());
            }
            self.anchor = Some(self.values.len());
            self.push(real, Cow::Borrowed(b""), LinkKind::Anchor);
        } else if tag.name.eq_ignore_ascii_case(b"form") {
            if let Some(action) = tag.attribute(b"action") {
                self.form_action = Some(Rc::new(action));
            }
        } else if tag.name.eq_ignore_ascii_case(b"img") {
            self.embedded(tag, b"src", LinkKind::Image);
            self.embedded(tag, b"dynsrc", LinkKind::Other);
        } else if tag.name.eq_ignore_ascii_case(b"iframe") {
            self.embedded(tag, b"src", LinkKind::Other);
        } else if tag.name.eq_ignore_ascii_case(b"area") {
            self.embedded(tag, b"href", LinkKind::Other);
        }
    }

    fn embedded(&mut self, tag: Tag<'a>, attribute: &[u8], kind: LinkKind) {
        let Some(displayed) = tag.attribute(attribute).filter(|value| !value.is_empty()) else {
            return;
        };
        if let Some(index) = self.anchor {
            self.push(Rc::clone(&self.values[index].real), displayed.clone(), kind);
        }
        self.form_link(displayed);
    }
}

#[derive(Clone, Copy)]
struct Tag<'a> {
    name: &'a [u8],
    arguments: &'a [u8],
    closes: bool,
}

impl<'a> Tag<'a> {
    fn parse(bytes: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let mut quote = None;
        let end = bytes.iter().position(|&b| match quote {
            Some(mark) if b == mark => {
                quote = None;
                false
            }
            Some(_) => false,
            None if matches!(b, b'\'' | b'"') => {
                quote = Some(b);
                false
            }
            None => b == b'>',
        })?;
        let tag = bytes[..end].trim_ascii_start();
        let (tag, closes) = tag
            .strip_prefix(b"/")
            .map_or((tag, false), |tag| (tag, true));
        let len = tag.iter().take_while(|&&b| name_byte(b)).count();
        let (name, arguments) = tag.split_at(len);
        Some((
            Self {
                name,
                arguments,
                closes,
            },
            &bytes[end + 1..],
        ))
    }

    fn attribute(self, key: &[u8]) -> Option<Cow<'a, [u8]>> {
        let mut bytes = self.arguments;
        while !bytes.is_empty() {
            bytes = bytes.trim_ascii_start();
            let len = bytes.iter().take_while(|&&b| name_byte(b)).count();
            if len == 0 {
                bytes = bytes.get(1..)?;
                continue;
            }
            let name = &bytes[..len];
            bytes = bytes[len..].trim_ascii_start();
            let Some(value) = bytes.strip_prefix(b"=") else {
                continue;
            };
            bytes = value.trim_ascii_start();
            let first = *bytes.first()?;
            let value = if matches!(first, b'\'' | b'"') {
                let end = memchr::memchr(first, &bytes[1..])? + 1;
                let value = &bytes[1..end];
                bytes = &bytes[end + 1..];
                &value[..value.len().min(FIELD_LIMIT - 2)]
            } else {
                let end = bytes
                    .iter()
                    .position(u8::is_ascii_whitespace)
                    .unwrap_or(bytes.len());
                let value = &bytes[..end];
                bytes = &bytes[end..];
                &value[..value.len().min(FIELD_LIMIT)]
            };
            if name.eq_ignore_ascii_case(key) {
                return Some(attribute_value(value));
            }
        }
        None
    }
}

fn attribute_value(mut bytes: &[u8]) -> Cow<'_, [u8]> {
    if !bytes.contains(&b'&') && !bytes.contains(&0) {
        return Cow::Borrowed(bytes);
    }
    let mut value = Vec::with_capacity(bytes.len());
    while let Some((&b, rest)) = bytes.split_first() {
        if b == 0 {
            break;
        }
        if b == b'&'
            && let Some((entity, used)) = entities::parse(bytes)
        {
            match entity {
                entities::Reference::Literal(literal) => value.extend_from_slice(literal),
                entities::Reference::Named(code) => value.push(code as u8),
                entities::Reference::Number(code, _) => value.push(code as u8),
            }
            bytes = &bytes[used..];
        } else {
            value.push(b);
            bytes = rest;
        }
    }
    if let Some(end) = memchr::memchr(0, &value) {
        value.truncate(end);
    }
    Cow::Owned(value)
}

pub(in crate::objects::text) fn scan(
    mut bytes: &[u8],
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    let mut links = Links::default();
    let mut raw = None::<&[u8]>;
    while !bytes.is_empty() {
        sink.check()?;
        let Some(index) = memchr::memchr(b'<', bytes) else {
            if raw.is_none() {
                links.text(bytes);
            }
            break;
        };
        let (text, tail) = bytes.split_at(index);
        if raw.is_none() {
            links.text(text);
        }
        let tag = &tail[1..];
        if let Some(raw_name) = raw {
            // Markup inside script and style bodies is text.
            let Some(close) = tag.strip_prefix(b"/") else {
                bytes = tag;
                continue;
            };
            let name_len = close.iter().take_while(|&&b| name_byte(b)).count();
            if !close[..name_len].eq_ignore_ascii_case(raw_name) {
                bytes = tag;
                continue;
            }
        } else if tag.starts_with(b"!--") {
            let Some(end) = memchr::memmem::find(&tag[3..], b"-->") else {
                break;
            };
            bytes = &tag[end + 6..];
            continue;
        }
        let Some((tag, rest)) = Tag::parse(tag) else {
            break;
        };
        if tag.name.eq_ignore_ascii_case(b"script") || tag.name.eq_ignore_ascii_case(b"style") {
            raw = (!tag.closes).then_some(tag.name);
        } else {
            links.tag(tag);
        }
        bytes = rest;
    }
    for link in links.values {
        if sink.phishing_link(&link.real, &link.displayed, link.kind)? {
            return Ok(true);
        }
    }
    Ok(false)
}
