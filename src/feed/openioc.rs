//! Extract independent whole-file hash signatures from ordinary OpenIOC documents.
use super::{FileInventory, decode_hex, invalid};
use crate::{Algorithm, Rule};
use quick_xml::{Reader, XmlVersion, events::Event};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write,
    fs::File,
    io::{self, Read},
    path::Path,
};

const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_DEPTH: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Node {
    Root,
    Definition,
    Indicator,
    Item,
    Context,
    Content(bool),
    Metadata,
}

#[derive(Default)]
struct Item {
    context_hash: bool,
    context_seen: bool,
    content_seen: bool,
}

pub(super) fn load(
    path: &Path,
    official: bool,
    rules: &mut Vec<Rule>,
) -> io::Result<FileInventory> {
    let locate =
        |error: io::Error| io::Error::new(error.kind(), format!("{}: {error}", path.display()));
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes))
        .map_err(locate)?;
    if bytes.len() > MAX_BYTES {
        return Err(locate(invalid("OpenIOC document exceeds 16 MiB")));
    }
    let mut stats = FileInventory {
        path: path.to_owned(),
        ..Default::default()
    };
    for byte in Sha256::digest(&bytes) {
        write!(stats.sha256, "{byte:02x}").expect("writing to a String cannot fail");
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| locate(invalid("unsupported OpenIOC file name")))?;
    let name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_whitespace() || "\\/?%*:|\"<>".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    if name.chars().any(char::is_control) {
        return Err(locate(invalid("unsupported OpenIOC file name")));
    }
    let extracted = parse(&bytes, &name, official).map_err(locate)?;
    // Stock inserts the extracted hashes in reverse XML order.
    for rule in extracted.into_iter().rev() {
        stats.records += 1;
        stats.eligible[rule.algorithm as usize][1] += 1;
        rules.push(rule);
    }
    Ok(stats)
}

fn parse(bytes: &[u8], name: &str, official: bool) -> io::Result<Vec<Rule>> {
    let unsupported = || invalid("unsupported OpenIOC XML form");
    let xml_error = |_| invalid("invalid OpenIOC XML");
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().expand_empty_elements = true;
    let mut nodes = Vec::new();
    let mut rules = Vec::new();
    let mut item = Item::default();
    let mut seen_root = false;
    let mut declaration = false;
    let mut text_seen = false;
    loop {
        match reader.read_event().map_err(xml_error)? {
            Event::Start(start) => {
                if nodes.len() >= MAX_DEPTH {
                    return Err(invalid("OpenIOC XML exceeds depth limit"));
                }
                let mut document = None;
                let mut search = None;
                let mut kind = None;
                let mut operator = None;
                let mut condition = None;
                for attribute in start.attributes() {
                    let attribute =
                        attribute.map_err(|_| invalid("invalid OpenIOC XML attribute"))?;
                    let value = attribute
                        .normalized_value(XmlVersion::Implicit1_0)
                        .map_err(xml_error)?;
                    match attribute.key.as_ref() {
                        "document" => document = Some(value),
                        "search" => search = Some(value),
                        "type" => kind = Some(value),
                        "operator" => operator = Some(value),
                        "condition" => condition = Some(value),
                        _ => {}
                    }
                }
                let node = match (start.local_name().as_ref(), nodes.last()) {
                    ("ioc", None) if !seen_root => {
                        seen_root = true;
                        Node::Root
                    }
                    ("definition", Some(Node::Root)) => Node::Definition,
                    ("Indicator", Some(Node::Definition | Node::Indicator))
                        if matches!(operator.as_deref(), Some("AND" | "OR") | None) =>
                    {
                        Node::Indicator
                    }
                    ("IndicatorItem", Some(Node::Indicator))
                        if matches!(condition.as_deref(), Some("is") | None) =>
                    {
                        item = Item::default();
                        Node::Item
                    }
                    ("Context", Some(Node::Item)) if !item.context_seen && !item.content_seen => {
                        item.context_seen = true;
                        item.context_hash = document.as_deref() == Some("FileItem")
                            && matches!(
                                search.as_deref(),
                                Some("FileItem/Md5sum" | "FileItem/Sha1sum" | "FileItem/Sha256sum")
                            );
                        Node::Context
                    }
                    ("Content", Some(Node::Item)) if !item.content_seen => {
                        item.content_seen = true;
                        text_seen = false;
                        Node::Content(
                            item.context_hash
                                || kind.is_some_and(|value| {
                                    ["md5", "sha1", "sha256"]
                                        .iter()
                                        .any(|kind| value.eq_ignore_ascii_case(kind))
                                }),
                        )
                    }
                    (
                        "ioc" | "definition" | "Indicator" | "IndicatorItem" | "Context"
                        | "Content",
                        _,
                    ) => return Err(unsupported()),
                    (_, Some(Node::Root | Node::Metadata)) => Node::Metadata,
                    _ => return Err(unsupported()),
                };
                nodes.push(node);
            }
            Event::End(_) => {
                let node = nodes.pop().ok_or_else(unsupported)?;
                if node == Node::Item && !item.content_seen {
                    return Err(unsupported());
                }
            }
            Event::Text(text) => match nodes.last() {
                Some(Node::Content(true)) if !text_seen => {
                    text_seen = true;
                    let hex = text.trim_ascii();
                    if !hex.is_empty() {
                        let algorithm = match hex.len() {
                            32 => Algorithm::Md5,
                            40 => Algorithm::Sha1,
                            64 => Algorithm::Sha256,
                            _ => return Err(invalid("invalid OpenIOC hash length")),
                        };
                        let mut digest = [0; 32];
                        decode_hex(hex, &mut digest[..algorithm.digest_len()])?;
                        let suffix = if official { "" } else { ".UNOFFICIAL" };
                        rules.push(Rule {
                            algorithm,
                            digest,
                            size: None,
                            name: format!("{name}.{hex}{suffix}"),
                        });
                    }
                }
                Some(Node::Content(true)) => return Err(unsupported()),
                Some(Node::Metadata | Node::Content(false)) => {}
                _ if text.trim_ascii().is_empty() => {}
                _ => return Err(unsupported()),
            },
            Event::Comment(_) if !matches!(nodes.last(), Some(Node::Content(true))) => {}
            Event::Decl(decl) if !seen_root && !declaration => {
                declaration = true;
                if decl.version().map_err(xml_error)? != "1.0"
                    || decl.encoding().is_some_and(|value| {
                        !value.is_ok_and(|value| value.eq_ignore_ascii_case("UTF-8"))
                    })
                {
                    return Err(unsupported());
                }
            }
            Event::Eof if seen_root && nodes.is_empty() => return Ok(rules),
            _ => return Err(unsupported()),
        }
    }
}
