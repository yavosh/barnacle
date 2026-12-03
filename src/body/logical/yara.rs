//! Translate a bounded subset of ordinary YARA rules to logical signatures.
use super::{MAX_CHILDREN, invalid};
use std::collections::HashSet;
use std::fmt::Write;
use std::io::{self, Read};
use std::path::Path;

const MAX_BYTES: u64 = 4 * 1024 * 1024;
const MAX_LITERAL: usize = 4096;
const MAX_DEPTH: usize = 32;
const MAX_TERMS: usize = 256;

fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "unsupported YARA syntax")
}

pub(super) fn load(
    file: impl Read,
    path: &Path,
    names: &mut HashSet<String>,
    mut add: impl FnMut(&str, &str) -> io::Result<()>,
) -> io::Result<()> {
    let located =
        |error: io::Error| io::Error::new(error.kind(), format!("{}: {error}", path.display()));
    let mut text = String::new();
    file.take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(located)?;
    if text.len() as u64 > MAX_BYTES {
        return Err(located(invalid("YARA database exceeds 4 MiB")));
    }
    let mut parser = Parser { rest: &text };
    while parser.peek().map_err(located)?.is_some() {
        let (name, record) = parser.rule().map_err(located)?;
        if !names.insert(name.to_owned()) {
            return Err(located(invalid("duplicate YARA rule identifier")));
        }
        add(name, &record).map_err(located)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Literal<'a> {
    Text(&'a str, bool),
    Hex(&'a str),
}

#[derive(Clone, Copy)]
struct Parser<'a> {
    rest: &'a str,
}

impl<'a> Parser<'a> {
    fn next(&mut self) -> io::Result<Option<&'a str>> {
        loop {
            self.rest = self.rest.trim_ascii_start();
            if let Some(comment) = self.rest.strip_prefix("//") {
                self.rest = comment.find('\n').map_or("", |end| &comment[end..]);
            } else if let Some(comment) = self.rest.strip_prefix("/*") {
                self.rest = comment
                    .split_once("*/")
                    .ok_or_else(|| invalid("unterminated YARA comment"))?
                    .1;
            } else {
                break;
            }
        }
        let Some(&first) = self.rest.as_bytes().first() else {
            return Ok(None);
        };
        let len = match first {
            b'{' | b'}' | b':' | b'=' | b'(' | b')' => 1,
            b'"' => {
                let end = self.rest[1..]
                    .find('"')
                    .ok_or_else(|| invalid("unterminated YARA literal"))?;
                end + 2
            }
            _ => {
                let end = self
                    .rest
                    .strip_prefix('$')
                    .unwrap_or(self.rest)
                    .bytes()
                    .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                    .count();
                let prefix = usize::from(first == b'$');
                if end == 0 {
                    return Err(unsupported());
                }
                end + prefix
            }
        };
        let (token, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(Some(token))
    }

    fn peek(&self) -> io::Result<Option<&'a str>> {
        let mut copy = *self;
        copy.next()
    }

    fn take(&mut self) -> io::Result<&'a str> {
        self.next()?.ok_or_else(|| invalid("truncated YARA rule"))
    }

    fn expect(&mut self, token: &str) -> io::Result<()> {
        if self.take()? == token {
            Ok(())
        } else {
            Err(unsupported())
        }
    }

    fn literal(&mut self) -> io::Result<Literal<'a>> {
        let token = self.take()?;
        if token == "{" {
            let (bytes, rest) = self
                .rest
                .split_once('}')
                .ok_or_else(|| invalid("unterminated YARA fixed hex literal"))?;
            self.rest = rest;
            // Only fixed hex pairs and stock's ordinary hex whitespace qualify.
            if !bytes.bytes().all(|byte| {
                byte.is_ascii_hexdigit() || matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
            }) {
                return Err(unsupported());
            }
            let mut count = 0;
            for pair in bytes.split_ascii_whitespace() {
                if pair.len() != 2 || count == MAX_LITERAL {
                    return Err(unsupported());
                }
                count += 1;
            }
            if count < 2 {
                return Err(unsupported());
            }
            return Ok(Literal::Hex(bytes));
        }
        let literal = token
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or_else(unsupported)?;
        if !(2..=MAX_LITERAL).contains(&literal.len())
            || !literal
                .bytes()
                .all(|byte| (b' '..=b'~').contains(&byte) && byte != b'\\')
        {
            return Err(unsupported());
        }
        let nocase = self.peek()? == Some("nocase");
        if nocase {
            self.expect("nocase")?;
        }
        Ok(Literal::Text(literal, nocase))
    }

    fn rule(&mut self) -> io::Result<(&'a str, String)> {
        self.expect("rule")?;
        let name = self.take()?;
        if !identifier(name) || reserved(name) {
            return Err(unsupported());
        }
        self.expect("{")?;
        self.expect("strings")?;
        self.expect(":")?;
        let mut strings = Vec::<(&str, Literal<'_>)>::new();
        loop {
            let token = self.take()?;
            if token == "condition" {
                break;
            }
            let id = token.strip_prefix('$').ok_or_else(unsupported)?;
            if !identifier(id)
                || strings.len() == MAX_CHILDREN
                || strings.iter().any(|&(existing, _)| existing == id)
            {
                return Err(invalid(
                    "invalid, duplicate, or excessive YARA string identifiers",
                ));
            }
            self.expect("=")?;
            let literal = self.literal()?;
            strings.push((id, literal));
        }
        if strings.is_empty() {
            return Err(unsupported());
        }
        self.expect(":")?;
        let expression = match self.peek()? {
            Some("all" | "any") => {
                let join = if self.take()? == "all" { "&" } else { "|" };
                self.expect("of")?;
                self.expect("them")?;
                (0..strings.len())
                    .map(|slot| slot.to_string())
                    .collect::<Vec<_>>()
                    .join(join)
            }
            _ => {
                let mut terms = 0;
                let mut referenced = 0u64;
                let expression = self.expression(&strings, 0, &mut terms, &mut referenced)?;
                if referenced.count_ones() as usize != strings.len() {
                    return Err(invalid("unreferenced YARA string"));
                }
                expression
            }
        };
        self.expect("}")?;
        let mut record = format!("YARA.{name};Target:0;{expression}");
        for (_, literal) in strings {
            record.push(';');
            match literal {
                Literal::Text(text, nocase) => {
                    for byte in text.bytes() {
                        write!(record, "{byte:02x}").expect("writing to a String cannot fail");
                    }
                    if nocase {
                        record.push_str("::i");
                    }
                }
                Literal::Hex(bytes) => {
                    for pair in bytes.split_ascii_whitespace() {
                        record.push_str(pair);
                    }
                }
            }
        }
        Ok((name, record))
    }

    // YARA gives AND higher precedence than OR. Parenthesize groups before passing
    // the result to the ordinary logical expression compiler.
    fn expression(
        &mut self,
        strings: &[(&str, Literal<'_>)],
        depth: usize,
        terms: &mut usize,
        referenced: &mut u64,
    ) -> io::Result<String> {
        let mut groups = vec![self.conjunction(strings, depth, terms, referenced)?];
        while self.peek()? == Some("or") {
            self.expect("or")?;
            groups.push(self.conjunction(strings, depth, terms, referenced)?);
        }
        Ok(group(groups, "|"))
    }

    fn conjunction(
        &mut self,
        strings: &[(&str, Literal<'_>)],
        depth: usize,
        terms: &mut usize,
        referenced: &mut u64,
    ) -> io::Result<String> {
        let mut group_items = vec![self.atom(strings, depth, terms, referenced)?];
        while self.peek()? == Some("and") {
            self.expect("and")?;
            group_items.push(self.atom(strings, depth, terms, referenced)?);
        }
        Ok(group(group_items, "&"))
    }

    fn atom(
        &mut self,
        strings: &[(&str, Literal<'_>)],
        depth: usize,
        terms: &mut usize,
        referenced: &mut u64,
    ) -> io::Result<String> {
        if depth >= MAX_DEPTH || *terms >= MAX_TERMS {
            return Err(invalid("YARA condition exceeds limits"));
        }
        *terms += 1;
        let token = self.take()?;
        if token == "(" {
            let expression = self.expression(strings, depth + 1, terms, referenced)?;
            self.expect(")")?;
            return Ok(expression);
        }
        let id = token.strip_prefix('$').ok_or_else(unsupported)?;
        let slot = strings
            .iter()
            .position(|&(name, _)| name == id)
            .ok_or_else(|| invalid("unknown YARA string identifier"))?;
        *referenced |= 1u64 << slot;
        Ok(slot.to_string())
    }
}

fn group(items: Vec<String>, operator: &str) -> String {
    if items.len() == 1 {
        items.into_iter().next().unwrap()
    } else {
        format!("({})", items.join(operator))
    }
}

fn identifier(word: &str) -> bool {
    word.len() <= 128
        && word
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn reserved(name: &str) -> bool {
    matches!(
        name,
        "private"
            | "global"
            | "rule"
            | "meta"
            | "strings"
            | "ascii"
            | "wide"
            | "fullword"
            | "nocase"
            | "condition"
            | "true"
            | "false"
            | "not"
            | "and"
            | "or"
            | "at"
            | "in"
            | "of"
            | "them"
            | "for"
            | "all"
            | "any"
            | "entrypoint"
            | "filesize"
            | "uint8"
            | "uint16"
            | "uint32"
            | "int8"
            | "int16"
            | "int32"
            | "matches"
            | "contains"
            | "import"
    )
}
