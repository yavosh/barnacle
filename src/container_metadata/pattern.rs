//! Translate the supported byte-oriented BSD extended regular expressions.

use super::invalid;
use regex::bytes::{Regex, RegexBuilder};
use std::fmt::Write;
use std::io;

fn literal(out: &mut String, byte: u8) {
    write!(out, "\\x{byte:02x}").unwrap();
}

fn bracket_symbol(bytes: &mut &[u8]) -> io::Result<u8> {
    let (&value, rest) = bytes
        .split_first()
        .ok_or_else(|| invalid("unterminated bracket expression"))?;
    if value == b'[' && matches!(rest.first(), Some(b'.' | b'=' | b':')) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported metadata collating or named class",
        ));
    }
    *bytes = rest;
    Ok(value)
}

fn bracket(bytes: &mut &[u8], out: &mut String) -> io::Result<()> {
    out.push('[');
    if let Some(rest) = bytes.strip_prefix(b"^") {
        out.push('^');
        *bytes = rest;
    }
    if matches!(bytes.first(), Some(b']' | b'-')) {
        literal(out, bracket_symbol(bytes)?);
    }
    while !bytes.starts_with(b"]") {
        if let Some(rest) = bytes.strip_prefix(b"-]") {
            literal(out, b'-');
            *bytes = rest;
            out.push(']');
            return Ok(());
        }
        let low = bracket_symbol(bytes)?;
        if low == b'-' {
            return Err(invalid("invalid metadata bracket range"));
        }
        literal(out, low);
        if bytes.starts_with(b"-") && !bytes.starts_with(b"-]") {
            *bytes = &bytes[1..];
            let high = bracket_symbol(bytes)?;
            if low > high {
                return Err(invalid("reversed metadata bracket range"));
            }
            out.push('-');
            literal(out, high);
        }
    }
    *bytes = &bytes[1..];
    out.push(']');
    Ok(())
}

pub(super) fn compile(source: &str) -> io::Result<Regex> {
    if !source.is_ascii() || source.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported non-ASCII or NUL metadata expression",
        ));
    }
    let mut out = String::new();
    let case_insensitive = source.strip_prefix("(?i)");
    let mut bytes = case_insensitive.unwrap_or(source).as_bytes();
    let mut depth = 0usize;
    let mut atom = false;
    let mut repeatable = false;
    let mut group_start = false;
    while let Some((&byte, rest)) = bytes.split_first() {
        bytes = rest;
        match byte {
            b'(' => {
                out.push('(');
                depth += 1;
                atom = false;
                repeatable = false;
                group_start = true;
                continue;
            }
            b')' if depth != 0 => {
                if !atom && !group_start {
                    return Err(invalid("empty metadata alternative"));
                }
                depth -= 1;
                out.push(')');
            }
            b'|' => {
                if !atom {
                    return Err(invalid("empty metadata alternative"));
                }
                out.push('|');
                atom = false;
                repeatable = false;
                group_start = false;
                continue;
            }
            b'*' | b'+' | b'?' => {
                if !repeatable {
                    return Err(invalid("invalid metadata repetition"));
                }
                out.push(char::from(byte));
                repeatable = false;
                continue;
            }
            b'{' if bytes.first().is_some_and(u8::is_ascii_digit) => {
                if !repeatable {
                    return Err(invalid("invalid metadata repetition"));
                }
                let end = bytes
                    .iter()
                    .position(|&b| b == b'}')
                    .ok_or_else(|| invalid("unterminated metadata repetition"))?;
                let bounds = std::str::from_utf8(&bytes[..end]).unwrap();
                let (low, high) = bounds.split_once(',').unwrap_or((bounds, bounds));
                let count = |s: &str| {
                    s.bytes()
                        .all(|b| b.is_ascii_digit())
                        .then(|| s.parse::<u8>().ok())
                        .flatten()
                };
                let low = count(low).ok_or_else(|| invalid("invalid metadata repetition bound"))?;
                if !high.is_empty() && count(high).is_none_or(|n| n < low) {
                    return Err(invalid("invalid metadata repetition bound"));
                }
                write!(out, "{{{bounds}}}").unwrap();
                bytes = &bytes[end + 1..];
                repeatable = false;
                continue;
            }
            b'[' => bracket(&mut bytes, &mut out)?,
            b'\\' => {
                let (&escaped, rest) = bytes
                    .split_first()
                    .ok_or_else(|| invalid("unterminated metadata escape"))?;
                bytes = rest;
                match escaped {
                    b'<' => out.push_str(r"\b{start}"),
                    b'>' => out.push_str(r"\b{end}"),
                    _ => literal(&mut out, escaped),
                }
            }
            b'.' | b'^' | b'$' => out.push(char::from(byte)),
            _ => literal(&mut out, byte),
        }
        group_start = false;
        atom = true;
        repeatable = byte != b'^';
    }
    if !atom || depth != 0 {
        return Err(invalid("incomplete metadata expression"));
    }
    RegexBuilder::new(&out)
        .unicode(false)
        .case_insensitive(case_insensitive.is_some())
        .dot_matches_new_line(true)
        .build()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}
