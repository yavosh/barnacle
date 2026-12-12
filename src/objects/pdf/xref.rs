//! Coverage evidence for a single classic cross-reference table.
use super::{ChildSink, Id, MAX_OBJECTS, TOKEN_BLOCK, TokenBudget, Tokens, number, white};
use memchr::{memchr2, memmem};
use std::{collections::HashMap, io};

pub(super) const TRAILER_LOOKBACK: usize = 2048;

// Stock's pdf_parse_trailer searches the entire final window by raw name.
// Require its only matches to be the parsed qpdf ID pair and Encrypt reference.
pub(super) fn visible_security(data: &[u8], table: usize, (id, generation): Id) -> bool {
    let start = data.len().saturating_sub(TRAILER_LOOKBACK);
    let visible = &data[start..];
    if memmem::find_iter(visible, b"/ID").count() != 1
        || memmem::find_iter(visible, b"/Encrypt").count() != 1
    {
        return false;
    }
    let mut tokens = Tokens { data, pos: table };
    let mut trailer = false;
    while let Some(key) = tokens.next() {
        match key {
            b"trailer" => trailer = true,
            b"/ID" if trailer && tokens.pos - key.len() >= start => {
                let Some(rest) = data[tokens.pos..].strip_prefix(b" [<") else {
                    return false;
                };
                let Some((first, rest)) = rest.split_at_checked(32) else {
                    return false;
                };
                let Some((second, rest)) = rest
                    .strip_prefix(b"><")
                    .and_then(|v| v.split_at_checked(32))
                else {
                    return false;
                };
                return first.iter().chain(second).all(u8::is_ascii_hexdigit)
                    && rest.starts_with(format!(">] /Encrypt {id} {generation} R >>").as_bytes());
            }
            b"/ID" | b">>" => return false,
            _ => (),
        }
    }
    false
}

pub(super) enum Table {
    // Strict cross-reference coverage uses the declared start and every offset.
    Declared,
    SameHeader(usize),
    // Stock discovers objects sequentially. The independent physical inventory
    // supplies their positions, but the declared table must still be exact.
    PhysicalOrder(usize),
}

pub(super) fn verify_classic(
    data: &[u8],
    physical: &HashMap<Id, Option<usize>>,
    table: Table,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    let Some((declared, table_end)) = classic_table(data) else {
        return Ok(false);
    };
    let start = match table {
        Table::Declared => declared,
        Table::SameHeader(start) => start,
        Table::PhysicalOrder(start) if start == declared => start,
        Table::PhysicalOrder(_) => return Ok(false),
    };
    if !matches!(data.get(start.saturating_sub(1)), Some(b'\r' | b'\n')) {
        return Ok(false);
    }
    let Some(mut rows) = data.get(start..table_end) else {
        return Ok(false);
    };
    let mut budget = TokenBudget::default();
    let Some(header) = line(&mut rows, &mut budget, sink)? else {
        return Ok(false);
    };
    let mut tokens = Tokens {
        data: header,
        pos: 0,
    };
    if !header.starts_with(b"xref")
        || tokens.next_checked(&mut budget, sink)? != Some(b"xref")
        || tokens.next_checked(&mut budget, sink)?.is_some()
    {
        return Ok(false);
    }
    let table_header = start..table_end - rows.len();
    let (mut next_id, mut active) = (0, 0);
    let mut free = HashMap::new();
    loop {
        let remaining = rows;
        let Some(header) = line(&mut rows, &mut budget, sink)? else {
            return Ok(false);
        };
        let mut tokens = Tokens {
            data: header,
            pos: 0,
        };
        let Some(first) = tokens.next_checked(&mut budget, sink)? else {
            continue;
        };
        if first == b"trailer" {
            let size = trailer_size(remaining, physical, &mut budget, sink)?;
            return Ok(size == Some(next_id) && active == physical.len() && free_list(free, sink)?);
        }
        // Exclude skipped blank and comment lines between the two headers.
        if next_id == 0 {
            let subsection_header = table_end - remaining.len()..table_end - rows.len();
            if !table_header.contains(&declared) && !subsection_header.contains(&declared) {
                return Ok(false);
            }
        }
        let Some(start) = number(first) else {
            return Ok(false);
        };
        let Some(count) = tokens.integer_checked(&mut budget, sink)? else {
            return Ok(false);
        };
        let Some(end) = start.checked_add(count) else {
            return Ok(false);
        };
        if start != next_id || count == 0 || tokens.next_checked(&mut budget, sink)?.is_some() {
            return Ok(false);
        }
        next_id = end;
        for id in start..end {
            let Some(entry) = line(&mut rows, &mut budget, sink)? else {
                return Ok(false);
            };
            let Some((offset, generation, used)) = entry_fields(entry) else {
                return Ok(false);
            };
            if used {
                let Some(&Some(actual)) = physical.get(&(id, generation)) else {
                    return Ok(false);
                };
                let agrees = match table {
                    Table::Declared => offset == actual,
                    Table::SameHeader(_) => offset == actual || same_header(data, offset, actual),
                    Table::PhysicalOrder(_) => true,
                };
                if id == 0 || !agrees {
                    return Ok(false);
                }
                active += 1;
            } else {
                if free.len() >= MAX_OBJECTS || id == 0 && generation != usize::from(u16::MAX) {
                    return Ok(false);
                }
                free.insert(id, offset);
            }
        }
    }
}

// The independent inventory has already proved decimal "number generation obj"
// headers. A stale pointer may land in that header or its leading whitespace.
fn same_header(data: &[u8], offset: usize, actual: usize) -> bool {
    if offset < actual {
        return data[offset..actual].iter().rev().copied().all(white);
    }
    memmem::find(&data[actual..], b"obj").is_some_and(|n| offset < actual + n + 3)
}

fn free_list(mut free: HashMap<usize, usize>, sink: &mut dyn ChildSink) -> io::Result<bool> {
    let Some(mut next) = free.remove(&0) else {
        return Ok(false);
    };
    while next != 0 {
        sink.check()?;
        let Some(link) = free.remove(&next) else {
            return Ok(false);
        };
        next = link;
    }
    Ok(free.is_empty())
}

pub(super) fn declared_at(data: &[u8], observed: usize) -> bool {
    classic_table(data).is_some_and(|(declared, _)| declared == observed)
}

// Stock looks for the last EOF and startxref within the final 2048 bytes.
// Preserve the declared offset separately from the end of the actual table.
fn classic_table(data: &[u8]) -> Option<(usize, usize)> {
    if !data.starts_with(b"%PDF-") {
        return None;
    }
    let tail_start = data.len().saturating_sub(TRAILER_LOOKBACK);
    let tail = &data[tail_start..];
    let last = tail.iter().rposition(|&b| !white(b))? + 1;
    let before_eof = tail[..last].strip_suffix(b"%%EOF")?;
    let end_of_offset = before_eof.iter().rposition(|&b| b == b'\r' || b == b'\n')?;
    if !before_eof[end_of_offset..].iter().copied().all(white) {
        return None;
    }
    let marker = memmem::rfind(&before_eof[..end_of_offset], b"startxref").filter(|&n| n > 0)?;
    let keyword_line = before_eof[..marker]
        .iter()
        .rposition(|&b| b == b'\r' || b == b'\n')?;
    if !before_eof[keyword_line..marker].iter().copied().all(white) {
        return None;
    }
    let arg = &before_eof[marker + b"startxref".len()..end_of_offset];
    if !arg.first().copied().is_some_and(white) {
        return None;
    }
    Some((number(arg.trim_ascii())?, tail_start + marker))
}

fn line<'a>(
    input: &mut &'a [u8],
    budget: &mut TokenBudget,
    sink: &mut dyn ChildSink,
) -> io::Result<Option<&'a [u8]>> {
    let mut len = 0;
    for chunk in input.chunks(TOKEN_BLOCK) {
        if let Some(end) = memchr2(b'\r', b'\n', chunk) {
            len += end;
            let ending = if input[len..].starts_with(b"\r\n") {
                2
            } else {
                1
            };
            budget.charge(end + ending, &mut || sink.check())?;
            let (line, rest) = input.split_at(len + ending);
            *input = rest;
            return Ok(Some(line));
        }
        budget.charge(chunk.len(), &mut || sink.check())?;
        len += chunk.len();
    }
    Ok(None)
}

fn entry_fields(line: &[u8]) -> Option<(usize, usize, bool)> {
    let entry: &[u8; 20] = line.try_into().ok()?;
    let offset = number(&entry[..10])?;
    let generation = number(&entry[11..16])?;
    if entry[10] != b' '
        || entry[16] != b' '
        || generation > usize::from(u16::MAX)
        || !matches!(&entry[18..], b" \n" | b" \r" | b"\r\n")
    {
        return None;
    }
    let used = match entry[17] {
        b'n' => true,
        b'f' => false,
        _ => return None,
    };
    Some((offset, generation, used))
}

fn trailer_size(
    data: &[u8],
    physical: &HashMap<Id, Option<usize>>,
    budget: &mut TokenBudget,
    sink: &mut dyn ChildSink,
) -> io::Result<Option<usize>> {
    let mut tokens = Tokens { data, pos: 0 };
    if tokens.next_checked(budget, sink)? != Some(b"trailer")
        || tokens.next_checked(budget, sink)? != Some(b"<<")
    {
        return Ok(None);
    }
    let (mut size, mut root, mut info, mut encrypt) = (None, false, false, false);
    let mut has_id = false;
    loop {
        let parsed = match tokens.next_checked(budget, sink)? {
            Some(b"/Size") if size.is_none() => {
                size = tokens.integer_checked(budget, sink)?;
                size.is_some()
            }
            Some(b"/Root") if !root => {
                root = active_reference(&mut tokens, physical, budget, sink)?;
                root
            }
            Some(b"/Info") if !info => {
                info = active_reference(&mut tokens, physical, budget, sink)?;
                info
            }
            Some(b"/Encrypt") if !encrypt => {
                encrypt = active_reference(&mut tokens, physical, budget, sink)?;
                encrypt
            }
            Some(b"/ID") if !has_id => {
                has_id = file_id(&mut tokens, budget, sink)?;
                has_id
            }
            Some(b">>") if root && (!encrypt || has_id) => {
                return if tokens.next_checked(budget, sink)?.is_none() {
                    Ok(size)
                } else {
                    Ok(None)
                };
            }
            // Prev and XRefStm require separate evidence for linked sections.
            _ => false,
        };
        if !parsed {
            return Ok(None);
        }
    }
}

fn active_reference(
    tokens: &mut Tokens<'_>,
    physical: &HashMap<Id, Option<usize>>,
    budget: &mut TokenBudget,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    let (Some(number), Some(generation), Some(b"R")) = (
        tokens.integer_checked(budget, sink)?,
        tokens.integer_checked(budget, sink)?,
        tokens.next_checked(budget, sink)?,
    ) else {
        return Ok(false);
    };
    Ok(physical
        .get(&(number, generation))
        .is_some_and(Option::is_some))
}

fn file_id(
    tokens: &mut Tokens<'_>,
    budget: &mut TokenBudget,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    if tokens.next_checked(budget, sink)? != Some(b"[") {
        return Ok(false);
    }
    for _ in 0..2 {
        let Some(value) = tokens.next_checked(budget, sink)? else {
            return Ok(false);
        };
        if let Some(hex) = value.strip_prefix(b"<").and_then(|v| v.strip_suffix(b">")) {
            for chunk in hex.chunks(TOKEN_BLOCK) {
                sink.check()?;
                if !chunk.iter().all(|&b| b.is_ascii_hexdigit() || white(b)) {
                    return Ok(false);
                }
            }
        } else if !value.starts_with(b"(") || !value.ends_with(b")") {
            return Ok(false);
        }
    }
    Ok(tokens.next_checked(budget, sink)? == Some(b"]"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_keys_must_share_the_stock_trailer_window() {
        let fields = b"/ID [<0123456789abcdef0123456789abcdef><fedcba9876543210fedcba9876543210>] /Encrypt 8 0 R >>";
        let header = b"trailer << /Size 9 ";
        let mut metadata = [header.as_slice(), fields].concat();
        assert!(visible_security(&metadata, 0, (8, 0)));
        assert!(!visible_security(&metadata, 0, (7, 0)));
        assert!(!visible_security(&metadata, 0, (8, 1)));
        metadata.resize(header.len() + TRAILER_LOOKBACK, b' ');
        assert!(visible_security(&metadata, 0, (8, 0)));
        metadata.push(b' ');
        assert!(!visible_security(&metadata, 0, (8, 0)));
        metadata.extend([b' '; 96]);
        assert!(!visible_security(&metadata, 0, (8, 0)));
    }

    #[test]
    fn security_keys_must_be_unique_and_canonical() {
        let trailer = b"trailer << /ID [<0123456789abcdef0123456789abcdef><fedcba9876543210fedcba9876543210>] /Encrypt 8 0 R >>";
        for prefix in [b"/ID ".as_slice(), b"/Encrypt "] {
            let metadata = [prefix, trailer].concat();
            assert!(!visible_security(&metadata, prefix.len(), (8, 0)));
        }
        for metadata in [
            b"trailer << /ID [<01><02>] /Encrypt 8 0 R >>".as_slice(),
            b"trailer << /Encrypt 8 0 R >>",
            b"trailer << /ID [(A)(B)] /Encrypt 8 0 R >>",
        ] {
            assert!(!visible_security(metadata, 0, (8, 0)));
        }
    }
}
