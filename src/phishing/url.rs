use super::{domains::tld, unsupported};
use std::io;

// Return the recognized prefix. Bare displayed domains may have trailing label text.
pub(super) fn recognized(url: &[u8], display: bool) -> Option<usize> {
    let url_start = url.iter().position(|&b| b != b' ')?;
    let text = &url[url_start..];
    let known_scheme = [b"http:".as_slice(), b"https:", b"ftp:", b"mailto:"]
        .iter()
        .find(|scheme| text.starts_with(scheme))
        .map(|s| s.len());
    if known_scheme.is_some_and(|n| text[n..].starts_with(b"//")) {
        return Some(url.len());
    }
    let colon = if display {
        text.iter().position(|&b| b == b':').map(|n| n + 1)
    } else {
        known_scheme
    };
    let label_char = |b: u8| b.is_ascii_alphanumeric() || b"!\x22$%&'()*+,-_".contains(&b);
    let scheme = colon.filter(|&n| {
        n > 1 && text[0].is_ascii_alphabetic() && text[1..n - 1].iter().copied().all(label_char)
    });
    let mut start = scheme.unwrap_or(0);
    if scheme.is_some() {
        for _ in 0..2 {
            if text.get(start) == Some(&b'/') {
                start += 1;
            } else {
                break;
            }
        }
    }
    let host = text[start..].split(|&b| b == b'/').next()?;
    if scheme.is_none()
        && let Some(at) = host.iter().position(|&b| b == b'@')
    {
        let split = host[..at].iter().rposition(|&b| b == b'.')?;
        if split == 0 || !tld(&host[split + 1..at]) {
            return None;
        }
    }
    let mut seen_dot = false;
    let mut last = None;
    let mut pos = 0;
    for (end, _) in host.iter().enumerate().filter(|(_, b)| **b == b'.') {
        let label = &host[pos..end];
        if label.is_empty()
            || !label
                .iter()
                .all(|&b| label_char(b) || matches!(b, b'@' | b'#'))
        {
            return None;
        }
        if display && tld(label) {
            last = Some(url_start + start + end);
        }
        pos = end + 1;
        seen_dot = true;
    }
    if seen_dot && tld(&host[pos..]) {
        Some(url.len())
    } else {
        last
    }
}

fn decode_escapes(
    bytes: &mut Vec<u8>,
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<()> {
    let Some(first) = bytes.iter().position(|&b| b == b'%') else {
        return Ok(());
    };
    if first == 0 {
        return Err(unsupported("unresolved leading mail URL escape"));
    }
    // Each repeated pass has already removed at least two bytes from the original URL.
    loop {
        let mut read = first;
        let mut write = first;
        let mut nested = false;
        while read < bytes.len() {
            // The reference leaves an escape at the very end of the host unchanged.
            if bytes[read] == b'%'
                && read + 3 < bytes.len()
                && let (Some(hi), Some(lo)) = (
                    (bytes[read + 1] as char).to_digit(16),
                    (bytes[read + 2] as char).to_digit(16),
                )
            {
                let value = (hi * 16 + lo) as u8;
                bytes[write] = value.max(1);
                nested |= value == b'%';
                read += 3;
            } else {
                bytes[write] = bytes[read];
                read += 1;
            }
            write += 1;
        }
        bytes.truncate(write);
        if !nested {
            return Ok(());
        }
        check()?;
    }
}

fn clean(
    input: &[u8],
    display: bool,
    word_prefix: &mut Option<usize>,
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<Vec<u8>> {
    let mut data: Vec<_> = input.iter().map(|&b| (b & 127).max(b' ')).collect();
    let trimmed = data.trim_ascii();
    if [b".net".as_slice(), b"ado.net", b"asp.net"]
        .iter()
        .any(|s| trimmed.starts_with(s))
    {
        return Ok(Vec::new());
    }
    let leading = data.len() - data.trim_ascii_start().len();
    let end = leading + trimmed.len();
    data.truncate(end);
    data.drain(..leading);
    for b in &mut data {
        if *b == b'\\' {
            *b = b'/';
        }
    }
    let mut begin = 0;
    if let Some(colon) = data.iter().position(|&b| b == b':') {
        begin = colon + 1;
        while data.get(begin) == Some(&b'/') {
            begin += 1;
        }
    }
    if let Some(n) = data[begin..].iter().position(|&b| b":/?".contains(&b)) {
        data.truncate(begin + n);
    }
    data[begin..].make_ascii_lowercase();
    for b in &mut data {
        if b"<>\";".contains(b) {
            *b = b' ';
        }
    }
    if data.windows(3).any(|s| matches!(s, b"&lt" | b"&gt")) {
        return Err(unsupported("unresolved mail URL entity in host"));
    }
    let mut result = data;
    decode_escapes(&mut result, check)?;
    if display && let Some(space) = result.trim_ascii().iter().position(|&b| b == b' ') {
        let text = result.trim_ascii();
        let first = &text[..space];
        let rest = text[space..].trim_ascii();
        if first.iter().all(u8::is_ascii_alphabetic)
            && rest.contains(&b'.')
            && rest
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(b))
        {
            // A leading word can give a static host rule an extra label boundary.
            *word_prefix = Some(first.len());
        } else if !(first.contains(&b'.')
            && rest.iter().all(|b| b.is_ascii_alphabetic() || *b == b' '))
        {
            let compact: Vec<_> = text.iter().copied().filter(|&b| b != b' ').collect();
            if recognized(&compact, true).is_some() {
                return Err(unsupported("unresolved spaces in displayed mail URL"));
            }
        }
    }
    result.retain(|&b| b != b' ');
    if display {
        let Some(start) = result.iter().position(u8::is_ascii_alphanumeric) else {
            return Ok(Vec::new());
        };
        let end = result.iter().rposition(u8::is_ascii_alphanumeric).unwrap() + 1;
        let end = end + usize::from(result.get(end) == Some(&b'/'));
        result.truncate(end);
        result.drain(..start);
    }
    Ok(result)
}

pub(super) struct Pair {
    pub real: Vec<u8>,
    pub displayed: Vec<u8>,
    pub word_prefix: Option<usize>,
}

pub(super) fn pair(
    real: &[u8],
    displayed: &[u8],
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<Option<Pair>> {
    if real == displayed || real.is_empty() || displayed.is_empty() {
        return Ok(None);
    }
    if real.len().max(displayed.len()) > 8192 {
        return Err(unsupported("mail URL exceeds supported length"));
    }
    if recognized(real, false).is_none() {
        return Ok(None);
    }
    let mut word_prefix = None;
    let real = clean(real, false, &mut word_prefix, check)?;
    let mut displayed = clean(displayed, true, &mut word_prefix, check)?;
    if real.is_empty() || real == displayed {
        return Ok(None);
    }
    let Some(end) = recognized(&displayed, true) else {
        return Ok(None);
    };
    displayed.truncate(end);
    Ok(Some(Pair {
        real,
        displayed,
        word_prefix,
    }))
}

pub(super) fn host(url: &[u8]) -> &[u8] {
    let start = url
        .windows(3)
        .position(|s| s == b"://")
        .map_or(0, |n| n + 3);
    let name = url[start..]
        .split(|b| b":/?".contains(b))
        .next()
        .unwrap_or_default();
    name.rsplit(|&b| b == b'@').next().unwrap_or_default()
}
