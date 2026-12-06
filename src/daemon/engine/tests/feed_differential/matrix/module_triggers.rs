//! Signed bytecode triggers on inputs built in memory from the verified archive.
//! The inputs exist only while the test runs. No signature content enters Git.
use super::*;

/// Where a trigger subsignature must start.
#[derive(Clone, Copy, Debug)]
enum At {
    Any,
    Absolute(usize),
    EntryPoint(usize),
    Section(usize, usize),
    LastSection(usize),
    EndOfFile(usize),
}

/// Stock and Barnacle skip objects of five bytes or less.
const MINIMUM: usize = 64;

struct Part {
    at: At,
    bytes: Vec<u8>,
    copies: usize,
}

/// The shortest bytes accepted by a body pattern, or `None` for syntax this builder skips.
fn instance(pattern: &str, filler: u8) -> Option<Vec<u8>> {
    let p = pattern.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            b'*' => i += 1,
            b'{' | b'[' => {
                let close = if p[i] == b'{' { b'}' } else { b']' };
                let end = i + p[i..].iter().position(|&c| c == close)?;
                let low = std::str::from_utf8(&p[i + 1..end])
                    .ok()?
                    .split('-')
                    .next()?;
                let count = if low.is_empty() { 0 } else { low.parse().ok()? };
                out.extend(std::iter::repeat_n(filler, count));
                i = end + 1;
            }
            b'!' => {
                let end = i + p[i..].iter().position(|&c| c == b')')?;
                let alternatives = std::str::from_utf8(p.get(i + 2..end)?)
                    .ok()?
                    .split('|')
                    .map(|alternative| instance(alternative, filler))
                    .collect::<Option<Vec<_>>>()?;
                let length = alternatives.first()?.len();
                let choice = (0..=255u8)
                    .map(|byte| vec![byte; length])
                    .find(|candidate| alternatives.iter().all(|a| a != candidate))?;
                out.extend(choice);
                i = end + 1;
            }
            b'(' => {
                let end = i + p[i..].iter().position(|&c| c == b')')?;
                match std::str::from_utf8(&p[i + 1..end]).ok()? {
                    "B" | "W" => out.push(b' '),
                    "L" => out.push(b'\n'),
                    body => out.extend(instance(body.split('|').next()?, filler)?),
                }
                i = end + 1;
            }
            _ => {
                let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
                let (high, low) = (*p.get(i)?, *p.get(i + 1)?);
                let high = if high == b'?' {
                    filler >> 4
                } else {
                    digit(high)?
                };
                let low = if low == b'?' {
                    filler & 0x0f
                } else {
                    digit(low)?
                };
                out.push(high << 4 | low);
                i += 2;
            }
        }
    }
    Some(out)
}

fn position(offset: &str) -> Option<At> {
    let first = |text: &str| text.split(',').next()?.parse().ok();
    Some(match offset {
        "*" => At::Any,
        _ if offset.starts_with("EP+") => At::EntryPoint(first(&offset[3..])?),
        _ if offset.starts_with("EOF-") => At::EndOfFile(first(&offset[4..])?),
        _ if offset.starts_with("SL+") => At::LastSection(first(&offset[3..])?),
        _ if offset.starts_with('S') => {
            let (section, delta) = offset[1..].split_once('+')?;
            At::Section(section.parse().ok()?, first(delta)?)
        }
        _ => At::Absolute(first(offset)?),
    })
}

/// Occurrences that satisfy simple count conditions. Every other subsignature appears once.
fn copies(expression: &str, count: usize) -> Vec<usize> {
    let mut copies = vec![1; count];
    let bytes = expression.as_bytes();
    let number = |start: usize| {
        let end = start
            + bytes[start..]
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .count();
        (
            std::str::from_utf8(&bytes[start..end])
                .unwrap()
                .parse()
                .ok(),
            end,
        )
    };
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit()
            || (i > 0 && matches!(bytes[i - 1], b'=' | b'<' | b'>' | b','))
        {
            i += 1;
            continue;
        }
        let (index, end): (Option<usize>, usize) = number(i);
        i = end;
        let (Some(index), Some(&op)) = (index, bytes.get(end)) else {
            continue;
        };
        if !matches!(op, b'=' | b'<' | b'>') {
            continue;
        }
        let (Some(value), _): (Option<usize>, usize) = number(end + 1) else {
            continue;
        };
        if let Some(slot) = copies.get_mut(index) {
            *slot = match op {
                b'=' => value,
                b'>' => value + 1,
                _ => usize::from(value > 1),
            };
        }
    }
    copies
}

fn parts(trigger: &str, filler: u8) -> Option<(u32, Vec<Part>)> {
    let fields: Vec<&str> = trigger.split(';').collect();
    let target = fields
        .get(1)?
        .split(',')
        .find_map(|attribute| attribute.strip_prefix("Target:"))?
        .parse()
        .ok()?;
    let subsignatures = fields.get(3..)?;
    let counts = copies(fields.get(2)?, subsignatures.len());
    let mut parts = Vec::new();
    for (subsignature, copies) in subsignatures.iter().zip(counts) {
        let (body, modifiers) = subsignature.split_once("::").unwrap_or((subsignature, ""));
        let (at, pattern) = match body.split_once(':') {
            Some((offset, pattern)) => (position(offset)?, pattern),
            None => (At::Any, body),
        };
        let mut bytes = instance(pattern, filler)?;
        if modifiers.contains('w') && !modifiers.contains('a') {
            bytes = bytes.iter().flat_map(|&b| [b, 0]).collect();
        }
        if modifiers.contains('f') {
            bytes.insert(0, b' ');
            bytes.push(b' ');
        }
        parts.push(Part { at, bytes, copies });
    }
    Some((target, parts))
}

fn put(buffer: &mut Vec<u8>, at: usize, bytes: &[u8]) {
    if buffer.len() < at + bytes.len() {
        buffer.resize(at + bytes.len(), 0);
    }
    buffer[at..at + bytes.len()].copy_from_slice(bytes);
}

/// Place absolute parts, then free parts, then end-of-file parts.
fn flat(parts: &[Part], mut buffer: Vec<u8>, filler: u8) -> Option<Vec<u8>> {
    let mut claimed = Vec::new();
    for part in parts {
        match part.at {
            At::Absolute(at) if part.copies > 0 => {
                let end = at + part.bytes.len();
                if claimed
                    .iter()
                    .any(|&(start, stop)| at < stop && start < end)
                {
                    continue;
                }
                claimed.push((at, end));
                put(&mut buffer, at, &part.bytes);
            }
            At::Absolute(_) | At::Any | At::EndOfFile(_) => (),
            _ => return None,
        }
    }
    for part in parts.iter().filter(|part| matches!(part.at, At::Any)) {
        for _ in 0..part.copies {
            buffer.push(filler);
            buffer.extend(&part.bytes);
        }
    }
    if buffer.len() < MINIMUM {
        buffer.resize(MINIMUM, filler);
    }
    for part in parts {
        if let At::EndOfFile(back) = part.at {
            let tail = back.checked_sub(part.bytes.len())?;
            buffer.extend(&part.bytes);
            buffer.extend(std::iter::repeat_n(filler, tail));
        }
    }
    Some(buffer)
}

/// A well-formed PE32 image whose sections hold the parts at their stated offsets.
fn portable_executable(parts: &[Part]) -> Option<Vec<u8>> {
    const HEADERS: usize = 0x400;
    let reach = parts
        .iter()
        .filter_map(|part| match part.at {
            At::EntryPoint(delta) | At::Section(_, delta) | At::LastSection(delta) => {
                Some(delta + part.bytes.len())
            }
            _ => None,
        })
        .max()
        .unwrap_or(0);
    let raw = (reach + 0x1000).next_multiple_of(0x200).max(0x2000);
    let sections = parts
        .iter()
        .filter_map(|part| match part.at {
            At::Section(index, _) => Some(index + 1),
            _ => None,
        })
        .max()
        .unwrap_or(1)
        .max(2);
    let mut image = vec![0u8; HEADERS + sections * raw];
    image[..2].copy_from_slice(b"MZ");
    image[60] = 0x80;
    image[0x80..0x84].copy_from_slice(b"PE\0\0");
    image[0x84..0x86].copy_from_slice(&0x014cu16.to_le_bytes());
    image[0x86..0x88].copy_from_slice(&(sections as u16).to_le_bytes());
    image[0x94..0x96].copy_from_slice(&224u16.to_le_bytes());
    image[0x96..0x98].copy_from_slice(&0x0102u16.to_le_bytes());
    let optional = 0x98;
    let virtual_size = raw.next_multiple_of(0x1000);
    for (offset, value) in [
        (0, 0x010bu32),
        (4, raw as u32),
        (16, 0x1000),
        (20, 0x1000),
        (28, 0x0040_0000),
        (32, 0x1000),
        (36, 0x200),
        (40, 4),
        (48, 4),
        (56, (0x1000 + sections * virtual_size) as u32),
        (60, HEADERS as u32),
        (68, 3),
        (72, 0x0010_0000),
        (76, 0x1000),
        (80, 0x0010_0000),
        (84, 0x1000),
        (92, 16),
    ] {
        let width = if offset == 0 || offset == 68 { 2 } else { 4 };
        image[optional + offset..optional + offset + width]
            .copy_from_slice(&value.to_le_bytes()[..width]);
    }
    for index in 0..sections {
        let header = optional + 224 + index * 40;
        let name: &[u8] = if index == 0 { b".text" } else { b".data" };
        image[header..header + name.len()].copy_from_slice(name);
        let flags: u32 = if index == 0 { 0x6000_0020 } else { 0xc000_0040 };
        for (offset, value) in [
            (8, raw as u32),
            (12, (0x1000 + index * virtual_size) as u32),
            (16, raw as u32),
            (20, (HEADERS + index * raw) as u32),
            (36, flags),
        ] {
            image[header + offset..header + offset + 4].copy_from_slice(&value.to_le_bytes());
        }
    }
    let section = |index: usize| HEADERS + index * raw;
    let mut free = section(sections - 1) + raw / 2;
    for part in parts {
        for _ in 0..part.copies.min(1) {
            let at = match part.at {
                At::EntryPoint(delta) => section(0) + delta,
                At::Section(index, delta) => section(index) + delta,
                At::LastSection(delta) => section(sections - 1) + delta,
                At::Absolute(at) => at,
                At::Any => {
                    free += 1;
                    free += part.bytes.len();
                    free - part.bytes.len()
                }
                At::EndOfFile(_) => continue,
            };
            if at + part.bytes.len() > image.len() && !matches!(part.at, At::Absolute(_)) {
                return None;
            }
            put(&mut image, at, &part.bytes);
        }
        for _ in 1..part.copies {
            if matches!(part.at, At::Any) {
                free += 1;
                put(&mut image, free, &part.bytes);
                free += part.bytes.len();
            }
        }
    }
    for part in parts {
        if let At::EndOfFile(back) = part.at {
            let tail = back.checked_sub(part.bytes.len())?;
            image.extend(&part.bytes);
            image.extend(std::iter::repeat_n(0, tail));
        }
    }
    Some(image)
}

/// An input of the trigger's target type, or `None` when this builder has no carrier.
fn carrier(trigger: &str) -> Option<(u32, Vec<u8>)> {
    let target = trigger
        .split(';')
        .nth(1)?
        .split(',')
        .find_map(|attribute| attribute.strip_prefix("Target:"))?
        .parse::<u32>()
        .ok()?;
    let mut filler = if matches!(target, 3 | 7) { b'x' } else { 0 };
    if parts(trigger, filler)?
        .1
        .iter()
        .any(|part| part.copies == 0)
    {
        filler = b'A';
    }
    let (_, parts) = parts(trigger, filler)?;
    let bytes = match target {
        0 => flat(&parts, Vec::new(), filler)?,
        1 => portable_executable(&parts)?,
        3 => {
            let mut page = flat(&parts, b"<html><body>\n".to_vec(), b'\n')?;
            page.extend(b"\n</body></html>\n");
            page
        }
        7 => {
            let mut text = flat(&parts, Vec::new(), b'\n')?;
            text.push(b'\n');
            text
        }
        10 if parts.iter().any(|part| matches!(part.at, At::Absolute(_))) => {
            flat(&parts, Vec::new(), b'\n')?
        }
        10 => {
            let body = flat(&parts, Vec::new(), b'\n')?;
            let mut pdf = b"%PDF-1.4\n1 0 obj\n<< /Length ".to_vec();
            pdf.extend(format!("{} >>\nstream\n", body.len()).as_bytes());
            pdf.extend(&body);
            pdf.extend(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
            pdf
        }
        _ => return None,
    };
    Some((target, bytes))
}

/// Stock can run a signed program until its 10-second bytecode timeout.
fn slow_stock_outcome(socket: &Path, bytes: &[u8]) -> Outcome {
    let request = || -> io::Result<String> {
        let mut connection = std::os::unix::net::UnixStream::connect(socket)?;
        connection.set_read_timeout(Some(Duration::from_secs(60)))?;
        connection.write_all(&stock::stream_frame(bytes)?)?;
        let mut reply = String::new();
        connection.read_to_string(&mut reply)?;
        Ok(reply)
    };
    match request() {
        Ok(reply) if reply == "stream: OK\0" => Outcome::Miss,
        Ok(reply) => reply
            .strip_prefix("stream: ")
            .and_then(|reply| reply.strip_suffix(" FOUND\0"))
            .map_or_else(
                || Outcome::Error(reply.clone()),
                |name| Outcome::Found(name.into()),
            ),
        Err(error) => Outcome::Error(format!("{:?}: {error}", error.kind())),
    }
}

#[test]
#[ignore = "requires pinned Debian clamd and BARNACLE_CVD_DIR"]
fn signed_module_triggers() -> io::Result<()> {
    let snapshot = PathBuf::from(std::env::var_os("BARNACLE_CVD_DIR").unwrap()).canonicalize()?;
    let (name, length, digest) = barnacle::bytecode::PINNED_ARCHIVE;
    let mut triggers = Vec::new();
    barnacle::bytecode::visit_verified_members(File::open(snapshot.join(name))?, |_, bytes| {
        let line = bytes
            .split(|&byte| byte == b'\n')
            .nth(1)
            .unwrap_or_default();
        triggers.push(String::from_utf8_lossy(line).into_owned());
        Ok(())
    })?;
    let carriers: Vec<_> = triggers.iter().map(|trigger| carrier(trigger)).collect();

    let mut f = Fixture::new();
    link_verified_archive(&f, &snapshot.join(name), name, length, digest);
    f.config.disable_cache = true;
    f.config.bytecode = true;
    let stock: Vec<_> = {
        let (_daemon, socket) = start_verified_stock(&f, STOCK_OPTIONS, "ClamAV 1.4.3")?;
        carriers
            .iter()
            .map(|carrier| {
                carrier.as_ref().map(|(_, bytes)| {
                    let started = Instant::now();
                    (slow_stock_outcome(&socket, bytes), started.elapsed())
                })
            })
            .collect()
    };
    let mut db = Generation::load(&f.config)?;
    db.partial_only = false;
    db.needs_hashes = db.has_hash_rules;
    qualification::take_distinct();
    let mut summary = Summary::default();
    let (mut built, mut entered) = (0, 0);
    for (index, (carrier, stock)) in carriers.iter().zip(stock).enumerate() {
        let (Some((target, bytes)), Some((stock, stock_time))) = (carrier, stock) else {
            println!("{index}\tno carrier");
            continue;
        };
        built += 1;
        let started = Instant::now();
        let (reported, internal, counts) = qualified_scan(&db, bytes);
        let barnacle_time = started.elapsed();
        let hooked = counts.logical + counts.pe_all + counts.pe_unpacker > 0;
        entered += usize::from(hooked);
        summary.record(&stock, &internal);
        println!(
            "{index}\ttarget={target}\t{} bytes\tentered={hooked}\tstock={stock:?}\treported={reported:?}\tinternal={internal:?}\tinvocations={counts:?}\tstock_ms={}\tbarnacle_ms={}",
            bytes.len(),
            stock_time.as_millis(),
            barnacle_time.as_millis(),
        );
    }
    let distinct = qualification::take_distinct();
    println!(
        "triggers={} carriers={built} entered={entered}\tsummary={summary:?}\tdistinct={distinct:?}",
        triggers.len()
    );
    assert_eq!((triggers.len(), built, entered), (85, 78, 73));
    assert_eq!(
        (
            summary.exact_findings,
            summary.complete_misses,
            summary.incomplete
        ),
        (9, 65, 4),
        "{summary:?}"
    );
    assert_eq!(
        summary.disagreements + summary.errors + summary.skipped,
        0,
        "signed trigger coverage is not qualified: {summary:?}"
    );
    assert_eq!(
        distinct,
        qualification::DistinctCounts {
            logical: 65,
            pdf: 2,
            pe_all: 2,
            pe_unpacker: 5,
        }
    );
    Ok(())
}
