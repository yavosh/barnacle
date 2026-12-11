//! Signed bytecode triggers on inputs built in memory from the verified archive.
//! The inputs exist only while the test runs. No signature content enters Git. See #102.
use super::*;

/// Where a trigger subsignature must start.
#[derive(Clone, Copy, Debug)]
enum At {
    Any,
    Absolute(usize),
    EntryPoint(usize),
    Section(usize, usize),
    EndOfFile(usize),
}

/// Both engines skip objects of five bytes or less. Raw inputs are padded well past that.
const MINIMUM: usize = 64;
/// No gap, offset, flat input, or section grows past this size.
const LIMIT: usize = 1 << 20;
/// Count conditions in the pinned triggers ask for up to 1,001 occurrences.
const MAX_COPIES: usize = 2048;

struct Part {
    at: At,
    bytes: Vec<u8>,
    copies: usize,
}

/// A short byte string that a body pattern accepts, or `None` for syntax this builder skips.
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
                if out.len().checked_add(count)? > LIMIT {
                    return None;
                }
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
                let first = std::str::from_utf8(&p[i + 1..end])
                    .ok()?
                    .split('|')
                    .next()?;
                out.extend(instance(first, filler)?);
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
        _ if offset.starts_with('S') => {
            let (section, delta) = offset[1..].split_once('+')?;
            At::Section(section.parse().ok()?, first(delta)?)
        }
        _ => At::Absolute(first(offset)?),
    })
}

/// Occurrences that satisfy `=` and `>` count conditions. Every other subsignature appears once.
/// Returns `None` when the expression has a `<` condition.
fn copies(expression: &str, count: usize) -> Option<Vec<usize>> {
    if expression.contains('<') {
        return None;
    }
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
        if !bytes[i].is_ascii_digit() || (i > 0 && matches!(bytes[i - 1], b'=' | b'>' | b',')) {
            i += 1;
            continue;
        }
        let (index, end): (Option<usize>, usize) = number(i);
        i = end;
        let (Some(index), Some(&op)) = (index, bytes.get(end)) else {
            continue;
        };
        if !matches!(op, b'=' | b'>') {
            continue;
        }
        let (Some(value), _): (Option<usize>, usize) = number(end + 1) else {
            continue;
        };
        if let Some(slot) = copies.get_mut(index) {
            *slot = if op == b'=' {
                value
            } else {
                value.saturating_add(1)
            };
        }
    }
    Some(copies)
}

fn parts(trigger: &str, filler: u8) -> Option<Vec<Part>> {
    let fields: Vec<&str> = trigger.split(';').collect();
    let subsignatures = fields.get(3..)?;
    let counts = copies(fields.get(2)?, subsignatures.len())?;
    let mut parts = Vec::new();
    for (subsignature, copies) in subsignatures.iter().zip(counts) {
        if copies > MAX_COPIES {
            return None;
        }
        let (at, pattern) = match subsignature.split_once(':') {
            Some((offset, pattern)) => (position(offset)?, pattern),
            None => (At::Any, *subsignature),
        };
        let bytes = instance(pattern, filler)?;
        parts.push(Part { at, bytes, copies });
    }
    Some(parts)
}

/// Write `bytes` at `at`, growing the buffer with zeros up to `LIMIT`.
fn put(buffer: &mut Vec<u8>, at: usize, bytes: &[u8]) -> Option<()> {
    let end = at.checked_add(bytes.len()).filter(|&end| end <= LIMIT)?;
    if buffer.len() < end {
        buffer.resize(end, 0);
    }
    buffer.get_mut(at..end)?.copy_from_slice(bytes);
    Some(())
}

fn push_end_parts(buffer: &mut Vec<u8>, parts: &[Part], filler: u8) -> Option<()> {
    for part in parts {
        if let At::EndOfFile(back) = part.at {
            let tail = back.checked_sub(part.bytes.len())?;
            if buffer.len().checked_add(back)? > LIMIT {
                return None;
            }
            let at = buffer.len();
            put(buffer, at, &part.bytes)?;
            buffer.resize(buffer.len() + tail, filler);
        }
    }
    Some(())
}

/// Place absolute parts, then free parts, then end-of-file parts.
fn flat(parts: &[Part], mut buffer: Vec<u8>, filler: u8) -> Option<Vec<u8>> {
    let mut claimed = Vec::new();
    for part in parts {
        match part.at {
            At::Absolute(at) if part.copies > 0 => {
                let end = at.checked_add(part.bytes.len())?;
                // Alternatives at one offset: keep the first part that claims the bytes.
                if claimed
                    .iter()
                    .any(|&(start, stop)| at < stop && start < end)
                {
                    continue;
                }
                claimed.push((at, end));
                put(&mut buffer, at, &part.bytes)?;
            }
            At::Absolute(_) | At::Any | At::EndOfFile(_) => (),
            At::EntryPoint(_) | At::Section(..) => return None,
        }
    }
    for part in parts.iter().filter(|part| matches!(part.at, At::Any)) {
        for _ in 0..part.copies {
            let at = buffer.len();
            put(&mut buffer, at, &[filler])?;
            let at = buffer.len();
            put(&mut buffer, at, &part.bytes)?;
        }
    }
    if buffer.len() < MINIMUM {
        buffer.resize(MINIMUM, filler);
    }
    push_end_parts(&mut buffer, parts, filler)?;
    Some(buffer)
}

/// A PE32 image whose sections hold the parts at their stated offsets.
/// Absolute parts can overwrite header fields.
fn portable_executable(parts: &[Part]) -> Option<Vec<u8>> {
    const HEADERS: usize = 0x400;
    const OPTIONAL: usize = 0x98;
    // The section table must end inside the 0x400-byte header area.
    const MAX_SECTIONS: usize = (HEADERS - OPTIONAL - 224) / 40;
    let mut reach = 0;
    for part in parts {
        if let At::EntryPoint(delta) | At::Section(_, delta) = part.at {
            reach = reach.max(delta.checked_add(part.bytes.len())?);
        }
    }
    let raw = reach
        .checked_add(0x1000)?
        .next_multiple_of(0x200)
        .max(0x2000);
    let sections = parts
        .iter()
        .filter_map(|part| match part.at {
            At::Section(index, _) => index.checked_add(1),
            _ => None,
        })
        .max()
        .unwrap_or(1)
        .max(2);
    if sections > MAX_SECTIONS || raw > LIMIT {
        return None;
    }
    let virtual_size = raw.next_multiple_of(0x1000);
    let mut image = vec![0u8; HEADERS + sections * raw];
    image[..2].copy_from_slice(b"MZ");
    image[60] = 0x80;
    image[0x80..0x84].copy_from_slice(b"PE\0\0");
    image[0x84..0x86].copy_from_slice(&0x014cu16.to_le_bytes());
    image[0x86..0x88].copy_from_slice(&u16::try_from(sections).ok()?.to_le_bytes());
    image[0x94..0x96].copy_from_slice(&224u16.to_le_bytes());
    image[0x96..0x98].copy_from_slice(&0x0102u16.to_le_bytes());
    let raw32 = u32::try_from(raw).ok()?;
    let image_size = u32::try_from(0x1000 + sections * virtual_size).ok()?;
    for (offset, value) in [
        (0, 0x010bu32),
        (4, raw32),
        (16, 0x1000),
        (20, 0x1000),
        (28, 0x0040_0000),
        (32, 0x1000),
        (36, 0x200),
        (40, 4),
        (48, 4),
        (56, image_size),
        (60, HEADERS as u32),
        (68, 3),
        (72, 0x0010_0000),
        (76, 0x1000),
        (80, 0x0010_0000),
        (84, 0x1000),
        (92, 16),
    ] {
        let width = if offset == 0 || offset == 68 { 2 } else { 4 };
        image[OPTIONAL + offset..OPTIONAL + offset + width]
            .copy_from_slice(&value.to_le_bytes()[..width]);
    }
    for index in 0..sections {
        let header = OPTIONAL + 224 + index * 40;
        let name: &[u8] = if index == 0 { b".text" } else { b".data" };
        image[header..header + name.len()].copy_from_slice(name);
        let flags: u32 = if index == 0 { 0x6000_0020 } else { 0xc000_0040 };
        for (offset, value) in [
            (8, raw32),
            (12, u32::try_from(0x1000 + index * virtual_size).ok()?),
            (16, raw32),
            (20, u32::try_from(HEADERS + index * raw).ok()?),
            (36, flags),
        ] {
            image[header + offset..header + offset + 4].copy_from_slice(&value.to_le_bytes());
        }
    }
    let section = |index: usize| HEADERS + index * raw;
    let mut free = section(sections - 1) + raw / 2;
    for part in parts.iter().filter(|part| part.copies > 0) {
        let at = match part.at {
            At::EntryPoint(delta) => section(0) + delta,
            At::Section(index, delta) => section(index) + delta,
            At::Absolute(at) => at,
            At::Any => {
                free = free.checked_add(1)?;
                free
            }
            At::EndOfFile(_) => continue,
        };
        put(&mut image, at, &part.bytes)?;
        if let At::Any = part.at {
            free = free.checked_add(part.bytes.len())?;
            for _ in 1..part.copies {
                free = free.checked_add(1)?;
                put(&mut image, free, &part.bytes)?;
                free = free.checked_add(part.bytes.len())?;
            }
        }
    }
    push_end_parts(&mut image, parts, 0)?;
    Some(image)
}

/// A PDF whose single unfiltered stream holds `body`.
fn pdf(body: &[u8]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n1 0 obj\n<< /Length ".to_vec();
    pdf.extend(format!("{} >>\nstream\n", body.len()).as_bytes());
    pdf.extend(body);
    pdf.extend(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    pdf
}

/// An uncompressed Flash file with free parts inside one metadata tag.
/// Absolute parts must already match the file header.
fn flash(parts: &[Part], filler: u8) -> Option<Vec<u8>> {
    let mut payload = Vec::new();
    for part in parts {
        match part.at {
            At::Any => {
                for _ in 0..part.copies {
                    let at = payload.len();
                    put(&mut payload, at, &[filler])?;
                    let at = payload.len();
                    put(&mut payload, at, &part.bytes)?;
                }
            }
            At::Absolute(_) => (),
            At::EntryPoint(_) | At::Section(..) | At::EndOfFile(_) => return None,
        }
    }
    // A zero-sized stage, 12 frames per second, and one frame.
    let mut body = vec![8, 0, 0, 12, 1, 0];
    // Metadata tag 77 with a long-form length.
    body.extend(((77u16 << 6) | 63).to_le_bytes());
    body.extend(u32::try_from(payload.len()).ok()?.to_le_bytes());
    body.extend(payload);
    // ShowFrame and End tags.
    body.extend([0x40, 0, 0, 0]);
    let mut file = b"FWS\x0d".to_vec();
    file.extend(u32::try_from(8 + body.len()).ok()?.to_le_bytes());
    file.extend(body);
    for part in parts.iter().filter(|part| part.copies > 0) {
        if let At::Absolute(at) = part.at {
            let end = at.checked_add(part.bytes.len())?;
            if file.get(at..end)? != part.bytes {
                return None;
            }
        }
    }
    Some(file)
}

/// An input that carries the trigger's target type, or `None` when this builder has no carrier.
fn carrier(trigger: &str) -> Option<(u32, Vec<u8>)> {
    let target = trigger
        .split(';')
        .nth(1)?
        .split(',')
        .find_map(|attribute| attribute.strip_prefix("Target:"))?
        .parse::<u32>()
        .ok()?;
    let in_pdf = trigger
        .split(';')
        .nth(1)?
        .split(',')
        .any(|attribute| attribute == "Container:CL_TYPE_PDF");
    let mut filler = if matches!(target, 3 | 7) { b'x' } else { 0 };
    // Filler must not form a subsignature whose count condition requires it to be absent.
    if parts(trigger, filler)?.iter().any(|part| part.copies == 0) {
        filler = b'A';
    }
    let parts = parts(trigger, filler)?;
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
        // A graphics trigger restricted to PDF containers matches an extracted stream.
        5 if in_pdf => pdf(&flat(&parts, Vec::new(), filler)?),
        10 => pdf(&flat(&parts, Vec::new(), b'\n')?),
        11 => flash(&parts, filler)?,
        _ => return None,
    };
    Some((target, bytes))
}

/// Stock can run a signed program until its 10-second bytecode timeout, so wait longer.
fn slow_stock_outcome(socket: &Path, bytes: &[u8]) -> Outcome {
    let request = || -> io::Result<String> {
        let connection = std::os::unix::net::UnixStream::connect(socket)?;
        connection.set_read_timeout(Some(Duration::from_secs(60)))?;
        connection.set_write_timeout(Some(Duration::from_secs(10)))?;
        stock::exchange(connection, &stock::stream_frame(bytes)?)
    };
    stock_reply(request())
}

/// The archive member count, eligible triggers, and an optional input for each trigger.
type Inputs = (usize, Vec<String>, Vec<Option<(u32, Vec<u8>)>>);

fn trigger_inputs(snapshot: &Path) -> io::Result<Inputs> {
    let (name, _, _) = barnacle::bytecode::PINNED_ARCHIVE;
    let (mut members, mut triggers) = (0, Vec::new());
    barnacle::bytecode::visit_verified_members(File::open(snapshot.join(name))?, |_, bytes| {
        members += 1;
        // Neither engine loads a member outside the pinned engine level.
        if barnacle::bytecode::Program::compile(bytes, PINNED_FLEVEL.into())?.is_some() {
            let line = bytes
                .split(|&byte| byte == b'\n')
                .nth(1)
                .unwrap_or_default();
            triggers.push(String::from_utf8_lossy(line).into_owned());
        }
        Ok(())
    })?;
    let carriers = triggers.iter().map(|trigger| carrier(trigger)).collect();
    Ok((members, triggers, carriers))
}

#[test]
#[ignore = "requires pinned Debian clamd and BARNACLE_CVD_DIR"]
fn signed_module_triggers() -> io::Result<()> {
    let snapshot = PathBuf::from(std::env::var_os("BARNACLE_CVD_DIR").unwrap()).canonicalize()?;
    let (name, length, digest) = barnacle::bytecode::PINNED_ARCHIVE;
    let (members, triggers, carriers) = trigger_inputs(&snapshot)?;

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
        // Any hook entry counts, which can include a module other than the targeted one.
        let hooked = counts.logical + counts.pe_all + counts.pe_unpacker > 0;
        entered += usize::from(hooked);
        summary.record(&stock, &internal);
        println!(
            "{index}\ttarget={target}\t{} bytes\tentered={hooked}\tstock={stock:?}\treported={reported:?}\tinternal={internal:?}\tinvocations={counts:?}\tstock_ms={}\tbarnacle_ms={}",
            bytes.len(),
            stock_time.as_millis(),
            barnacle_time.as_millis(),
        );
        let expected_reported = match &internal {
            Outcome::Found(name) => Outcome::Found(name.clone()),
            Outcome::Miss | Outcome::Incomplete => Outcome::Incomplete,
            other => panic!("input {index}: unexpected internal outcome {other:?}"),
        };
        assert_eq!(reported, expected_reported, "input {index} reported");
    }
    let distinct = qualification::take_distinct();
    println!(
        "members={members} eligible={} inputs={built} entered={entered}\tsummary={summary:?}\tdistinct={distinct:?}",
        triggers.len()
    );
    // One input runs a logical module until the 10-second bytecode timeout in both engines.
    // Stock ran 0.7 to 1.9 billion opcodes per run in two traces without finishing.
    // The opcode count depends on host speed. Every run ended in a miss.
    assert_eq!((members, triggers.len(), built, entered), (85, 82, 79, 74));
    assert_eq!(
        (
            summary.exact_findings,
            summary.complete_misses,
            summary.incomplete
        ),
        (9, 66, 4),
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
            logical: 67,
            pdf: 2,
            pe_all: 2,
            pe_unpacker: 5,
        }
    );
    Ok(())
}

/// The same inputs against the complete signed feed. Ordinary signatures can win first.
#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR, and BARNACLE_LATER_DAILY_CVD"]
fn signed_triggers_full_feed() -> io::Result<()> {
    let snapshot = PathBuf::from(std::env::var_os("BARNACLE_CVD_DIR").unwrap()).canonicalize()?;
    let later =
        PathBuf::from(std::env::var_os("BARNACLE_LATER_DAILY_CVD").unwrap()).canonicalize()?;
    let (_, _, carriers) = trigger_inputs(&snapshot)?;
    for (daily, version) in [
        (None, PINNED_VERSION),
        (Some(later.as_path()), LATER_VERSION),
    ] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        let stock: Vec<_> = {
            let (_daemon, socket) = start_verified_stock(&f, STOCK_OPTIONS, version)?;
            carriers
                .iter()
                .map(|carrier| {
                    carrier
                        .as_ref()
                        .map(|(_, bytes)| slow_stock_outcome(&socket, bytes))
                })
                .collect()
        };
        let mut db = Generation::load(&f.config)?;
        assert_eq!(db.version(), version);
        db.partial_only = false;
        db.needs_hashes = db.has_hash_rules;
        qualification::take_distinct();
        let mut summary = Summary::default();
        for (index, (carrier, stock)) in carriers.iter().zip(stock).enumerate() {
            let (Some((target, bytes)), Some(stock)) = (carrier, stock) else {
                continue;
            };
            let (reported, internal, counts) = qualified_scan(&db, bytes);
            summary.record(&stock, &internal);
            println!(
                "{version}\t{index}\ttarget={target}\tstock={stock:?}\treported={reported:?}\tinternal={internal:?}\tinvocations={counts:?}"
            );
            let expected_reported = match &internal {
                Outcome::Found(name) => Outcome::Found(name.clone()),
                Outcome::Miss | Outcome::Incomplete => Outcome::Incomplete,
                other => panic!("input {index}: unexpected internal outcome {other:?}"),
            };
            assert_eq!(
                reported, expected_reported,
                "{version} input {index} reported"
            );
        }
        let distinct = qualification::take_distinct();
        println!("{version}\tsummary={summary:?}\tdistinct={distinct:?}");
        // Barnacle no longer enters the signed EICAR module, and it enters the Windows
        // imaging module. The counts stay the same.
        assert_eq!(
            (
                summary.exact_findings,
                summary.complete_misses,
                summary.incomplete
            ),
            (9, 67, 3),
            "{version}: {summary:?}"
        );
        assert_eq!(
            summary.disagreements + summary.errors + summary.skipped,
            0,
            "{version}: full-feed trigger coverage is not qualified: {summary:?}"
        );
        assert_eq!(
            distinct,
            qualification::DistinctCounts {
                logical: 67,
                pdf: 2,
                pe_all: 2,
                pe_unpacker: 5,
            },
            "{version}"
        );
    }
    Ok(())
}
