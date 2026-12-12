use super::transform::{Mode, transform};
use super::{ChildSink, Handling, Pe, put32, scan_child, u32_at};
use std::io;

// The 1.3 stub describes its encrypted payload using two relocated addresses.
fn payload_length(stub: &[u8]) -> Option<usize> {
    let code = stub.get(0x60..)?;
    if !code.starts_with(b"\x55\x8b\xec\x53\x56\x57\x60\xe8\0\0\0\0\x5d\x81\xed")
        || code.get(0x13)? != &0xb9
        || code.get(0x18..0x1a)? != b"\x81\xe9"
        || code.get(0x1e..0x22)? != b"\x8b\xd5\x81\xc2"
        || code.get(0x26..0x33)? != b"\x8d\x3a\x8b\xf7\x33\xc0\xeb\x04\x90\xeb\x01\xc2\xac"
        || code.get(0x63..0x66)? != b"\xaa\xe2\xcc"
        || u32_at(code, 0x22)?.wrapping_sub(u32_at(code, 15)?) != 0xc6 - 0x6c
    {
        return None;
    }
    let len = u32_at(code, 0x14)?.wrapping_sub(u32_at(code, 0x1a)?) as usize;
    (0x801..0x2000).contains(&len).then_some(len)
}

pub(super) fn extract(pe: &Pe<'_>, sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let last = pe.sections.last().unwrap();
    if u32_at(last, 12).and_then(|rva| rva.checked_add(0x60)) != Some(pe.entry) {
        return Ok(Handling::Unrecognized);
    }
    let Some((stub, len)) = pe
        .raw(last)
        .and_then(|stub| Some((stub, payload_length(stub)?)))
    else {
        return Ok(Handling::Unrecognized);
    };
    let raw = u32_at(last, 20).unwrap() as usize;
    // Stock tries UPX first when an empty section precedes a populated section.
    // The failed UPX attempt still checks its decode workspace against scan limits.
    if let Some(pair) = pe.sections.windows(2).find(|p| {
        u32_at(&p[0], 16) == Some(0)
            && u32_at(&p[0], 8) != Some(0)
            && u32_at(&p[1], 16) != Some(0)
            && u32_at(&p[1], 8) != Some(0)
    }) {
        let total: u64 = pair
            .iter()
            .map(|s| u64::from(u32_at(s, 8).unwrap()).next_multiple_of(4096))
            .sum();
        if sink.skip_declared_size(total.max(u32_at(&pair[1], 16).unwrap().into())) {
            return Ok(Handling::Complete);
        }
    }
    if sink.skip_declared_size(raw as u64) {
        return Ok(Handling::Complete);
    }
    if raw > super::MAX_ALLOCATION || raw + stub.len() != pe.file.len() {
        return Ok(Handling::Incomplete);
    }
    sink.check()?;
    let Some(program) = stub.get(0x93..0xc3) else {
        return Ok(Handling::Incomplete);
    };
    let Some(payload) = stub.get(0xc6..0xc6 + len) else {
        return Ok(Handling::Incomplete);
    };
    let mut payload = payload.to_vec();
    if !transform(&mut payload, program, Mode::Yc, sink)? {
        return Ok(Handling::Incomplete);
    }
    let Some(program) = payload.get(0x457 - 0xc6..0x487 - 0xc6) else {
        return Ok(Handling::Incomplete);
    };
    let mut child = Vec::with_capacity(raw);
    for chunk in pe.file[..raw].chunks(65536) {
        sink.check()?;
        child.extend_from_slice(chunk);
    }
    for section in &pe.sections[..pe.sections.len() - 1] {
        let raw = u32_at(section, 20).unwrap() as usize;
        let len = u32_at(section, 16).unwrap() as usize;
        if raw == 0
            || len == 0
            || matches!(
                &section[..4],
                b"rsrc" | b".rsr" | b"relo" | b".rel" | b".eda" | b".rda" | b".ida" | b".tls"
            )
            || section.starts_with(b"yC")
        {
            continue;
        }
        let Some(data) = child.get_mut(raw..).and_then(|s| s.get_mut(..len)) else {
            return Ok(Handling::Incomplete);
        };
        if !transform(data, program, Mode::Yc, sink)? {
            return Ok(Handling::Incomplete);
        }
    }
    let child = (|| {
        let h = child.get_mut(pe.header..)?;
        let count = (pe.sections.len() - 1) as u16;
        h.get_mut(6..8)?.copy_from_slice(&count.to_le_bytes());
        h.get_mut(128..136)?.fill(0);
        put32(h, 40, u32_at(&payload, 0xa0f - 0xc6)?)?;
        let size = u32_at(h, 80)?.checked_sub(u32_at(last, 8)?.checked_next_multiple_of(4096)?)?;
        put32(h, 80, size)?;
        Some(child)
    })();
    scan_child(child, sink)
}
