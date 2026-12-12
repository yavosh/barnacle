use super::{ChildSink, Handling, Pe, rebuild, u16_at, u32_at};
use lzma_rust2::LzmaReader;
use std::io::{self, Read};

struct Layout<'a> {
    stream: &'a [u8],
    length: u32,
    properties: u8,
    calls: u32,
    marker: u8,
    entry: u32,
    rva: u32,
    base: u32,
    workspace: u32,
}

// Upack 0.39 maps its headers twice. Pointers in its startup table can use either mapping.
fn layout<'a>(pe: &Pe<'a>) -> Option<Layout<'a>> {
    let [first, packed, mirror] = pe.sections else {
        return None;
    };
    let h = pe.file.get(pe.header..)?;
    if u16_at(h, 20)? != 0x148 {
        return None;
    }
    let rva = u32_at(first, 12)?;
    let base = u32_at(h, 52)?;
    let mirror_rva = u32_at(mirror, 12)?;
    let packed_rva = u32_at(packed, 12)?;
    let header_size = u32_at(first, 16)?.checked_add(u32_at(first, 20)?)?;
    let header = pe.file.get(..header_size as usize)?;
    let data = pe.raw(packed)?;
    let at = |r: u32| -> Option<&'a [u8]> {
        if let Some(off) = r.checked_sub(mirror_rva) {
            return header.get(off as usize..);
        }
        if let Some(off) = r.checked_sub(packed_rva) {
            return data.get(off as usize..);
        }
        header.get(r.checked_sub(rva)? as usize..)
    };
    let code = at(pe.entry)?;
    if code.first()? != &0xbe || code.get(5..7)? != b"\xad\x50" || code.get(10)? != &0xeb {
        return None;
    }
    let startup = at(u32_at(code, 1)?.checked_sub(base)?)?;
    let entry = u32_at(startup, 0)?.checked_sub(base.checked_add(rva)?)?;
    let init_rva = pe.entry.checked_add(12 + u32::from(*code.get(11)?))?;
    let init = at(init_rva)?;
    if init.get(7)? != &0xbe || init.get(0x1a)? != &0xeb {
        return None;
    }
    let counts_rva = init_rva.checked_add(0x26 + u32::from(*init.get(0x1b)?))?;
    let counts = at(counts_rva)?;
    // The qualified 0.39 loader initializes 0x1c00 probability words for lc=3.
    if !counts.starts_with(b"\xb5\x1c") || counts.get(9)? != &0xe9 {
        return None;
    }
    let decoder = counts_rva
        .wrapping_add(14)
        .wrapping_add(u32_at(counts, 10)?);
    let code = at(decoder)?;
    if code.get(24..26)? != b"\xc1\xed" || code.get(42)? != &0xe3 {
        return None;
    }
    let shift = *code.get(26)?;
    if shift != 5 {
        return None;
    }
    let exit_rva = decoder.checked_add(44 + u32::from(*code.get(43)?))?;
    let exit = at(exit_rva)?;
    if exit.get(8)? != &0xe9 {
        return None;
    }
    let fix_rva = exit_rva.wrapping_add(13).wrapping_add(u32_at(exit, 9)?);
    let table_rva = u32_at(init, 8)?.checked_sub(base)?;
    let table = at(table_rva)?;
    // The setup stub copies 39 words from this table before entering the decoder.
    let copied = u32_at(startup, 8)?.checked_sub(base)?;
    let packed_end = packed_rva.checked_add(u32_at(packed, 16)?)?;
    let model_end = copied.checked_add(39 * 4 + 24 + 0x1c00 * 4)?;
    if copied < packed_end || model_end > mirror_rva || table_rva < mirror_rva {
        return None;
    }
    let index = fix_rva.checked_add(27)?.checked_sub(copied)? as usize;
    let marker = *table.get(..39 * 4)?.get(index)?;
    let start = u32_at(table, 0xa8)?;
    if start != base.checked_add(rva)? || u32_at(table, 0xd0)? > base.checked_add(packed_rva)? {
        return None;
    }
    Some(Layout {
        stream: at(u32_at(table, 0x98)?.checked_sub(base)?)?,
        length: u32_at(table, 0xd0)?.checked_sub(start)?,
        properties: 8 - shift,
        calls: u32_at(table, 0xa0)?,
        marker,
        entry,
        rva,
        base,
        workspace: pe.sections.iter().try_fold(0u32, |n, s| {
            n.checked_add(u32_at(s, 8)?.checked_next_multiple_of(4096)?)
        })?,
    })
}

pub(super) fn extract(pe: &Pe<'_>, sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let Some(layout) = layout(pe) else {
        return Ok(Handling::Unrecognized);
    };
    if layout.length == 0 || layout.length > layout.workspace {
        return Ok(Handling::Incomplete);
    }
    if sink.skip_declared_size(layout.workspace.into()) {
        return Ok(Handling::Complete);
    }
    if layout.workspace as usize > super::MAX_ALLOCATION {
        return Ok(Handling::Incomplete);
    }
    sink.check()?;
    let input = (&[0][..]).chain(layout.stream);
    let Ok(mut reader) = LzmaReader::new_with_props(
        input,
        layout.length.into(),
        layout.properties,
        layout.length.max(4096),
        None,
    ) else {
        return Ok(Handling::Incomplete);
    };
    let mut image = Vec::new();
    if image.try_reserve_exact(layout.length as usize).is_err() {
        return Ok(Handling::Incomplete);
    }
    let mut scratch = [0u8; 16384];
    while image.len() < layout.length as usize {
        sink.check()?;
        let limit = (layout.length as usize - image.len()).min(scratch.len());
        let Ok(n) = reader.read(&mut scratch[..limit]) else {
            return Ok(Handling::Incomplete);
        };
        if n == 0 {
            return Ok(Handling::Incomplete);
        }
        image.extend_from_slice(&scratch[..n]);
    }
    let mut calls = layout.calls;
    let mut offset = 0usize;
    let mut next_check = offset;
    while calls != 0 {
        if offset >= next_check {
            next_check = offset + 16384;
            sink.check()?;
        }
        let Some(&opcode) = image.get(offset) else {
            return Ok(Handling::Incomplete);
        };
        offset += 1;
        if matches!(opcode, 0xe8 | 0xe9) && image.get(offset) == Some(&layout.marker) {
            let Some(word) = image[offset..].first_chunk_mut::<4>() else {
                return Ok(Handling::Incomplete);
            };
            word[0] = 0;
            *word = u32::from_be_bytes(*word)
                .wrapping_sub(offset as u32 + 4)
                .to_le_bytes();
            calls -= 1;
            offset += 4;
        }
    }
    rebuild::scan(
        &[rebuild::Section {
            rva: layout.rva,
            virtual_size: layout.length,
            data: &image,
        }],
        layout.base,
        layout.entry,
        (0, 0),
        sink,
    )
}
