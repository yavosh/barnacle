use super::{
    ChildSink, Handling, Pe, mew, rebuild,
    transform::{Mode, transform},
    u32_at,
};
use std::io;

fn xor_stream(bytes: &mut [u8], mut key: u32, polynomial: u32, feedback: u32) {
    for byte in bytes {
        let carry = key & 1;
        key >>= 1;
        if carry == feedback {
            key ^= polynomial;
        }
        *byte ^= key as u8;
    }
}

fn checksum(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<u32> {
    let (mut a, mut b) = (u32::MAX, u32::MAX);
    for chunk in bytes.chunks(16384) {
        sink.check()?;
        for &v in chunk {
            a = (a ^ (u32::from(v) << 8)) >> 3;
            for _ in 0..4 {
                let mixed =
                    ((a ^ ((b >> 8) & 255)).wrapping_add(0x7801a108) ^ b).rotate_right(b & 31);
                (a, b) = (b, mixed);
            }
        }
    }
    Ok(b)
}

pub(super) fn extract(pe: &Pe<'_>, sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let (last, sections) = pe.sections.split_last().unwrap();
    let Some(offset) = pe.entry.checked_sub(u32_at(last, 12).unwrap()) else {
        return Ok(Handling::Unrecognized);
    };
    let Some(raw) = pe.raw(last).and_then(|b| b.get(offset as usize..)) else {
        return Ok(Handling::Unrecognized);
    };
    if raw.get(4..14) != Some(b"\xe8\0\0\0\0\x8b\x1c\x24\x83\xc3") {
        return Ok(Handling::Unrecognized);
    }
    if sink.skip_declared_size(pe.file.len() as u64) {
        return Ok(Handling::Complete);
    }
    let Some(fixed) = raw.get(..0x321b) else {
        return Ok(Handling::Incomplete);
    };
    if fixed[0xdb] != 0xbb
        || fixed[0xe0] != 0xb9
        || u32_at(fixed, 0xe1) != Some(0x11fe)
        || sections.len() > 32
    {
        return Ok(Handling::Incomplete);
    }
    let mut stub = fixed.to_vec();
    let key = stub[0xdc];
    for (i, b) in stub[0x1fe5..0x1fe5 + 0x11fe].iter_mut().rev().enumerate() {
        *b ^= key.wrapping_sub(i as u8);
    }
    if u32_at(&stub, 0x26f0) != Some(0x5a0) {
        return Ok(Handling::Incomplete);
    }
    let key = u32_at(&stub, 0x26eb).unwrap();
    xor_stream(&mut stub[0x2d5..0x2d5 + 0x5a0], key, 0x8c328834, 1);
    let Some(len) = pe
        .file
        .len()
        .checked_sub(u32_at(&stub, 0x429).unwrap() as usize)
    else {
        return Ok(Handling::Incomplete);
    };
    if len == pe.file.len() || u32_at(&stub, 0x644) != Some(0x180) {
        return Ok(Handling::Incomplete);
    }
    let key = u32_at(&stub, 0x3217)
        .unwrap()
        .wrapping_sub(checksum(&pe.file[..len], sink)?);
    let stage_key = u32_at(&stub, 0x650).unwrap();
    xor_stream(&mut stub[0x28d3..0x28d3 + 0x180], stage_key, 0xed43af32, 1);
    if u32_at(&stub, 0x28dd) != Some(0x1a1) || stub[0x28ec + 36] != 0xaa {
        return Ok(Handling::Incomplete);
    }
    let prog: [u8; 36] = stub[0x28ec..0x28ec + 36].try_into().unwrap();
    if !transform(&mut stub[0x6d4..0x6d4 + 0x1a1], &prog, Mode::Spin, sink)?
        || stub[0x755 + 36] != 0xaa
        || u32_at(&stub, 0x2fee) != Some(0)
    {
        return Ok(Handling::Incomplete);
    }
    let prog = &stub[0x755..0x755 + 36];
    let xor = u32_at(&stub, 0x3207).unwrap();
    let poly = u32_at(&stub, 0x6f1).unwrap();
    let compressed = u32_at(&stub, 0x3061).unwrap();
    let mut storage = Vec::new();
    let mut sum = 0u64;
    for (i, s) in sections.iter().enumerate() {
        let Some(input) = pe.raw(s) else {
            return Ok(Handling::Incomplete);
        };
        let mask = 1 << i;
        let size = u32_at(s, 8).unwrap().checked_next_multiple_of(4096);
        let Some(size) = size else {
            return Ok(Handling::Incomplete);
        };
        sum += if compressed & mask != 0 {
            u64::from(size)
        } else {
            input.len() as u64
        };
        if sum > sink.remaining() || sum > super::MAX_ALLOCATION as u64 {
            return Ok(Handling::Incomplete);
        }
        let mut data = Vec::with_capacity(input.len());
        let mut k = key;
        for chunk in input.chunks(16384) {
            sink.check()?;
            let start = data.len();
            data.extend_from_slice(chunk);
            if xor & mask != 0 {
                for b in &mut data[start..] {
                    k = if k & 1 == 0 {
                        (k >> 1) ^ 0xed43af31
                    } else {
                        k >> 1
                    };
                    *b ^= k as u8;
                }
            }
        }
        if poly & mask != 0 && !transform(&mut data, prog, Mode::Spin, sink)? {
            return Ok(Handling::Incomplete);
        }
        if compressed & mask != 0 {
            let mut decoded = Vec::new();
            if mew::decode_stream(&data, &mut decoded, size as usize, sink)?.is_none() {
                return Ok(Handling::Incomplete);
            }
            while decoded.len() < size as usize {
                sink.check()?;
                decoded.resize((decoded.len() + 65536).min(size as usize), 0);
            }
            data = decoded;
        }
        storage.push((u32_at(s, 12).unwrap(), size, data));
    }
    let sections = storage
        .iter()
        .map(|(rva, size, data)| rebuild::Section {
            rva: *rva,
            virtual_size: *size,
            data,
        })
        .collect::<Vec<_>>();
    rebuild::scan(&sections, 0x400000, 0x1000, (0, 0), sink)
}
