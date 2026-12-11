//! Read the legacy InstallShield file directory and its numbered cabinets.
use super::{ChildSink, Copied, Handling, Snapshot, copy, le32};
use flate2::bufread::DeflateDecoder;
use std::collections::HashMap;
use std::io;

const RECORD_SIZE: usize = 87;

// Stock addresses directory records relative to the header in the enclosing file map.
fn directory(map: &[u8]) -> Option<(u32, u32)> {
    let objects_at = le32(map.get(12..)?)?;
    let objects = map.get(objects_at as usize..)?.get(..74)?;
    let directories_at = objects_at.wrapping_add(le32(objects.get(12..)?)?);
    let records_at = directories_at.wrapping_add(le32(objects.get(44..)?)?);
    Some((records_at, le32(objects.get(40..)?)?))
}

fn extract(mut packed: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let limit = sink.remaining();
    let mut child = Snapshot::new(sink.temporary_directory());
    let mut written = 0;
    let mut decoded_last_block = false;
    while !packed.is_empty() {
        sink.check()?;
        let Some((length, rest)) = packed.split_first_chunk::<2>() else {
            return Ok(Handling::Unrecognized);
        };
        let Some((block, next)) = rest.split_at_checked(u16::from_le_bytes(*length) as usize)
        else {
            return Ok(Handling::Unrecognized);
        };
        packed = next;
        decoded_last_block = !block.is_empty();
        if decoded_last_block {
            let mut reader = DeflateDecoder::new(block);
            match copy(&mut reader, &mut child, limit - written, sink)? {
                Copied::Complete(count) => written += count,
                Copied::Invalid => return Ok(Handling::Unrecognized),
                Copied::Limit => {
                    sink.skip_declared_size(limit.saturating_add(1));
                    return Ok(Handling::Complete);
                }
            }
        }
    }
    if !decoded_last_block {
        return Ok(Handling::Unrecognized);
    }
    Ok(if sink.visit_snapshot(child, None, None)? {
        Handling::Stopped
    } else {
        Handling::Complete
    })
}

pub(super) fn scan(
    map: &[u8],
    cabinets: &[&[u8]],
    numbers: &HashMap<u16, usize>,
    sink: &mut dyn ChildSink,
) -> io::Result<Handling> {
    let Some((offset, count)) = directory(map) else {
        return Ok(Handling::Unrecognized);
    };
    let files = map
        .get(offset as usize..)
        .unwrap_or_default()
        .as_chunks::<RECORD_SIZE>()
        .0;
    let mut raw_fallback = false;
    let mut scanned = 0;
    for file in files.iter().take(count as usize) {
        sink.check()?;
        let flags = u16::from_le_bytes(file[..2].try_into().unwrap());
        let size = u64::from_le_bytes(file[2..10].try_into().unwrap());
        // Stock scans internal files and omits entries with a prior duplicate.
        if flags != 4 || file[84] & 1 != 0 || size == 0 {
            continue;
        }
        let compressed = u64::from_le_bytes(file[10..18].try_into().unwrap());
        if compressed > sink.max_file_size() {
            sink.record_handler_omission();
            continue;
        }
        let offset = u64::from_le_bytes(file[18..26].try_into().unwrap());
        let number = u16::from_le_bytes(file[85..87].try_into().unwrap());
        let packed = numbers
            .get(&number)
            .and_then(|&i| cabinets[i].get(usize::try_from(offset).ok()?..))
            .and_then(|tail| tail.get(..usize::try_from(compressed).ok()?));
        let Some(packed) = packed.filter(|p| !p.is_empty()) else {
            raw_fallback = true;
            continue;
        };
        scanned += 1;
        if sink.max_files() != 0 && scanned >= sink.max_files() {
            sink.record_file_limit();
            return Ok(Handling::Complete);
        }
        if sink.can_enter_child() {
            match extract(packed, sink)? {
                Handling::Unrecognized => raw_fallback = true,
                Handling::Complete => {}
                status => return Ok(status),
            }
        }
    }
    if count as usize > files.len() {
        // Stock increments a 32-bit offset for each record. A wrapped directory is unqualified.
        if u64::from(offset) + u64::from(count - 1) * RECORD_SIZE as u64 > u64::from(u32::MAX) {
            return Ok(Handling::Incomplete);
        }
        raw_fallback = true;
    }
    // A bad member requests a raw header and cabinet pass after all accessible members.
    Ok(if raw_fallback {
        Handling::Unrecognized
    } else {
        Handling::Complete
    })
}
