//! Read the legacy InstallShield file directory and its numbered cabinets.
use super::{ChildSink, Copied, Handling, Snapshot, copy, le32};
use flate2::bufread::DeflateDecoder;
use std::collections::HashMap;
use std::io;

const RECORD_SIZE: usize = 87;

fn directory(header: &[u8]) -> Option<&[u8]> {
    let objects = header.get(le32(header.get(12..)?)? as usize..)?;
    let directories = objects.get(le32(objects.get(12..)?)? as usize..)?;
    let files = directories.get(le32(objects.get(44..)?)? as usize..)?;
    let count = le32(objects.get(40..)?)? as usize;
    files.get(..count.checked_mul(RECORD_SIZE)?)
}

fn extract(mut packed: &[u8], size: u64, sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let mut child = Snapshot::new(sink.temporary_directory());
    let mut written = 0;
    while !packed.is_empty() {
        sink.check()?;
        let Some((length, rest)) = packed.split_first_chunk::<2>() else {
            return Ok(Handling::Incomplete);
        };
        let Some((block, next)) = rest.split_at_checked(u16::from_le_bytes(*length) as usize)
        else {
            return Ok(Handling::Incomplete);
        };
        packed = next;
        if block.is_empty() {
            continue;
        }
        let mut reader = DeflateDecoder::new(block);
        match copy(&mut reader, &mut child, size - written, sink)? {
            Copied::Complete(count) if reader.total_in() == block.len() as u64 => written += count,
            _ => return Ok(Handling::Incomplete),
        }
    }
    if written != size {
        return Ok(Handling::Incomplete);
    }
    Ok(if sink.visit_snapshot(child, None, None)? {
        Handling::Stopped
    } else {
        Handling::Complete
    })
}

pub(super) fn scan(
    header: &[u8],
    cabinets: &[&[u8]],
    numbers: &HashMap<u16, usize>,
    sink: &mut dyn ChildSink,
) -> io::Result<Handling> {
    let Some(files) = directory(header) else {
        return Ok(Handling::Incomplete);
    };
    let mut scanned = 0;
    for file in files.as_chunks::<RECORD_SIZE>().0 {
        sink.check()?;
        let flags = u16::from_le_bytes(file[..2].try_into().unwrap());
        let size = u64::from_le_bytes(file[2..10].try_into().unwrap());
        // Stock scans internal files and omits entries with a prior duplicate.
        if flags != 4 || file[84] & 1 != 0 || size == 0 {
            continue;
        }
        let compressed = u64::from_le_bytes(file[10..18].try_into().unwrap());
        if compressed > sink.max_file_size() || sink.skip_declared_size(size) {
            sink.record_handler_omission();
            continue;
        }
        let offset = u64::from_le_bytes(file[18..26].try_into().unwrap());
        let number = u16::from_le_bytes(file[85..87].try_into().unwrap());
        let packed = numbers
            .get(&number)
            .and_then(|&i| cabinets[i].get(usize::try_from(offset).ok()?..))
            .and_then(|tail| tail.get(..usize::try_from(compressed).ok()?));
        let Some(packed) = packed else {
            return Ok(Handling::Incomplete);
        };
        scanned += 1;
        if sink.max_files() != 0 && scanned >= sink.max_files() {
            sink.record_file_limit();
            return Ok(Handling::Complete);
        }
        if sink.can_enter_child() {
            let status = extract(packed, size, sink)?;
            if status != Handling::Complete {
                return Ok(status);
            }
        }
    }
    Ok(Handling::Complete)
}
