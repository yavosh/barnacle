//! Partition tables direct scans to borrowed sectors of the current disk image.
mod apm;
mod gpt;
mod mbr;

use super::{ChildSink, Handling};
use std::{collections::BTreeMap, io};

const SECTOR: usize = 512;

// Each input pair is a start and an exclusive end in sectors. Until the
// first intersection, only the preceding and following ranges can overlap.
fn intersects(
    ranges: impl Iterator<Item = Option<(u64, u64)>>,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    let mut seen = BTreeMap::new();
    for range in ranges {
        sink.check()?;
        let Some((start, end)) = range else { continue };
        if seen
            .range(..=start)
            .next_back()
            .is_some_and(|(_, &previous_end)| start < previous_end)
            || seen
                .range(start..)
                .next()
                .is_some_and(|(&next, _)| next < end)
        {
            return Ok(true);
        }
        seen.insert(start, end);
    }
    Ok(false)
}

fn extent(bytes: &[u8], sector: usize, start: u64, count: u64) -> Option<&[u8]> {
    let offset = usize::try_from(start).ok()?.checked_mul(sector)?;
    let length = usize::try_from(count).ok()?.checked_mul(sector)?;
    bytes.get(offset..offset.checked_add(length)?)
}

fn scan_extent(
    bytes: &[u8],
    name: Option<&[u8]>,
    sink: &mut dyn ChildSink,
) -> io::Result<Option<Handling>> {
    if sink.skip_declared_size(bytes.len() as u64) {
        return Ok(Some(Handling::Complete));
    }
    Ok(sink
        .partition_bytes(bytes, name)?
        .then_some(Handling::Stopped))
}

pub(super) fn initial(bytes: &[u8]) -> Option<&'static str> {
    if bytes.get(512..520) == Some(b"EFI PART") {
        Some("CL_TYPE_GPT")
    } else if bytes.starts_with(b"ER") && bytes.get(512..516) == Some(b"PM\0\0") {
        Some("CL_TYPE_APM")
    } else {
        None
    }
}

pub(super) fn fixed_mbr(bytes: &[u8]) -> Option<&'static str> {
    let sector = bytes.get(..SECTOR)?;
    if matches!(sector[450], 0xed | 0xee) {
        return Some("CL_TYPE_GPT");
    }
    (bytes.len() >= 2 * SECTOR && mbr::valid(bytes)).then_some("CL_TYPE_MBR")
}

pub(super) fn from_mbr(bytes: &[u8]) -> Option<&'static str> {
    if bytes.get(510..512) != Some(&[0x55, 0xaa])
        || !bytes.len().is_multiple_of(SECTOR)
        || bytes.len() < 2 * SECTOR
    {
        return None;
    }
    if matches!(bytes[450], 0xed | 0xee) {
        return Some("CL_TYPE_GPT");
    }
    mbr::valid(bytes).then_some("CL_TYPE_MBR")
}

pub(super) fn extract(kind: &str, bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    match kind {
        "CL_TYPE_MBR" => mbr::extract(bytes, sink),
        "CL_TYPE_GPT" => gpt::extract(bytes, sink),
        "CL_TYPE_APM" => apm::extract(bytes, sink),
        _ => Ok(Handling::Incomplete),
    }
}
