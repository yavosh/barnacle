//! Native packed PE children in stock dispatch order.
use super::{ChildSink, Handling};
use std::io;

mod aspack;
mod mew;
mod pespin;
mod petite;
mod rebuild;
mod transform;
mod upack;
mod wwpack;
mod yc;

// The pinned engine caps a single allocation at one GiB, including when scan limits are disabled.
const MAX_ALLOCATION: usize = 1 << 30;

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*b.get(off..)?.first_chunk()?))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*b.get(off..)?.first_chunk()?))
}

fn put32(b: &mut [u8], off: usize, n: u32) -> Option<()> {
    b.get_mut(off..)?
        .first_chunk_mut::<4>()?
        .copy_from_slice(&n.to_le_bytes());
    Some(())
}

struct Pe<'a> {
    file: &'a [u8],
    header: usize,
    entry: u32,
    sections: &'a [[u8; 40]],
}

impl<'a> Pe<'a> {
    fn read(file: &'a [u8]) -> Option<Self> {
        let header = u32_at(file, 60)? as usize;
        let h = file.get(header..)?;
        let count = usize::from(u16_at(h, 6)?);
        if !file.starts_with(b"MZ")
            || !h.starts_with(b"PE\0\0")
            || u16_at(h, 4)? != 0x14c
            || u16_at(h, 24)? != 0x10b
            || !(2..=96).contains(&count)
            || u32_at(h, 56)? != 4096
            || u32_at(h, 60)? != 512
        {
            return None;
        }
        let start = 24 + usize::from(u16_at(h, 20)?);
        Some(Self {
            file,
            header,
            entry: u32_at(h, 40)?,
            sections: h.get(start..start + 40 * count)?.as_chunks::<40>().0,
        })
    }

    fn raw(&self, section: &[u8; 40]) -> Option<&'a [u8]> {
        let start = u32_at(section, 20)? as usize;
        let len = u32_at(section, 16)? as usize;
        self.file.get(start..)?.get(..len)
    }
}

pub(super) fn extract(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let pe = Pe::read(bytes);
    if let Some(pe) = &pe {
        let mew = mew::extract(pe, sink)?;
        if mew != Handling::Unrecognized {
            return Ok(mew);
        }
        let upack = upack::extract(pe, sink)?;
        if upack != Handling::Unrecognized {
            return Ok(upack);
        }
    }
    let upx = super::upx::extract(bytes, sink)?;
    if upx != Handling::Unrecognized {
        return Ok(upx);
    }
    let Some(pe) = pe else {
        return Ok(Handling::Unrecognized);
    };
    let petite = petite::extract(&pe, sink)?;
    if petite != Handling::Unrecognized {
        return Ok(petite);
    }
    let spin = pespin::extract(&pe, sink)?;
    if spin != Handling::Unrecognized {
        return Ok(spin);
    }
    let yc = yc::extract(&pe, sink)?;
    if yc != Handling::Unrecognized {
        return Ok(yc);
    }
    let wwpack = wwpack::extract(&pe, sink)?;
    if wwpack != Handling::Unrecognized {
        return Ok(wwpack);
    }
    aspack::extract(&pe, sink)
}

fn scan_child(child: Option<Vec<u8>>, sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let Some(child) = child else {
        return Ok(Handling::Incomplete);
    };
    Ok(if sink.child_bytes(&child, None)? {
        Handling::Stopped
    } else {
        Handling::Complete
    })
}
