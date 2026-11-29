//! Image regions and the embedded signature used by the pinned PE verifier.

pub(super) struct Image<'a> {
    pub(super) regions: [&'a [u8]; 3],
    pub(super) signature: Option<&'a [u8]>,
}

impl<'a> Image<'a> {
    pub(super) fn parse(bytes: &'a [u8], catalog: bool) -> Option<Self> {
        let pe = u32_at(bytes, 60)? as usize;
        let optional = pe.checked_add(24)?;
        let directories = match u16_at(bytes, optional)? {
            0x10b => optional.checked_add(96)?,
            0x20b => optional.checked_add(112)?,
            _ => return None,
        };
        let security = directories.checked_add(32)?;
        let checksum = optional.checked_add(64)?;
        let after_security = security.checked_add(8)?;
        let header_size = u32_at(bytes, optional.checked_add(60)?)?;
        let section_alignment = u32_at(bytes, optional.checked_add(32)?)?.max(1);
        if after_security > header_size.checked_next_multiple_of(section_alignment)? as usize {
            return None;
        }
        let (offset, size) = if u32_at(bytes, directories.checked_sub(4)?)? >= 5 {
            (
                u32_at(bytes, security)? as usize,
                u32_at(bytes, security.checked_add(4)?)? as usize,
            )
        } else {
            (0, 0)
        };
        let (end, signature) = if offset == 0 {
            if !catalog {
                return None;
            }
            (bytes.len(), None)
        } else {
            if size < 8 || offset.checked_add(size)? != bytes.len() {
                return None;
            }
            if u16_at(bytes, offset.checked_add(4)?)? != 0x0200
                || u16_at(bytes, offset.checked_add(6)?)? != 0x0002
            {
                return None;
            }
            // The reference parses the directory's entire payload even when
            // the WIN_CERTIFICATE length differs from the directory size.
            (offset, Some(bytes.get(offset.checked_add(8)?..)?))
        };
        Some(Self {
            regions: [
                bytes.get(..checksum)?,
                bytes.get(checksum.checked_add(4)?..security)?,
                bytes.get(after_security..end)?,
            ],
            signature,
        })
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..)?.first_chunk().copied()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..)?.first_chunk().copied()?))
}
