//! A compact resident representation of an already validated disk index.

use super::{Algorithm, CHECKSUM, HEADER, KEY, Key, RECORD, invalid, table_end, valid_key};
use std::io;

const NAME: usize = 6; // Relative u32 offset and u16 length.

#[derive(Clone, Copy, Default)]
struct Group {
    first: usize,
    end: usize,
    offset: usize,
}

struct Layout {
    groups: [Group; 3],
    names: usize,
}

impl Layout {
    fn new(bytes: &[u8], count: usize) -> Option<Self> {
        let names_start = table_end(count).ok()?;
        let names_end = bytes.len().checked_sub(CHECKSUM)?;
        // Validation already proved that every name span is contiguous and
        // inside this blob. Its length bounds every relative name offset.
        u32::try_from(names_end.checked_sub(names_start)?).ok()?;
        let (rows, remainder) = bytes.get(HEADER..names_start)?.as_chunks::<RECORD>();
        if !remainder.is_empty() || rows.len() != count {
            return None;
        }
        let mut groups = [Group::default(); 3];
        let mut first = 0;
        let mut offset = 0usize;
        for algorithm in Algorithm::ALL {
            let end = rows.partition_point(|row| row[0] <= algorithm as u8);
            groups[algorithm as usize] = Group { first, end, offset };
            offset = offset.checked_add(
                end.checked_sub(first)?
                    .checked_mul(algorithm.digest_len() + 4 + NAME)?,
            )?;
            first = end;
        }
        if first != count || offset > names_start {
            return None;
        }
        Some(Self {
            groups,
            names: offset,
        })
    }
}

pub(super) struct Compact {
    bytes: Vec<u8>,
    layout: Layout,
}

impl Compact {
    pub(super) fn from_validated(mut bytes: Vec<u8>, count: usize) -> Result<Self, Vec<u8>> {
        let Some(layout) = Layout::new(&bytes, count) else {
            return Err(bytes);
        };
        let names_start = table_end(count).expect("validated table size");
        let names_end = bytes.len() - CHECKSUM;
        let mut output = 0;
        let mut relative = 0;
        for algorithm in Algorithm::ALL {
            let width = algorithm.digest_len();
            let group = layout.groups[algorithm as usize];
            for i in group.first..group.end {
                let start = HEADER + i * RECORD;
                // The compact row is shorter than the disk row, so writing it
                // cannot overwrite any source row that has not yet been copied.
                let row: [u8; RECORD] = bytes[start..start + RECORD].try_into().unwrap();
                let len = u16::from_be_bytes(row[KEY + 8..].try_into().unwrap());
                let name_offset = u32::try_from(relative).expect("validated name offset");
                let row = &row[..];
                bytes[output..output + width].copy_from_slice(&row[1..1 + width]);
                output += width;
                bytes[output..output + 4].copy_from_slice(&row[34..38]);
                output += 4;
                bytes[output..output + 4].copy_from_slice(&name_offset.to_be_bytes());
                output += 4;
                bytes[output..output + 2].copy_from_slice(&len.to_be_bytes());
                output += 2;
                relative += usize::from(len);
            }
        }
        bytes.copy_within(names_start..names_end, layout.names);
        bytes.truncate(layout.names + (names_end - names_start));
        bytes.shrink_to_fit();
        Ok(Self { bytes, layout })
    }

    pub(super) fn lookup(
        &self,
        first: usize,
        count: usize,
        algorithm: Algorithm,
        target: &Key,
    ) -> io::Result<Option<String>> {
        // In the disk format invalid padding and reserved exact sizes cannot
        // match a validated key. Preserve those misses after removing padding.
        if !valid_key(target) {
            return Ok(None);
        }
        let group = self.layout.groups[algorithm as usize];
        let start = first.max(group.first);
        let end = (first + count).min(group.end);
        if start >= end {
            return Ok(None);
        }
        let width = algorithm.digest_len();
        let record = width + 4 + NAME;
        let offset = group.offset + (start - group.first) * record;
        let rows = self
            .bytes
            .get(offset..offset + (end - start) * record)
            .ok_or_else(|| invalid("compact index block out of bounds"))?;
        let mut key = [0; 36];
        key[..width].copy_from_slice(&target[1..1 + width]);
        key[width..width + 4].copy_from_slice(&target[34..38]);
        let key = &key[..width + 4];
        let row = match algorithm {
            Algorithm::Md5 => find::<26>(rows, key),
            Algorithm::Sha1 => find::<30>(rows, key),
            Algorithm::Sha256 => find::<42>(rows, key),
        };
        let Some(row) = row else {
            return Ok(None);
        };
        let name = u32::from_be_bytes(row[..4].try_into().unwrap()) as usize;
        let len = u16::from_be_bytes(row[4..].try_into().unwrap()) as usize;
        let start = self.layout.names + name;
        let name = self
            .bytes
            .get(start..start + len)
            .ok_or_else(|| invalid("compact index name out of bounds"))?;
        Ok(Some(
            String::from_utf8(name.to_vec()).map_err(|_| invalid("invalid signature name"))?,
        ))
    }
}

fn find<'a, const N: usize>(rows: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let rows = rows.as_chunks::<N>().0;
    let i = rows.binary_search_by(|row| row[..N - NAME].cmp(key)).ok()?;
    Some(&rows[i][N - NAME..])
}
