//! Import-name bytes for ordinary named PE32 imports in the pinned scanner.
use crate::body::PeMetadata;
use std::io;

const MAX_SECTIONS: usize = 96;
const MAX_IMPORTS: usize = 1024;
const MAX_NAME: usize = 256;
const MAX_CANONICAL: usize = 1 << 20;
const DESCRIPTOR_SIZE: usize = 20;

fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "unqualified PE import table")
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(offset..)?.first_chunk()?))
}

fn name(bytes: &[u8]) -> io::Result<&[u8]> {
    let bounded = &bytes[..bytes.len().min(MAX_NAME)];
    let end = bounded
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(unsupported)?;
    if end == 0 {
        return Err(unsupported());
    }
    Ok(&bounded[..end])
}

fn identifier(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn library_name(bytes: &[u8]) -> io::Result<&[u8]> {
    let library = name(bytes)?;
    if let Some(dot) = library.iter().position(|&byte| byte == b'.') {
        let stem = &library[..dot];
        let known_suffix = |suffix: &[u8]| {
            [b".dll", b".ocx", b".sys"]
                .into_iter()
                .any(|ext| suffix.eq_ignore_ascii_case(ext))
        };
        if identifier(stem) && known_suffix(&library[dot..]) {
            return Ok(stem);
        }
        // Stock retains the full name of an ordinary dotted vendor DLL when
        // the first dot does not introduce one of its recognized suffixes.
        if library[dot..]
            .get(..4)
            .is_none_or(|prefix| !known_suffix(prefix))
            && let Some(end) = library.iter().rposition(|&byte| byte == b'.')
            && end > dot
            && library[end..].eq_ignore_ascii_case(b".dll")
            && library[..end].split(|&byte| byte == b'.').all(identifier)
        {
            return Ok(library);
        }
    } else if identifier(library) {
        return Ok(library);
    }
    Err(unsupported())
}

fn append_imports(
    bytes: &[u8],
    metadata: &PeMetadata,
    descriptor: &[u8],
    canonical: &mut Vec<u8>,
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<()> {
    let original = u32_at(descriptor, 0).ok_or_else(unsupported)?;
    let first = u32_at(descriptor, 16).ok_or_else(unsupported)?;
    let dll = u32_at(descriptor, 12).ok_or_else(unsupported)?;
    if dll == 0 || first == 0 {
        return Err(unsupported());
    }
    let library = library_name(metadata.raw_tail(bytes, dll).ok_or_else(unsupported)?)?;
    let table = metadata
        .raw_tail(bytes, if original == 0 { first } else { original })
        .ok_or_else(unsupported)?;
    for index in 0..=MAX_IMPORTS {
        check()?;
        let entry = u32_at(table, index * 4).ok_or_else(unsupported)?;
        if entry == 0 {
            return if index == 0 {
                Err(unsupported())
            } else {
                Ok(())
            };
        }
        if index == MAX_IMPORTS || entry & 0x8000_0000 != 0 {
            // The named-import subset does not qualify ordinal imports or truncated tables.
            return Err(unsupported());
        }
        let record = metadata.raw_tail(bytes, entry).ok_or_else(unsupported)?;
        let function = name(record.get(2..).ok_or_else(unsupported)?)?;
        if !identifier(function) {
            return Err(unsupported());
        }
        let additional = usize::from(!canonical.is_empty()) + library.len() + 1 + function.len();
        if additional > MAX_CANONICAL - canonical.len() {
            return Err(unsupported());
        }
        if !canonical.is_empty() {
            canonical.push(b',');
        }
        canonical.extend(library.iter().map(u8::to_ascii_lowercase));
        canonical.push(b'.');
        canonical.extend(function.iter().map(u8::to_ascii_lowercase));
    }
    Err(unsupported())
}

pub(super) fn canonical(
    bytes: &[u8],
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<Option<Vec<u8>>> {
    check()?;
    let metadata =
        PeMetadata::with_retained_sections(bytes, MAX_SECTIONS).ok_or_else(unsupported)?;
    if metadata.optional_magic() != 0x10b || metadata.import_rva == 0 || metadata.import_size == 0 {
        return Ok(None);
    }
    let size = metadata.import_size as usize;
    if !size.is_multiple_of(DESCRIPTOR_SIZE) || size / DESCRIPTOR_SIZE > MAX_IMPORTS + 1 {
        return Err(unsupported());
    }
    let table = metadata
        .raw_tail(bytes, metadata.import_rva)
        .and_then(|bytes| bytes.get(..size))
        .ok_or_else(unsupported)?;
    let mut canonical = Vec::new();
    for descriptor in table.as_chunks::<DESCRIPTOR_SIZE>().0 {
        check()?;
        if descriptor.iter().all(|&byte| byte == 0) {
            return if canonical.is_empty() {
                Err(unsupported())
            } else {
                Ok(Some(canonical))
            };
        }
        append_imports(bytes, &metadata, descriptor, &mut canonical, check)?;
    }
    Err(unsupported())
}
