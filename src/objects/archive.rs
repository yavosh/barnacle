//! Extract archive members in the pinned scanner's order. Member names are metadata only.
use super::{ChildSink, Handling, Limit, Stage, StageOutcome};
use bzip2::read::BzDecoder;
use flate2::read::MultiGzDecoder;
use lzma_rust2::XzReader;
use std::io::{self, Read};

mod alz;
mod arj;
mod binhex;
mod cabinet;
mod chm;
mod cpio;
mod egg;
mod lha;
mod sevenzip;
mod sis;
mod szdd;
pub(super) mod workspace;
mod xar;
mod zip;
pub(super) use arj::oversized_header as oversized_arj_header;
pub(super) use zip::directory as zip_directory;
pub(super) use zip::extract as zip_extract;
pub(super) use zip::single as zip_single;

pub(super) fn file_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"xar!") {
        return Some("CL_TYPE_XAR");
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK00PK\x03\x04") {
        return Some("CL_TYPE_ZIP");
    }
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return Some("CL_TYPE_GZ");
    }
    if bytes.starts_with(b"BZh") {
        return Some("CL_TYPE_BZ");
    }
    if bytes.starts_with(b"\xfd7zXZ\0") {
        return Some("CL_TYPE_XZ");
    }
    if bytes.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Some("CL_TYPE_7Z");
    }
    if bytes.starts_with(b"MSCF\0\0\0\0") {
        return Some("CL_TYPE_MSCAB");
    }
    if bytes.starts_with(b"ITSF") {
        return Some("CL_TYPE_MSCHM");
    }
    if bytes.starts_with(b"ALZ\x01") {
        return Some("CL_TYPE_ALZ");
    }
    if bytes.starts_with(b"EGGA") {
        return Some("CL_TYPE_EGG");
    }
    if bytes.starts_with(&[0x60, 0xea]) {
        return Some("CL_TYPE_ARJ");
    }
    if bytes.starts_with(b"Rar!") {
        return Some("CL_TYPE_RAR");
    }
    if bytes.starts_with(b"(This file must be converted with BinHex 4.0)") {
        return Some("CL_TYPE_BINHEX");
    }
    if lha::recognized(bytes) {
        return Some("CL_TYPE_LHA_LZH");
    }
    if bytes
        .get(8..bytes.len().min(24))
        .is_some_and(|v| v.windows(4).any(|w| w == [0x19, 4, 0, 0x10]))
    {
        return Some("CL_TYPE_SIS");
    }
    if bytes.starts_with(b"SZDD") {
        return Some("CL_TYPE_MSSZDD");
    }
    if bytes.get(257..262) == Some(b"ustar") {
        return Some("CL_TYPE_POSIX_TAR");
    }
    if let Some(kind) = cpio::file_type(bytes) {
        return Some(kind);
    }
    (bytes.get(..512).is_some_and(|h| tar_checksum(h, false)) && !super::text::plain(bytes))
        .then_some("CL_TYPE_OLD_TAR")
}

pub(super) fn extract(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    match file_type(bytes) {
        Some(kind) => extract_as(kind, bytes, sink),
        None => Ok(Handling::Unrecognized),
    }
}

pub(super) fn extract_as(
    kind: &str,
    bytes: &[u8],
    sink: &mut dyn ChildSink,
) -> io::Result<Handling> {
    match kind {
        "CL_TYPE_XAR" => xar::extract(bytes, sink),
        "CL_TYPE_ZIP" => zip::extract(bytes, sink),
        "CL_TYPE_7Z" => sevenzip::extract(bytes, sink),
        "CL_TYPE_MSCAB" => cabinet::extract(bytes, sink),
        "CL_TYPE_MSCHM" => chm::extract(bytes, sink),
        "CL_TYPE_ALZ" => alz::extract(bytes, sink),
        "CL_TYPE_EGG" => egg::extract(bytes, sink),
        "CL_TYPE_ARJ" => arj::extract(bytes, sink),
        // The Debian 1.4.3 reference has no optional UnRAR module.
        "CL_TYPE_RAR" => Ok(Handling::Complete),
        "CL_TYPE_BINHEX" => binhex::extract(bytes, sink),
        "CL_TYPE_LHA_LZH" => lha::extract(bytes, sink),
        "CL_TYPE_SIS" => sis::extract(bytes, sink),
        "CL_TYPE_MSSZDD" => szdd::extract(bytes, sink),
        // Stock concatenates all gzip members into a single child.
        "CL_TYPE_GZ" => gzip(bytes, sink),
        "CL_TYPE_BZ" => decoded(BzDecoder::new(bytes), None, false, sink),
        "CL_TYPE_XZ" => xz(bytes, sink),
        "CL_TYPE_POSIX_TAR" | "CL_TYPE_OLD_TAR" => {
            tar(bytes, bytes.get(257..262) == Some(b"ustar"), sink)
        }
        "CL_TYPE_CPIO_OLD" | "CL_TYPE_CPIO_ODC" | "CL_TYPE_CPIO_NEWC" | "CL_TYPE_CPIO_CRC" => {
            cpio::extract(kind, bytes, sink)
        }
        _ => Ok(Handling::Unrecognized),
    }
}

fn gzip(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    if sink.child_limit() == Some(Limit::MaxRecursion) && sink.recorded_limit().is_none() {
        // Stock inflates the member before denying its child map. Verify the stream
        // and its TAR header before using this denial to qualify a later sibling.
        let mut reader = MultiGzDecoder::new(bytes).take(sink.remaining().saturating_add(1));
        let mut header = [0; 512];
        sink.check()?;
        if reader.read_exact(&mut header).is_ok()
            && structural_tar(&header) == Some("CL_TYPE_POSIX_TAR")
        {
            let mut block = [0; 8192];
            loop {
                sink.check()?;
                match reader.read(&mut block) {
                    Ok(0) if reader.limit() > 0 => {
                        sink.record_gzip_recursion_denial();
                        return Ok(Handling::Complete);
                    }
                    Ok(0) | Err(_) => break,
                    Ok(_) => (),
                }
            }
        }
    }
    decoded(MultiGzDecoder::new(bytes), None, true, sink)
}

fn xz(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    // The reader checks every block's model before allocation. Try a quarter
    // of the shared budget first, so ordinary dictionaries can run together.
    let soft_kib = (workspace::BUDGET / 4 / 1024) as u32;
    // Stock caps a single dictionary allocation at 1 GiB. The Rust reader's
    // limit also includes its decoder overhead.
    let hard_kib = lzma_rust2::lzma2_get_memory_usage(1 << 30);
    xz_with_limits(bytes, sink, soft_kib, hard_kib)
}

fn xz_with_limits(
    bytes: &[u8],
    sink: &mut dyn ChildSink,
    mut limit_kib: u32,
    hard_kib: u32,
) -> io::Result<Handling> {
    let history = workspace::history(sink.remaining()).saturating_add(2 << 20);
    loop {
        let (snapshot, decoder_failed) = {
            let estimate = history.min(u64::from(limit_kib) * 1024);
            let _lease = workspace::acquire(estimate, || sink.check())?;
            let mut decoder = Decoded {
                reader: XzReader::new_mem_limit(bytes, true, limit_kib),
                failed: false,
                allow_partial: false,
            };
            (sink.read_child(&mut decoder), decoder.failed)
        };
        match snapshot {
            // A concatenated stream may increase its dictionary. Drop the
            // earlier pass before acquiring a larger reservation and replay.
            Err(e) if decoder_failed && e.kind() == io::ErrorKind::OutOfMemory => {
                if limit_kib < hard_kib {
                    limit_kib = hard_kib;
                    continue;
                }
                return Ok(if sink.report_heuristic("Heuristics.XZ.DicSizeLimit") {
                    Handling::Stopped
                } else {
                    Handling::Complete
                });
            }
            Err(_) if decoder_failed => return Ok(Handling::Incomplete),
            Err(e) => return Err(e),
            Ok(snapshot) => {
                if let Some(data) = snapshot
                    && sink.visit_snapshot(data, None, None)?
                {
                    return Ok(Handling::Stopped);
                }
                return Ok(Handling::Complete);
            }
        }
    }
}

// Stock scans the bytes the decompressor produced before a malformed trailer.
// Keep that prefix available and remember the decoding error after the child returns.
struct Decoded<R> {
    reader: R,
    failed: bool,
    allow_partial: bool,
}

impl<R: Read> Read for Decoded<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.failed {
            return Ok(0);
        }
        match self.reader.read(out) {
            Err(error) if error.kind() != io::ErrorKind::Interrupted => {
                // All decoder input comes from an immutable byte slice.
                self.failed = true;
                if self.allow_partial {
                    Ok(0)
                } else {
                    Err(error)
                }
            }
            result => result,
        }
    }
}

fn decoded(
    reader: impl Read,
    name: Option<&[u8]>,
    allow_partial: bool,
    sink: &mut dyn ChildSink,
) -> io::Result<Handling> {
    // Drop an owned decompressor and its dictionary before entering a nested archive.
    let (snapshot, failed) = {
        let mut data = Decoded {
            reader,
            failed: false,
            allow_partial,
        };
        (sink.read_child(&mut data), data.failed)
    };
    let snapshot = match snapshot {
        Err(_) if failed && !allow_partial => return Ok(Handling::Incomplete),
        result => result?,
    };
    if failed && allow_partial {
        sink.record_handler_omission();
    }
    if let Some(snapshot) = snapshot
        && sink.visit_snapshot(snapshot, None, name)?
    {
        return Ok(Handling::Stopped);
    }
    Ok(if failed {
        Handling::Incomplete
    } else {
        Handling::Complete
    })
}

fn digits(field: &[u8], radix: u32) -> Option<usize> {
    let text = std::str::from_utf8(field).ok()?.trim_matches([' ', '\0']);
    usize::from_str_radix(text, radix).ok()
}

fn tar_checksum(header: &[u8], allow_signed: bool) -> bool {
    let mut field = header[148..156]
        .iter()
        .copied()
        .skip_while(u8::is_ascii_whitespace)
        .peekable();
    let mut recorded = 0;
    while let Some(digit @ b'0'..=b'7') = field.next_if(|b| matches!(b, b'0'..=b'7')) {
        recorded = recorded * 8 + i32::from(digit - b'0');
    }
    if field
        .next()
        .is_some_and(|b| b != 0 && !b.is_ascii_whitespace())
    {
        return false;
    }
    let content = header[..148].iter().chain(&header[156..]);
    let spaces = 8 * i32::from(b' ');
    let sum = content.clone().fold(spaces, |sum, &b| sum + i32::from(b));
    recorded == sum
        || allow_signed && recorded == content.fold(spaces, |sum, &b| sum + i32::from(b as i8))
}

pub(super) fn structural_tar(bytes: &[u8]) -> Option<&'static str> {
    let header = bytes.get(..512)?;
    tar_checksum(header, false).then_some(if &header[257..265] == b"ustar  \0" {
        "CL_TYPE_POSIX_TAR"
    } else {
        "CL_TYPE_OLD_TAR"
    })
}

pub(super) fn tar(mut bytes: &[u8], posix: bool, sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let mut denied_prior_member = false;
    while !bytes.is_empty() {
        sink.check()?;
        let Some((header, rest)) = bytes.split_at_checked(512) else {
            return Ok(Handling::Incomplete);
        };
        if header[0] == 0 {
            return Ok(Handling::Complete);
        }
        if !tar_checksum(header, true) || posix && &header[257..262] != b"ustar" {
            return Ok(Handling::Incomplete);
        }
        let Some(size) = digits(&header[124..136], 8) else {
            return Ok(Handling::Incomplete);
        };
        let available = size.min(rest.len());
        match header[156] {
            0 | b'0' | b'7' | b'M' if available != 0 => {
                let name = header[..100].split(|&b| b == 0).next();
                let no_prior_limit = sink.recorded_limit().is_none();
                if available < size {
                    sink.record_handler_omission();
                }
                if sink.child_bytes(&rest[..available], name)? {
                    if posix && denied_prior_member && sink.gzip_recursion_only() {
                        sink.record_native_stage(Stage::TarSiblingFinding, StageOutcome::Stopped);
                    }
                    return Ok(Handling::Stopped);
                }
                denied_prior_member |= no_prior_limit && sink.gzip_recursion_only();
            }
            0
            | b'0'
            | b'7'
            | b'M'
            | b'1'..=b'6'
            | b'V'
            | b'K'
            | b'L'
            | b'N'
            | b'A'
            | b'E'
            | b'I'
            | b'g'
            | b'x'
            | b'X' => {}
            _ => return Ok(Handling::Incomplete),
        }
        let Some(consumed) = size.checked_next_multiple_of(512) else {
            return Ok(Handling::Incomplete);
        };
        let Some(next) = rest.get(consumed..) else {
            return Ok(Handling::Incomplete);
        };
        bytes = next;
    }
    Ok(Handling::Complete)
}

#[cfg(test)]
mod tests;
