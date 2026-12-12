use super::{ChildSink, Decoded, Handling};
use crate::objects::{Snapshot, Stage, StageOutcome, ZipMetadataHeader};
use deflate64::InflaterManaged;
use flate2::{Crc, read::DeflateDecoder};
use std::io::{self, Cursor, Read, Write};

#[cfg(test)]
mod codec_tests;

mod implode;

const LOCAL: &[u8; 4] = b"PK\x03\x04";
const CENTRAL: &[u8; 4] = b"PK\x01\x02";
const END: &[u8; 4] = b"PK\x05\x06";
const DESCRIPTOR: &[u8; 4] = b"PK\x07\x08";
const DEFLATE64_BLOCK_SIZE: usize = 8192;

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(data[at..at + 2].try_into().unwrap())
}

fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ChecksumFields {
    flags: u16,
    method: u16,
    crc: u32,
}

#[derive(Clone, Copy)]
struct CentralRecord {
    key: (u32, (u32, u32)),
    checksum: Option<ChecksumFields>,
}

fn plain_member_flags(flags: u16, method: u16) -> bool {
    // ZIP APPNOTE 4.4.4 permits bits 1 and 2 as options for Implode, DEFLATE, and Deflate64.
    let compression_options = if matches!(method, 6 | 8 | 9) {
        0x0006
    } else {
        0
    };
    flags & !(8 | 0x0800 | compression_options) == 0 // Descriptor and UTF-8.
}

fn classic_extra_fields(mut bytes: &[u8]) -> bool {
    while let Some((head, rest)) = bytes.split_at_checked(4) {
        if u16_at(head, 0) == 1 {
            return false;
        }
        let Some(next) = rest.get(usize::from(u16_at(head, 2))..) else {
            return false;
        };
        bytes = next;
    }
    bytes.is_empty()
}

struct Entry<'a> {
    method: u16,
    flags: u16,
    name: &'a [u8],
    compressed: &'a [u8],
    expanded_len: u32,
    consumed: usize,
    office: bool,
    expected_crc: Option<u32>,
}

impl<'a> Entry<'a> {
    fn parse(bytes: &'a [u8], central: Option<CentralRecord>) -> Option<Self> {
        let (head, rest) = bytes.split_at_checked(30)?;
        if &head[..4] != LOCAL {
            return None;
        }
        let flags = u16_at(head, 6);
        let method = u16_at(head, 8);
        let local_crc = u32_at(head, 14);
        let local_sizes = (u32_at(head, 18), u32_at(head, 22));
        let (compressed_len, expanded_len) = if flags & 8 != 0 {
            central.map_or((0, 0), |record| record.key.1)
        } else {
            local_sizes
        };
        if compressed_len == u32::MAX || expanded_len == u32::MAX {
            return None;
        }
        let (name, rest) = rest.split_at_checked(usize::from(u16_at(head, 26)))?;
        let (extra, data) = rest.split_at_checked(usize::from(u16_at(head, 28)))?;
        let (compressed, rest) = data.split_at_checked(compressed_len as usize)?;
        let (rest, expected_crc) = if flags & 8 != 0 {
            let descriptor = rest.strip_prefix(DESCRIPTOR).unwrap_or(rest);
            let (fields, next) = descriptor.split_at_checked(12)?;
            let expected_crc = central.and_then(|record| {
                let expected = record.checksum?;
                // A classic descriptor's end must be identifiable without guessing its width.
                (expected.flags == flags
                    && expected.method == method
                    && expected.crc != u32::from_le_bytes(*DESCRIPTOR)
                    && (local_crc == 0 || local_crc == expected.crc)
                    && (local_sizes.0 == 0 || local_sizes.0 == compressed_len)
                    && (local_sizes.1 == 0 || local_sizes.1 == expanded_len)
                    && u32_at(fields, 0) == expected.crc
                    && u32_at(fields, 4) == compressed_len
                    && u32_at(fields, 8) == expanded_len
                    && classic_extra_fields(extra)
                    && (next.is_empty() || next.starts_with(LOCAL)))
                .then_some(expected.crc)
            });
            (next, expected_crc)
        } else {
            let expected_crc = match central {
                None => Some(local_crc),
                Some(record) => (record.key.1 == local_sizes
                    && record.checksum
                        == Some(ChecksumFields {
                            flags,
                            method,
                            crc: local_crc,
                        }))
                .then_some(local_crc),
            };
            (rest, expected_crc)
        };
        Some(Self {
            method,
            flags,
            // The reference supplies the last filename component to its child scanner.
            name: name.rsplit(|&b| b == b'/' || b == b'\\').next()?,
            compressed,
            expanded_len,
            consumed: bytes.len() - rest.len(),
            office: false,
            expected_crc: expected_crc.filter(|_| plain_member_flags(flags, method)),
        })
    }

    fn visit_counted(
        &self,
        sink: &mut dyn ChildSink,
        unpacked: &mut usize,
    ) -> io::Result<Handling> {
        let result = self.visit(sink, true)?;
        if result == Handling::Complete && !self.compressed.is_empty() && self.flags & 1 == 0 {
            // The reference counts successful unpacking even for a tiny output.
            *unpacked += 1;
            if sink.max_files() != 0 && *unpacked >= sink.max_files() {
                sink.record_file_limit();
                return Ok(Handling::Stopped);
            }
        }
        Ok(result)
    }

    fn visit(&self, sink: &mut dyn ChildSink, track_unpack: bool) -> io::Result<Handling> {
        let files_scanned = sink.files_scanned();
        let mut complete_size = None;
        let result = self.visit_inner(sink, track_unpack, &mut complete_size)?;
        let admitted = sink.files_scanned() > files_scanned;
        // Decoder completion and child admission are separate from archive loop control.
        let complete_size = complete_size.filter(|&size| size == u64::from(self.expanded_len));
        let outcome = match (result, complete_size, admitted) {
            (Handling::Stopped, Some(_), true) => StageOutcome::Stopped,
            (Handling::Complete, Some(_), true) => StageOutcome::Returned,
            (Handling::Complete, Some(0..=5), false) => StageOutcome::Unrecognized,
            _ => StageOutcome::Incomplete,
        };
        sink.record_native_stage(Stage::ZipMember, outcome);
        Ok(result)
    }

    fn visit_inner(
        &self,
        sink: &mut dyn ChildSink,
        track_unpack: bool,
        complete_size: &mut Option<u64>,
    ) -> io::Result<Handling> {
        if self.flags & 0x2000 != 0 {
            return Ok(Handling::Incomplete);
        }
        if self.flags & 1 != 0 {
            // Stock can decrypt a member with built-in password rules.
            sink.record_handler_omission();
            return Ok(Handling::Complete);
        }
        if self.compressed.is_empty() {
            *complete_size = (self.method == 0 && self.expected_crc == Some(0)).then_some(0);
            return Ok(Handling::Complete);
        }
        let max_file_size = sink.max_file_size();
        match self.method {
            0 if self.compressed.len() >= self.expanded_len as usize => {
                // Stored bytes already reside in the immutable archive. The reference
                // clips this span at MaxFileSize before checking the scan budget.
                let stored_len = self.compressed.len() as u64;
                let len = stored_len.min(max_file_size);
                if len <= 5 {
                    *complete_size = self.verified_stored_size(len, sink)?;
                    return Ok(Handling::Complete);
                }
                if track_unpack && sink.child_limit().is_some() {
                    if !sink.skip_declared_size(len) {
                        sink.can_enter_child();
                    }
                    return Ok(Handling::Stopped);
                }
                if sink.child_limit().is_some() && sink.recorded_limit().is_some() {
                    return Ok(Handling::Complete);
                }
                let bytes = &self.compressed[..len as usize];
                let files_scanned = sink.files_scanned();
                if sink.skip_declared_size(len) {
                    return Ok(Handling::Stopped);
                }
                let stopped = sink.child_bytes(bytes, Some(self.name))?;
                if sink.files_scanned() > files_scanned {
                    *complete_size = self.verified_stored_size(len, sink)?;
                }
                Ok(if stopped {
                    Handling::Stopped
                } else {
                    Handling::Complete
                })
            }
            6 => {
                let Some(reader) =
                    implode::Implode::new(self.compressed, self.flags, self.expanded_len)
                else {
                    return Ok(Handling::Incomplete);
                };
                self.scan(
                    ZipOutput::new(reader, max_file_size),
                    implode::Implode::total_in,
                    sink,
                    track_unpack,
                    complete_size,
                )
            }
            8 => self.scan(
                ZipOutput::new(DeflateDecoder::new(self.compressed), max_file_size),
                DeflateDecoder::total_in,
                sink,
                track_unpack,
                complete_size,
            ),
            9 => self.deflate64(sink, track_unpack, complete_size),
            12 => self.scan(
                ZipOutput::new(bzip2::read::BzDecoder::new(self.compressed), max_file_size),
                bzip2::read::BzDecoder::total_in,
                sink,
                track_unpack,
                complete_size,
            ),
            _ => Ok(Handling::Incomplete),
        }
    }

    fn verified_stored_size(&self, len: u64, sink: &mut dyn ChildSink) -> io::Result<Option<u64>> {
        let Some(expected_crc) = self.expected_crc else {
            return Ok(None);
        };
        if len != self.compressed.len() as u64 || len != u64::from(self.expanded_len) {
            return Ok(None);
        }
        let mut crc = Crc::new();
        for chunk in self.compressed.chunks(8192) {
            sink.check()?;
            crc.update(chunk);
        }
        Ok((crc.sum() == expected_crc).then_some(len))
    }

    fn deflate64(
        &self,
        sink: &mut dyn ChildSink,
        track_unpack: bool,
        complete_size: &mut Option<u64>,
    ) -> io::Result<Handling> {
        let denied = sink.child_limit();
        if !track_unpack && denied.is_some() && sink.recorded_limit().is_some() {
            return Ok(Handling::Complete);
        }
        let file_limit = sink.max_file_size();
        let mut count_before_spilling = sink.remaining() < file_limit;
        let mut verify_end = true;
        'unpack: loop {
            let mut child = denied
                .is_none()
                .then(|| Snapshot::new(sink.temporary_directory()));
            let mut size = 0u64;
            let mut crc = Crc::new();
            let finished = {
                let mut decoder = Box::new(InflaterManaged::new());
                let mut input = self.compressed;
                let mut block = [0; DEFLATE64_BLOCK_SIZE];
                loop {
                    let used =
                        deflate64_block(&mut decoder, &mut input, &mut block, sink, verify_end)?;
                    // A shorter final input slice can change the decoder's error or stop.
                    // Retry with the usual chunking when the modified slice could be involved.
                    if verify_end
                        && input.len() <= block.len()
                        && used.is_none_or(|used| used < block.len() && !decoder.finished())
                    {
                        verify_end = false;
                        continue 'unpack;
                    }
                    let Some(used) = used else {
                        return Ok(Handling::Incomplete);
                    };
                    let next = size + used as u64;
                    if used == 0 || next > file_limit {
                        break used == 0 && decoder.finished() && input.is_empty();
                    }
                    size = next;
                    if size > 5 && sink.skip_declared_size(size) {
                        return Ok(Handling::Stopped);
                    }
                    if denied.is_some() && !count_before_spilling && size > 5 {
                        sink.can_enter_child();
                        return Ok(if track_unpack {
                            Handling::Incomplete
                        } else {
                            Handling::Complete
                        });
                    }
                    let end = used < block.len() || decoder.finished();
                    if count_before_spilling && size > Snapshot::MEMORY_LIMIT as u64 && !end {
                        child = None;
                    }
                    crc.update(&block[..used]);
                    if let Some(child) = &mut child {
                        child.write_all(&block[..used])?;
                    }
                    if end {
                        break decoder.finished() && input.is_empty();
                    }
                }
            };
            *complete_size =
                (verify_end && finished && self.expected_crc == Some(crc.sum())).then_some(size);
            // Stock skips outputs of at most five bytes before entering the child scanner.
            if size <= 5 {
                return Ok(Handling::Complete);
            }
            if !sink.can_enter_child() {
                return Ok(if track_unpack {
                    Handling::Stopped
                } else {
                    Handling::Complete
                });
            }
            if let Some(child) = child {
                return Ok(if sink.visit_snapshot(child, None, Some(self.name))? {
                    Handling::Stopped
                } else {
                    Handling::Complete
                });
            }
            // An eligible member exceeded the in-memory spool while the scan budget
            // could still bind. The measured prefix now fits, so retain it on replay.
            count_before_spilling = false;
        }
    }

    fn scan<R: Read>(
        &self,
        mut reader: ZipOutput<R>,
        total_in: impl FnOnce(&R) -> u64,
        sink: &mut dyn ChildSink,
        track_unpack: bool,
        complete_size: &mut Option<u64>,
    ) -> io::Result<Handling> {
        let remaining = sink.remaining();
        // When a child cannot enter, check its actual expanded size before recording
        // count or recursion. Stock ignores outputs of at most five bytes.
        let denied = sink.child_limit().is_some();
        if !track_unpack && denied && sink.recorded_limit().is_some() {
            return Ok(Handling::Complete);
        }
        if denied || remaining < 5 {
            let probe = if remaining < sink.max_file_size() {
                remaining.saturating_add(1).max(6)
            } else {
                6
            };
            let mut stream = (&mut reader).take(probe);
            let mut block = [0; 8192];
            while stream.limit() > 0 {
                sink.check()?;
                match stream.read(&mut block) {
                    Ok(0) => break,
                    Ok(_) => (),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return Ok(Handling::Incomplete),
                }
            }
            let size = probe - stream.limit();
            let reached_probe = stream.limit() == 0;
            *complete_size = (!reached_probe
                && reader.verified_stream(self.compressed.len(), self.expected_crc, total_in))
            .then_some(size);
            if size > 5 {
                if sink.skip_declared_size(size) {
                    return Ok(Handling::Stopped);
                }
                sink.can_enter_child();
                if track_unpack {
                    // A bounded probe can stop before the decoder reports its final status.
                    return Ok(if reached_probe {
                        Handling::Incomplete
                    } else {
                        Handling::Stopped
                    });
                }
            }
            return Ok(Handling::Complete);
        }
        let probe = remaining.saturating_add(1);

        let mut stream = Decoded {
            reader: (&mut reader).take(probe),
            failed: false,
            allow_partial: false,
        };
        let snapshot = match sink.read_child(&mut stream) {
            Err(_) if stream.failed => return Ok(Handling::Incomplete),
            result => result?,
        };
        let size = probe - stream.reader.limit();
        *complete_size = (size <= remaining
            && reader.verified_stream(self.compressed.len(), self.expected_crc, total_in))
        .then_some(size);
        // Stock leaves the ZIP member loop when its child scanner exceeds MaxScanSize.
        if size > remaining {
            return Ok(Handling::Stopped);
        }
        // Stock never opens a child map for these outputs. Only the Office
        // header passes can account for the exclusion in their ordered receipts.
        if self.office && size <= 5 && *complete_size == Some(u64::from(self.expanded_len)) {
            return Ok(Handling::Complete);
        }
        if let Some(snapshot) = snapshot
            && sink.visit_snapshot(snapshot, None, Some(self.name))?
        {
            return Ok(Handling::Stopped);
        }
        Ok(Handling::Complete)
    }
}

// Return a full 8 KiB block, a final short block, or None for invalid data.
fn deflate64_block(
    decoder: &mut InflaterManaged,
    input: &mut &[u8],
    block: &mut [u8; DEFLATE64_BLOCK_SIZE],
    sink: &mut dyn ChildSink,
    verify_end: bool,
) -> io::Result<Option<usize>> {
    let mut used = 0;
    while used < block.len() {
        sink.check()?;
        let step = inflate_deflate64(decoder, input, &mut block[used..], verify_end);
        if step.data_error {
            return Ok(None);
        }
        *input = &input[step.bytes_consumed..];
        used += step.bytes_written;
        if decoder.finished() {
            break;
        }
        if step.bytes_consumed == 0 && step.bytes_written == 0 {
            // Stock scans the bytes produced before a short final input.
            return Ok(input.is_empty().then_some(used));
        }
    }
    Ok(Some(used))
}

fn inflate_deflate64(
    decoder: &mut InflaterManaged,
    input: &[u8],
    output: &mut [u8],
    verify_end: bool,
) -> deflate64::InflateResult {
    // The inflater can read ahead into its bit buffer. For the receipt, supply
    // the final byte only after the inflater needs it to finish the stream.
    let part_len = input
        .len()
        .saturating_sub(usize::from(verify_end))
        .min(DEFLATE64_BLOCK_SIZE);
    let step = decoder.inflate(&input[..part_len], output);
    if verify_end
        && input.len() == 1
        && step.bytes_written == 0
        && !step.data_error
        && !decoder.finished()
    {
        decoder.inflate(input, output)
    } else {
        step
    }
}

// The reference writes compressed members in 8192-byte batches. When the final
// batch exceeds MaxFileSize, it retains only the preceding complete batches.
struct ZipOutput<R> {
    reader: R,
    crc: Crc,
    full: u64,
    tail_limit: usize,
    tail: Cursor<Vec<u8>>,
    // At an aligned cap, the reader may return zero without observing decoder EOF.
    reached_end: bool,
}

impl<R: Read> ZipOutput<R> {
    fn new(reader: R, limit: u64) -> Self {
        Self {
            reader,
            crc: Crc::new(),
            full: limit - limit % 8192,
            tail_limit: (limit % 8192) as usize,
            tail: Cursor::default(),
            reached_end: false,
        }
    }

    fn verified_stream(
        &self,
        compressed_len: usize,
        expected_crc: Option<u32>,
        total_in: impl FnOnce(&R) -> u64,
    ) -> bool {
        // flate2 1.1.11 and bzip2 0.6.1 report an error if input ends before StreamEnd.
        self.reached_end
            && total_in(&self.reader) == compressed_len as u64
            && expected_crc == Some(self.crc.sum())
    }
}

impl<R: Read> Read for ZipOutput<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.full > 0 {
            let len = self.full.min(out.len() as u64) as usize;
            let n = self.reader.read(&mut out[..len])?;
            self.full -= n as u64;
            self.crc.update(&out[..n]);
            if n == 0 && len != 0 {
                self.reached_end = true;
            }
            return Ok(n);
        }
        if self.tail_limit > 0 {
            let n = self.tail_limit;
            self.tail_limit = 0;
            (&mut self.reader)
                .take(n as u64 + 1)
                .read_to_end(self.tail.get_mut())?;
            if self.tail.get_ref().len() > n {
                self.tail.get_mut().clear();
            } else {
                self.reached_end = true;
            }
        }
        let n = self.tail.read(out)?;
        self.crc.update(&out[..n]);
        Ok(n)
    }
}

// Scan backward without allocating a list of possible end records. A long trailer
// must still give the caller opportunities to check its time and connection limits.
pub(in crate::objects) fn directory(
    bytes: &[u8],
    sink: &mut dyn ChildSink,
) -> io::Result<Option<(usize, usize)>> {
    Ok(locate(bytes, sink)?.map(|dir| (dir.offset, dir.count)))
}

struct Directory {
    offset: usize,
    count: usize,
    zip64_end: Option<usize>,
}

// Small ZIP64 archives can carry a conventional directory with a 76-byte trailer.
// The classic counts and size can use sentinels. The directory offset must be usable.
fn zip64_directory(bytes: &[u8], end: usize, offset: usize) -> Option<Directory> {
    let start = end.checked_sub(76)?;
    let tail = &bytes[start..end];
    let wide = |i| u64::from_le_bytes(tail[i..i + 8].try_into().unwrap());
    let count = u16::try_from(wide(32)).ok()?;
    let counts_agree = |i| {
        let classic = u16_at(bytes, end + i);
        classic == count || classic == u16::MAX
    };
    let classic_size = u32_at(bytes, end + 12);
    (tail.starts_with(b"PK\x06\x06")
        && wide(4) == 44
        && tail[16..24] == [0; 8]
        && wide(24) == u64::from(count)
        && (classic_size == u32::MAX || wide(40) == u64::from(classic_size))
        && wide(48) == offset as u64
        && wide(40) == start.checked_sub(offset)? as u64
        && &tail[56..60] == b"PK\x06\x07"
        && u32_at(tail, 60) == 0
        && wide(64) == start as u64
        && u32_at(tail, 72) == 1
        && bytes[end + 4..end + 8] == [0; 4]
        && counts_agree(8)
        && counts_agree(10))
    .then_some(Directory {
        offset,
        count: usize::from(count),
        zip64_end: Some(start),
    })
}

fn locate(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Option<Directory>> {
    if bytes.len() < 22 {
        return Ok(None);
    }
    let mut limit = bytes.len() - 21;
    while limit != 0 {
        sink.check()?;
        let begin = limit.saturating_sub(8192);
        for at in (begin..limit).rev() {
            if &bytes[at..at + 4] == END {
                let record = &bytes[at..at + 22];
                let offset = u32_at(record, 16) as usize;
                if offset != 0 && bytes.get(offset..).is_some_and(|b| b.starts_with(CENTRAL)) {
                    let classic = Directory {
                        offset,
                        count: usize::from(u16_at(record, 10)),
                        zip64_end: None,
                    };
                    return Ok(Some(zip64_directory(bytes, at, offset).unwrap_or(classic)));
                }
            }
        }
        limit = begin;
    }
    Ok(None)
}

fn metadata_name(bytes: &[u8], length: u16) -> Option<&[u8]> {
    let len = usize::from(length);
    if bytes.len() <= len {
        return None;
    }
    let prefix = &bytes[..len.min(255)];
    Some(prefix.split(|&b| b == 0).next().unwrap())
}

enum MetadataEntry {
    Stopped,
    Skipped,
    Catalogued,
}

fn local_metadata(
    bytes: &[u8],
    position: usize,
    central_size: Option<u32>,
    sink: &mut dyn ChildSink,
) -> io::Result<MetadataEntry> {
    let Some((head, rest)) = bytes.split_at_checked(30) else {
        return Ok(MetadataEntry::Skipped);
    };
    if !head.starts_with(LOCAL) {
        return Ok(MetadataEntry::Skipped);
    }
    let name_len = u16_at(head, 26);
    let Some(name) = metadata_name(rest, name_len) else {
        return Ok(MetadataEntry::Skipped);
    };
    let flags = u16_at(head, 6);
    let compressed = u32_at(head, 18);
    if sink.zip_metadata(
        ZipMetadataHeader::Local,
        crate::container_metadata::Member {
            name,
            compressed,
            expanded: u32_at(head, 22),
            crc: u32_at(head, 14),
            encrypted: flags & 1 != 0,
            position,
        },
    )? {
        return Ok(MetadataEntry::Stopped);
    }
    // The catalogue charges MaxFiles for nonempty data spans inside this map.
    let compressed = if flags & 8 != 0 {
        central_size.unwrap_or(0)
    } else {
        compressed
    };
    let data_start = usize::from(name_len) + usize::from(u16_at(head, 28));
    Ok(
        if flags & 0x2000 == 0
            && compressed != 0
            && rest
                .get(data_start..)
                .is_some_and(|data| compressed as usize <= data.len())
        {
            MetadataEntry::Catalogued
        } else {
            MetadataEntry::Skipped
        },
    )
}

/// Stock tolerates this many overlapping bytes between neighboring members.
const OVERLAP_FUDGE: u64 = 2;
/// Stock refuses an archive with more overlapping members than this.
const MAX_OVERLAPPING_FILES: usize = 5;

/// The local offset, local header size, and data size that stock indexes for a member.
/// Stock leaves out members without a usable local header or with empty data.
fn index_entry(bytes: &[u8], offset: u32, central_compressed: u32) -> Option<(u64, u64, u64)> {
    let start = usize::try_from(offset).ok()?;
    if start.checked_add(30)? >= bytes.len() {
        return None;
    }
    let local = &bytes[start..];
    let head = &local[..30];
    if !head.starts_with(LOCAL) {
        return None;
    }
    let flags = u16_at(head, 6);
    let name = usize::from(u16_at(head, 26));
    let extra = usize::from(u16_at(head, 28));
    let after_name = (local.len() - 30)
        .checked_sub(name)
        .filter(|&rest| rest > 0)?;
    let data = after_name.checked_sub(extra).filter(|&rest| rest > 0)?;
    let compressed = if flags & 8 != 0 {
        central_compressed
    } else {
        u32_at(head, 18)
    };
    if flags & 0x2000 != 0 || compressed == 0 || (compressed as usize) > data {
        return None;
    }
    Some((
        u64::from(offset),
        (30 + name + extra) as u64,
        u64::from(compressed),
    ))
}

/// The result of stock's overlap check on its member index.
enum Overlap {
    /// Stock reports the alert or refuses the archive, and extracts no member.
    /// `indexed_all` says whether stock indexes every collected record.
    Exceeded { indexed_all: bool },
    /// Stock extracts the members.
    Within,
    /// Stock's unstable sort decides the result.
    Undetermined,
}

fn overlap(
    bytes: &[u8],
    records: &[CentralRecord],
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<Overlap> {
    let mut index = Vec::new();
    for (i, record) in records.iter().enumerate() {
        if i % 8192 == 0 {
            check()?;
        }
        let (offset, (compressed, _)) = record.key;
        if let Some(entry) = index_entry(bytes, offset, compressed) {
            index.push(entry);
        }
    }
    let indexed_all = index.len() == records.len();
    check()?;
    index.sort_unstable();
    check()?;
    // Stock sorts by offset alone. Equal offsets with different sizes make its count
    // depend on an unstable sort order. Six members give at most five overlaps.
    for (i, pair) in index.windows(2).enumerate() {
        if i % 8192 == 0 {
            check()?;
        }
        if pair[0].0 == pair[1].0 && pair[0] != pair[1] {
            return Ok(if index.len() <= MAX_OVERLAPPING_FILES + 1 {
                Overlap::Within
            } else {
                Overlap::Undetermined
            });
        }
    }
    let mut overlapping = 0;
    for (i, pair) in index.windows(2).enumerate() {
        if i % 8192 == 0 {
            check()?;
        }
        let (previous, current) = (pair[0], pair[1]);
        // The caller bounds the object to the reference address range.
        if current.0 + OVERLAP_FUDGE < previous.0 + previous.1 + previous.2 {
            overlapping += 1;
            // Exact duplicates count toward the limit but never trigger it.
            if current != previous && overlapping > MAX_OVERLAPPING_FILES {
                return Ok(Overlap::Exceeded { indexed_all });
            }
        }
    }
    Ok(Overlap::Within)
}

/// The central directory offset that stock reads. Stock takes the last end record whose
/// offset leaves room for one central header, without checking the header signature.
fn stock_directory(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Option<usize>> {
    let Some(last) = bytes.len().checked_sub(22) else {
        return Ok(None);
    };
    sink.check()?;
    for at in (1..=last).rev() {
        if at % 8192 == 0 {
            sink.check()?;
        }
        if &bytes[at..at + 4] == END {
            let offset = u32_at(&bytes[at..], 16) as usize;
            if offset.checked_add(46).is_some_and(|end| end <= bytes.len()) {
                return Ok(Some(offset));
            }
        }
    }
    Ok(None)
}

pub(in crate::objects) fn single(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    // Stock bounds the suffix before reading its header or checking metadata.
    if u32::try_from(bytes.len()).is_err() {
        sink.record_native_stage(Stage::ZipLocalHeader, StageOutcome::Incomplete);
        return Ok(Handling::Complete);
    }
    if let Some((head, rest)) = bytes.split_at_checked(30)
        && head.starts_with(LOCAL)
        && rest.len() <= usize::from(u16_at(head, 26))
    {
        // Stock leaves before matching metadata when the filename reaches or exceeds EOF.
        sink.record_native_stage(Stage::ZipLocalHeader, StageOutcome::Unrecognized);
        return Ok(Handling::Complete);
    }
    if sink.has_zip_metadata()
        && matches!(
            local_metadata(bytes, 0, None, sink)?,
            MetadataEntry::Stopped
        )
    {
        sink.record_native_stage(Stage::ZipLocalHeader, StageOutcome::Stopped);
        return Ok(Handling::Stopped);
    }
    let Some((head, rest)) = bytes.split_at_checked(30) else {
        sink.record_native_stage(Stage::ZipLocalHeader, StageOutcome::Incomplete);
        return Ok(Handling::Complete);
    };
    let flags = u16_at(head, 6);
    if flags & 8 != 0 {
        let method = u16_at(head, 8);
        // Stock checks the local name and metadata, then skips a descriptor-only member.
        let outcome = if plain_member_flags(flags, method)
            && !matches!(method, 91 | 99)
            && head.starts_with(LOCAL)
            && metadata_name(rest, u16_at(head, 26)).is_some()
        {
            sink.office_zip_header(None, true);
            StageOutcome::Unrecognized
        } else {
            StageOutcome::Incomplete
        };
        sink.record_native_stage(Stage::ZipLocalHeader, outcome);
        return Ok(Handling::Complete);
    }
    let Some(mut member) = Entry::parse(bytes, None) else {
        sink.record_native_stage(Stage::ZipLocalHeader, StageOutcome::Incomplete);
        return Ok(Handling::Incomplete);
    };
    member.office = sink.office_zip_header(None, false);
    sink.record_native_stage(Stage::ZipLocalHeader, StageOutcome::Returned);
    member.visit(sink, false)
}

pub(in crate::objects) fn extract(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let mut receipt = Handling::Incomplete;
    let result = extract_members(bytes, sink, &mut receipt)?;
    if result != Handling::Complete {
        receipt = result;
    }
    sink.record_native_handling(Stage::ZipMembers, receipt);
    Ok(result)
}

fn extract_members(
    bytes: &[u8],
    sink: &mut dyn ChildSink,
    receipt: &mut Handling,
) -> io::Result<Handling> {
    if let Some(Directory {
        offset: directory_offset,
        count,
        zip64_end,
    }) = locate(bytes, sink)?
    {
        let mut directory = &bytes[directory_offset..];
        // A classic directory contains at most 65535 records. Store header fields
        // so each filename and member body still borrows the source object.
        let mut records = Vec::new();
        let max_files = sink.max_files();
        let metadata = sink.has_zip_metadata();
        let mut visited = 0;
        let mut catalogued = 0;
        while (visited < count || metadata && directory.starts_with(CENTRAL))
            && (max_files == 0 || catalogued < max_files)
        {
            visited += 1;
            sink.check()?;
            let Some((head, rest)) = directory.split_at_checked(46) else {
                return Ok(record_directory(sink, Handling::Incomplete));
            };
            if &head[..4] != CENTRAL {
                return Ok(record_directory(sink, Handling::Incomplete));
            }
            let sizes = (u32_at(head, 20), u32_at(head, 24));
            let offset = u32_at(head, 42);
            let checksum = ChecksumFields {
                flags: u16_at(head, 8),
                method: u16_at(head, 10),
                crc: u32_at(head, 16),
            };
            let name_len = u16_at(head, 28);
            let mut valid_record = !metadata;
            if metadata {
                let Some(name) = metadata_name(rest, name_len) else {
                    return Ok(record_directory(sink, Handling::Incomplete));
                };
                if sink.zip_metadata(
                    ZipMetadataHeader::Central,
                    crate::container_metadata::Member {
                        name,
                        compressed: sizes.0,
                        expanded: sizes.1,
                        crc: checksum.crc,
                        encrypted: checksum.flags & 1 != 0,
                        position: visited,
                    },
                )? {
                    return Ok(record_directory(sink, Handling::Stopped));
                }
                if let Some(local) = bytes.get(offset as usize..) {
                    match local_metadata(local, visited, Some(sizes.0), sink)? {
                        MetadataEntry::Stopped => {
                            return Ok(record_directory(sink, Handling::Stopped));
                        }
                        MetadataEntry::Catalogued => {
                            catalogued += 1;
                            valid_record = true;
                        }
                        MetadataEntry::Skipped => (),
                    }
                }
            }
            if u16_at(head, 34) != 0 {
                return Ok(record_directory(sink, Handling::Incomplete));
            }
            let extra_start = usize::from(name_len);
            let extra_end = extra_start + usize::from(u16_at(head, 30));
            let fields = extra_end + usize::from(u16_at(head, 32));
            let Some(next) = rest.get(fields..) else {
                return Ok(record_directory(sink, Handling::Incomplete));
            };
            directory = next;
            // Metadata follows physical headers. Extraction retains its declared count bound.
            if !valid_record || visited > count || (max_files != 0 && records.len() >= max_files) {
                continue;
            }
            if zip64_end.is_some() || (max_files != 0 && count >= max_files) {
                // Empty compressed spans and ZIP64 sentinels consume no directory slot.
                if zip64_end.is_some() && offset == u32::MAX {
                    continue;
                }
                if let Some(local) = bytes
                    .get(offset as usize..directory_offset)
                    .and_then(|b| b.get(..30))
                    && local.starts_with(LOCAL)
                {
                    let compressed = if u16_at(local, 6) & 8 == 0 {
                        u32_at(local, 18)
                    } else {
                        sizes.0
                    };
                    if compressed == 0 || (zip64_end.is_some() && compressed == u32::MAX) {
                        continue;
                    }
                }
            }
            let checksum = (zip64_end.is_none()
                && (checksum.flags & 8 == 0
                    || classic_extra_fields(&rest[extra_start..extra_end])))
            .then_some(checksum);
            records.push(CentralRecord {
                key: (offset, sizes),
                checksum,
            });
            if !metadata {
                catalogued = records.len();
            }
        }
        // Stock records the directory cap before trying the collected members.
        let capped = max_files != 0 && catalogued == max_files;
        if capped {
            sink.record_file_limit();
        }
        if visited > count
            || (visited == count
                && !directory.starts_with(END)
                && zip64_end != Some(bytes.len() - directory.len()))
        {
            return Ok(record_directory(sink, Handling::Incomplete));
        }
        // Trust the overlap decision only within the reference address range and directory.
        if u32::try_from(bytes.len()).is_err()
            || stock_directory(bytes, sink)? != Some(directory_offset)
        {
            return Ok(record_directory(sink, Handling::Incomplete));
        }
        let retained = records.len();
        let catalog_complete = !capped && visited == count && retained == count;
        let outcome = if catalog_complete {
            Handling::Complete
        } else {
            Handling::Incomplete
        };
        record_directory(sink, outcome);
        // Stock checks its member index for overlaps before it extracts any member.
        match overlap(bytes, &records, &mut || sink.check())? {
            Overlap::Within => {}
            // At the file cap, alert only if stock indexes every collected record. Stock
            // leaves out a last record whose name ends at the end of the object.
            Overlap::Exceeded { indexed_all }
                if zip64_end.is_none()
                    && (max_files == 0
                        || records.len() < max_files
                        || (indexed_all && !directory.is_empty())) =>
            {
                if sink.heuristic_alerts()
                    && sink.report_heuristic("Heuristics.Zip.OverlappingFiles")
                {
                    return Ok(Handling::Stopped);
                }
                return Ok(Handling::Complete);
            }
            // Stock might refuse the archive. Never report a member before that check.
            Overlap::Exceeded { .. } | Overlap::Undetermined => return Ok(Handling::Incomplete),
        }
        records.sort_unstable_by_key(|record| record.key);
        records.dedup_by(|duplicate, retained| {
            if duplicate.key != retained.key {
                return false;
            }
            if duplicate.checksum != retained.checksum {
                retained.checksum = None;
            }
            true
        });
        let attempted = records.len();
        let track_unpack = metadata && attempted >= 4;
        let mut completed = 0;
        let mut unpacked = 0;
        let mut last_end = 0;
        for record in records {
            sink.check()?;
            let offset = record.key.0 as usize;
            let Some(data) = bytes.get(offset..directory_offset) else {
                return Ok(Handling::Incomplete);
            };
            let Some(mut entry) = Entry::parse(data, Some(record)) else {
                return Ok(Handling::Incomplete);
            };
            if offset < last_end {
                return Ok(Handling::Incomplete);
            }
            last_end = offset + entry.consumed;
            entry.office = sink.office_zip_header(Some(record.key.0), entry.flags & 8 != 0);
            let status = if track_unpack {
                entry.visit_counted(sink, &mut unpacked)?
            } else {
                entry.visit(sink, false)?
            };
            match status {
                Handling::Complete => completed += 1,
                Handling::Stopped => {
                    // A primary child can win before the catalog ends. A retry or duplicate
                    // leaves the prefix uncertain even if that child matched.
                    if catalog_complete && attempted == retained && sink.recorded_limit().is_none()
                    {
                        *receipt = Handling::Stopped;
                    }
                    return Ok(Handling::Complete);
                }
                other => return Ok(other),
            }
        }
        if track_unpack && unpacked != 0 && unpacked <= attempted / 4 {
            return retry_local(bytes, unpacked, sink);
        }
        if catalog_complete && completed == retained {
            *receipt = Handling::Complete;
        }
    } else {
        // In 1.4.3 the local-header retry requires a previously extracted directory entry.
        // An archive missing its entire directory therefore produces no child.
        record_directory(sink, Handling::Incomplete);
    }
    Ok(Handling::Complete)
}

fn record_directory(sink: &mut dyn ChildSink, handling: Handling) -> Handling {
    sink.record_native_handling(Stage::ZipDirectory, handling);
    handling
}

fn retry_local(
    mut bytes: &[u8],
    mut unpacked: usize,
    sink: &mut dyn ChildSink,
) -> io::Result<Handling> {
    let mut position = 1;
    while bytes.starts_with(LOCAL) {
        sink.check()?;
        if matches!(
            local_metadata(bytes, position, None, sink)?,
            MetadataEntry::Stopped
        ) {
            return Ok(Handling::Stopped);
        }
        let Some(head) = bytes.get(..30) else { break };
        if u16_at(head, 6) & (8 | 0x2000) != 0 {
            // Stock checks the filename before stopping at masked or descriptor-only headers.
            break;
        }
        let Some(entry) = Entry::parse(bytes, None) else {
            return Ok(Handling::Incomplete);
        };
        match entry.visit_counted(sink, &mut unpacked)? {
            Handling::Complete => (),
            Handling::Stopped => return Ok(Handling::Complete),
            other => return Ok(other),
        }
        bytes = &bytes[entry.consumed..];
        position += 1;
    }
    Ok(Handling::Complete)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlap_checks_cancellation_around_sort() {
        for stop_at in [1, 2] {
            let mut calls = 0;
            let result = overlap(b"", &[], &mut || {
                calls += 1;
                if calls == stop_at {
                    Err(io::Error::from(io::ErrorKind::TimedOut))
                } else {
                    Ok(())
                }
            });
            assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::TimedOut));
        }
    }
}
