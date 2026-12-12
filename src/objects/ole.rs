//! Extract ordinary compound-file streams and native Package attachments.
use super::{ChildSink, Handling, Limit, Stage, StageOutcome};
use cfb::CompoundFile;
use directory::{Inventory, Stream};
use input::Input;
use md5::{Digest, Md5};
use std::io::{self, BufRead, BufReader, Cursor, Read, Seek};

mod directory;
mod drawing;
mod hwp;
mod input;
mod mso;
mod office;
mod powerpoint;
mod temporary;
type Document<'a> = CompoundFile<Cursor<&'a [u8]>>;

fn native(name: &str) -> bool {
    name.eq_ignore_ascii_case("\x01Ole10Native") || name.eq_ignore_ascii_case("_1_ole10native")
}

fn named(entry: &Stream, names: &[&str]) -> bool {
    names.iter().any(|n| entry.name.eq_ignore_ascii_case(n))
}

fn size(input: &mut dyn Read) -> io::Result<u32> {
    let mut bytes = [0; 4];
    input.read_exact(&mut bytes).map_err(input::mark)?;
    Ok(u32::from_le_bytes(bytes))
}

fn skip_name(input: &mut dyn BufRead, sink: &mut dyn ChildSink) -> io::Result<bool> {
    loop {
        sink.check()?;
        let buf = input.fill_buf()?;
        if buf.is_empty() {
            return Ok(false);
        }
        if let Some(pos) = buf.iter().position(|&b| b == 0) {
            input.consume(pos + 1);
            return Ok(true);
        }
        let n = buf.len();
        input.consume(n);
    }
}

fn visit_child(
    mut input: io::Take<impl Read>,
    declared_size: u64,
    filename: Option<&[u8]>,
    stage: Stage,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    let remaining = input.limit();
    let files_scanned = sink.files_scanned();
    let stopped = sink.child(&mut input, None, filename)?;
    let outcome = if stopped {
        StageOutcome::Stopped
    } else if remaining - input.limit() == declared_size && sink.files_scanned() > files_scanned {
        StageOutcome::Returned
    } else {
        StageOutcome::Incomplete
    };
    sink.record_native_stage(stage, outcome);
    Ok(stopped)
}

fn payload(stream: Input, sink: &mut dyn ChildSink) -> io::Result<bool> {
    let total = stream.len();
    let mut input = BufReader::new(stream);
    if total < 4 {
        sink.record_native_stage(Stage::OleNativePayload, StageOutcome::Incomplete);
        return Ok(false);
    }
    let mut n = size(&mut input)?;
    if u64::from(n) <= total - 4 {
        let mut scratch = [0; 8];
        input.read_exact(&mut scratch[..2]).map_err(input::mark)?;
        if !skip_name(&mut input, sink)? || !skip_name(&mut input, sink)? {
            sink.record_native_stage(Stage::OleNativePayload, StageOutcome::Incomplete);
            return Ok(false);
        }
        input.read_exact(&mut scratch).map_err(input::mark)?;
        if !skip_name(&mut input, sink)? {
            sink.record_native_stage(Stage::OleNativePayload, StageOutcome::Incomplete);
            return Ok(false);
        }
        n = size(&mut input)?;
    }
    let declared_size = u64::from(n);
    let mut bytes = declared_size.min(total - input.stream_position()?);
    let short_copy = bytes < declared_size;
    if short_copy {
        // Stock writes a block only after reading all of its requested bytes.
        const COPY_BLOCK: u64 = 8192;
        bytes -= bytes % COPY_BLOCK;
        sink.record_handler_omission();
    }
    if bytes <= 5 || sink.skip_declared_size(bytes) {
        let outcome = if bytes <= 5 && bytes == declared_size {
            StageOutcome::Unrecognized
        } else {
            StageOutcome::Incomplete
        };
        sink.record_native_stage(Stage::OleNativePayload, outcome);
        return Ok(false);
    }
    if short_copy {
        let stopped = sink.child(&mut input.take(bytes), None, None)?;
        sink.record_native_stage(Stage::OleNativePayload, StageOutcome::Incomplete);
        return Ok(stopped);
    }
    visit_child(
        input.take(bytes),
        declared_size,
        None,
        Stage::OleNativePayload,
        sink,
    )
}

fn raw(
    doc: &mut Document,
    directory: &Inventory,
    entry: &Stream,
    filename: Option<&[u8]>,
    sink: &mut dyn ChildSink,
) -> io::Result<Option<Handling>> {
    if entry.size <= 5 {
        sink.record_native_stage(Stage::OleStream, StageOutcome::Unrecognized);
        return Ok(None);
    }
    let raw_limit = sink.size_limit(entry.size);
    // Stock can inspect an MSO wrapper when it fits either of the source size limits.
    let probe_mso = filename.is_none()
        && (raw_limit != Some(Limit::MaxScanSize) || entry.size <= sink.max_file_size());
    let skip_raw = |sink: &mut dyn ChildSink| {
        // A rejected temporary file ends this directory pass. The parent can still match.
        sink.skip_declared_size(entry.size);
        sink.record_native_stage(Stage::OleStream, StageOutcome::Incomplete);
        Ok(filename.map(|_| Handling::Complete))
    };
    if raw_limit.is_some() && !probe_mso {
        return skip_raw(sink);
    }
    let input = Input::open(doc, directory, entry).and_then(|mut stream| {
        let declared_size = if probe_mso {
            mso::probe(&mut stream)?
        } else {
            None
        };
        Ok((stream, declared_size))
    });
    if raw_limit.is_some() && input.as_ref().is_err_and(input::malformed) {
        return skip_raw(sink);
    }
    let (stream, declared_size) = input.inspect_err(|error| {
        if input::malformed(error) {
            sink.record_native_stage(Stage::OleStream, StageOutcome::Incomplete);
        }
    })?;
    if let Some(declared_size) = declared_size {
        return mso::scan(stream, entry.size, declared_size, sink)
            .inspect_err(|error| {
                if input::malformed(error) {
                    sink.record_native_stage(Stage::OleMso, StageOutcome::Incomplete);
                }
            })
            .map(|stopped| stopped.then_some(Handling::Stopped));
    }
    if raw_limit.is_some() {
        return skip_raw(sink);
    }
    // Measure consumption without changing read sizes for the CFB reader.
    let stopped = visit_child(
        stream.take(u64::MAX),
        entry.size,
        filename,
        Stage::OleStream,
        sink,
    )
    .inspect_err(|error| {
        if input::malformed(error) {
            sink.record_native_stage(Stage::OleStream, StageOutcome::Incomplete);
        }
    })?;
    Ok(stopped.then_some(Handling::Stopped))
}

// Stock scans the temporary stream files under their hashed names on the Package path.
fn normalized_name(name: &str) -> Option<String> {
    let mut result = String::new();
    for b in name.bytes() {
        match b {
            1..=9 => result.push_str(&format!("_{b}_")),
            32..=126 => result.push(char::from(b.to_ascii_lowercase())),
            _ => return None,
        }
    }
    Some(result)
}

fn temp_name(normalized: &str, count: usize) -> String {
    let mut digest: String = Md5::digest(normalized)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    digest.push_str(&format!("_{count}"));
    digest
}

fn native_payload(
    doc: &mut Document,
    directory: &Inventory,
    entry: &Stream,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    let stream = Input::open(doc, directory, entry).inspect_err(|error| {
        if input::malformed(error) {
            sink.record_native_stage(Stage::OleNativePayload, StageOutcome::Incomplete);
        }
    })?;
    match payload(stream, sink) {
        Err(error) if input::malformed(&error) => {
            sink.record_native_stage(Stage::OleNativePayload, StageOutcome::Incomplete);
            if error.kind() == io::ErrorKind::UnexpectedEof {
                Ok(false)
            } else {
                Err(error)
            }
        }
        result => result,
    }
}

fn visit(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    // A container that consumed the last scan byte does not enter the OLE passes.
    if sink.remaining() == 0 {
        sink.record_handler_omission();
        sink.record_native_stage(Stage::OleInventory, StageOutcome::Incomplete);
        sink.record_native_stage(Stage::OleVbaEligibility, StageOutcome::Incomplete);
        return Ok(Handling::Complete);
    }
    let inventory = Inventory::read(bytes, sink).inspect_err(|_| {
        sink.record_native_stage(Stage::OleVbaEligibility, StageOutcome::Incomplete);
    })?;
    sink.record_native_stage(
        Stage::OleInventory,
        if inventory
            .as_ref()
            .is_some_and(|directory| directory.complete)
        {
            StageOutcome::Returned
        } else {
            StageOutcome::Incomplete
        },
    );
    let Some(directory) = inventory else {
        sink.record_native_stage(Stage::OleVbaEligibility, StageOutcome::Incomplete);
        return Ok(Handling::Incomplete);
    };
    let open: io::Result<_> = (|| {
        sink.check()?;
        let doc = cfb::OpenOptions::new()
            .strict()
            .max_buffer_size(8192)
            .open_with(Cursor::new(bytes))
            .map_err(input::mark)?;
        sink.check()?;
        Ok(doc)
    })();
    let mut doc = open.inspect_err(|_| {
        sink.record_native_stage(Stage::OleVbaEligibility, StageOutcome::Incomplete);
    })?;
    if directory
        .streams
        .iter()
        .any(|e| named(e, &["encryptioninfo", "encryptedpackage"]))
    {
        sink.record_native_stage(Stage::OleVbaEligibility, StageOutcome::Incomplete);
        return Ok(Handling::Incomplete);
    }
    let temporary_pass = directory.streams.iter().any(|e| {
        native(&e.name) || named(e, &["_vba_project", "worddocument", "powerpoint document"])
    });
    // Stock compares each stream's normalized property name during its first directory pass.
    let vba_excluded = !temporary_pass
        && directory.complete
        && directory.streams.iter().all(|entry| {
            entry
                .name
                .bytes()
                .all(|byte| matches!(byte, 1..=9 | 32..=126))
        });
    sink.record_native_stage(
        Stage::OleVbaEligibility,
        if vba_excluded {
            StageOutcome::Unrecognized
        } else {
            StageOutcome::Incomplete
        },
    );
    if let Some(flags) = hwp::header(&mut doc, &directory, sink)? {
        if temporary_pass {
            return Ok(Handling::Incomplete);
        }
        for _ in directory
            .streams
            .iter()
            .filter(|entry| office::is_workbook(entry))
        {
            sink.record_native_stage(Stage::OleWorkbookSurvey, StageOutcome::Incomplete);
        }
        return hwp::scan(&mut doc, &directory, flags, sink);
    }
    if temporary_pass {
        // Root Package attachments precede the Office-specific passes.
        for entry in directory
            .streams
            .iter()
            .rev()
            .filter(|e| e.depth == 1 && native(&e.name))
        {
            if native_payload(&mut doc, &directory, entry, sink)? {
                return Ok(Handling::Stopped);
            }
        }
    }
    let mut pictures = false;
    for entry in &directory.streams {
        if temporary_pass && named(entry, &["_vba_project", "dir"]) {
            return Ok(Handling::Incomplete);
        }
        let kind = office::kind(&mut doc, &directory, entry, sink)?;
        sink.record_native_stage(
            Stage::OleOfficeKind,
            if matches!(&kind, office::Kind::Unsupported) {
                StageOutcome::Incomplete
            } else {
                StageOutcome::Returned
            },
        );
        match kind {
            office::Kind::Ordinary => {}
            office::Kind::Pictures => pictures = true,
            office::Kind::Unsupported => return Ok(Handling::Incomplete),
        }
    }
    if !temporary_pass {
        if pictures {
            let result = temporary::workbooks(&mut doc, &directory, sink)?;
            sink.record_native_handling(Stage::OleWorkbookPass, result);
            return Ok(result);
        }
        for (preceding, entry) in directory.streams.iter().enumerate() {
            sink.check()?;
            if sink.ole_directory_limit(entry.depth, preceding) {
                sink.record_native_stage(Stage::OleStream, StageOutcome::Incomplete);
                break;
            }
            if let Some(result) = raw(&mut doc, &directory, entry, None, sink)? {
                return Ok(result);
            }
        }
        return Ok(Handling::Complete);
    }
    if pictures {
        let result = temporary::scan(&mut doc, &directory, true, sink)?;
        sink.record_native_handling(Stage::OleTemporaryPass, result);
        return Ok(result);
    }
    let mut candidates = directory
        .streams
        .iter()
        .enumerate()
        .filter(|(_, e)| e.size > 5);
    let Some((index, entry)) = candidates.next() else {
        return Ok(Handling::Complete);
    };
    if candidates.next().is_some() {
        let result = temporary::scan(&mut doc, &directory, false, sink)?;
        sink.record_native_handling(Stage::OleTemporaryPass, result);
        return Ok(result);
    }
    let Some(normalized) = normalized_name(&entry.name) else {
        return Ok(Handling::Incomplete);
    };
    let count = directory.streams[..index]
        .iter()
        .filter(|e| normalized_name(&e.name).as_ref() == Some(&normalized))
        .count()
        + 1;
    let name = temp_name(&normalized, count);
    // Each enclosing storage performs a recursive raw pass before descending into its children.
    for level in 1..=entry.depth {
        sink.check()?;
        if level > 1
            && level == entry.depth
            && native(&entry.name)
            && native_payload(&mut doc, &directory, entry, sink)?
        {
            return Ok(Handling::Stopped);
        }
        if level == entry.depth
            && named(entry, &["powerpoint document"])
            && let Some(result) = powerpoint::scan(&mut doc, &directory, entry, sink)?
        {
            return Ok(result);
        }
        if let Some(result) = raw(&mut doc, &directory, entry, Some(name.as_bytes()), sink)? {
            return Ok(result);
        }
    }
    Ok(Handling::Complete)
}

pub(super) fn extract(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    match visit(bytes, sink) {
        Err(e) if input::malformed(&e) => Ok(Handling::Incomplete),
        result => result,
    }
}

pub(super) fn wrapped(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let Some(cfb) = bytes.get(4..) else {
        return Ok(Handling::Complete);
    };
    Ok(if sink.child_bytes(cfb, None)? {
        Handling::Stopped
    } else {
        Handling::Complete
    })
}
