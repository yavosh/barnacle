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

// The reference lowercases printable ASCII. It expands control 1 to "_1_".
// Other escaped UTF-16 units, including MSI names, cannot occur in these selectors.
// Their escapes contain a different digit or three letters from a through p.
fn selects_temporary(entry: &Stream) -> bool {
    native(&entry.name)
        || named(
            entry,
            &["_vba_project", "worddocument", "powerpoint document"],
        )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Prefix {
    Unknown,
    OnTheFly,
    Workbook,
    Office,
    Package,
    PackageEmpty,
    PackageReturned,
    PowerPoint,
}

impl Prefix {
    fn select(directory: &Inventory, bytes: &[u8], verified: bool, temporary: bool) -> Self {
        let streams = &directory.streams;
        if !verified || streams.iter().any(|e| named(e, &["fileheader"])) {
            return Self::Unknown;
        }
        // With Package and PowerPoint excluded, only Word or a project
        // stream can have selected the temporary pass.
        if temporary
            && !streams
                .iter()
                .any(|e| native(&e.name) || named(e, &["powerpoint document"]))
        {
            return if directory.plain_root_streams(bytes) && !directory::possible_encryption(bytes)
            {
                Self::Office
            } else {
                Self::Unknown
            };
        }
        if streams.iter().any(office::is_workbook) {
            return if temporary {
                Self::Unknown
            } else {
                Self::Workbook
            };
        }
        if !temporary {
            return Self::OnTheFly;
        }
        let mut packages = streams.iter().filter(|e| native(&e.name));
        let package = packages.next();
        if packages.next().is_some() {
            return Self::Unknown;
        }
        // A single root Package runs before VBA and presentation processing.
        if package.is_some_and(|e| e.depth == 1) {
            return Self::Package;
        }
        let mut presentations = streams
            .iter()
            .filter(|e| named(e, &["powerpoint document"]));
        if let Some(presentation) = presentations.next() {
            return if package.is_none() && presentation.depth == 1 && presentations.next().is_none()
            {
                Self::PowerPoint
            } else {
                Self::Unknown
            };
        }
        // All folders must be ancestors of the Package. This excludes sibling traversal order.
        let folders = directory.members.len() - streams.len();
        if package.is_some_and(|e| e.depth == folders + 1) && streams.iter().all(|e| e.size > 5) {
            Self::Package
        } else {
            Self::Unknown
        }
    }

    fn plain_temporary(self) -> bool {
        matches!(
            self,
            Self::Office | Self::PackageEmpty | Self::PackageReturned
        )
    }

    fn record_temporary(
        self,
        directory: &Inventory,
        before: usize,
        outcome: StageOutcome,
        sink: &mut dyn ChildSink,
    ) {
        let expected = directory.streams.len() + usize::from(self == Self::PackageReturned);
        if self.plain_temporary()
            && sink.recorded_limit().is_none()
            && sink.files_scanned().checked_sub(before) == Some(expected)
        {
            sink.record_native_stage(Stage::OlePrecedence, outcome);
            // The one-stream shortcut does not call the directory scanner.
            if outcome == StageOutcome::Stopped && directory.streams.len() == 1 {
                sink.record_native_stage(Stage::OleTemporaryPass, outcome);
            }
        }
    }

    fn record(self, sink: &mut dyn ChildSink) {
        if self != Self::Unknown && sink.recorded_limit().is_none() {
            sink.record_native_stage(Stage::OlePrecedence, StageOutcome::Stopped);
        }
    }
}

// handler_enum surveys BIFF before the temporary readers. The project
// reader precedes WordBasic. The caller handles the directory reader last.
fn office_entries(streams: &[Stream], ordered: bool) -> impl Iterator<Item = &Stream> {
    let early = if ordered { streams } else { &[] };
    let books = early.iter().filter(|e| office::is_workbook(e));
    let projects = early.iter().filter(|e| named(e, &["_vba_project"]));
    let words = early.iter().filter(|e| named(e, &["worddocument"]));
    let remaining = streams.iter().filter(move |e| {
        !ordered || !office::is_workbook(e) && !named(e, &["_vba_project", "worddocument"])
    });
    books.chain(projects).chain(words).chain(remaining)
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
    prefix: &mut Prefix,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    let remaining = input.limit();
    let files_scanned = sink.files_scanned();
    let stopped = sink.child(&mut input, None, filename)?;
    let outcome =
        if remaining - input.limit() != declared_size || sink.files_scanned() == files_scanned {
            *prefix = Prefix::Unknown;
            StageOutcome::Incomplete
        } else if stopped {
            StageOutcome::Stopped
        } else {
            StageOutcome::Returned
        };
    sink.record_native_stage(stage, outcome);
    if stopped
        && matches!(
            (*prefix, stage, filename),
            (Prefix::OnTheFly, Stage::OleStream, None)
                | (Prefix::Package, Stage::OleNativePayload, None)
        )
    {
        prefix.record(sink);
    }
    Ok(stopped)
}

const COPY_BLOCK: usize = 8192;

// Stock writes only full requests. Verify the discarded tail and EOF before
// visiting the retained blocks, including when the first request was short.
fn short_payload(
    mut input: BufReader<Input<'_>>,
    retained: u64,
    tail: usize,
    prefix: &mut Prefix,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    let child = if retained == 0 {
        None
    } else {
        let mut blocks = input.by_ref().take(retained);
        let snapshot = sink.read_child(&mut blocks)?;
        if snapshot.is_none() || blocks.limit() != 0 {
            sink.record_handler_omission();
            sink.record_native_stage(Stage::OleNativePayload, StageOutcome::Incomplete);
            return Ok(false);
        }
        snapshot
    };
    sink.check()?;
    let mut scratch = [0; COPY_BLOCK];
    input
        .read_exact(&mut scratch[..tail])
        .map_err(input::mark)?;
    if !input.fill_buf()?.is_empty() {
        sink.record_handler_omission();
        sink.record_native_stage(Stage::OleNativePayload, StageOutcome::Incomplete);
        return Ok(false);
    }
    let Some(child) = child else {
        sink.record_native_stage(Stage::OlePackageShortCopy, StageOutcome::Unrecognized);
        sink.record_native_stage(Stage::OleNativePayload, StageOutcome::Unrecognized);
        *prefix = Prefix::PackageEmpty;
        return Ok(false);
    };
    sink.record_native_stage(Stage::OlePackageShortCopy, StageOutcome::Returned);
    let before = sink.files_scanned();
    let stopped = sink.visit_snapshot(child, None, None)?;
    if sink.recorded_limit().is_some() || sink.files_scanned().checked_sub(before) != Some(1) {
        sink.record_handler_omission();
        sink.record_native_stage(Stage::OleNativePayload, StageOutcome::Incomplete);
    } else if stopped {
        sink.record_native_stage(Stage::OleNativePayload, StageOutcome::Stopped);
        prefix.record(sink);
    } else {
        sink.record_native_stage(Stage::OleNativePayload, StageOutcome::Returned);
        *prefix = Prefix::PackageReturned;
    }
    Ok(stopped)
}

fn payload(
    stream: Input,
    single_root: bool,
    prefix: &mut Prefix,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    let total = stream.len();
    let mut input = BufReader::new(stream);
    if total < 4 {
        sink.record_native_stage(Stage::OleNativePayload, StageOutcome::Incomplete);
        return Ok(false);
    }
    let mut n = size(&mut input)?;
    let framed = u64::from(n) == total - 4;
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
    let available = total - input.stream_position()?;
    let mut bytes = declared_size.min(available);
    let short_copy = bytes < declared_size;
    if short_copy {
        let tail = bytes % COPY_BLOCK as u64;
        bytes -= tail;
        if single_root
            && framed
            && *prefix == Prefix::Package
            && sink.recorded_limit().is_none()
            && sink.child_limit().is_none()
            && sink
                .size_limit(if bytes == 0 { total } else { bytes })
                .is_none()
        {
            return short_payload(input, bytes, tail as usize, prefix, sink)
                .inspect_err(|_| sink.record_handler_omission());
        }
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
    let stopped = visit_child(
        input.take(bytes),
        declared_size,
        None,
        Stage::OleNativePayload,
        prefix,
        sink,
    )?;
    // Require both size fields to account for all bytes, including the parsed header.
    if !stopped && *prefix == Prefix::Package && framed && declared_size == available {
        *prefix = Prefix::PackageReturned;
    }
    Ok(stopped)
}

fn raw(
    doc: &mut Document,
    directory: &Inventory,
    entry: &Stream,
    filename: Option<&[u8]>,
    prefix: &mut Prefix,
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
            // Temporary files stay raw. Do not qualify MSO wrappers as plain streams.
            if prefix.plain_temporary() && mso::probe(&mut stream)?.is_some() {
                *prefix = Prefix::Unknown;
                stream.rewind()?;
            }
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
        *prefix = Prefix::Unknown;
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
        prefix,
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
    single_root: bool,
    prefix: &mut Prefix,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    let stream = Input::open(doc, directory, entry).inspect_err(|error| {
        if input::malformed(error) {
            sink.record_native_stage(Stage::OleNativePayload, StageOutcome::Incomplete);
        }
    })?;
    if stream.len() != entry.size {
        *prefix = Prefix::Unknown;
    }
    match payload(stream, single_root, prefix, sink) {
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
    let temporary_pass = directory.streams.iter().any(selects_temporary);
    let verified = directory.complete
        && directory.stock_layout
        && directory
            .streams
            .iter()
            .all(|e| e.size <= sink.max_file_size() && e.size <= bytes.len() as u64);
    sink.record_native_stage(
        Stage::OleVbaEligibility,
        if !verified {
            StageOutcome::Incomplete
        } else if temporary_pass {
            StageOutcome::Returned
        } else {
            StageOutcome::Unrecognized
        },
    );
    let mut prefix = Prefix::select(&directory, bytes, verified, temporary_pass);
    if matches!(prefix, Prefix::OnTheFly | Prefix::Workbook)
        && directory::possible_encryption(bytes)
    {
        prefix = Prefix::Unknown;
    }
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
    let before = sink.files_scanned();
    if temporary_pass {
        // Root Package attachments precede the Office-specific passes.
        for entry in directory
            .streams
            .iter()
            .rev()
            .filter(|e| e.depth == 1 && native(&e.name))
        {
            let single_root = directory.streams.len() == 1
                && directory.plain_root_streams(bytes)
                && !directory::possible_encryption(bytes);
            if native_payload(&mut doc, &directory, entry, single_root, &mut prefix, sink)? {
                return Ok(Handling::Stopped);
            }
        }
    }
    let mut pictures = None;
    let plain_office = prefix == Prefix::Office;
    let vba_directory = if (plain_office || directory.streams.len() == 2)
        && directory
            .streams
            .iter()
            .any(|e| named(e, &["worddocument", "_vba_project"]))
    {
        directory.streams.iter().find(|e| named(e, &["dir"]))
    } else {
        None
    };
    for entry in office_entries(&directory.streams, plain_office) {
        if vba_directory.is_some() && named(entry, &["dir"]) {
            continue;
        }
        if temporary_pass && named(entry, &["_vba_project", "dir"]) {
            let excluded = prefix == Prefix::Office
                && named(entry, &["_vba_project"])
                && office::plain_project(&mut doc, &directory, entry, sink).inspect_err(|_| {
                    sink.record_native_stage(Stage::OleVbaProject, StageOutcome::Incomplete);
                })?;
            if !excluded {
                sink.record_native_stage(Stage::OleVbaProject, StageOutcome::Incomplete);
                return Ok(Handling::Incomplete);
            }
            sink.record_native_stage(Stage::OleVbaProject, StageOutcome::Unrecognized);
            sink.record_native_stage(Stage::OleOfficeKind, StageOutcome::Unrecognized);
            continue;
        }
        let kind = office::kind(&mut doc, &directory, entry, sink)?;
        if prefix == Prefix::Office && matches!(kind, office::Kind::ModernWord { excluded: true }) {
            sink.record_native_stage(Stage::OleWordBasic, StageOutcome::Unrecognized);
            sink.record_native_stage(Stage::OleOfficeKind, StageOutcome::Unrecognized);
            continue;
        }
        if prefix == Prefix::Office && office::is_workbook(entry) {
            if matches!(kind, office::Kind::Ordinary) {
                sink.record_native_stage(Stage::OleTemporaryWorkbook, StageOutcome::Returned);
            } else {
                prefix = Prefix::Unknown;
            }
        }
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
            office::Kind::Unverified => prefix = Prefix::Unknown,
            office::Kind::ModernWord { .. } => {
                // Preserve the existing nested Package stop path.
                if prefix.plain_temporary() {
                    prefix = Prefix::Unknown;
                }
            }
            office::Kind::Pictures { verified } => pictures = Some(verified),
            office::Kind::Unsupported => return Ok(Handling::Incomplete),
        }
    }
    if let Some(entry) = vba_directory {
        let excluded = prefix == Prefix::Office
            && office::directory_reader_excluded(&mut doc, &directory, entry, sink).inspect_err(
                |_| {
                    sink.record_native_stage(Stage::OleVbaDirectory, StageOutcome::Incomplete);
                },
            )?;
        if !excluded {
            sink.record_native_stage(Stage::OleVbaDirectory, StageOutcome::Incomplete);
            return Ok(Handling::Incomplete);
        }
        sink.record_native_stage(Stage::OleVbaDirectory, StageOutcome::Unrecognized);
        sink.record_native_stage(Stage::OleOfficeKind, StageOutcome::Unrecognized);
    }
    if !temporary_pass {
        if let Some(verified) = pictures {
            let mut proven = false;
            let result = if verified
                && prefix == Prefix::Workbook
                && let [entry] = directory.streams.as_slice()
                && named(entry, &["workbook"])
                && directory.plain_root_streams(bytes)
            {
                let input = Input::open(&mut doc, &directory, entry)?;
                drawing::scan(input, sink, Some(&mut proven))?.unwrap_or(Handling::Complete)
            } else {
                temporary::workbooks(&mut doc, &directory, sink)?
            };
            sink.record_native_handling(Stage::OleWorkbookPass, result);
            if proven && sink.recorded_limit().is_none() {
                sink.record_native_handling(Stage::OlePrecedence, result);
            }
            return Ok(result);
        }
        for (preceding, entry) in directory.streams.iter().enumerate() {
            sink.check()?;
            if sink.ole_directory_limit(entry.depth, preceding) {
                sink.record_native_stage(Stage::OleStream, StageOutcome::Incomplete);
                return Ok(Handling::Complete);
            }
            if let Some(result) = raw(&mut doc, &directory, entry, None, &mut prefix, sink)? {
                if result == Handling::Stopped
                    && prefix == Prefix::Workbook
                    && directory.plain_root_streams(bytes)
                    && sink.files_scanned().checked_sub(before) == Some(preceding + 1)
                {
                    prefix.record(sink);
                }
                return Ok(result);
            }
        }
        // Each stream must admit exactly one child. The daemon checks its returned receipt.
        if matches!(prefix, Prefix::OnTheFly | Prefix::Workbook)
            && sink.recorded_limit().is_none()
            && sink.files_scanned().checked_sub(before) == Some(directory.streams.len())
            && directory.plain_root_streams(bytes)
        {
            sink.record_native_stage(Stage::OlePrecedence, StageOutcome::Returned);
        }
        return Ok(Handling::Complete);
    }
    if pictures.is_some() {
        prefix = Prefix::Unknown;
        let result = temporary::scan(&mut doc, &directory, true, &mut prefix, sink)?;
        sink.record_native_handling(Stage::OleTemporaryPass, result);
        return Ok(result);
    }
    // A verified temporary pass covers only root streams with no presentation pass.
    if prefix.plain_temporary()
        && (!directory.plain_root_streams(bytes)
            || directory
                .streams
                .iter()
                .any(|e| named(e, &["powerpoint document"])))
    {
        prefix = Prefix::Unknown;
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
        // A replay candidate must account for the earlier Package attachment too.
        if prefix == Prefix::PackageReturned && sink.files_scanned().checked_sub(before) != Some(1)
        {
            prefix = Prefix::Unknown;
        }
        let eligible = prefix.plain_temporary();
        let result = temporary::scan(&mut doc, &directory, false, &mut prefix, sink)?;
        if eligible && result == Handling::Stopped {
            prefix.record_temporary(&directory, before, StageOutcome::Stopped, sink);
        }
        sink.record_native_handling(Stage::OleTemporaryPass, result);
        if eligible && result == Handling::Complete {
            prefix.record_temporary(&directory, before, StageOutcome::Returned, sink);
        }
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
            && native_payload(&mut doc, &directory, entry, false, &mut prefix, sink)?
        {
            return Ok(Handling::Stopped);
        }
        if level == entry.depth
            && named(entry, &["powerpoint document"])
            && let Some(result) = powerpoint::scan(&mut doc, &directory, entry, prefix, sink)?
        {
            return Ok(result);
        }
        if let Some(result) = raw(
            &mut doc,
            &directory,
            entry,
            Some(name.as_bytes()),
            &mut prefix,
            sink,
        )? {
            // This shortcut can qualify only the sole root stream.
            if result == Handling::Stopped && directory.streams.len() == 1 && entry.depth == 1 {
                prefix.record_temporary(&directory, before, StageOutcome::Stopped, sink);
            }
            return Ok(result);
        }
    }
    if directory.streams.len() == 1 && entry.depth == 1 {
        prefix.record_temporary(&directory, before, StageOutcome::Returned, sink);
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
