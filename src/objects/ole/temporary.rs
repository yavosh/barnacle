//! Match the directory order of the Office-specific extractor on the configured scratch filesystem.
use super::directory::{Inventory, Member};
use super::{
    ChildSink, Document, Handling, Prefix, native, native_payload, normalized_name, raw, temp_name,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;

struct Layout {
    files: HashMap<String, usize>,
    native: HashMap<usize, Vec<usize>>,
    presentations: HashMap<usize, usize>,
    workbooks: HashMap<usize, usize>,
    folders: HashMap<String, usize>,
    unique_names: bool,
}

impl Layout {
    fn create(
        root: &Path,
        directory: &Inventory,
        pictures: bool,
        sink: &mut dyn ChildSink,
    ) -> io::Result<Option<Self>> {
        let mut layout = Self {
            files: HashMap::new(),
            native: HashMap::new(),
            presentations: HashMap::new(),
            workbooks: HashMap::new(),
            folders: HashMap::new(),
            unique_names: true,
        };
        let mut counts = HashMap::new();
        // The names and insertion order affect readdir. File contents stay in the source CFB.
        for &member in &directory.members {
            sink.check()?;
            match member {
                Member::Folder(id) => {
                    let path = directory.temporary_path(id);
                    fs::create_dir(root.join(&path))?;
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .expect("numeric storage name");
                    layout.folders.insert(name.to_owned(), id);
                }
                Member::File(id) => {
                    let entry = &directory.streams[id];
                    let Some(normalized) = normalized_name(&entry.name) else {
                        return Ok(None);
                    };
                    let count = counts.entry(normalized.clone()).or_insert(0);
                    *count += 1;
                    layout.unique_names &= *count == 1;
                    let name = temp_name(&normalized, *count);
                    fs::File::create_new(
                        root.join(directory.temporary_path(entry.parent))
                            .join(&name),
                    )?;
                    layout.files.insert(name, id);
                    if entry.name.eq_ignore_ascii_case("powerpoint document") {
                        layout.presentations.insert(entry.parent, id);
                    }
                    if pictures && entry.name.eq_ignore_ascii_case("workbook") {
                        layout.workbooks.insert(entry.parent, id);
                    }
                    if native(&entry.name) {
                        layout.native.entry(entry.parent).or_default().push(id);
                    }
                }
            }
        }
        Ok(Some(layout))
    }

    fn raw_walk(
        &self,
        path: &Path,
        doc: &mut Document,
        directory: &Inventory,
        prefix: &mut Prefix,
        seen: &mut HashSet<usize>,
        sink: &mut dyn ChildSink,
    ) -> io::Result<Option<Handling>> {
        let target = if prefix.plain_temporary() {
            sink.ole_last_stream()
        } else {
            None
        };
        if target.is_some_and(|id| id >= directory.streams.len()) {
            return Ok(Some(Handling::Incomplete));
        }
        let before = sink.files_scanned();
        let mut files = fs::read_dir(path)?.fuse();
        let mut deferred = None;
        loop {
            let (name, id) = if let Some(file) = files.next() {
                sink.check()?;
                let file = file?;
                let kind = file.file_type()?;
                if !kind.is_file() && prefix.plain_temporary() {
                    *prefix = Prefix::Unknown;
                }
                if kind.is_dir() {
                    if let Some(result) =
                        self.raw_walk(&file.path(), doc, directory, prefix, seen, sink)?
                    {
                        return Ok(Some(result));
                    }
                    continue;
                }
                let Some((name, &id)) = file
                    .file_name()
                    .to_str()
                    .and_then(|n| self.files.get_key_value(n))
                else {
                    *prefix = Prefix::Unknown;
                    continue;
                };
                // On replay, count the original winner only when we actually visit it.
                if target == Some(id) {
                    if deferred.replace((name, id)).is_some() {
                        return Ok(Some(Handling::Incomplete));
                    }
                    continue;
                }
                (name, id)
            } else if let Some(entry) = deferred.take() {
                sink.check()?;
                if !prefix.plain_temporary() || seen.len() + 1 != directory.streams.len() {
                    return Ok(Some(Handling::Incomplete));
                }
                entry
            } else {
                break;
            };
            if (*prefix == Prefix::Package || prefix.plain_temporary()) && !seen.insert(id) {
                *prefix = Prefix::Unknown;
            }
            let stream = &directory.streams[id];
            if let Some(result) = raw(doc, directory, stream, Some(name.as_bytes()), prefix, sink)?
            {
                if result == Handling::Stopped
                    && prefix.plain_temporary()
                    && sink.recorded_limit().is_none()
                    && sink.files_scanned().checked_sub(before) == Some(seen.len())
                    && sink.continue_ole_replay(id, seen.len() == directory.streams.len())
                {
                    continue;
                }
                return Ok(Some(result));
            }
        }
        Ok(None)
    }

    fn visit(
        &self,
        path: &Path,
        folder: usize,
        doc: &mut Document,
        directory: &Inventory,
        prefix: &mut Prefix,
        sink: &mut dyn ChildSink,
    ) -> io::Result<Option<Handling>> {
        // The caller already compared root Package attachments before checking for Office-specific stages.
        if folder != 0
            && let Some(files) = self.native.get(&folder)
        {
            for &id in files.iter().rev() {
                if native_payload(doc, directory, &directory.streams[id], false, prefix, sink)? {
                    return Ok(Some(Handling::Stopped));
                }
            }
        }
        if let Some(&id) = self.presentations.get(&folder)
            && let Some(result) =
                super::powerpoint::scan(doc, directory, &directory.streams[id], *prefix, sink)?
        {
            return Ok(Some(result));
        }
        if let Some(&id) = self.workbooks.get(&folder)
            && let Some(result) = workbook(doc, directory, id, sink)?
        {
            return Ok(Some(result));
        }
        let mut seen = HashSet::new();
        let raw_result = self.raw_walk(path, doc, directory, prefix, &mut seen, sink)?;
        // A stop qualifies only after accounting for every expected stream.
        // In a single storage chain the folder index equals its depth.
        if (*prefix == Prefix::Package || prefix.plain_temporary())
            && directory
                .streams
                .iter()
                .enumerate()
                .any(|(id, stream)| (stream.depth > folder) != seen.contains(&id))
        {
            *prefix = Prefix::Unknown;
        }
        if raw_result.is_some() {
            return Ok(raw_result);
        }
        for entry in fs::read_dir(path)? {
            sink.check()?;
            let file = entry?;
            if file.file_type()?.is_dir()
                && let Some(&id) = file.file_name().to_str().and_then(|n| self.folders.get(n))
                && let Some(result) = self.visit(&file.path(), id, doc, directory, prefix, sink)?
            {
                return Ok(Some(result));
            }
        }
        Ok(None)
    }
}

// Every raw stream must fit in any order. Reserve one additional map for a
// transient normalized view, which can be as large as its source.
fn fits_in_any_order(directory: &Inventory, sink: &dyn ChildSink) -> bool {
    let count = directory.streams.len();
    let mut total = 0u64;
    let mut largest = 0;
    for stream in &directory.streams {
        let Some(next) = total.checked_add(stream.size) else {
            return false;
        };
        total = next;
        largest = largest.max(stream.size);
    }
    (sink.max_files() == 0 || count < sink.max_files().saturating_sub(sink.files_scanned()))
        && total
            .checked_add(largest)
            .is_some_and(|budget| budget <= sink.remaining())
}

pub(super) fn scan(
    doc: &mut Document,
    directory: &Inventory,
    pictures: bool,
    prefix: &mut Prefix,
    sink: &mut dyn ChildSink,
) -> io::Result<Handling> {
    let scratch = tempfile::tempdir_in(sink.temporary_directory())?;
    let Some(layout) = Layout::create(scratch.path(), directory, pictures, sink)? else {
        return Ok(Handling::Incomplete);
    };
    if prefix.plain_temporary()
        && (!layout.unique_names
            || layout.files.len() != directory.streams.len()
            || !fits_in_any_order(directory, sink))
    {
        *prefix = Prefix::Unknown;
    }
    Ok(layout
        .visit(scratch.path(), 0, doc, directory, prefix, sink)?
        .unwrap_or(Handling::Complete))
}

fn workbook(
    doc: &mut Document,
    directory: &Inventory,
    id: usize,
    sink: &mut dyn ChildSink,
) -> io::Result<Option<Handling>> {
    super::drawing::scan(
        super::Input::open(doc, directory, &directory.streams[id])?,
        sink,
        None,
    )
}

impl Layout {
    fn workbook_children(
        &self,
        path: &Path,
        doc: &mut Document,
        directory: &Inventory,
        sink: &mut dyn ChildSink,
    ) -> io::Result<Option<Handling>> {
        for entry in fs::read_dir(path)? {
            sink.check()?;
            let file = entry?;
            if !file.file_type()?.is_dir() {
                continue;
            }
            let name = file.file_name();
            let Some(folder) = name.to_str().and_then(|n| self.folders.get(n)) else {
                continue;
            };
            if let Some(&id) = self.workbooks.get(folder)
                && let Some(result) = workbook(doc, directory, id, sink)?
            {
                return Ok(Some(result));
            }
            if let Some(result) = self.workbook_children(&file.path(), doc, directory, sink)? {
                return Ok(Some(result));
            }
        }
        Ok(None)
    }
}

pub(super) fn workbooks(
    doc: &mut Document,
    directory: &Inventory,
    sink: &mut dyn ChildSink,
) -> io::Result<Handling> {
    // Either Book or Workbook can enable the pass. Only streams named Workbook are opened.
    let books = directory
        .streams
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.name.eq_ignore_ascii_case("workbook"));
    if let Some((id, _)) = books.clone().find(|(_, entry)| entry.depth == 1)
        && let Some(result) = workbook(doc, directory, id, sink)?
    {
        return Ok(result);
    }
    let mut nested = books.filter(|(_, entry)| entry.depth > 1);
    let Some((first, _)) = nested.next() else {
        return Ok(Handling::Complete);
    };
    if nested.next().is_none() {
        return Ok(workbook(doc, directory, first, sink)?.unwrap_or(Handling::Complete));
    }
    let scratch = tempfile::tempdir_in(sink.temporary_directory())?;
    let Some(layout) = Layout::create(scratch.path(), directory, true, sink)? else {
        return Ok(Handling::Incomplete);
    };
    Ok(layout
        .workbook_children(scratch.path(), doc, directory, sink)?
        .unwrap_or(Handling::Complete))
}
