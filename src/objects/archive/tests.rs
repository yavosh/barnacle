use super::*;
#[path = "../../../tests/common/zip_overlap.rs"]
mod zip_overlap;
use crate::objects::{Object, Options, Traversal, Verdict};
use lzma_rust2::{XzOptions, XzWriter, lzma2_get_memory_usage};
use std::io::Write;

fn scan_xz(
    bytes: &[u8],
    hard_kib: u32,
    precedence: bool,
    mut check: impl FnMut() -> io::Result<()>,
) -> io::Result<(Handling, Option<Verdict>, usize)> {
    let directory = tempfile::tempdir()?;
    let options = Options {
        heuristic_scan_precedence: precedence,
        ..Options::default()
    };
    let mut visits = 0;
    let mut matcher = |object: Object<'_>, _: &mut dyn FnMut() -> io::Result<()>| {
        visits += 1;
        assert_eq!(object.bytes, b"receipt: ordinary first archive marker");
        Ok(Verdict::Found("Receipt".into()))
    };
    let mut walk = Traversal {
        options: &options,
        early_raw: false,
        temporary_directory: directory.path(),
        section_hashes: None,
        import_hashes: None,
        certificates: None,
        metadata: None,
        phishing: None,
        file_magic: None,
        allowlist: None,
        root_hashes: None,
        allowed: false,
        parents: Vec::new(),
        root_type: None,
        encountered_types: Vec::new(),
        stage_evidence: crate::objects::StageEvidence::default(),
        allow_replay: None,
        replay_verdict: None,
        normalized_depth: 0,
        bytes_scanned: 0,
        files_scanned: 0,
        stopped: None,
        consumed_stop: false,
        skipped_object: false,
        handler_omission: false,
        first_limit: None,
        gzip_recursion_only: false,
        deferred_heuristic: None,
        last_handler_hash: [0; 16],
        pdf_hooks: None,
        pe_hooks: None,
        pe_hook_hits: Vec::new(),
        pdf_hook_hits: Vec::new(),
        matcher: &mut matcher,
        check: &mut check,
    };
    let handling = xz_with_limits(bytes, &mut walk, lzma2_get_memory_usage(4 << 10), hard_kib)?;
    Ok((handling, walk.stopped.or(walk.deferred_heuristic), visits))
}

#[test]
fn xz_replays_or_discards_provisional_output_at_the_dictionary_limit() -> io::Result<()> {
    let mut options = XzOptions::with_preset(0);
    options.lzma_options.dict_size = 4 << 10;
    let mut prefix = XzWriter::new(Vec::new(), options)?;
    prefix.write_all(b"receipt: ")?;
    let mut joined = prefix.finish()?;
    joined.extend_from_slice(include_bytes!("../../../tests/fixtures/archive-child.xz"));
    let accepts = lzma2_get_memory_usage(8 << 20);
    let refuses = lzma2_get_memory_usage(8 << 10);

    assert_eq!(
        scan_xz(&joined, accepts, false, || Ok(()))?,
        (Handling::Stopped, Some(Verdict::Found("Receipt".into())), 1)
    );
    for (precedence, expected) in [(false, Handling::Complete), (true, Handling::Stopped)] {
        assert_eq!(
            scan_xz(&joined, refuses, precedence, || Ok(()))?,
            (
                expected,
                Some(Verdict::Found("Heuristics.XZ.DicSizeLimit".into())),
                0
            )
        );
    }
    assert_eq!(
        scan_xz(&joined[..joined.len() - 4], accepts, false, || Ok(()))?,
        (Handling::Incomplete, None, 0)
    );
    for kind in [io::ErrorKind::OutOfMemory, io::ErrorKind::TimedOut] {
        let error = scan_xz(&joined, refuses, false, || {
            Err(io::Error::new(kind, "scan check"))
        })
        .unwrap_err();
        assert_eq!(error.kind(), kind);
        assert_eq!(error.to_string(), "scan check");
    }
    Ok(())
}

fn scan_zip(bytes: &[u8], options: Options) -> io::Result<(Handling, Option<Verdict>, usize)> {
    let directory = tempfile::tempdir()?;
    let mut visits = 0;
    let mut matcher = |_: Object<'_>, _: &mut dyn FnMut() -> io::Result<()>| {
        visits += 1;
        Ok(Verdict::Miss)
    };
    let mut check = || Ok(());
    let mut walk = Traversal {
        options: &options,
        early_raw: false,
        temporary_directory: directory.path(),
        section_hashes: None,
        import_hashes: None,
        certificates: None,
        metadata: None,
        phishing: None,
        file_magic: None,
        allowlist: None,
        root_hashes: None,
        allowed: false,
        parents: Vec::new(),
        root_type: None,
        encountered_types: Vec::new(),
        stage_evidence: crate::objects::StageEvidence::default(),
        allow_replay: None,
        replay_verdict: None,
        normalized_depth: 0,
        bytes_scanned: 0,
        files_scanned: 0,
        stopped: None,
        consumed_stop: false,
        skipped_object: false,
        handler_omission: false,
        first_limit: None,
        gzip_recursion_only: false,
        deferred_heuristic: None,
        last_handler_hash: [0; 16],
        pdf_hooks: None,
        pe_hooks: None,
        pe_hook_hits: Vec::new(),
        pdf_hook_hits: Vec::new(),
        matcher: &mut matcher,
        check: &mut check,
    };
    let handling = zip::extract(bytes, &mut walk)?;
    Ok((handling, walk.stopped.or(walk.deferred_heuristic), visits))
}

/// The existing member walk reports an overlap as incomplete, directly or as a stop.
fn incomplete(scan: &(Handling, Option<Verdict>, usize)) -> bool {
    matches!(
        scan,
        (Handling::Incomplete, None, _) | (_, Some(Verdict::Incomplete), _)
    )
}

#[test]
fn zip_overlap_limit_matches_stock_index() -> io::Result<()> {
    let alert = || Some(Verdict::Found("Heuristics.Zip.OverlappingFiles".into()));
    let seven = zip_overlap::overlapping(&[0, 40, 80, 120, 160, 200, 240], 200);
    assert_eq!(
        scan_zip(&seven, Options::default())?,
        (Handling::Complete, alert(), 0)
    );
    let precedence = Options {
        heuristic_scan_precedence: true,
        ..Options::default()
    };
    assert_eq!(
        scan_zip(&seven, precedence)?,
        (Handling::Stopped, alert(), 0)
    );
    let quiet = Options {
        heuristic_alerts: false,
        ..Options::default()
    };
    assert_eq!(scan_zip(&seven, quiet)?, (Handling::Complete, None, 0));

    // Duplicates count toward the limit. Only a distinct overlap can exceed it.
    let leading = zip_overlap::overlapping(&[0, 0, 0, 0, 40, 80, 120], 200);
    assert_eq!(
        scan_zip(&leading, Options::default())?,
        (Handling::Complete, alert(), 0)
    );
    for starts in [
        &[0, 40, 80, 120, 160, 200][..],
        &[0, 40, 80, 120, 120, 120, 120],
    ] {
        let scan = scan_zip(&zip_overlap::overlapping(starts, 200), Options::default())?;
        assert!(incomplete(&scan), "{starts:?}: {scan:?}");
    }
    // A two-byte overlap is not counted. The member walk still reports incomplete.
    let fudged = zip_overlap::overlapping(&[0, 234, 468, 702, 936, 1170, 1404], 200);
    let scan = scan_zip(&fudged, Options::default())?;
    assert!(incomplete(&scan), "{scan:?}");
    Ok(())
}

#[test]
fn zip_overlap_follows_the_stock_index_and_directory() -> io::Result<()> {
    let alert = || Some(Verdict::Found("Heuristics.Zip.OverlappingFiles".into()));
    let starts = [0, 40, 80, 120, 160, 200, 240];
    let seven = zip_overlap::overlapping(&starts, 200);
    // Stock reads a later end record even without a central header there.
    for offset in [0, 1] {
        let scan = scan_zip(
            &zip_overlap::trailing_end(&seven, offset),
            Options::default(),
        )?;
        assert_eq!(scan, (Handling::Incomplete, None, 0), "end offset {offset}");
    }
    // At the file cap, stock indexes every collected member and still alerts.
    let capped = Options {
        max_files: 7,
        ..Options::default()
    };
    assert_eq!(
        scan_zip(&seven, capped.clone())?,
        (Handling::Complete, alert(), 0)
    );
    // Stock leaves out a last record whose name ends at the end of the object.
    let truncated = zip_overlap::end_before_directory(&seven, 8);
    assert_eq!(
        scan_zip(&truncated, capped)?,
        (Handling::Incomplete, None, 0)
    );
    // Data-descriptor members take their sizes from the central directory.
    let described = zip_overlap::overlapping_with_flags(&starts, 200, 8);
    assert_eq!(
        scan_zip(&described, Options::default())?,
        (Handling::Complete, alert(), 0)
    );
    // Stock leaves an empty member out of its index, which leaves five overlaps.
    let mut emptied = seven.clone();
    emptied[240 + 18..240 + 22].fill(0);
    let scan = scan_zip(&emptied, Options::default())?;
    assert!(incomplete(&scan), "{scan:?}");
    // Equal offsets with different sizes leave the count to stock's unstable sort.
    let mut uneven = zip_overlap::overlapping_with_flags(&[0, 0, 40, 80, 120, 160, 200], 200, 8);
    let second = uneven
        .windows(4)
        .enumerate()
        .filter(|(_, window)| *window == b"PK\x01\x02")
        .nth(1)
        .unwrap()
        .0;
    uneven[second + 20..second + 24].copy_from_slice(&150u32.to_le_bytes());
    assert_eq!(
        scan_zip(&uneven, Options::default())?,
        (Handling::Incomplete, None, 0)
    );
    Ok(())
}
