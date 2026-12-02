use super::*;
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
        normalized_depth: 0,
        bytes_scanned: 0,
        files_scanned: 0,
        stopped: None,
        first_limit: None,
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
