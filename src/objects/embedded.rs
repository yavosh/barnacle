use super::{
    ChildSink, Handling, Options, Stage, StageOutcome, archive, autoit, file_magic::RawTypes,
    installer, iso, xdp,
};
use crate::body::ObjectContext;
use aho_corasick::AhoCorasick;
use std::io;
use std::sync::LazyLock;

const MAGICS: &[(&[u8], &str)] = &[
    (b"PK\x03\x04", "CL_TYPE_ZIP"),
    (b"MSCF\0\0\0\0", "CL_TYPE_MSCAB"),
    (b"7z\xbc\xaf\x27\x1c", "CL_TYPE_7Z"),
    (b"\x60\xea", "CL_TYPE_ARJ"),
    (b"Rar!\x1a\x07\0", "CL_TYPE_RAR"),
    (iso::PVD, "CL_TYPE_ISO9660"),
    (autoit::MAGIC, "CL_TYPE_AUTOIT"),
    (xdp::MAGIC, "CL_TYPE_XDP"),
    (installer::NSIS_MAGIC, "CL_TYPE_NULSFT"),
    (installer::ISHIELD_MAGIC, "CL_TYPE_ISHIELD_MSI"),
    (b"MZ", "CL_TYPE_MSEXE"),
];
static FINDER: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new(MAGICS.iter().map(|(magic, _)| *magic)).expect("static archive file types")
});

pub(super) fn contents(bytes: &[u8], kind: &str, sink: &mut dyn ChildSink) -> io::Result<Handling> {
    match kind {
        // Stock rejects this initial header and continues scanning the carrier.
        "CL_TYPE_ARJ" if archive::oversized_arj_header(bytes) => {
            sink.record_handler_omission();
            Ok(Handling::Unrecognized)
        }
        "CL_TYPE_AUTOIT" => autoit::extract(bytes, sink),
        "CL_TYPE_ZIP" => archive::zip_single(bytes, sink),
        "CL_TYPE_NULSFT" | "CL_TYPE_ISHIELD_MSI" => installer::extract(kind, bytes, sink),
        "CL_TYPE_MSEXE" => Ok(if sink.child_bytes(bytes, None)? {
            Handling::Stopped
        } else {
            Handling::Complete
        }),
        _ => archive::extract_as(kind, bytes, sink),
    }
}

pub(super) fn pe_carrier(kind: &str) -> bool {
    matches!(kind, "CL_TYPE_MSEXE" | "CL_TYPE_MSOLE2")
}

// A saved text leaf with an embedded map can consume additional file and byte budgets.
pub(super) fn possible_text_map(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<bool> {
    for start in (0..bytes.len()).step_by(65536) {
        sink.check()?;
        let end = (start + 65536 + FINDER.max_pattern_len() - 1).min(bytes.len());
        if FINDER.find_iter(&bytes[start..end]).any(|m| {
            let kind = MAGICS[m.pattern().as_usize()].1;
            if kind == "CL_TYPE_ISO9660" {
                return iso::Layout::at(bytes, start + m.start()).is_some();
            }
            !matches!(
                kind,
                "CL_TYPE_MSEXE"
                    | "CL_TYPE_ISHIELD_MSI"
                    | "CL_TYPE_NULSFT"
                    | "CL_TYPE_RAR"
                    | "CL_TYPE_AUTOIT"
            )
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn enabled(carrier: &str) -> bool {
    !matches!(
        carrier,
        "CL_TYPE_GZ"
            | "CL_TYPE_CPIO_OLD"
            | "CL_TYPE_ZIP"
            | "CL_TYPE_ZIPSFX"
            | "CL_TYPE_ARJSFX"
            | "CL_TYPE_RARSFX"
            | "CL_TYPE_EGGSFX"
            | "CL_TYPE_CABSFX"
            | "CL_TYPE_7ZSFX"
            | "CL_TYPE_OLD_TAR"
            | "CL_TYPE_POSIX_TAR"
            | "CL_TYPE_PART_ANY"
    )
}

pub(super) fn can_queue(kind: &str, count: usize, max_files: usize) -> bool {
    if matches!(kind, "CL_TYPE_ZIP" | "CL_TYPE_ZIPSFX") {
        max_files == 0 || count <= max_files
    } else {
        count < 10
    }
}

pub(super) fn record_zip_candidate(sink: &mut dyn ChildSink, eligible: bool, queued: bool) {
    let outcome = match (eligible, queued) {
        (false, _) => StageOutcome::Unrecognized,
        (true, true) => StageOutcome::Returned,
        (true, false) => StageOutcome::Incomplete,
    };
    sink.record_native_stage(Stage::ZipCandidate, outcome);
}

pub(super) fn extract(
    bytes: &[u8],
    carrier: &str,
    offsets: std::ops::Range<usize>,
    count: &mut usize,
    types: Option<&RawTypes>,
    options: &Options,
    sink: &mut dyn ChildSink,
) -> io::Result<Handling> {
    let mut result = Handling::Unrecognized;
    let max_files = sink.max_files();
    let mut start = offsets.start;
    while start < offsets.end {
        sink.check()?;
        let end = start.saturating_add(65536).min(offsets.end);
        let overlap = FINDER.max_pattern_len() - 1;
        let window = &bytes[start..end.saturating_add(overlap).min(bytes.len())];
        for found in FINDER.find_iter(window) {
            let at = start + found.start();
            if at >= end {
                break;
            }
            let (magic, kind) = MAGICS[found.pattern().as_usize()];
            let zip_candidate = kind == "CL_TYPE_ZIP";
            let zip_eligible = zip_candidate
                && options.scan_archive
                && options.scan_zip
                && at != 0
                && kind != carrier;
            // The stock AC parts differ from these parser markers by one byte.
            let part_len = match kind {
                "CL_TYPE_ISO9660" => iso::PVD.len() - 1,
                "CL_TYPE_AUTOIT" => autoit::MAGIC.len() + 1,
                _ => magic.len(),
            };
            if types.is_some_and(|types| !types.permits(at, part_len)) {
                if zip_eligible {
                    // ZIP dispatch under this cutoff still needs paired qualification.
                    record_zip_candidate(sink, true, false);
                }
                continue;
            }
            if kind == "CL_TYPE_ISO9660" {
                if options.scan_archive
                    && *count < 10
                    && let Some((volume, layout)) = iso::Layout::at(bytes, at)
                    && types.is_none_or(|types| types.permits(layout.next_type_part(at), 5))
                {
                    *count += 1;
                    let status = sink.cooked_iso(volume, layout, volume.len() == bytes.len())?;
                    if matches!(status, Handling::Incomplete | Handling::Stopped) {
                        return Ok(status);
                    }
                }
                continue;
            }
            if kind == "CL_TYPE_XDP" {
                if options.scan_pdf
                    && xdp::can_retype(carrier)
                    && let stopped @ (Handling::Incomplete | Handling::Stopped) =
                        sink.embedded_xdp(bytes)?
                {
                    return Ok(stopped);
                }
                continue;
            }
            let queued = can_queue(kind, *count, max_files);
            if zip_candidate {
                record_zip_candidate(sink, zip_eligible, queued);
            }
            if !options.scan_archive && kind != "CL_TYPE_MSEXE" {
                continue;
            }
            let mut suffix = &bytes[at..];
            if kind == "CL_TYPE_AUTOIT" && !autoit::recognized(suffix) {
                continue;
            }
            if kind == "CL_TYPE_ISHIELD_MSI"
                && (!installer::is_ishield(suffix)
                    || types.is_some_and(|types| !types.permits(at + 306, 21)))
            {
                continue;
            }
            if kind == "CL_TYPE_MSEXE" {
                let Some(pe) = suffix
                    .get(62..suffix.len().min(306))
                    .and_then(|window| window.windows(4).position(|w| w == b"PE\0\0"))
                else {
                    continue;
                };
                if types.is_some_and(|types| !types.permits(at + 62 + pe, 4)) {
                    continue;
                }
            }
            if kind == "CL_TYPE_ARJ"
                && (!matches!(suffix.get(9..11), Some([0..=2, 2]))
                    || types.is_some_and(|types| !types.permits(at + 9, 2)))
            {
                continue;
            }
            // Both counters include offset zero and same-type markers, which stock
            // records before deciding whether this carrier permits extraction.
            if !queued {
                continue;
            }
            *count += 1;
            if at == 0 || (kind == carrier && kind != "CL_TYPE_MSEXE") || kind == "CL_TYPE_RAR" {
                continue;
            }
            match kind {
                "CL_TYPE_AUTOIT" if carrier != "CL_TYPE_MSEXE" => continue,
                "CL_TYPE_NULSFT" if carrier == "CL_TYPE_MSEXE" && at > 4 => {
                    suffix = &bytes[at - 4..]
                }
                "CL_TYPE_NULSFT" => continue,
                "CL_TYPE_ISHIELD_MSI" if carrier != "CL_TYPE_MSEXE" => continue,
                "CL_TYPE_MSEXE"
                    if !options.scan_pe
                        || !pe_carrier(carrier)
                        || (options.max_embedded_pe != 0
                            && suffix.len() as u64 > options.max_embedded_pe)
                        || !ObjectContext::raw(suffix).is_valid_pe() =>
                {
                    continue;
                }
                _ => {}
            }
            sink.check()?;
            match sink.embedded_archive(kind, suffix)? {
                Handling::Stopped => return Ok(Handling::Stopped),
                Handling::Incomplete => return Ok(Handling::Incomplete),
                Handling::Complete if result == Handling::Unrecognized => {
                    result = Handling::Complete
                }
                _ => {}
            }
            if kind == "CL_TYPE_MSEXE" {
                // The suffix contains any subsequent architecture images. Stock visits them recursively.
                return Ok(Handling::Stopped);
            }
        }
        start = end;
    }
    Ok(result)
}
