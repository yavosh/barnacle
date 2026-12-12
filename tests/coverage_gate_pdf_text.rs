//! Compare normalized PDF page text and decoded stream controls on both pinned feeds.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;
#[path = "common/pdf_artwork.rs"]
mod pdf_artwork;
#[path = "common/pdf_page.rs"]
mod pdf_page;
#[allow(dead_code)]
#[path = "bytecode_reference/scalar.rs"]
mod scalar;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use pdf_artwork::{ARTWORK, BLUE, artwork_page, image_and_attachment};
use pdf_page::{ORDINARY_PAGE_CONTENT, ORDINARY_PAGE_TEXT, document, flate_page};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;

const TEXT: &str = "stream: CoverageGate.PdfPage.Text.UNOFFICIAL FOUND\0";
const STREAM: &str = "stream: CoverageGate.PdfPage.Stream.UNOFFICIAL FOUND\0";
const SCAN_SIZE: &str = "stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND\0";

fn rule(bytes: &[u8], name: &str) -> io::Result<String> {
    Ok(format!(
        "{}:{}:CoverageGate.PdfPage.{name}\n",
        barnacle::hash_reader(bytes)?.md5_hex(),
        bytes.len()
    ))
}

fn revised_page(replace_font: bool) -> io::Result<Vec<u8>> {
    use std::io::Write;

    let mut page = flate_page(ORDINARY_PAGE_CONTENT)?;
    let prior = page.windows(7).position(|w| w == b"xref\n0 ").unwrap();
    let object = page.len();
    let (id, info) = if replace_font {
        page.extend_from_slice(
            b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
        );
        (5, "")
    } else {
        page.extend_from_slice(b"6 0 obj\n<< /Title (Updated receipt) >>\nendobj\n");
        (6, " /Info 6 0 R")
    };
    let xref = page.len();
    writeln!(
        page,
        "xref\n{id} 1\n{object:010} 00000 n \ntrailer\n<< /Size {} /Root 1 0 R /Prev {prior}{info} >>\nstartxref\n{xref}\n%%EOF",
        id + 1,
    )?;
    Ok(page)
}

fn split_xref_page() -> io::Result<Vec<u8>> {
    let page = flate_page(ORDINARY_PAGE_CONTENT)?;
    let marker = b"xref\n0 6\n";
    let at = page
        .windows(marker.len())
        .rposition(|w| w == marker)
        .unwrap();
    let rows = at + marker.len();
    let row_len = b"0000000000 65535 f \n".len();
    let split = rows + 3 * row_len;
    let trailer = rows + 6 * row_len;
    let trailer_text = std::str::from_utf8(&page[trailer..]).map_err(io::Error::other)?;
    let trailer_text = trailer_text.replacen("/Size 6", "/Size 7", 1);
    let xref = [
        b"xref\n0 3\n0000000006 65535 f \n",
        &page[rows + row_len..split],
        b"3 4\n",
        &page[split..trailer],
        b"0000000000 00001 f \n",
        trailer_text.as_bytes(),
    ]
    .concat();
    let mut result = page[..at].to_vec();
    for line in xref.split_inclusive(|&byte| byte == b'\n') {
        if let Some(line) = line.strip_suffix(b"\n") {
            result.extend_from_slice(line.strip_suffix(b" ").unwrap_or(line));
            result.extend_from_slice(b"\r\n");
        } else {
            result.extend_from_slice(line);
        }
    }
    Ok(result)
}

#[test]
fn pdf_stream_stop_requires_independent_physical_evidence() -> io::Result<()> {
    use barnacle::objects::{
        Options, ScanRules, Stage, StageOutcome, StageScope, Verdict, scan_with_file_magic_result,
    };
    let scratch = tempfile::tempdir()?;
    let mut stale = flate_page(ORDINARY_PAGE_CONTENT)?;
    let table = stale.windows(7).position(|w| w == b"xref\n0 ").unwrap();
    // A stale row does not change stock's sequential physical object discovery.
    let first = table + b"xref\n0 6\n0000000000 65535 f \n".len();
    stale[first + 9] = b'9';
    let marker = stale.windows(9).position(|w| w == b"startxref").unwrap();
    let mut shifted = stale[..marker].to_vec();
    shifted.extend_from_slice(format!("startxref\n{}\n%%EOF\n", table + 6).as_bytes());
    let gap = table + b"xref\n".len();
    let with_gap = |line: &[u8]| [&shifted[..gap], line, &shifted[gap..]].concat();
    let blank = with_gap(b"  \n");
    let comment = with_gap(b"% entries\n");
    let after_blank = with_gap(b"\n");
    let mut outside = stale[..marker].to_vec();
    outside.extend_from_slice(format!("startxref\n{first}\n%%EOF\n").as_bytes());
    let mut leading = shifted.clone();
    leading[first + 9] = b'4';
    let mut missing = stale[..marker].to_vec();
    missing.extend_from_slice(b"%%EOF\n");
    let mut broken_free = shifted.clone();
    broken_free[table + b"xref\n0 6\n".len() + 9] = b'1';
    let mut dangling = shifted.clone();
    let root = dangling.windows(6).position(|w| w == b"/Root ").unwrap();
    dangling[root + 6] = b'9';
    let mut wrong_generation = shifted.clone();
    wrong_generation[first + 15] = b'1';
    let mut unrelated = shifted.clone();
    unrelated[first + 8] = b'8';
    let split = split_xref_page()?;
    let replaced = revised_page(true)?;
    let updated = revised_page(false)?;
    let attachment = artwork_page(false)?;
    let image = artwork_page(true)?;
    let note = b"warehouse";
    let direct = b"<< /Length 9\n>>\nstream\nwarehouse\nendstream";
    let indirect = b"<< /Length 2 0 R >>\nstream\nwarehouse\nendstream";
    let plain = document(&[direct])?;
    let length = document(&[indirect, b"9"])?;
    let earlier = document(&[b"<< /Contents <FEFF> >>", direct])?;
    let later = document(&[direct, b"<< /Contents <FEFF> >>"])?;
    let open = include_bytes!("fixtures/pdf/open/ordinary.pdf");
    let orphan = document(&[b"<< /Parent 9 0 R >>", direct])?;
    let page = ORDINARY_PAGE_CONTENT;
    let encrypted = include_bytes!("fixtures/pdf/open/r6.pdf");
    for (profile, file, target, proved, xref) in [
        ("direct length", &plain[..], &note[..], true, true),
        (
            "second attachment",
            include_bytes!("fixtures/pdf/open/two.pdf"),
            b"Quarterly statement from accounting.",
            true,
            true,
        ),
        (
            "encrypted attachment",
            &encrypted[..],
            b"Quarterly statement from accounting.",
            true,
            true,
        ),
        (
            "encrypted R4 attachment",
            include_bytes!("fixtures/pdf/open/r4.pdf"),
            b"Quarterly statement from accounting.",
            true,
            true,
        ),
        ("indirect length", &length, note, true, true),
        ("earlier inline contents", &earlier, note, false, true),
        ("later inline contents", &later, note, true, true),
        ("missing parent", &orphan, note, false, true),
        ("stale xref", &stale, page, true, false),
        ("shifted table and row", &shifted, page, true, false),
        ("blank line offset", &blank, page, false, false),
        ("comment line offset", &comment, page, false, false),
        ("header after blank line", &after_blank, page, true, false),
        ("leading whitespace", &leading, page, true, false),
        ("missing startxref", &missing, page, false, false),
        ("startxref points to row", &outside, page, false, false),
        ("invalid free list", &broken_free, page, false, false),
        ("missing root", &dangling, page, false, false),
        ("wrong generation", &wrong_generation, page, false, false),
        ("unrelated offset", &unrelated, page, false, false),
        ("split xref", &split, ORDINARY_PAGE_TEXT, true, true),
        (
            "repeated ID",
            &replaced,
            ORDINARY_PAGE_CONTENT,
            false,
            false,
        ),
        ("incremental", &updated, ORDINARY_PAGE_CONTENT, false, false),
        ("preceding page", &attachment, ARTWORK, true, true),
        ("passive image", &image, ORDINARY_PAGE_CONTENT, true, true),
        (
            "ordinary",
            open,
            b"Quarterly statement from accounting.",
            true,
            true,
        ),
    ] {
        let result = scan_with_file_magic_result(
            file,
            &Options {
                scan_html: false,
                ..Options::default()
            },
            scratch.path(),
            ScanRules {
                early_raw: false,
                pdf_hooks: None,
                pe_hooks: None,
                section_hashes: None,
                import_hashes: None,
                certificates: None,
                metadata: None,
                phishing: None,
                allowlist: None,
                root_hashes: None,
            },
            None,
            |object, _| {
                Ok(if object.bytes == target {
                    Verdict::Found("Local".into())
                } else {
                    Verdict::Miss
                })
            },
            || Ok(()),
        )?;
        assert_eq!(result.verdict, Verdict::Found("Local".into()), "{profile}");
        assert!(result.stage_evidence.receipts_accounted(), "{profile}");
        let scope = StageScope::Object("CL_TYPE_PDF");
        let count = |stage, outcome| result.stage_evidence.count(scope, stage, outcome);
        assert_eq!(
            count(Stage::PdfPrecedence, StageOutcome::Stopped),
            u64::from(proved),
            "{profile}"
        );
        assert_eq!(
            count(Stage::PdfCrossReference, StageOutcome::Incomplete),
            u64::from(!xref),
            "{profile}"
        );
        assert_eq!(
            count(Stage::PdfPhysicalOrder, StageOutcome::Returned),
            u64::from(!xref && proved),
            "{profile}"
        );
    }
    Ok(())
}

fn scan_pdf(
    file: &[u8],
    target: Option<&[u8]>,
    hook: Option<String>,
    max_files: usize,
) -> io::Result<(barnacle::objects::TraversalResult, Vec<Vec<u8>>)> {
    scan_pdf_with_limits(file, target, hook, max_files, 0)
}

fn scan_pdf_with_limits(
    file: &[u8],
    target: Option<&[u8]>,
    hook: Option<String>,
    max_files: usize,
    max_scan_size: u64,
) -> io::Result<(barnacle::objects::TraversalResult, Vec<Vec<u8>>)> {
    use barnacle::bytecode::Program;
    use barnacle::objects::{Options, PdfHooks, ScanRules, Verdict, scan_with_file_magic_result};
    let scratch = tempfile::tempdir()?;
    let programs;
    let pdf_hooks = if let Some(hook) = hook {
        let hook = Program::compile(hook.as_bytes(), u64::from(barnacle::PINNED_FLEVEL))?.unwrap();
        programs = [(None, hook)];
        Some(PdfHooks {
            programs: &programs,
            debug: false,
            timeout: std::time::Duration::from_secs(1),
        })
    } else {
        None
    };
    let mut visits = Vec::new();
    let result = scan_with_file_magic_result(
        file,
        &Options {
            scan_html: false,
            max_files,
            max_scan_size,
            ..Options::default()
        },
        scratch.path(),
        ScanRules {
            early_raw: false,
            pdf_hooks,
            pe_hooks: None,
            section_hashes: None,
            import_hashes: None,
            certificates: None,
            metadata: None,
            phishing: None,
            allowlist: None,
            root_hashes: None,
        },
        None,
        |obj, _| {
            if !obj.normalized && obj.parents.len() == 1 {
                visits.push(obj.bytes.to_vec());
            }
            Ok(if Some(obj.bytes) == target {
                Verdict::Found("Local".into())
            } else {
                Verdict::Miss
            })
        },
        || Ok(()),
    )?;
    Ok((result, visits))
}

#[test]
fn pdf_images_follow_physical_order_through_the_winning_stream() -> io::Result<()> {
    use barnacle::objects::{
        ReceiptStage::*,
        ReceiptStep::{Call, Child},
        Stage,
        StageOutcome::*,
        StageScope, Verdict,
    };
    let note = ORDINARY_PAGE_TEXT;
    for filter in [None, Some("FlateDecode"), Some("DCTDecode"), Some("DCT")] {
        let jpeg = matches!(filter, Some("DCTDecode" | "DCT"));
        for image_first in [true, false] {
            let file = image_and_attachment(filter, image_first, note)?;
            let maps: &[&[u8]] = match (jpeg, image_first) {
                (true, true) => &[BLUE, note],
                (true, false) => &[note, BLUE],
                (false, _) => &[note],
            };
            for stop in 0..=maps.len() {
                let target = maps.get(stop).copied();
                let (result, visits) = scan_pdf(&file, target, None, 0)?;
                assert_eq!(visits, &maps[..(stop + 1).min(maps.len())]);
                let (verdict, outcome) = if target.is_some() {
                    (Verdict::Found("Local".into()), Stopped)
                } else {
                    (Verdict::Miss, Returned)
                };
                assert_eq!(result.verdict, verdict);
                assert!(!result.limit_reached);
                assert!(result.stage_evidence.receipts_accounted());
                let scope = StageScope::Object("CL_TYPE_PDF");
                let count = |stage, outcome| result.stage_evidence.count(scope, stage, outcome);
                let reached = image_first || stop > 0;
                let skipped = u64::from(reached && !jpeg);
                assert_eq!(
                    count(Stage::PdfPrecedence, outcome),
                    1,
                    "{filter:?} {image_first} {stop}"
                );
                assert_eq!(count(Stage::PdfImage, Returned), u64::from(reached && jpeg));
                assert_eq!(count(Stage::PdfImage, Unrecognized), skipped);
                assert_eq!(count(Stage::PdfPhysicalObject, Unrecognized), 3 + skipped);
                for stage in [Stage::PdfPhysicalObject, Stage::PdfStream] {
                    assert_eq!(count(stage, Returned), stop as u64);
                    assert_eq!(count(stage, Stopped), u64::from(target.is_some()));
                    assert_eq!(count(stage, Incomplete), 0);
                }
                let (_, order) = result.stage_evidence.ordered_receipts().unwrap();
                let steps = &order.last().unwrap().steps;
                let pair = if jpeg {
                    [Call(PdfImage, Returned), Child(u16::from(!image_first))]
                } else {
                    [
                        Call(PdfImage, Unrecognized),
                        Call(PdfPhysicalObject, Unrecognized),
                    ]
                };
                assert_eq!(steps.windows(2).any(|s| s == pair), reached);
            }
        }
    }
    Ok(())
}

#[test]
fn pdf_image_admission_requires_file_and_byte_budget() -> io::Result<()> {
    use barnacle::objects::{Stage, StageOutcome::*, StageScope, Verdict};
    let note = ORDINARY_PAGE_TEXT;
    let file = image_and_attachment(Some("DCTDecode"), false, note)?;
    let bytes = (file.len() + note.len() + BLUE.len()) as u64;
    let (result, visits) = scan_pdf_with_limits(&file, Some(BLUE), None, 3, bytes)?;
    let scope = StageScope::Object("CL_TYPE_PDF");
    assert!(!result.limit_reached);
    assert_eq!(result.verdict, Verdict::Found("Local".into()));
    assert_eq!(visits, [note, BLUE]);
    assert_eq!(
        result
            .stage_evidence
            .count(scope, Stage::PdfPrecedence, Stopped),
        1
    );
    for (files, size) in [(2, 0), (0, bytes - 1)] {
        let (result, visits) = scan_pdf_with_limits(&file, Some(BLUE), None, files, size)?;
        assert!(result.limit_reached);
        assert_eq!(result.verdict, Verdict::Miss);
        assert_eq!(visits, [note]);
        let count = |stage, outcome| result.stage_evidence.count(scope, stage, outcome);
        assert_eq!(count(Stage::PdfStream, Incomplete), 1);
        assert_eq!(count(Stage::PdfPhysicalObject, Incomplete), 1);
        assert_eq!(count(Stage::PdfImage, Returned), 0);
        assert_eq!(count(Stage::PdfPrecedence, Returned), 0);
        assert_eq!(count(Stage::PdfPrecedence, Stopped), 0);
    }
    Ok(())
}

#[test]
fn pdf_images_require_exact_lengths_and_unique_dictionary_fields() -> io::Result<()> {
    use barnacle::objects::{Stage, StageOutcome::*, StageScope, Verdict};
    let note = ORDINARY_PAGE_TEXT;
    let file = image_and_attachment(Some("DCTDecode"), false, note)?;
    for (field, replacement) in [
        ("/Length 224", "/Length 223"),
        ("/Length 224", "/Length 225"),
        ("/Height 16", "/Width  16"),
        ("/Width 16", "/Width 00"),
    ] {
        let mut changed = file.clone();
        let at = changed
            .windows(field.len())
            .position(|w| w == field.as_bytes())
            .unwrap();
        changed[at..at + field.len()].copy_from_slice(replacement.as_bytes());
        for target in [Some(note), None] {
            let (result, visits) = scan_pdf(&changed, target, None, 0)?;
            if target.is_some() {
                assert_eq!(visits, [note]);
                assert_eq!(result.verdict, Verdict::Found("Local".into()));
            } else {
                assert_eq!(result.verdict, Verdict::Miss);
            }
            let scope = StageScope::Object("CL_TYPE_PDF");
            let count = |stage, outcome| result.stage_evidence.count(scope, stage, outcome);
            assert_eq!(count(Stage::PdfCrossReference, Returned), 1);
            assert_eq!(count(Stage::PdfImage, Returned), 0);
            assert_eq!(count(Stage::PdfImage, Unrecognized), 0);
            assert_eq!(count(Stage::PdfPrecedence, Returned), 0);
            assert_eq!(count(Stage::PdfPrecedence, Stopped), 0);
        }
    }
    Ok(())
}

#[test]
fn stale_page_offsets_require_independent_physical_order() -> io::Result<()> {
    use barnacle::objects::{
        ReceiptStage::*, ReceiptStep::Call, Stage, StageOutcome::*, StageScope, Verdict,
    };
    let mut stale = flate_page(ORDINARY_PAGE_CONTENT)?;
    let table = stale.windows(7).position(|w| w == b"xref\n0 ").unwrap();
    let free = table + b"xref\n0 6\n".len();
    let row_len = b"0000000000 65535 f \n".len();
    let stream = free + 4 * row_len;
    let mut zero = stale.clone();
    stale[free + row_len + 9] += 1;
    zero[stream..stream + 10].copy_from_slice(b"0000000000");
    let mut unrelated = zero.clone();
    unrelated.copy_within(free + row_len..free + row_len + 10, stream);
    let marker = zero.windows(9).position(|w| w == b"startxref").unwrap();
    let mut shifted = zero[..marker].to_vec();
    shifted.extend_from_slice(format!("startxref\n{}\n%%EOF\n", table + 1).as_bytes());
    let mut generation = zero.clone();
    generation[stream + 15] = b'1';
    let mut broken_free = zero.clone();
    broken_free[free + 9] = b'4';
    let mut missing = broken_free.clone();
    missing[stream + 17] = b'f';
    let mut dangling = zero.clone();
    let parent = zero.windows(8).position(|w| w == b"/Parent ").unwrap();
    dangling[parent + 8] = b'9';
    let mut trailer = zero.clone();
    let root = zero.windows(6).position(|w| w == b"/Root ").unwrap();
    trailer[root + 6] = b'9';

    let maps = [ORDINARY_PAGE_CONTENT, ORDINARY_PAGE_TEXT];
    let scope = StageScope::Object("CL_TYPE_PDF");
    for (profile, file, hooks, proved) in [
        ("same header", &stale, true, true),
        ("zero offset", &zero, true, true),
        ("another header", &unrelated, true, true),
        ("no hooks", &zero, false, false),
        ("shifted start", &shifted, true, false),
        ("wrong generation", &generation, true, false),
        ("invalid free list", &broken_free, true, false),
        ("missing active row", &missing, true, false),
        ("missing parent", &dangling, true, false),
        ("missing root", &trailer, true, false),
    ] {
        for stop in 0..=maps.len() {
            let target = maps.get(stop).copied();
            let (result, visits) = scan_pdf(file, target, hooks.then(scalar::pdf_phase_mask), 0)?;
            assert_eq!(visits, &maps[..(stop + 1).min(maps.len())], "{profile}");
            let expected = if target.is_some() {
                Verdict::Found("Local".into())
            } else {
                Verdict::Miss
            };
            assert_eq!(result.verdict, expected, "{profile}");
            assert!(result.stage_evidence.receipts_accounted(), "{profile}");
            let count = |stage, outcome| result.stage_evidence.count(scope, stage, outcome);
            assert_eq!(count(Stage::PdfCrossReference, Incomplete), 1, "{profile}");
            assert_eq!(
                count(Stage::PdfPhysicalOrder, Returned),
                u64::from(proved),
                "{profile}"
            );
            assert_eq!(
                count(Stage::PdfPrecedence, Stopped),
                u64::from(proved && target.is_some()),
                "{profile}"
            );
            assert_eq!(
                count(Stage::PdfPrecedence, Returned),
                u64::from(proved && target.is_none()),
                "{profile}"
            );
            if proved {
                let (_, order) = result.stage_evidence.ordered_receipts().unwrap();
                let steps = &order.last().unwrap().steps;
                let first = steps
                    .iter()
                    .position(|s| matches!(s, Call(PdfPhysicalObject, _)))
                    .unwrap();
                assert_eq!(
                    &steps[first - 2..first],
                    &[
                        Call(PdfHookParsed, Returned),
                        Call(PdfPhysicalOrder, Returned),
                    ]
                );
            }
        }
    }

    let (result, visits) = scan_pdf(
        &zero,
        Some(ORDINARY_PAGE_TEXT),
        Some(scalar::pdf_phase_mask()),
        2,
    )?;
    assert!(result.limit_reached);
    assert_eq!(visits, [ORDINARY_PAGE_CONTENT]);
    let count = |stage, outcome| result.stage_evidence.count(scope, stage, outcome);
    assert_eq!(count(Stage::PdfCrossReference, Incomplete), 1);
    assert_eq!(count(Stage::PdfPrecedence, Stopped), 0);
    assert_eq!(count(Stage::PdfPrecedence, Returned), 0);
    Ok(())
}

fn continuing_hook_until_end() -> String {
    // The stream stops before END, so this hook never queries the flag word.
    scalar::pdf_hook(scalar::PdfProbe {
        phase: barnacle::bytecode::PdfPhase::End as u64,
        flags: 0,
        first_offset: None,
        first_size: 0,
        first_byte: b'%',
        stop_pdf: true,
    })
}

#[test]
fn pdf_image_requires_known_resource_name_with_continuing_hook() -> io::Result<()> {
    use barnacle::objects::{Stage, StageOutcome::*, StageScope, Verdict};
    let image = image_and_attachment(Some("DCTDecode"), true, ORDINARY_PAGE_TEXT)?;
    let mut renamed = image.clone();
    let at = renamed.windows(5).position(|w| w == b"/Tile").unwrap();
    renamed[at..at + 5].copy_from_slice(b"/Logo");
    for (file, proved) in [(&image, 1), (&renamed, 0)] {
        let (result, visits) = scan_pdf(file, Some(BLUE), Some(continuing_hook_until_end()), 0)?;
        assert_eq!(visits, [BLUE]);
        assert_eq!(result.verdict, Verdict::Found("Local".into()));
        let scope = StageScope::Object("CL_TYPE_PDF");
        let count = |stage, outcome| result.stage_evidence.count(scope, stage, outcome);
        assert_eq!(count(Stage::PdfCrossReference, Returned), 1);
        assert_eq!(count(Stage::PdfHookParsed, Returned), 1);
        assert_eq!(count(Stage::PdfStream, Stopped), 1);
        assert_eq!(count(Stage::PdfImage, Returned), proved);
        assert_eq!(count(Stage::PdfPrecedence, Stopped), proved);
    }
    Ok(())
}

#[test]
fn unrelated_offset_requires_known_flags_even_when_the_hook_continues() -> io::Result<()> {
    use barnacle::objects::{Stage, StageOutcome::*, StageScope, Verdict};
    let hook = continuing_hook_until_end();
    let mut page = flate_page(ORDINARY_PAGE_CONTENT)?;
    let row = page.windows(10).position(|w| w == b"0000000015").unwrap();
    page[row..row + 10].fill(b'0');
    let mut unknown = page.clone();
    // Courier leaves the flags unknown without moving any physical object.
    let font = unknown
        .windows(10)
        .position(|w| w == b"/Helvetica")
        .unwrap();
    unknown[font..font + 10].copy_from_slice(b"/Courier  ");
    let target = Some(ORDINARY_PAGE_CONTENT);
    let Err(error) = scan_pdf(&unknown, target, Some(scalar::pdf_phase_mask()), 0) else {
        panic!("expected an unsupported PDF flags query")
    };
    assert!(
        error.to_string().contains("PDF flags for this phase"),
        "{error}"
    );
    let mut same_header = unknown.clone();
    same_header[row..row + 10].copy_from_slice(b"0000000016");
    for (profile, file, proved) in [
        ("known flags", &page, true),
        ("unknown flags, same header", &same_header, true),
        ("unknown flags, zero offset", &unknown, false),
    ] {
        let (result, visits) = scan_pdf(file, target, Some(hook.clone()), 0)?;
        assert!(result.stage_evidence.receipts_accounted(), "{profile}");
        assert_eq!(visits, [ORDINARY_PAGE_CONTENT], "{profile}");
        assert_eq!(result.verdict, Verdict::Found("Local".into()), "{profile}");
        let scope = StageScope::Object("CL_TYPE_PDF");
        let count = |stage, outcome| result.stage_evidence.count(scope, stage, outcome);
        assert_eq!(count(Stage::PdfCrossReference, Incomplete), 1, "{profile}");
        assert_eq!(count(Stage::PdfHookParsed, Returned), 1, "{profile}");
        assert_eq!(count(Stage::PdfStream, Stopped), 1, "{profile}");
        assert_eq!(
            count(Stage::PdfPhysicalOrder, Returned),
            u64::from(proved),
            "{profile}"
        );
        assert_eq!(
            count(Stage::PdfPrecedence, Stopped),
            u64::from(proved),
            "{profile}"
        );
    }
    Ok(())
}

#[test]
fn returned_pdf_requires_exact_table_start_and_completed_children() -> io::Result<()> {
    use barnacle::objects::{Stage, StageOutcome, StageScope, Verdict};
    let stream = b"<< /Length 9\n>>\nstream\nwarehouse\nendstream";
    let simple = document(&[
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Count 0 /Kids [] >>",
        stream,
    ])?;
    let ordinary = include_bytes!("fixtures/pdf/open/ordinary.pdf");
    let stored = include_bytes!("fixtures/pdf/open/stored.pdf");
    let page = flate_page(ORDINARY_PAGE_CONTENT)?;
    let mut stale = simple.clone();
    let row = stale.windows(10).position(|w| w == b"0000000015").unwrap();
    stale[row + 9] += 1;
    let mut encrypted = include_bytes!("fixtures/pdf/open/r6.pdf").to_vec();
    let first = encrypted
        .windows(10)
        .position(|w| w == b"0000000015")
        .unwrap();
    encrypted[first + 9] += 1;
    let mut wrong_generation = stale.clone();
    wrong_generation[row + 15] = b'1';
    let mut outside_header = stale.clone();
    outside_header[row + 8] = b'4';
    let table = stale.windows(7).position(|w| w == b"xref\n0 ").unwrap();
    let marker = stale.windows(9).position(|w| w == b"startxref").unwrap();
    let mut shifted = stale[..marker].to_vec();
    shifted.extend_from_slice(format!("startxref\n{}\n%%EOF\n", table + 1).as_bytes());
    let pending = document(&[stream, b"<< /Contents <FEFF> >>"])?;
    let tiny_text = document(&[
        b"<< /Type /Page /Contents 2 0 R >>",
        b"<< /Length 10\n>>\nstream\n[(One)] TJ\nendstream",
    ])?;
    let packed = include_bytes!("fixtures/pdf/open/r6-packed.pdf");
    for (profile, file, enabled, max_files, proved) in [
        ("direct", &simple[..], true, 0, true),
        ("no hooks", &simple, false, 0, true),
        ("stream and text", ordinary, true, 0, true),
        ("page font", &page, true, 0, true),
        ("stale row", &stale, true, 0, true),
        ("encrypted stale row", &encrypted, false, 0, false),
        (
            "encrypted R4",
            include_bytes!("fixtures/pdf/open/r4.pdf"),
            false,
            0,
            true,
        ),
        (
            "encrypted R5",
            include_bytes!("fixtures/pdf/open/r5.pdf"),
            false,
            0,
            true,
        ),
        (
            "encrypted R6",
            include_bytes!("fixtures/pdf/open/r6.pdf"),
            false,
            0,
            true,
        ),
        (
            "encrypted two attachments",
            include_bytes!("fixtures/pdf/open/two.pdf"),
            false,
            0,
            true,
        ),
        (
            "encrypted limited",
            include_bytes!("fixtures/pdf/open/r6.pdf"),
            false,
            2,
            false,
        ),
        (
            "locked",
            include_bytes!("fixtures/pdf/open/locked.pdf"),
            false,
            0,
            false,
        ),
        (
            "encrypted R6 restricted",
            include_bytes!("fixtures/pdf/open/restricted.pdf"),
            false,
            0,
            true,
        ),
        ("stored", stored, false, 0, true),
        ("stored limited", stored, false, 2, false),
        ("encrypted packed", packed, false, 0, true),
        ("encrypted packed limited", packed, false, 4, false),
        ("encrypted packed flags", packed, true, 0, false),
        ("stale row without hooks", &stale, false, 0, false),
        ("wrong generation", &wrong_generation, true, 0, false),
        ("outside header", &outside_header, true, 0, true),
        ("shifted table", &shifted, true, 0, false),
        ("unvisited inline contents", &pending, false, 0, false),
        ("tiny text", &tiny_text, false, 0, false),
        ("last text denied", ordinary, true, 3, false),
    ] {
        let result = scan_pdf(file, None, enabled.then(scalar::pdf_phase_mask), max_files);
        if file == packed && enabled {
            // The object layout does not establish the encrypted PARSED flag word.
            let Err(error) = result else {
                panic!("expected an unsupported PDF flags query")
            };
            assert!(
                error.to_string().contains("PDF flags for this phase"),
                "{error}"
            );
            continue;
        }
        let (result, _) = result?;
        let scope = StageScope::Object("CL_TYPE_PDF");
        let count = |stage, outcome| result.stage_evidence.count(scope, stage, outcome);
        assert!(result.stage_evidence.receipts_accounted(), "{profile}");
        assert_eq!(result.limit_reached, max_files != 0, "{profile}");
        assert_eq!(
            count(Stage::PdfPrecedence, StageOutcome::Returned),
            u64::from(proved),
            "{profile}"
        );
        let opened = count(Stage::PdfSecurity, StageOutcome::Returned) == 1;
        if file == encrypted {
            assert!(opened);
            assert_eq!(count(Stage::PdfCrossReference, StageOutcome::Incomplete), 1);
            assert_eq!(count(Stage::PdfPhysicalOrder, StageOutcome::Returned), 0);
            assert_eq!(count(Stage::PdfStream, StageOutcome::Returned), 2);
            assert_eq!(result.verdict, Verdict::Miss);
        }
        assert_eq!(
            count(Stage::PdfHookEnd, StageOutcome::Unrecognized),
            u64::from(proved && enabled && !opened),
            "{profile}"
        );
        if file == stale || file == outside_header {
            assert_eq!(count(Stage::PdfPhysicalOrder, StageOutcome::Returned), 1);
            assert_eq!(count(Stage::PdfCrossReference, StageOutcome::Incomplete), 1);
            assert_eq!(
                count(Stage::PdfHookPostDump, StageOutcome::Returned),
                u64::from(enabled)
            );
        }
        if proved {
            assert_eq!(result.verdict, Verdict::Miss, "{profile}");
            assert_eq!(
                count(Stage::PdfHookEnd, StageOutcome::Returned),
                u64::from(opened && enabled)
            );
            assert_eq!(
                count(Stage::PdfText, StageOutcome::Returned),
                u64::from(
                    opened && file != stored && file != packed || file == ordinary || file == page
                )
            );
            if file == stored {
                assert_eq!(count(Stage::PdfText, StageOutcome::Unrecognized), 1);
                assert_eq!(count(Stage::PdfStream, StageOutcome::Returned), 2);
            }
        }
    }
    Ok(())
}

#[test]
fn pdf_physical_receipts_account_for_inventory_and_admission() -> io::Result<()> {
    use barnacle::objects::{
        Options, ReceiptStage, ScanRules, StageOutcome, StageScope, Verdict,
        scan_with_file_magic_result,
    };

    let image = artwork_page(true)?;
    let attachment = artwork_page(false)?;
    let revision = revised_page(true)?;
    let incremental = revised_page(false)?;
    let split = split_xref_page()?;
    let destination = document(&[
        b"<< /Type /Catalog /Pages 2 0 R /OpenAction [3 0 R /Fit] >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Resources << >> >>",
    ])?;
    let scratch = tempfile::tempdir()?;
    let scope = StageScope::Object("CL_TYPE_PDF");
    for (profile, file, object_count, max_files, visits_artwork, rule, expected) in [
        ("image exclusion", &image, 6, 0, false, None, [1, 5, 0, 0]),
        (
            "ordinary attachment",
            &attachment,
            7,
            0,
            true,
            None,
            [2, 5, 0, 0],
        ),
        (
            "attachment at limit",
            &attachment,
            7,
            4,
            true,
            Some(ARTWORK),
            [1, 5, 1, 0],
        ),
        (
            "attachment denied",
            &attachment,
            7,
            3,
            false,
            None,
            [1, 5, 0, 1],
        ),
        (
            "page text and attachment denied",
            &attachment,
            7,
            2,
            false,
            None,
            [0, 5, 0, 2],
        ),
        (
            "resolved page destination",
            &destination,
            3,
            0,
            false,
            None,
            [1, 2, 0, 0],
        ),
        (
            "repeated font identity",
            &revision,
            6,
            0,
            false,
            None,
            [1, 5, 0, 0],
        ),
        (
            "distinct incremental metadata",
            &incremental,
            6,
            0,
            false,
            None,
            [1, 5, 0, 0],
        ),
        (
            "classic subsections and CRLF",
            &split,
            5,
            0,
            false,
            None,
            [1, 4, 0, 0],
        ),
    ] {
        let mut found_artwork = false;
        let result = scan_with_file_magic_result(
            file,
            &Options {
                scan_html: false,
                max_files,
                ..Options::default()
            },
            scratch.path(),
            ScanRules {
                early_raw: false,
                pdf_hooks: None,
                pe_hooks: None,
                section_hashes: None,
                import_hashes: None,
                certificates: None,
                metadata: None,
                phishing: None,
                allowlist: None,
                root_hashes: None,
            },
            None,
            |object, _| {
                found_artwork |= object.bytes == ARTWORK;
                Ok(rule
                    .filter(|&bytes| bytes == object.bytes)
                    .map_or(Verdict::Miss, |_| Verdict::Found("Artwork".into())))
            },
            || Ok(()),
        )?;
        assert_eq!(found_artwork, visits_artwork, "{profile}");
        assert_eq!(
            result.verdict,
            rule.map_or(Verdict::Miss, |_| Verdict::Found("Artwork".into())),
            "{profile}"
        );
        assert_eq!(result.limit_reached, expected[3] != 0, "{profile}");
        assert!(result.stage_evidence.receipts_accounted(), "{profile}");
        let root = result
            .stage_evidence
            .receipts()
            .find(|r| r.pattern.root)
            .unwrap();
        let inventory = if profile == "repeated font identity" {
            StageOutcome::Incomplete
        } else {
            StageOutcome::Returned
        };
        assert_eq!(
            root.pattern
                .observations
                .iter()
                .filter(|entry| {
                    entry.scope == scope && entry.stage == ReceiptStage::PdfInventory
                })
                .map(|entry| (entry.outcome, entry.count))
                .collect::<Vec<_>>(),
            [(inventory, 1)],
            "{profile}"
        );
        let xref = if matches!(
            profile,
            "repeated font identity" | "distinct incremental metadata"
        ) {
            StageOutcome::Incomplete
        } else {
            StageOutcome::Returned
        };
        assert_eq!(
            root.pattern
                .observations
                .iter()
                .filter(|entry| {
                    entry.scope == scope && entry.stage == ReceiptStage::PdfCrossReference
                })
                .map(|entry| (entry.outcome, entry.count))
                .collect::<Vec<_>>(),
            [(xref, 1)],
            "{profile}"
        );
        let observations =
            root.pattern.observations.iter().filter(|entry| {
                entry.scope == scope && entry.stage == ReceiptStage::PdfPhysicalObject
            });
        let mut actual = [0; 4];
        for observation in observations {
            let slot = match observation.outcome {
                StageOutcome::Returned => 0,
                StageOutcome::Unrecognized => 1,
                StageOutcome::Stopped => 2,
                StageOutcome::Incomplete => 3,
            };
            actual[slot] += observation.count;
        }
        assert_eq!(actual.iter().sum::<u64>(), object_count, "{profile}");
        assert_eq!(actual, expected, "{profile}");
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_pdf_physical_selection_matches_stock() -> io::Result<()> {
    const ATTACHMENT: &str = "stream: CoverageGate.PdfPage.Attachment.UNOFFICIAL FOUND\0";
    const FILE_LIMIT: &str = "stream: Heuristics.Limits.Exceeded.MaxFiles FOUND\0";
    const OPTIONS: &str = "Bytecode no\nScanHTML no\n";
    let image = artwork_page(true)?;
    let attachment = artwork_page(false)?;
    let attachment_rule = rule(ARTWORK, "Attachment")?;
    let competing_rules = attachment_rule.clone() + &rule(ORDINARY_PAGE_CONTENT, "Stream")?;
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let profiles = [
        (
            "child selection",
            &attachment_rule,
            OPTIONS.to_owned(),
            &[
                ("image", &image, MISS, INCOMPLETE),
                ("attachment", &attachment, ATTACHMENT, INCOMPLETE),
            ][..],
        ),
        (
            "competing page and attachment",
            &competing_rules,
            OPTIONS.to_owned(),
            &[("attachment", &attachment, STREAM, INCOMPLETE)],
        ),
        (
            "exact file count",
            &attachment_rule,
            format!("{OPTIONS}MaxFiles 4\nAlertExceedsMax yes\n"),
            &[("attachment", &attachment, ATTACHMENT, INCOMPLETE)],
        ),
        (
            "one fewer slot",
            &attachment_rule,
            format!("{OPTIONS}MaxFiles 3\nAlertExceedsMax yes\n"),
            &[("attachment", &attachment, FILE_LIMIT, INCOMPLETE)],
        ),
    ];
    let mut pairs = 0;
    for (generation, db, version) in verified_generations(root.path())? {
        for (profile, rules, options, cases) in &profiles {
            let context = format!("{generation} {profile}");
            fs::write(db.join("physical-object.hdb"), rules)?;
            let inputs: Vec<_> = cases
                .iter()
                .map(|(_, file, _, _)| file.as_slice())
                .collect();
            let results = paired_scan(root.path(), &db, version, &context, options, &inputs)?;
            assert_eq!(results.len(), cases.len());
            for ((label, _, stock_expected, candidate_expected), (stock, candidate)) in
                cases.iter().zip(results)
            {
                pairs += 1;
                eprintln!("{context} {label}: stock {stock:?}, candidate {candidate:?}");
                assert_eq!(stock, *stock_expected, "{context} {label}");
                assert_eq!(candidate, *candidate_expected, "{context} {label}");
            }
        }
    }
    assert_eq!(pairs, 10);
    eprintln!("PDF physical-object matrix: {pairs} paired observations");
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd and both verified daily generations"]
fn verified_archive_pdf_xref_shapes_preserve_scan_order() -> io::Result<()> {
    const OPTIONS: &str = "Bytecode no\nScanHTML no\n";
    const FILE_LIMIT: &str = "stream: Heuristics.Limits.Exceeded.MaxFiles FOUND\0";
    let split = split_xref_page()?;
    let incremental = revised_page(false)?;
    let text = rule(ORDINARY_PAGE_TEXT, "Text")?;
    let competing = text.clone() + &rule(ORDINARY_PAGE_CONTENT, "Stream")?;
    let unrelated = rule(b"ordinary account summary", "Unrelated")?;
    let profiles = [
        (
            "page text",
            &text,
            OPTIONS.to_owned(),
            &[
                ("split", &split, TEXT, INCOMPLETE),
                ("incremental", &incremental, TEXT, INCOMPLETE),
            ][..],
        ),
        (
            "competing stream",
            &competing,
            OPTIONS.to_owned(),
            &[("split", &split, STREAM, INCOMPLETE)],
        ),
        (
            "unrelated local signature",
            &unrelated,
            OPTIONS.to_owned(),
            &[("split", &split, MISS, INCOMPLETE)],
        ),
        (
            "page text file cap",
            &text,
            format!("{OPTIONS}MaxFiles 2\nAlertExceedsMax yes\n"),
            &[("split", &split, FILE_LIMIT, INCOMPLETE)],
        ),
    ];
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let mut pairs = 0;
    for (generation, db, version) in verified_generations(root.path())? {
        for (profile, rules, options, cases) in &profiles {
            let context = format!("{generation} {profile}");
            fs::write(db.join("xref-shape.hdb"), rules)?;
            let inputs: Vec<_> = cases
                .iter()
                .map(|(_, file, _, _)| file.as_slice())
                .collect();
            let replies = paired_scan(root.path(), &db, version, &context, options, &inputs)?;
            assert_eq!(replies.len(), cases.len());
            for ((label, _, stock_expected, candidate_expected), (stock, candidate)) in
                cases.iter().zip(replies)
            {
                pairs += 1;
                eprintln!("{context} {label}: stock {stock:?}, candidate {candidate:?}");
                assert_eq!(stock, *stock_expected, "{context} {label}");
                assert_eq!(candidate, *candidate_expected, "{context} {label}");
            }
        }
    }
    assert_eq!(pairs, 10);
    eprintln!("PDF cross-reference matrix: {pairs} paired observations");
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and one of BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn verified_archive_pdf_page_text_matches_stock() -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let page = flate_page(ORDINARY_PAGE_CONTENT)?;
    let text_rule = rule(ORDINARY_PAGE_TEXT, "Text")?;
    let competing_rules = text_rule.clone() + &rule(ORDINARY_PAGE_CONTENT, "Stream")?;
    let stream_budget = page.len() + ORDINARY_PAGE_CONTENT.len();
    let boundary = page.len() + ORDINARY_PAGE_CONTENT.len() + ORDINARY_PAGE_TEXT.len();
    let exact = format!("MaxScanSize {boundary}\nAlertExceedsMax yes\n");
    let short = format!("MaxScanSize {}\nAlertExceedsMax yes\n", boundary - 1);
    let mut gaps = Vec::new();
    let mut mismatches = Vec::new();
    let mut pairs = 0;
    let mut exact_findings = 0;
    let mut incomplete = 0;
    for (generation, db, version) in verified_generations(root.path())? {
        let mut compare = |profile: &str,
                           rules: &str,
                           options: &str,
                           cases: &[(&str, &[u8], &str, &str)]|
         -> io::Result<()> {
            let context = format!("{generation} {profile}");
            fs::write(db.join("page-text.hdb"), rules)?;
            let inputs: Vec<_> = cases.iter().map(|(_, bytes, _, _)| *bytes).collect();
            let results = paired_scan(root.path(), &db, version, &context, options, &inputs)?;
            assert_eq!(results.len(), cases.len());
            for ((label, _, stock_expected, candidate_expected), (stock, candidate)) in
                cases.iter().zip(results)
            {
                pairs += 1;
                if stock != *stock_expected {
                    gaps.push(format!(
                        "{context} {label}: expected stock {stock_expected:?}, observed {stock:?}"
                    ));
                }
                if candidate != *candidate_expected {
                    mismatches.push(format!(
                        "{context} {label}: expected candidate {candidate_expected:?}, observed {candidate:?}"
                    ));
                } else if candidate == INCOMPLETE {
                    incomplete += 1;
                } else {
                    exact_findings += 1;
                }
                eprintln!("{context} {label}: stock {stock:?}, candidate {candidate:?}");
            }
            Ok(())
        };

        compare(
            "normalized-only",
            &text_rule,
            "ScanPDF yes\n",
            &[
                ("direct normalized text", ORDINARY_PAGE_TEXT, TEXT, TEXT),
                (
                    "direct decoded stream",
                    ORDINARY_PAGE_CONTENT,
                    MISS,
                    INCOMPLETE,
                ),
                ("ordinary page", &page, TEXT, INCOMPLETE),
            ],
        )?;
        // The local reference scans the decoded page stream before the normalized text.
        compare(
            "competing-stream",
            &competing_rules,
            "ScanPDF yes\n",
            &[
                (
                    "direct decoded stream",
                    ORDINARY_PAGE_CONTENT,
                    STREAM,
                    STREAM,
                ),
                ("ordinary page", &page, STREAM, INCOMPLETE),
            ],
        )?;
        compare(
            "parser-disabled",
            &competing_rules,
            "ScanPDF no\n",
            &[("ordinary page", &page, MISS, INCOMPLETE)],
        )?;
        compare(
            "decoded-stream-budget-exact",
            &competing_rules,
            &format!("MaxScanSize {stream_budget}\nAlertExceedsMax yes\n"),
            &[("ordinary page", &page, STREAM, INCOMPLETE)],
        )?;
        compare(
            "decoded-stream-budget-short",
            &competing_rules,
            &format!("MaxScanSize {}\nAlertExceedsMax yes\n", stream_budget - 1),
            &[("ordinary page", &page, SCAN_SIZE, INCOMPLETE)],
        )?;
        // The local page-text reference charges the root, decoded stream, and normalized text.
        // The full-feed measurements must demonstrate that the same boundary applies here.
        compare(
            "normalized-budget-exact",
            &text_rule,
            &exact,
            &[("ordinary page", &page, TEXT, INCOMPLETE)],
        )?;
        compare(
            "normalized-budget-short",
            &text_rule,
            &short,
            &[("ordinary page", &page, SCAN_SIZE, INCOMPLETE)],
        )?;
        compare(
            "normalized-budget-heuristic-precedence",
            &text_rule,
            &format!("{exact}HeuristicScanPrecedence yes\n"),
            &[("ordinary page", &page, SCAN_SIZE, INCOMPLETE)],
        )?;
        compare(
            "normalized-budget-html-disabled",
            &text_rule,
            &format!("{exact}ScanHTML no\n"),
            &[("ordinary page", &page, TEXT, INCOMPLETE)],
        )?;
    }
    eprintln!(
        "PDF text matrix: {pairs} paired observations, {exact_findings} exact findings, {incomplete} incomplete results, {} stock applicability gaps, {} reply mismatches",
        gaps.len(),
        mismatches.len()
    );
    assert!(
        gaps.is_empty() && mismatches.is_empty(),
        "Stock applicability gaps: {gaps:?}, reply mismatches: {mismatches:?}"
    );
    assert_eq!((pairs, exact_findings, incomplete), (24, 4, 20));
    Ok(())
}
