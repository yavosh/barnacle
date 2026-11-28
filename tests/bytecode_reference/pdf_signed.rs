use barnacle::bytecode::Program;
use barnacle::objects::{Options, PdfHooks, Verdict, scan_with_pdf_hooks};
use std::{
    cell::Cell,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    time::Duration,
};

// Stock opcodes per signed program in PRE, PARSED, POSTDUMP and END order.
const PHASES: [[usize; 2]; 4] = [[8, 7], [5, 14], [5, 7], [5, 7]];

fn stock_phases(escaped: bool) -> &'static [[usize; 2]] {
    if escaped { &PHASES } else { &PHASES[..3] }
}

pub(super) fn check_filtered_files(
    programs: &[Program],
    socket: &Path,
    root: &Path,
) -> io::Result<()> {
    let ordinary = include_bytes!("../fixtures/pdf/open/ordinary.pdf");
    let change = |from: &[u8], to: &[u8]| {
        // Preserve the ordinary document's object and xref offsets.
        assert_eq!(from.len(), to.len());
        let mut bytes = ordinary.to_vec();
        let at = memchr::memmem::find(&bytes, from).unwrap();
        bytes[at..at + from.len()].copy_from_slice(to);
        bytes
    };
    let short = change(b"/FlateDecode", b"/Fl         ");
    let missing = change(b"/Contents 7 0 R", b"/Contents 9 0 R");
    let generation = change(b"/Contents 7 0 R", b"/Contents 7 1 R");
    let lone_cr = change(b">>\nstream\n", b">>\nstream\r");
    let cases: &[(&[u8], usize, Option<&str>)] = &[
        (
            include_bytes!("../fixtures/pdf/open/hex-lzw.pdf"),
            3,
            Some("0x4000"),
        ),
        (
            include_bytes!("../fixtures/pdf/open/lzw.pdf"),
            3,
            Some("0x4000"),
        ),
        (
            include_bytes!("../fixtures/pdf/open/lzw-late.pdf"),
            2,
            Some("0x4000"),
        ),
        (ordinary, 2, None),
        (&short, 2, None),
        (&missing, 3, Some("0x200")),
        (&generation, 3, Some("0x200")),
        (&lone_cr, 2, Some("0x80")),
    ];
    for &(pdf, dumps, flag) in cases {
        let mut log = File::open(root.join("clamd.log"))?;
        log.seek(SeekFrom::End(0))?;
        assert_eq!(
            super::unix_request(socket, &super::stream_frame(pdf)?)?,
            super::STOCK_MISS
        );
        let mut trace = String::new();
        log.read_to_string(&mut trace)?;
        let flags: Vec<_> = trace
            .lines()
            .filter_map(|line| line.split_once("cli_pdf: flags ").map(|(_, value)| value))
            .collect();
        assert_eq!(flags, flag.as_slice());
        assert_eq!(trace.matches("pdf_extract_obj: extracted").count(), dumps);
        let end = flag.is_some();
        let calls = 2 + dumps + usize::from(end);
        assert_eq!(
            trace
                .matches("Bytecode executing hook id 258 (2 hooks)")
                .count(),
            calls
        );

        let complete = matches!(flag, None | Some("0x4000"));
        let scan = |subset| {
            let mut checks = 0usize;
            let verdict = scan_with_pdf_hooks(
                pdf,
                &Options::default(),
                root,
                Some(PdfHooks {
                    programs: subset,
                    debug: false,
                    timeout: Duration::from_secs(10),
                }),
                |_, _| Ok(Verdict::Miss),
                || {
                    checks += 1;
                    Ok(())
                },
            )?;
            assert_eq!(
                verdict,
                if complete {
                    Verdict::Miss
                } else {
                    Verdict::Incomplete
                }
            );
            Ok::<_, io::Error>(checks)
        };
        let both = scan(programs)?;
        if !complete {
            continue;
        }
        // The second module checks 6 instructions at PRE, 13 at PARSED, and 6 at each later phase.
        assert_eq!(
            both - scan(&programs[..1])?,
            6 + 13 + 6 * (dumps + usize::from(end))
        );
    }
    Ok(())
}

pub(super) fn check_stock_trace(log: &str, escaped: bool) {
    let phases = stock_phases(escaped);
    let counts: Vec<usize> = log
        .lines()
        .filter_map(|line| line.split_once("after executing "))
        .map(|(_, count)| count.strip_suffix(" opcodes").unwrap().parse().unwrap())
        .collect();
    assert_eq!(counts, phases.as_flattened());
    assert_eq!(
        log.matches("Bytecode executing hook id 258 (2 hooks)")
            .count(),
        phases.len()
    );
    assert_eq!(log.matches("Bytecode 3 returned 0").count(), phases.len());
    assert_eq!(log.matches("Bytecode 4 returned 0").count(), phases.len());
    assert_eq!(
        log.matches("previous tempfile had 0 bytes").count(),
        counts.len()
    );
}

pub(super) fn check_traversal(programs: &[Program], pdf: &[u8], escaped: bool) -> io::Result<()> {
    let scratch = tempfile::tempdir()?;
    let expected = if escaped {
        Verdict::Found("Heuristics.PDF.ObfuscatedNameObject".into())
    } else {
        Verdict::Miss
    };
    let scan = |programs| {
        let checks = Cell::new(0usize);
        let mut before_child = 0;
        let mut visits = Vec::new();
        let verdict = scan_with_pdf_hooks(
            pdf,
            &Options::default(),
            scratch.path(),
            Some(PdfHooks {
                programs,
                debug: false,
                timeout: Duration::from_secs(10),
            }),
            |object, _| {
                let depth = object.parents.len();
                if depth == 1 && !object.normalized {
                    before_child = checks.get();
                }
                visits.push((depth, object.bytes.len(), object.normalized));
                Ok(Verdict::Miss)
            },
            || {
                checks.set(checks.get() + 1);
                Ok(())
            },
        )?;
        assert_eq!(verdict, expected);
        assert_eq!(
            visits,
            [(0, pdf.len(), false), (1, 39, false), (1, 39, true)]
        );
        Ok::<_, io::Error>((before_child, checks.get() - before_child))
    };

    // Keep PDF hook metadata active during all three scans. Subtract the other
    // program's scan to isolate this program before and after the attachment.
    let both = scan(programs)?;
    let phases = stock_phases(escaped);
    for (module, other) in [&programs[1..], &programs[..1]].into_iter().enumerate() {
        let only_other = scan(other)?;
        // The stock interpreter counts a synthetic entry CALL on each invocation.
        let work = |calls: &[[usize; 2]]| calls.iter().map(|pair| pair[module] - 1).sum::<usize>();
        assert_eq!(both.0 - only_other.0, work(&phases[..2]));
        assert_eq!(both.1 - only_other.1, work(&phases[2..]));
    }
    Ok(())
}
