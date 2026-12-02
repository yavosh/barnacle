use barnacle::bytecode::Program;
use barnacle::objects::{Options, PdfHooks, Verdict, scan_with_pdf_hooks};
use std::{
    cell::Cell,
    fs,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    os::unix::fs::PermissionsExt,
    path::Path,
    time::Duration,
};

const ORDINARY: &[u8] = include_bytes!("../fixtures/pdf/open/ordinary.pdf");

fn change(from: &[u8], to: &[u8]) -> Vec<u8> {
    replace(ORDINARY, from, to)
}

fn replace(pdf: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    // Preserve the document's object and xref offsets.
    assert_eq!(from.len(), to.len());
    let mut bytes = pdf.to_vec();
    let at = memchr::memmem::find(&bytes, from).unwrap();
    bytes[at..at + from.len()].copy_from_slice(to);
    bytes
}

pub(super) fn check_phase_masks(executable: &Path, miss: &str) -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let db = root.path().join("db");
    fs::create_dir(&db)?;
    let extra_lf = change(b" >>\nstream\n", b">>stream\r\n\n");
    let lf_lf = change(b" >>\nstream\n", b">> stream\n\n");
    let two_extra = change(b" /Length 44 >>\nstream\n", b"/Length 44>>stream\r\n\n\n");
    let cr_retry = change(b" /Length 44 >>\nstream\n", b"/Length 46 >>stream\rX\n");
    let direct_lengths: Vec<_> = (42..=46)
        .map(|length| {
            change(
                b"44 >>\nstream\n",
                format!("{length}\t>>\nstream\r").as_bytes(),
            )
        })
        .collect();
    let attachment = b"Quarterly statement from accounting.";
    let hash = barnacle::hash_reader(attachment.as_slice())?;
    let hdb = db.join("attachment.hdb");
    fs::write(
        &hdb,
        format!("{}:{}:Pdf.Attachment\n", hash.md5_hex(), attachment.len()),
    )?;
    {
        let (_daemon, socket) = super::start(root.path(), executable, "Bytecode no\n")?;
        let check = |bytes: &[u8]| -> io::Result<()> {
            assert_eq!(
                super::unix_request(&socket, &super::stream_frame(bytes)?)?,
                "stream: Pdf.Attachment.UNOFFICIAL FOUND\0"
            );
            Ok(())
        };
        for pdf in [
            ORDINARY,
            include_bytes!("../fixtures/pdf/open/r6.pdf").as_slice(),
            include_bytes!("../fixtures/pdf/open/r2-rc4.pdf").as_slice(),
        ] {
            for bytes in [pdf, &replace(pdf, b" >>\nstream\n", b">>stream\r\n\n")] {
                check(bytes)?;
            }
        }
        check(&lf_lf)?;
        check(&two_extra)?;
        check(&cr_retry)?;
        for pdf in &direct_lengths {
            check(pdf)?;
        }
    }
    fs::remove_file(hdb)?;
    fs::write(db.join("phase.cbc"), super::scalar::pdf_phase_mask())?;
    let (_daemon, socket) = super::start(
        root.path(),
        executable,
        "Debug yes\nBytecodeUnsigned yes\nBytecodeMode ForceInterpreter\n",
    )?;
    let lone_cr = change(b">>\nstream\n", b">>\nstream\r");
    let late_cr = change(b"32 >>\nstream\n", b"32 >>\nstream\r");
    let prefixed = [b" \n".as_slice(), &lone_cr].concat();
    let normal = [(4, 0), (1, 0), (2, 0), (2, 0)];
    let flagged = [(4, 0), (1, 0), (2, 128), (2, 128), (3, 128)];
    let retry = [(4, 0), (1, 0), (2, 64), (2, 64), (3, 64)];
    let mut log = File::open(root.path().join("clamd.log"))?;
    for (bytes, reply, phases) in [
        (ORDINARY, miss, normal.as_slice()),
        (&extra_lf, miss, normal.as_slice()),
        (&lf_lf, miss, retry.as_slice()),
        (&two_extra, miss, retry.as_slice()),
        (
            &cr_retry,
            miss,
            &[(4, 0), (1, 0), (2, 192), (2, 192), (3, 192)],
        ),
        (&lone_cr, miss, flagged.as_slice()),
        (
            &late_cr,
            miss,
            &[(4, 0), (1, 0), (2, 0), (2, 128), (3, 128)],
        ),
        (
            &prefixed,
            miss,
            &[(4, 2), (1, 2), (2, 130), (2, 130), (3, 130)],
        ),
    ]
    .into_iter()
    .chain(
        direct_lengths
            .iter()
            .map(|pdf| (pdf.as_slice(), miss, flagged.as_slice())),
    ) {
        log.seek(SeekFrom::End(0))?;
        assert_eq!(
            super::unix_request(&socket, &super::stream_frame(bytes)?)?,
            reply
        );
        let mut trace = String::new();
        log.read_to_string(&mut trace)?;
        // Each diagnostic is a ten-digit unsigned integer with the probe's tag.
        let actual: Vec<_> = trace
            .as_bytes()
            .windows(10)
            .filter_map(|field| {
                let n: u32 = std::str::from_utf8(field).ok()?.parse().ok()?;
                (n >> 24 == 0x51).then_some(((n >> 16) & 255, n & 0xffff))
            })
            .collect();
        assert_eq!(actual, phases);
    }
    Ok(())
}

// Stock opcodes per signed program in PRE, PARSED, POSTDUMP and END order.
const PHASES: [[usize; 2]; 4] = [[8, 7], [5, 14], [5, 7], [5, 7]];

fn stock_phases(escaped: bool) -> &'static [[usize; 2]] {
    if escaped { &PHASES } else { &PHASES[..3] }
}

pub(super) fn check_filtered_files(
    programs: &[(Option<u32>, Program)],
    socket: &Path,
    root: &Path,
) -> io::Result<()> {
    let short = change(b"/FlateDecode", b"/Fl         ");
    let missing = change(b"/Contents 7 0 R", b"/Contents 9 0 R");
    let generation = change(b"/Contents 7 0 R", b"/Contents 7 1 R");
    let direct_cr = change(b"44 >>\nstream\n", b"44\t>>\nstream\r");
    let retry = change(b" >>\nstream\n", b">> stream\n\n");
    let extra_lf = change(b" >>\nstream\n", b">>stream\r\n\n");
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
        (ORDINARY, 2, None),
        (&retry, 2, Some("0x40")),
        (&extra_lf, 2, None),
        (&short, 2, None),
        (&missing, 3, Some("0x200")),
        (&generation, 3, Some("0x200")),
        (&lone_cr, 2, Some("0x80")),
        (&direct_cr, 2, Some("0x80")),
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

        let complete = matches!(flag, None | Some("0x4000" | "0x80" | "0x40"));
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

pub(super) fn check_traversal(
    programs: &[(Option<u32>, Program)],
    pdf: &[u8],
    escaped: bool,
) -> io::Result<()> {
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
