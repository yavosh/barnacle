use barnacle::bytecode::Program;
use barnacle::objects::{Options, PdfHooks, Verdict, scan_with_pdf_hooks};
use std::{cell::Cell, io, time::Duration};

// Stock opcodes per signed program in PRE, PARSED, POSTDUMP and END order.
const PHASES: [[usize; 2]; 4] = [[8, 7], [5, 14], [5, 7], [5, 7]];

fn stock_phases(escaped: bool) -> &'static [[usize; 2]] {
    if escaped { &PHASES } else { &PHASES[..3] }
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
