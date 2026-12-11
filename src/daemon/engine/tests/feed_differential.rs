//! Signed-feed qualification on ordinary, non-executed local fixtures.
use super::*;
use barnacle::bytecode::qualification;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};

const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const RECEIPT: &[u8] = b"Quarterly stationery receipt\n12 blue folders\n3 cartons of paper\n";

struct Case {
    name: &'static str,
    bytes: Vec<u8>,
}

fn corpus() -> io::Result<Vec<Case>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut cases = Vec::new();
    let mut add = |name, bytes| cases.push(Case { name, bytes });
    add("receipt", RECEIPT.to_vec());
    add(
        "receipt-utf8",
        "Inventory: cahiers, dossiers et fournitures. Quantité : 12.\n"
            .as_bytes()
            .to_vec(),
    );
    add(
        "html",
        b"<!DOCTYPE html><html><head><title>Inventory</title></head><body><p>12 folders</p></body></html>"
            .to_vec(),
    );
    add(
        "xml",
        br#"<?xml version="1.0" encoding="UTF-8"?><receipt><item count="12">folders</item></receipt>"#
            .to_vec(),
    );
    add(
        "mail",
        b"From: inventory@example.com\r\nTo: office@example.org\r\nSubject: Receipt\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n12 folders received.\r\n".to_vec(),
    );
    add(
        "zip-stored",
        zip::zip(&[("receipt.txt", RECEIPT)], false, false, false)?,
    );
    add(
        "zip-deflated",
        zip::zip(&[("receipt.txt", RECEIPT)], true, false, false)?,
    );
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(RECEIPT)?;
    add("gzip", gzip.finish()?);
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_mode(0o644);
    header.set_size(RECEIPT.len() as u64);
    header.set_cksum();
    tar.append_data(&mut header, "receipt.txt", RECEIPT)?;
    add("tar", tar.into_inner()?);
    for (name, path) in [
        ("pdf", "pdf/qpdf-object-stream.pdf"),
        ("docx", "ooxml/report.docx"),
        ("pptx", "ooxml/report.pptx"),
        ("xlsx", "ooxml/report.xlsx"),
        ("odt", "ooxml/report.odt"),
        ("xls-ledger", "xls/ledger-summary.xls"),
        ("xls-arithmetic", "xls/arithmetic.xls"),
        ("xls-drawings", "xls/crate-outlines.xls"),
        ("jpeg", "images/blue.jpg"),
        ("png", "images/blue.png"),
        ("tiff", "images/blue.tiff"),
        ("java-class", "java/Note.class.bin"),
        ("xar", "xar/inventory.xar"),
        ("ledger-pe", "upx/ledger.exe"),
    ] {
        add(name, fs::read(root.join(path))?);
    }
    let mut macho = Vec::new();
    GzDecoder::new(File::open(root.join("macho/ordinary.o.gz"))?).read_to_end(&mut macho)?;
    add("macho", macho);
    add("eicar", EICAR.to_vec());
    add(
        "eicar-zip",
        zip::zip(&[("eicar.txt", EICAR)], true, false, false)?,
    );
    Ok(cases)
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Found(String),
    Miss,
    Incomplete,
    Skipped,
    Error(String),
}

fn reported(result: io::Result<ScanResult>) -> Outcome {
    match result {
        Ok(ScanResult::Found(hit)) => Outcome::Found(hit.name),
        Ok(ScanResult::Incomplete) => Outcome::Incomplete,
        Ok(ScanResult::Skipped) => Outcome::Skipped,
        Err(error) => Outcome::Error(format!("{:?}: {error}", error.kind())),
    }
}

fn stock_outcome(socket: &Path, bytes: &[u8]) -> Outcome {
    stock_reply(stock::stream_frame(bytes).and_then(|frame| stock::unix_request(socket, &frame)))
}

fn stock_reply(reply: io::Result<String>) -> Outcome {
    match reply {
        Ok(reply) if reply == "stream: OK\0" => Outcome::Miss,
        Ok(reply) => {
            if let Some(name) = reply
                .strip_prefix("stream: ")
                .and_then(|reply| reply.strip_suffix(" FOUND\0"))
            {
                Outcome::Found(name.into())
            } else {
                Outcome::Error(reply)
            }
        }
        Err(error) => Outcome::Error(format!("{:?}: {error}", error.kind())),
    }
}

#[derive(Debug, Default)]
struct Summary {
    exact_findings: usize,
    complete_misses: usize,
    incomplete: usize,
    disagreements: usize,
    errors: usize,
    skipped: usize,
}

impl Summary {
    fn record(&mut self, stock: &Outcome, internal: &Outcome) {
        match (stock, internal) {
            (Outcome::Error(_), _) | (_, Outcome::Error(_)) => self.errors += 1,
            (Outcome::Miss, Outcome::Incomplete) => self.incomplete += 1,
            (Outcome::Miss, Outcome::Miss) => self.complete_misses += 1,
            (Outcome::Miss, Outcome::Skipped) => self.skipped += 1,
            (Outcome::Found(want), Outcome::Found(got)) if want == got => self.exact_findings += 1,
            _ => self.disagreements += 1,
        }
    }
}

fn qualified_scan(db: &Generation, bytes: &[u8]) -> (Outcome, Outcome, qualification::Counts) {
    qualification::take();
    let mut internal = None;
    let result = db.scan_checked_observed(
        bytes,
        || Ok(()),
        |verdict| {
            internal = Some(match verdict {
                Verdict::Found(name) => Outcome::Found(name.clone()),
                Verdict::Miss => Outcome::Miss,
                Verdict::Incomplete | Verdict::Handlers { .. } => Outcome::Incomplete,
                Verdict::Skipped => Outcome::Skipped,
            });
        },
    );
    let reported = reported(result);
    let internal = internal.unwrap_or_else(|| match &reported {
        Outcome::Found(name) => Outcome::Found(name.clone()),
        Outcome::Skipped => Outcome::Skipped,
        Outcome::Error(error) => Outcome::Error(error.clone()),
        _ => Outcome::Incomplete,
    });
    let counts = qualification::take();
    (reported, internal, counts)
}

const STOCK_OPTIONS: &str = concat!(
    "Bytecode yes\nBytecodeUnsigned no\nBytecodeMode ForceInterpreter\n",
    "BytecodeTimeout 10000\nDisableCache yes\nHeuristicAlerts yes\n",
    "HeuristicScanPrecedence no\nMaxFileSize 104857600\nMaxScanSize 419430400\n",
    "MaxRecursion 17\nMaxFiles 10000\nMaxScanTime 0\n",
);

#[test]
#[ignore = "requires pinned Debian clamd and verified archives in both CVD environment paths"]
fn signed_feed_differential() -> io::Result<()> {
    let cases = corpus()?;
    let later = PathBuf::from(std::env::var_os("BARNACLE_LATER_DAILY_CVD").unwrap());
    let mut total = Summary::default();
    let mut diagnostic = Summary::default();
    for (daily, version) in [
        (None, PINNED_VERSION),
        (Some(later.as_path()), LATER_VERSION),
    ] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        let stock_outcomes = {
            let (_daemon, socket) = start_verified_stock(&f, STOCK_OPTIONS, version)?;
            cases
                .iter()
                .map(|case| stock_outcome(&socket, &case.bytes))
                .collect::<Vec<_>>()
        };
        let mut db = Generation::load(&f.config)?;
        assert_eq!(db.version(), version);
        assert!(db.partial_only);
        qualification::take_distinct();
        let gated = cases
            .iter()
            .map(|case| reported(db.scan_checked(case.bytes.as_slice(), || Ok(()))))
            .collect::<Vec<_>>();
        assert!(gated.iter().all(|outcome| *outcome == Outcome::Incomplete));
        assert_eq!(
            qualification::take_distinct(),
            qualification::DistinctCounts::default()
        );

        // Exercise the actual matcher with the verified signed feed in this test only.
        db.partial_only = false;
        db.needs_hashes = db.has_hash_rules;
        let mut summary = Summary::default();
        let mut exercised = qualification::Counts::default();
        for ((case, stock), gated) in cases.iter().zip(stock_outcomes).zip(gated) {
            let (reported, internal, counts) = qualified_scan(&db, case.bytes.as_slice());
            exercised.logical += counts.logical;
            exercised.pdf_pre += counts.pdf_pre;
            exercised.pdf_parsed += counts.pdf_parsed;
            exercised.pdf_post_dump += counts.pdf_post_dump;
            exercised.pdf_end += counts.pdf_end;
            exercised.pe_all += counts.pe_all;
            exercised.pe_unpacker += counts.pe_unpacker;
            println!(
                "{version}\t{}\t{} bytes\tstock={stock:?}\tgated={gated:?}\treported={reported:?}\tinternal={internal:?}\tinvocations={counts:?}",
                case.name,
                case.bytes.len(),
            );
            summary.record(&stock, &internal);
            total.record(&stock, &internal);
        }
        let distinct = qualification::take_distinct();
        println!(
            "{version}\tsummary={summary:?}\tinvocations={exercised:?}\tdistinct={distinct:?}"
        );
        assert_eq!(
            exercised,
            qualification::Counts {
                logical: 0,
                pdf_pre: 2,
                pdf_parsed: 2,
                pdf_post_dump: 8,
                pdf_end: 0,
                pe_all: 0,
                pe_unpacker: 1,
            },
            "{version}: expected interpreter invocations for the pinned corpus"
        );
        assert_eq!(
            distinct,
            qualification::DistinctCounts {
                pdf: 2,
                pe_unpacker: 1,
                ..qualification::DistinctCounts::default()
            },
            "{version}: distinct executed modules for the pinned corpus"
        );
        drop(db);

        // Isolate ordinary PDF traversal from signed bytecode hook metadata.
        f.config.bytecode = false;
        let pdf = cases.iter().find(|case| case.name == "pdf").unwrap();
        let options = STOCK_OPTIONS.replace("Bytecode yes\n", "Bytecode no\n");
        let stock = {
            let (_daemon, socket) = start_verified_stock(&f, &options, version)?;
            stock_outcome(&socket, pdf.bytes.as_slice())
        };
        let mut db = Generation::load(&f.config)?;
        assert!(db.partial_only);
        qualification::take_distinct();
        let gated = reported(db.scan_checked(pdf.bytes.as_slice(), || Ok(())));
        assert_eq!(gated, Outcome::Incomplete);
        assert_eq!(
            qualification::take_distinct(),
            qualification::DistinctCounts::default()
        );
        db.partial_only = false;
        db.needs_hashes = db.has_hash_rules;
        let (reported, internal, counts) = qualified_scan(&db, pdf.bytes.as_slice());
        println!(
            "{version}\tpdf diagnostic Bytecode=no\tstock={stock:?}\tgated={gated:?}\treported={reported:?}\tinternal={internal:?}\tinvocations={counts:?}"
        );
        diagnostic.record(&stock, &internal);
        assert_eq!(
            qualification::take_distinct(),
            qualification::DistinctCounts::default()
        );
        assert_eq!(
            counts,
            qualification::Counts::default(),
            "{version}: Bytecode=no must not enter the interpreter"
        );
    }
    println!("total={total:?}\tpdf-diagnostic={diagnostic:?}");
    assert_eq!(
        total.disagreements
            + total.errors
            + total.incomplete
            + total.skipped
            + diagnostic.disagreements
            + diagnostic.errors
            + diagnostic.incomplete
            + diagnostic.skipped,
        0,
        "signed-feed coverage is not qualified"
    );
    Ok(())
}

mod documents;
mod matrix;
mod ordinary_pe;
mod public_examples;
