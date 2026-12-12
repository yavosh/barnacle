//! Fixed benign document corpus comparisons while the clean-verdict gate remains closed.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use md5::Md5;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

// Ordinary qpdf controls, macro-free Office packages, and passive legacy documents.
const TRACKED: &[(&str, &[u8])] = &[
    (
        "pdf/open/ordinary.pdf",
        include_bytes!("fixtures/pdf/open/ordinary.pdf"),
    ),
    (
        "pdf/qpdf-object-stream.pdf",
        include_bytes!("fixtures/pdf/qpdf-object-stream.pdf"),
    ),
    (
        "pdf/qpdf-object-stream-generated.pdf",
        include_bytes!("fixtures/pdf/qpdf-object-stream-generated.pdf"),
    ),
    (
        "ooxml/report.docx",
        include_bytes!("fixtures/ooxml/report.docx"),
    ),
    (
        "ooxml/report.xlsx",
        include_bytes!("fixtures/ooxml/report.xlsx"),
    ),
    (
        "ooxml/report.pptx",
        include_bytes!("fixtures/ooxml/report.pptx"),
    ),
    (
        "xls/arithmetic.xls",
        include_bytes!("fixtures/xls/arithmetic.xls"),
    ),
    (
        "xls/crate-outlines.xls",
        include_bytes!("fixtures/xls/crate-outlines.xls"),
    ),
    (
        "legacy-office/inventory.doc",
        include_bytes!("fixtures/legacy-office/inventory.doc"),
    ),
    (
        "legacy-office/inventory.ppt",
        include_bytes!("fixtures/legacy-office/inventory.ppt"),
    ),
    ("xls/dots.xls", include_bytes!("fixtures/xls/dots.xls")),
    (
        "xls/ledger-summary.xls",
        include_bytes!("fixtures/xls/ledger-summary.xls"),
    ),
];

type PinnedDocument = (&'static str, u64, &'static str);

// These are the exact document pins from the preserved 2026-12-10 rebuild manifests.
// Rebuilt OOXML bytes differ from the original public manifests. Do not substitute another build.
const REBUILT_PUBLIC: &[PinnedDocument] = &[
    (
        "businessplan.xls",
        8_192,
        "e3690453d4616de75c4d24dd642ff37aa54f760d416b4a145f9f6aab3cf54e7a",
    ),
    (
        "businessplan.xlsx",
        5_486,
        "15162757a5da8fc7406cf0861f25761d648cfdca93d2cc7cac45b62d8f3e8cd9",
    ),
    (
        "calendar.xls",
        24_576,
        "29f6b552da9bcdfc898a7cd605537205b93f6d8e90b781077c94d2d1b226701e",
    ),
    (
        "calendar.xlsx",
        16_613,
        "6525b8c47c6483c4c5d7c433bf31b430d7d57908b492a8948b8835e0fd01e187",
    ),
    (
        "cf-poi.xls",
        18_432,
        "a3ef473cca48d716edaa5fe08ae473d2ec8a6bef73dd61a4fb05de7afa27ca79",
    ),
    (
        "cf-poi.xlsx",
        12_479,
        "c19308ac29261534edd7239fccc2a28d0f256a4e0e3bc499203a52457fc9545e",
    ),
    (
        "loan-calculator.xls",
        5_632,
        "91e02d61e15a02ff803a64eeaa3d1a5641a6e623346f212676d28ca3fe6f9f04",
    ),
    (
        "loan-calculator.xlsx",
        4_381,
        "45d890ae5917b54c9df5ca7cb21c8f74ee4394f7d727a17cfd630289c85acd80",
    ),
    (
        "simple.docx",
        3_185,
        "027417a5a554ebc22b518677680786f5213d6341dd7094afca1d3a266c603145",
    ),
    (
        "ss-example-align.xlsx",
        3_518,
        "0153b49aa1cf7fafcdad3aa78987aaa624cd69c09ef273f21655731f43a94f47",
    ),
    (
        "timesheet.xls",
        6_144,
        "a57ef3a679aad5d94424c93c86dba9e0e1db779170cd439810428ee103528f9b",
    ),
    (
        "timesheet.xlsx",
        4_575,
        "b311eb7ca0ee9667507a1bbfa10fdbed9455ee99806ace39bee511cfc237ec2d",
    ),
];

const REBUILT_ADDITIONAL: &[PinnedDocument] = &[
    (
        "header.docx",
        2_929,
        "83610eec302e2a75620a98b9e412941d77938c71e3c24555d247338c884d46c0",
    ),
    (
        "header2.docx",
        2_926,
        "e677d113382ce8f60099e17043a3a4f7ba50b69bef2913e44f55f888f235a3e9",
    ),
    (
        "headertable.docx",
        3_071,
        "302c439704fb1e603bab9c7a276179922e21c7e3da6922c9fc677c20ba5e2c0f",
    ),
    (
        "simpleTable.docx",
        2_476,
        "29f2b501d3ffb32484142896595ba337e0ed55c6adc7dbc4ba9fa410a525fa95",
    ),
    (
        "slides.pptx",
        27_071,
        "22b278a37f533b36cd6b5446df34df00d7fce31a016878953b67776d01d5f672",
    ),
    (
        "styledTable.docx",
        2_629,
        "af6cc6b2864c963d3c1d306d6df96f1b5539d27c0b3f6bd400cfe4b2f64582b9",
    ),
    (
        "table.pptx",
        25_494,
        "d5ac632e51927797e86c408b754c0343adf84001b6153d868a9f9f6644945715",
    ),
    (
        "text.pptx",
        25_398,
        "55202cc262511a271c8a5e20fbe5dbe8728390e523b0844b3e3241ed89fbc258",
    ),
    (
        "title.pptx",
        25_140,
        "c196a070a45d03dcee0d44f9bd2583ab6268cd53a0540f43b0f2439d9e90e99e",
    ),
];

fn load_pinned(
    directory: &Path,
    manifest: &[PinnedDocument],
) -> io::Result<Vec<(&'static str, Vec<u8>)>> {
    let mut cases = Vec::new();
    for &(name, size, digest) in manifest {
        let mut bytes = Vec::new();
        File::open(directory.join(name))?
            .take(size + 1)
            .read_to_end(&mut bytes)?;
        let observed: String = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(bytes.len() as u64, size, "{name} size");
        assert_eq!(observed, digest, "{name} digest");
        cases.push((name, bytes));
    }
    Ok(cases)
}

fn compare(corpus: &str, cases: &[(&str, &[u8])]) -> io::Result<()> {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let root = root.path();
    let inputs: Vec<_> = cases.iter().map(|(_, bytes)| *bytes).collect();
    let mut pairs = 0;
    let mut mismatches = Vec::new();
    for (generation, db, version) in verified_generations(root)? {
        let profile = format!("{corpus} {generation}");
        let results = paired_scan(root, &db, version, &profile, "", &inputs)?;
        assert_eq!(results.len(), cases.len());
        for ((name, _), (stock, candidate)) in cases.iter().zip(results) {
            pairs += 1;
            eprintln!("{profile} {name}: stock {stock:?}, candidate {candidate:?}");
            if stock != MISS || candidate != INCOMPLETE {
                mismatches.push(format!(
                    "{profile} {name}: expected stock {MISS:?}, candidate {INCOMPLETE:?}; observed stock {stock:?}, candidate {candidate:?}"
                ));
            }
        }
    }
    eprintln!(
        "Document corpus {corpus}: {pairs} paired observations, {} reply mismatches",
        mismatches.len()
    );
    assert!(mismatches.is_empty(), "{mismatches:?}");
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and one of BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn verified_tracked_documents_remain_incomplete() -> io::Result<()> {
    compare("tracked", TRACKED)
}

#[test]
#[ignore = "requires pinned Debian clamd and archives, plus BARNACLE_REBUILT_PUBLIC_EXAMPLES_DIR and BARNACLE_REBUILT_ADDITIONAL_EXAMPLES_DIR"]
fn verified_rebuilt_public_documents_remain_incomplete() -> io::Result<()> {
    let public = std::env::var_os("BARNACLE_REBUILT_PUBLIC_EXAMPLES_DIR")
        .ok_or_else(|| io::Error::other("set BARNACLE_REBUILT_PUBLIC_EXAMPLES_DIR"))?;
    let additional = std::env::var_os("BARNACLE_REBUILT_ADDITIONAL_EXAMPLES_DIR")
        .ok_or_else(|| io::Error::other("set BARNACLE_REBUILT_ADDITIONAL_EXAMPLES_DIR"))?;
    let mut documents = load_pinned(Path::new(&public), REBUILT_PUBLIC)?;
    documents.extend(load_pinned(Path::new(&additional), REBUILT_ADDITIONAL)?);
    let cases: Vec<_> = documents
        .iter()
        .map(|(name, bytes)| (*name, bytes.as_slice()))
        .collect();
    assert_eq!(cases.len(), 21);
    compare("rebuilt-public", &cases)
}

#[test]
#[ignore = "requires pinned Debian clamd, BARNACLE_CVD_DIR and one of BARNACLE_LATER_DAILY_CVD or BARNACLE_LATER_DAILY_CLD"]
fn verified_document_local_hash_controls_match_stock() -> io::Result<()> {
    // Local envelope controls, not proof of matching inside any document parser.
    // Pin the measured publication result under both verified generations.
    let cases = [
        ("pdf/open/ordinary.pdf", true),
        ("ooxml/report.docx", true),
        ("ooxml/report.xlsx", true),
        ("ooxml/report.pptx", true),
        ("legacy-office/inventory.doc", false),
        ("xls/arithmetic.xls", true),
        ("legacy-office/inventory.ppt", true),
    ];
    let inputs: Vec<_> = cases
        .iter()
        .map(|(name, _)| TRACKED.iter().find(|(path, _)| path == name).unwrap().1)
        .collect();
    let mut rules = String::new();
    let mut expected = Vec::new();
    for (index, bytes) in inputs.iter().enumerate() {
        let digest: String = Md5::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let name = format!("CoverageGate.Document.Receipt{index}");
        rules.push_str(&format!("{digest}:{}:{name}\n", bytes.len()));
        expected.push(format!("stream: {name}.UNOFFICIAL FOUND\0"));
    }
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let mut pairs = 0;
    let mut exact = 0;
    let mut incomplete = 0;
    for (generation, db, version) in verified_generations(root.path())? {
        fs::write(db.join("document-controls.hdb"), &rules)?;
        let profile = format!("{generation} document local hash");
        let results = paired_scan(root.path(), &db, version, &profile, "", &inputs)?;
        assert_eq!(results.len(), inputs.len());
        for (((name, publish), expected), (stock, candidate)) in
            cases.iter().zip(&expected).zip(results)
        {
            pairs += 1;
            eprintln!("{profile} {name}: stock {stock:?}, candidate {candidate:?}");
            assert_eq!(&stock, expected);
            if *publish {
                assert_eq!(&candidate, expected);
                exact += 1;
            } else {
                assert_eq!(candidate, INCOMPLETE);
                incomplete += 1;
            }
        }
    }
    eprintln!(
        "Document local hash controls: {pairs} pairs, {exact} exact, {incomplete} incomplete"
    );
    Ok(())
}
