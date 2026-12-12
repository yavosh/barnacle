//! Authenticated signed-bytecode-only ordinary profile.
use super::*;

/// Exercise genuine signed-bytecode eligibility without the other database families.
#[test]
#[ignore = "requires pinned Debian clamd and BARNACLE_CVD_DIR"]
fn signed_bytecode_only_coverage() -> io::Result<()> {
    let mut cases = matrix_corpus()?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for (name, path) in [
        ("ledger-signed-pe", "authenticode/signed.exe.gz"),
        ("rich-pe", "pe/rich.exe.gz"),
    ] {
        let mut bytes = Vec::new();
        GzDecoder::new(File::open(root.join(path))?).read_to_end(&mut bytes)?;
        cases.push(Case { name, bytes });
    }
    let snapshot = PathBuf::from(std::env::var_os("BARNACLE_CVD_DIR").unwrap()).canonicalize()?;
    let mut f = Fixture::new();
    let (name, length, digest) = barnacle::bytecode::PINNED_ARCHIVE;
    link_verified_archive(&f, &snapshot.join(name), name, length, digest);
    f.config.disable_cache = true;
    let mut total = Summary::default();
    for enabled in [true, false] {
        f.config.bytecode = enabled;
        let options = if enabled {
            STOCK_OPTIONS.to_owned()
        } else {
            STOCK_OPTIONS.replace("Bytecode yes\n", "Bytecode no\n")
        };
        let stock_outcomes = {
            let (_daemon, socket) = start_verified_stock(&f, &options, "ClamAV 1.4.3")?;
            cases
                .iter()
                .map(|case| stock_outcome(&socket, &case.bytes))
                .collect::<Vec<_>>()
        };
        let db = Generation::load(&f.config)?;
        assert_eq!(db.version(), "ClamAV 1.4.3");
        assert!(db.has_archive);
        qualification::take_distinct();
        let mut summary = Summary::default();
        let mut omitted = Vec::new();
        let mut exercised = qualification::Counts::default();
        for (case, stock) in cases.iter().zip(stock_outcomes) {
            let (reported, internal, counts) = qualified_scan(&db, case.bytes.as_slice());
            exercised.logical += counts.logical;
            exercised.pdf_pre += counts.pdf_pre;
            exercised.pdf_parsed += counts.pdf_parsed;
            exercised.pdf_post_dump += counts.pdf_post_dump;
            exercised.pdf_end += counts.pdf_end;
            exercised.pe_all += counts.pe_all;
            exercised.pe_unpacker += counts.pe_unpacker;
            println!(
                "bytecode-only={enabled}\t{}\tstock={stock:?}\treported={reported:?}\tinternal={internal:?}\tinvocations={counts:?}",
                case.name
            );
            summary.record(&stock, &internal);
            total.record(&stock, &internal);
            let expected =
                if enabled && matches!(case.name, "eicar" | "eicar-zip" | "zip-locked-eicar") {
                    Outcome::Found("Eicar-Signature".into())
                } else {
                    Outcome::Miss
                };
            assert_eq!(stock, expected, "Bytecode={enabled}: {} stock", case.name);
            match stock {
                Outcome::Found(_) => {
                    assert_eq!(
                        internal, stock,
                        "Bytecode={enabled}: {} internal finding",
                        case.name
                    );
                    let public = if case.name == "zip-locked-eicar" {
                        Outcome::Incomplete
                    } else {
                        stock
                    };
                    assert_eq!(
                        reported, public,
                        "Bytecode={enabled}: {} public finding",
                        case.name
                    );
                }
                Outcome::Miss => {
                    assert_eq!(
                        reported,
                        Outcome::Incomplete,
                        "Bytecode={enabled}: {} public miss",
                        case.name
                    );
                    match internal {
                        Outcome::Miss => (),
                        Outcome::Incomplete => omitted.push(case.name),
                        _ => panic!(
                            "Bytecode={enabled}: {} unexpected internal outcome {internal:?}",
                            case.name
                        ),
                    }
                }
                _ => unreachable!("stock outcome verified above"),
            }
        }
        let distinct = qualification::take_distinct();
        println!(
            "bytecode-only={enabled}\tsummary={summary:?}\tomitted_controls={omitted:?}\tinvocations={exercised:?}\tdistinct={distinct:?}"
        );
        assert_eq!(summary.incomplete, omitted.len());
        assert_eq!(summary.exact_findings, if enabled { 3 } else { 0 });
        assert_eq!(
            summary.exact_findings + summary.complete_misses + summary.incomplete,
            cases.len()
        );
        let (expected_entries, expected_distinct) = if enabled {
            (
                qualification::Counts {
                    logical: 3,
                    pdf_pre: 16,
                    pdf_parsed: 16,
                    pdf_post_dump: 40,
                    pdf_end: 10,
                    pe_all: 0,
                    pe_unpacker: 3,
                },
                qualification::DistinctCounts {
                    logical: 1,
                    pdf: 2,
                    pe_all: 0,
                    pe_unpacker: 1,
                },
            )
        } else {
            (
                qualification::Counts::default(),
                qualification::DistinctCounts::default(),
            )
        };
        assert_eq!(exercised, expected_entries, "Bytecode={enabled}");
        assert_eq!(distinct, expected_distinct, "Bytecode={enabled}");
    }
    println!("bytecode-only total={total:?}");
    assert_eq!(
        total.disagreements + total.errors + total.skipped,
        0,
        "signed bytecode-only corpus contains wrong or unsupported verdicts"
    );
    Ok(())
}
