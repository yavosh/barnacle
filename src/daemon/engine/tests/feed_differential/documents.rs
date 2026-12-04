//! Signed-feed differential for standard qpdf-generated document fixtures.
use super::*;

fn document_corpus() -> io::Result<Vec<Case>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pdf/open");
    // Only unmodified qpdf controls documented in the fixture README.
    [
        "ordinary.pdf",
        "locked.pdf",
        "r2-rc4.pdf",
        "r3-rc4.pdf",
        "r4-rc4.pdf",
        "r4.pdf",
        "r5.pdf",
        "r6.pdf",
        "r4-clear-metadata.pdf",
        "r6-clear-metadata.pdf",
        "stored.pdf",
        "restricted.pdf",
        "two.pdf",
        "r3-packed.pdf",
        "r4-packed.pdf",
        "r5-packed.pdf",
        "r6-packed.pdf",
        "r6-restricted-packed.pdf",
        "r6-stored-packed.pdf",
        "r6-two-packed.pdf",
    ]
    .into_iter()
    .map(|name| {
        Ok(Case {
            name,
            bytes: fs::read(root.join(name))?,
        })
    })
    .collect()
}

#[test]
#[ignore = "requires pinned Debian clamd and verified archives in both CVD environment paths"]
fn signed_qpdf_document_qualification() -> io::Result<()> {
    let cases = document_corpus()?;
    let later = PathBuf::from(std::env::var_os("BARNACLE_LATER_DAILY_CVD").unwrap());
    let mut total = Summary::default();
    for (daily, version) in [
        (None, PINNED_VERSION),
        (Some(later.as_path()), LATER_VERSION),
    ] {
        let mut f = verified_fixture_with_daily(daily)?;
        f.config.disable_cache = true;
        for enabled in [true, false] {
            f.config.bytecode = enabled;
            let options = if enabled {
                STOCK_OPTIONS.to_owned()
            } else {
                STOCK_OPTIONS.replace("Bytecode yes\n", "Bytecode no\n")
            };
            let stock_outcomes = {
                let (_daemon, socket) = start_verified_stock(&f, &options, version)?;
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

            // Qualify the actual signed matcher without changing production coverage.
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
                    "{version}\tBytecode={enabled}\t{}\tstock={stock:?}\tgated={gated:?}\treported={reported:?}\tinternal={internal:?}\tinvocations={counts:?}",
                    case.name
                );
                summary.record(&stock, &internal);
                total.record(&stock, &internal);
                assert_eq!(
                    stock,
                    Outcome::Miss,
                    "{version}: Bytecode={enabled} {} stock",
                    case.name
                );
                assert_eq!(
                    internal,
                    Outcome::Miss,
                    "{version}: Bytecode={enabled} {} internal",
                    case.name
                );
                assert_eq!(
                    reported,
                    Outcome::Incomplete,
                    "{version}: Bytecode={enabled} {} reported",
                    case.name
                );
            }
            let distinct = qualification::take_distinct();
            println!(
                "{version}\tBytecode={enabled}\tsummary={summary:?}\tinvocations={exercised:?}\tdistinct={distinct:?}"
            );
            let (expected_entries, expected_distinct) = if enabled {
                (
                    qualification::Counts {
                        pdf_pre: 40,
                        pdf_parsed: 40,
                        pdf_post_dump: 112,
                        pdf_end: 38,
                        ..qualification::Counts::default()
                    },
                    qualification::DistinctCounts {
                        pdf: 2,
                        ..qualification::DistinctCounts::default()
                    },
                )
            } else {
                (
                    qualification::Counts::default(),
                    qualification::DistinctCounts::default(),
                )
            };
            assert_eq!(exercised, expected_entries, "{version}: Bytecode={enabled}");
            assert_eq!(distinct, expected_distinct, "{version}: Bytecode={enabled}");
        }
    }
    println!("documents total={total:?}");
    assert_eq!(
        total.disagreements + total.errors + total.incomplete + total.skipped,
        0,
        "signed-feed standard document coverage is not qualified"
    );
    Ok(())
}
