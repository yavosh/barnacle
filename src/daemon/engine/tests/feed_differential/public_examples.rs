//! Signed-feed qualification for public benign application and document examples.
use super::*;

const MANIFEST: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/public-examples/manifest.tsv"
));

fn public_corpus() -> io::Result<Vec<Vec<u8>>> {
    let root = PathBuf::from(
        std::env::var_os("BARNACLE_PUBLIC_EXAMPLES_DIR")
            .ok_or_else(|| io::Error::other("set BARNACLE_PUBLIC_EXAMPLES_DIR"))?,
    );
    let mut cases = Vec::new();
    for row in MANIFEST.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        let [name, size, digest] = fields.as_slice() else {
            return Err(io::Error::other("invalid public examples manifest"));
        };
        let size: usize = size.parse().map_err(io::Error::other)?;
        let mut bytes = Vec::new();
        fs::File::open(root.join(name))?
            .take(size as u64 + 1)
            .read_to_end(&mut bytes)?;
        let actual: String = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        if bytes.len() != size || actual != *digest {
            return Err(io::Error::other(
                "public examples input does not match manifest",
            ));
        }
        cases.push(bytes);
    }
    assert_eq!(cases.len(), 18);
    Ok(cases)
}

#[test]
#[ignore = "requires pinned Debian clamd, verified archives, and BARNACLE_PUBLIC_EXAMPLES_DIR"]
fn signed_public_examples_qualification() -> io::Result<()> {
    let cases = public_corpus()?;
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
                    .map(|bytes| stock_outcome(&socket, bytes))
                    .collect::<Vec<_>>()
            };
            let mut db = Generation::load(&f.config)?;
            assert_eq!(db.version(), version);
            assert!(db.partial_only);
            qualification::take();
            qualification::take_distinct();
            let gated = cases
                .iter()
                .filter(|bytes| {
                    reported(db.scan_checked(bytes.as_slice(), || Ok(()))) == Outcome::Incomplete
                })
                .count();
            assert_eq!(gated, cases.len(), "public examples production gate");
            assert_eq!(qualification::take(), qualification::Counts::default());
            assert_eq!(
                qualification::take_distinct(),
                qualification::DistinctCounts::default()
            );

            // Match the existing test-only qualification profile.
            db.partial_only = false;
            db.needs_hashes = db.has_hash_rules;
            let mut summary = Summary::default();
            let mut exercised = qualification::Counts::default();
            let mut boundary_disagreements = 0;
            for (bytes, stock) in cases.iter().zip(stock_outcomes) {
                let (reported, internal, counts) = qualified_scan(&db, bytes);
                exercised.logical += counts.logical;
                exercised.pdf_pre += counts.pdf_pre;
                exercised.pdf_parsed += counts.pdf_parsed;
                exercised.pdf_post_dump += counts.pdf_post_dump;
                exercised.pdf_end += counts.pdf_end;
                exercised.pe_all += counts.pe_all;
                exercised.pe_unpacker += counts.pe_unpacker;
                let boundary_matches = match &internal {
                    Outcome::Miss => reported == Outcome::Incomplete,
                    Outcome::Found(_) => reported == internal,
                    _ => false,
                };
                boundary_disagreements += usize::from(!boundary_matches);
                summary.record(&stock, &internal);
                total.record(&stock, &internal);
            }
            let distinct = qualification::take_distinct();
            println!(
                "{version}\tBytecode={enabled}\tgated_incomplete={gated}\tsummary={summary:?}\tboundary_disagreements={boundary_disagreements}\tinvocations={exercised:?}\tdistinct={distinct:?}"
            );
            assert_eq!(
                summary.complete_misses,
                cases.len(),
                "public examples qualification has unmatched or non-miss internal outcomes"
            );
            assert_eq!(
                boundary_disagreements, 0,
                "public examples boundary outcomes"
            );
            let (expected_entries, expected_distinct) = if enabled {
                (
                    qualification::Counts {
                        pe_unpacker: 3,
                        ..qualification::Counts::default()
                    },
                    qualification::DistinctCounts {
                        pe_unpacker: 1,
                        ..qualification::DistinctCounts::default()
                    },
                )
            } else {
                (
                    qualification::Counts::default(),
                    qualification::DistinctCounts::default(),
                )
            };
            assert_eq!(exercised, expected_entries);
            assert_eq!(distinct, expected_distinct);
        }
    }
    println!("public examples total={total:?}");
    assert_eq!(total.complete_misses, 72);
    Ok(())
}
