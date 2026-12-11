//! Broader signed-feed profiles on explicit, harmless ordinary inputs.
use super::*;

fn matrix_corpus() -> io::Result<Vec<Case>> {
    let mut cases = corpus()?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for (name, path) in [
        ("pdf-qpdf-generated", "pdf/qpdf-object-stream-generated.pdf"),
        ("pdf-classic", "pdf/open/ordinary.pdf"),
        ("pdf-locked", "pdf/open/locked.pdf"),
        ("pdf-open-rc4", "pdf/open/r2-rc4.pdf"),
        ("pdf-open-aes", "pdf/open/r6.pdf"),
        ("xz", "archive-child.xz"),
    ] {
        cases.push(Case {
            name,
            bytes: fs::read(root.join(path))?,
        });
    }
    for (name, path) in [
        ("elf", "macho/elf.o.gz"),
        ("macho-arm64", "macho/arm64.o.gz"),
        ("dmg", "dmg/hdiutil-udro.dmg.gz"),
        ("udf", "udf/hdiutil-udf.iso.gz"),
    ] {
        let mut bytes = Vec::new();
        GzDecoder::new(File::open(root.join(path))?).read_to_end(&mut bytes)?;
        cases.push(Case { name, bytes });
    }
    cases.push(Case {
        name: "mail-html",
        bytes: b"From: inventory@example.com\r\nTo: office@example.org\r\nSubject: Inventory\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n<html><body><p>Inventory: <a href=\"https://example.com/inventory\">https://example.com/inventory</a></p></body></html>\r\n".to_vec(),
    });
    let inner = zip::zip(&[("receipt.txt", RECEIPT)], true, false, false)?;
    cases.push(Case {
        name: "nested-zip",
        bytes: zip::zip(&[("receipt.zip", &inner)], true, false, false)?,
    });
    let locked = fs::read(root.join("pdf/open/locked.pdf"))?;
    cases.push(Case {
        name: "zip-locked",
        bytes: zip::zip(&[("receipt.pdf", &locked)], true, false, false)?,
    });
    // The standard harmless test file competes with an ordinary encrypted-doc alert.
    cases.push(Case {
        name: "zip-locked-eicar",
        bytes: zip::zip(
            &[("receipt.pdf", &locked), ("eicar.txt", EICAR)],
            true,
            false,
            false,
        )?,
    });
    Ok(cases)
}

#[derive(Clone, Copy)]
enum ProfileLimit {
    None,
    Recursion,
    Files,
}

struct Profile {
    name: String,
    bytecode: bool,
    heuristics: bool,
    precedence: bool,
    limit: ProfileLimit,
}

impl Profile {
    fn stock_options(&self) -> String {
        let yes = |flag| if flag { "yes" } else { "no" };
        format!(
            "Bytecode {}\nBytecodeUnsigned no\nBytecodeMode ForceInterpreter\n\
             BytecodeTimeout 10000\nDisableCache yes\nHeuristicAlerts {}\n\
             HeuristicScanPrecedence {}\nAlertEncryptedDoc {}\nAlertExceedsMax {}\n\
             MaxFileSize 104857600\nMaxScanSize 419430400\nMaxRecursion {}\n\
             MaxFiles {}\nMaxScanTime 0\n",
            yes(self.bytecode),
            yes(self.heuristics),
            yes(self.precedence),
            yes(matches!(self.limit, ProfileLimit::None)),
            yes(!matches!(self.limit, ProfileLimit::None)),
            self.max_recursion(),
            self.max_files(),
        )
    }

    fn max_recursion(&self) -> usize {
        if matches!(self.limit, ProfileLimit::Recursion) {
            1
        } else {
            17
        }
    }

    fn max_files(&self) -> usize {
        if matches!(self.limit, ProfileLimit::Files) {
            1
        } else {
            10_000
        }
    }

    fn configure(&self, config: &mut Config) {
        config.disable_cache = true;
        config.bytecode = self.bytecode;
        config.objects.heuristic_alerts = self.heuristics;
        config.objects.heuristic_scan_precedence = self.precedence;
        config.objects.alert_encrypted_doc = matches!(self.limit, ProfileLimit::None);
        config.objects.alert_exceeds_max = !matches!(self.limit, ProfileLimit::None);
        config.objects.max_recursion = self.max_recursion();
        config.objects.max_files = self.max_files();
    }

    fn expected(&self, case: &Case) -> Outcome {
        const ENCRYPTED: &str = "Heuristics.Encrypted.PDF";
        const EICAR: &str = "Eicar-Test-Signature";
        let finding = match self.limit {
            ProfileLimit::Recursion => Some("Heuristics.Limits.Exceeded.MaxRecursion"),
            ProfileLimit::Files => Some("Heuristics.Limits.Exceeded.MaxFiles"),
            ProfileLimit::None => match case.name {
                "pdf-locked" | "zip-locked" => Some(ENCRYPTED),
                "zip-locked-eicar" if self.precedence => Some(ENCRYPTED),
                "eicar" | "eicar-zip" | "zip-locked-eicar" => Some(EICAR),
                _ => None,
            },
        };
        finding.map_or(Outcome::Miss, |name| Outcome::Found(name.into()))
    }

    fn expected_counts(&self) -> qualification::Counts {
        if !self.bytecode || !matches!(self.limit, ProfileLimit::None) {
            return qualification::Counts::default();
        }
        qualification::Counts {
            pdf_pre: 16,
            pdf_parsed: if self.precedence { 10 } else { 16 },
            pdf_post_dump: if self.precedence { 28 } else { 40 },
            pdf_end: if self.precedence { 4 } else { 10 },
            pe_unpacker: 1,
            ..qualification::Counts::default()
        }
    }

    fn expected_distinct(&self) -> qualification::DistinctCounts {
        if self.bytecode && matches!(self.limit, ProfileLimit::None) {
            qualification::DistinctCounts {
                pdf: 2,
                pe_unpacker: 1,
                ..qualification::DistinctCounts::default()
            }
        } else {
            qualification::DistinctCounts::default()
        }
    }

    fn includes(&self, case: &Case) -> bool {
        matches!(self.limit, ProfileLimit::None)
            || matches!(
                case.name,
                "receipt" | "zip-stored" | "zip-deflated" | "nested-zip" | "xz"
            )
    }
}

fn profiles() -> Vec<Profile> {
    let mut profiles = Vec::new();
    for bytecode in [true, false] {
        for heuristics in [true, false] {
            for precedence in [false, true] {
                profiles.push(Profile {
                    name: format!(
                        "bytecode={bytecode},alerts={heuristics},precedence={precedence}"
                    ),
                    bytecode,
                    heuristics,
                    precedence,
                    limit: ProfileLimit::None,
                });
            }
        }
    }
    for (name, limit) in [
        ("limit-recursion", ProfileLimit::Recursion),
        ("limit-files", ProfileLimit::Files),
    ] {
        profiles.push(Profile {
            name: name.into(),
            bytecode: true,
            heuristics: true,
            precedence: false,
            limit,
        });
    }
    profiles
}

#[test]
#[ignore = "requires pinned Debian clamd and verified archives in both CVD environment paths"]
fn signed_feed_profile_matrix() -> io::Result<()> {
    let cases = matrix_corpus()?;
    let later = PathBuf::from(std::env::var_os("BARNACLE_LATER_DAILY_CVD").unwrap());
    let mut total = Summary::default();
    for (daily, version) in [
        (None, PINNED_VERSION),
        (Some(later.as_path()), LATER_VERSION),
    ] {
        let mut f = verified_fixture_with_daily(daily)?;
        for profile in profiles() {
            profile.configure(&mut f.config);
            let cases: Vec<_> = cases.iter().filter(|case| profile.includes(case)).collect();
            let stock_outcomes = {
                let (_daemon, socket) =
                    start_verified_stock(&f, &profile.stock_options(), version)?;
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
            // The official production gate remains in place outside this test.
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
                    "{version}\t{}\t{}\tstock={stock:?}\tgated={gated:?}\treported={reported:?}\tinternal={internal:?}\tinvocations={counts:?}",
                    profile.name, case.name,
                );
                summary.record(&stock, &internal);
                total.record(&stock, &internal);
                assert_eq!(
                    stock,
                    profile.expected(case),
                    "{version}: {} {}",
                    profile.name,
                    case.name
                );
                let expected_reported = match &internal {
                    Outcome::Found(name) => Outcome::Found(name.clone()),
                    Outcome::Miss => Outcome::Incomplete,
                    other => panic!(
                        "{version}: {} {} unexpected internal outcome {other:?}",
                        profile.name, case.name
                    ),
                };
                assert_eq!(
                    reported, expected_reported,
                    "{version}: {} {} reported outcome",
                    profile.name, case.name
                );
            }
            let distinct = qualification::take_distinct();
            println!(
                "{version}\t{}\tsummary={summary:?}\tinvocations={exercised:?}\tdistinct={distinct:?}",
                profile.name
            );
            assert_eq!(
                exercised,
                profile.expected_counts(),
                "{version}: {} interpreter entries for this pinned corpus",
                profile.name
            );
            assert_eq!(
                distinct,
                profile.expected_distinct(),
                "{version}: {} distinct executed modules",
                profile.name
            );
        }
    }
    println!("matrix total={total:?}");
    assert_eq!(
        total.disagreements + total.errors + total.incomplete + total.skipped,
        0,
        "signed-feed matrix coverage is not qualified"
    );
    Ok(())
}

mod bytecode_only;

mod module_triggers;
