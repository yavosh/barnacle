//! Compare the pinned Debian corpus with both signed database generations.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::PathBuf;

#[test]
#[ignore = "requires pinned Debian clamd, the Debian fixtures and both verified daily generations"]
fn debian_corpus_preserves_qualified_replies() -> io::Result<()> {
    let path = PathBuf::from(
        std::env::var_os("BARNACLE_DEBIAN_CORPUS")
            .ok_or_else(|| io::Error::other("set BARNACLE_DEBIAN_CORPUS"))?,
    );
    let baseline: serde_json::Value = serde_json::from_str(include_str!(
        "../docs/compatibility/clamav-testfiles-results.json"
    ))?;
    let scans = baseline["scans"].as_object().unwrap();
    assert_eq!(scans.len(), 44);
    let mut inputs = Vec::new();
    for (name, entry) in scans {
        let bytes = fs::read(path.join(name))?;
        let digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(entry["sha256"], digest, "{name}");
        inputs.push(bytes);
    }
    let inputs: Vec<_> = inputs.iter().map(Vec::as_slice).collect();
    let scratch = tempfile::tempdir_in("/tmp")?;
    for (generation, db, version) in verified_generations(scratch.path())? {
        let replies = paired_scan(
            scratch.path(),
            &db,
            version,
            generation,
            "BytecodeMode Auto\nStreamMaxLength 25M\n",
            &inputs,
        )?;
        let mut differences = Vec::new();
        for ((name, entry), (stock, actual)) in scans.iter().zip(replies) {
            assert_eq!(entry["stock"]["reply"], stock, "{generation} stock {name}");
            let expected = match name.as_str() {
                "clam.ole.doc" | "clam.pdf" | "clam.ppt" | "clam_ISmsi_int.exe" => INCOMPLETE,
                _ => stock.as_str(),
            };
            if expected != actual {
                differences.push((name, actual));
            }
        }
        assert!(differences.is_empty(), "{generation}: {differences:?}");
        let disabled = fs::read(path.join("clam_cache_emax.tgz"))?;
        let replies = paired_scan(
            scratch.path(),
            &db,
            version,
            generation,
            "ScanArchive no\n",
            &[&disabled],
        )?;
        assert_eq!(replies, [(MISS.into(), INCOMPLETE.into())]);
    }
    Ok(())
}
