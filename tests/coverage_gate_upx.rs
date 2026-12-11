//! Compare legacy UPX detection on both pinned feeds.
#[path = "common/coverage_gate.rs"]
mod coverage_gate;

use coverage_gate::{INCOMPLETE, MISS, paired_scan, verified_generations};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;

const FOUND: &str = "stream: Clamav.Test.File-6 FOUND\0";
const MAX_FILE_SIZE: &str = "stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\0";

#[test]
#[ignore = "requires the verified Debian fixture, pinned clamd and both verified daily generations"]
fn verified_archive_legacy_upx_matches_stock() -> io::Result<()> {
    let path = std::env::var_os("BARNACLE_LEGACY_UPX_FIXTURE")
        .ok_or_else(|| io::Error::other("set BARNACLE_LEGACY_UPX_FIXTURE to clam-upx.exe"))?;
    let bytes = fs::read(path)?;
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        digest,
        "d1973ca87229f403ef214905c4a9c2f2a4cca73e1b5b0217eb3f7595e706e16f"
    );
    // The compressed stream ends at 0x718. Cut its final byte and the stub after it.
    let truncated = &bytes[..0x717];
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    for (generation, db, version) in verified_generations(root.path())? {
        let default = paired_scan(
            root.path(),
            &db,
            version,
            generation,
            "",
            &[&bytes, truncated],
        )?;
        assert_eq!(
            default,
            [
                (FOUND.into(), FOUND.into()),
                (MISS.into(), INCOMPLETE.into())
            ],
            "{generation} default profile"
        );
        for (limit, expected) in [
            (24575, (MAX_FILE_SIZE, INCOMPLETE)),
            (24576, (FOUND, FOUND)),
        ] {
            let profile = format!("{generation} MaxFileSize {limit}");
            let options = format!("MaxFileSize {limit}\nAlertExceedsMax yes\n");
            let replies = paired_scan(root.path(), &db, version, &profile, &options, &[&bytes])?;
            assert_eq!(
                replies,
                [(expected.0.into(), expected.1.into())],
                "{profile}"
            );
        }
    }
    Ok(())
}
