use super::*;
use barnacle::bytecode::PINNED_ARCHIVE;

#[test]
#[ignore = "set BARNACLE_CVD_DIR to the verified FreshClam snapshot"]
fn verified_bytecode_keeps_members_off_disk() -> io::Result<()> {
    let source =
        PathBuf::from(std::env::var_os("BARNACLE_CVD_DIR").unwrap()).join(PINNED_ARCHIVE.0);
    let scratch = tempfile::tempdir()?;
    let mut paths = Vec::new();
    let mut members = HashMap::new();
    extract(
        &source,
        scratch.path(),
        &mut paths,
        Some(&mut members),
        false,
    )?;
    assert_eq!(paths.len(), 85);
    assert_eq!(members.len(), paths.len());
    assert!(
        paths
            .iter()
            .all(|(path, official)| *official && members.contains_key(path))
    );
    assert_eq!(
        members.values().map(|data| data.len()).sum::<usize>(),
        1_274_849
    );
    assert!(scratch.path().read_dir()?.next().is_none());
    Ok(())
}
