//! Generate a local unsigned receipt database with pinned sigtool.
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub fn build_cud(
    root: &Path,
    version: u32,
    hashes: &str,
    body: &str,
    hsb: &str,
) -> io::Result<PathBuf> {
    fs::create_dir(root)?;
    // A local fixture only. Do not use a distributed or signed database.
    fs::write(
        root.join("COPYING"),
        "Local receipt fixture for scanner tests.\n",
    )?;
    fs::create_dir(root.join("empty"))?;
    fs::write(root.join("receipt.hdb"), hashes)?;
    fs::write(root.join("receipt.ndb"), body)?;
    fs::write(root.join("receipt.hsb"), hsb)?;
    generate_cud(root, version)
}

pub fn generate_cud(root: &Path, version: u32) -> io::Result<PathBuf> {
    let output = Command::new("/usr/bin/sigtool")
        .args([
            "--unsigned",
            "--build=receipt.cud",
            "--datadir=empty",
            "--no-cdiff",
            &format!("--cvd-version={version}"),
        ])
        .env("SIGNDUSER", "LocalReceiptFixture")
        .current_dir(root)
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "sigtool could not generate local CUD: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(root.join("receipt.cud"))
}
