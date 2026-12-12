//! An independent release reviewer binds the source revision to the installed Linux executable.
use super::BuildIdentity;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub(super) fn current() -> BuildIdentity {
    if !cfg!(all(target_os = "linux", target_arch = "aarch64"))
        || cfg!(any(debug_assertions, feature = "qualification"))
    {
        return BuildIdentity::Unverified;
    }
    installed().unwrap_or(BuildIdentity::Unverified)
}

fn installed() -> Option<BuildIdentity> {
    let path = Path::new("/usr/share/barnacle/qualified-build");
    // Trust the system package administrator, never the scan user or a database directory.
    for directory in path.parent()?.ancestors() {
        let metadata = fs::symlink_metadata(directory).ok()?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return None;
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return None;
    }
    let mut record = Vec::new();
    file.take(107).read_to_end(&mut record).ok()?;
    verify(&record, File::open("/proc/self/exe").ok()?)
}

fn decode<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    if text.len() != N * 2 || !text.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut bytes = [0; N];
    for (out, pair) in bytes.iter_mut().zip(text.as_chunks::<2>().0) {
        *out = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    (bytes != [0; N]).then_some(bytes)
}

fn verify(record: &[u8], mut executable: impl Read) -> Option<BuildIdentity> {
    if record.len() != 106 || record[40] != b' ' || record[105] != b'\n' {
        return None;
    }
    let revision = decode(&record[..40])?;
    let sha256: [u8; 32] = decode(&record[41..105])?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let n = executable.read(&mut buffer).ok()?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    (digest.finalize().as_slice() == sha256).then_some(BuildIdentity::Release { revision, sha256 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_evidence_requires_a_revision_and_the_exact_running_artifact() {
        let bytes = b"reviewed artifact";
        let hash: String = Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let record = format!("{} {hash}\n", "ab".repeat(20));
        assert!(verify(record.as_bytes(), bytes.as_slice()).is_some());
        assert!(verify(record.as_bytes(), b"different".as_slice()).is_none());
        for malformed in [
            format!("{} {hash}\n", "00".repeat(20)),
            format!("{} {hash}\n", "zz".repeat(20)),
            format!("{record}{record}"),
            record.trim_end().to_owned(),
        ] {
            assert!(verify(malformed.as_bytes(), bytes.as_slice()).is_none());
        }
    }
}
