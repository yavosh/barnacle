use super::{REVISION, STOCK, daemon, fixtures, prepare_database, scan_result, verify_package};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const STREAM_MAX_BYTES: u64 = 25 * 1024 * 1024;
const CONFIG: &str = "Foreground yes\n\
    DatabaseDirectory {db}\n\
    LocalSocket {root}/socket\n\
    TemporaryDirectory {root}\n\
    DisableCache yes\n\
    SelfCheck 0\n\
    DetectPUA no\n\
    StreamMaxLength 25M\n";

pub fn capture(source: &Path, barnacle: &Path, input: &Path) -> io::Result<Value> {
    verify_package("dpkg", &["--print-architecture"], "arm64")?;
    verify_package(
        "dpkg-query",
        &["-W", "-f=${Version}", "clamav-daemon"],
        REVISION,
    )?;

    let temporary = private_workspace()?;
    let root = temporary.path();
    let corpus = snapshot_corpus(input, &root.join("fixtures"))?;
    let db = root.join("db");
    let database_sha256 = prepare_database(&db, Some(source))?;
    let (stock_version, stock) = scan(Path::new(STOCK), &root.join("stock"), &db, &corpus)?;
    let (barnacle_version, barnacle) = scan(barnacle, &root.join("barnacle"), &db, &corpus)?;
    let mut scans = BTreeMap::new();
    for (name, path) in &corpus {
        scans.insert(
            name,
            json!({
                "sha256": fixtures::file_hash(path)?,
                "bytes": fs::metadata(path)?.len(),
                "stock": stock[name],
                "barnacle": barnacle[name],
            }),
        );
    }
    Ok(json!({
        "schema": 1,
        "architecture": "arm64",
        "reference_package": REVISION,
        "config_template": CONFIG,
        "database_sha256": database_sha256,
        "version_replies": {"stock": stock_version, "barnacle": barnacle_version},
        "score": score(corpus.len(), stock.iter().map(|(name, result)| (result, &barnacle[name]))),
        "scans": scans,
    }))
}

fn private_workspace() -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
}

fn snapshot_corpus(input: &Path, destination: &Path) -> io::Result<BTreeMap<String, PathBuf>> {
    fs::create_dir(destination)?;
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(input)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().into_string().map_err(|name| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("non-UTF-8 filename {name:?}"),
            )
        })?;
        let path = destination.join(&name);
        let source = File::open(entry.path())?;
        let size = io::copy(
            &mut source.take(STREAM_MAX_BYTES + 1),
            &mut File::create(&path)?,
        )?;
        if size > STREAM_MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{name} exceeds StreamMaxLength"),
            ));
        }
        files.insert(name, path);
    }
    if files.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "corpus has no regular files",
        ));
    }
    Ok(files)
}

fn scan(
    executable: &Path,
    root: &Path,
    db: &Path,
    corpus: &BTreeMap<String, PathBuf>,
) -> io::Result<(String, BTreeMap<String, Value>)> {
    fs::create_dir(root)?;
    let config = root.join("clamd.conf");
    let socket = root.join("socket");
    fs::write(
        &config,
        CONFIG
            .replace("{root}", &root.to_string_lossy())
            .replace("{db}", &db.to_string_lossy()),
    )?;
    let daemon_name = root.file_name().unwrap().to_string_lossy();
    let _daemon = daemon::Daemon::start(executable, &config, &socket)
        .map_err(|error| io::Error::new(error.kind(), format!("{daemon_name} startup: {error}")))?;
    let version = daemon::unix_request(&socket, b"zVERSION\0")
        .and_then(require_framed_reply)
        .map_err(|error| io::Error::new(error.kind(), format!("{daemon_name} VERSION: {error}")))?;
    let mut results = BTreeMap::new();
    for (name, path) in corpus {
        let frame = daemon::stream_frame(&fs::read(path)?)?;
        let result =
            daemon::unix_request_with_timeout(&socket, &frame, std::time::Duration::from_secs(120))
                .and_then(checked_scan_result)
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("{daemon_name} INSTREAM {name}: {error}"),
                    )
                })?;
        results.insert(name.clone(), result);
    }
    Ok((version, results))
}

fn require_framed_reply(reply: String) -> io::Result<String> {
    if reply
        .strip_suffix('\0')
        .is_some_and(|body| !body.is_empty() && !body.contains('\0'))
    {
        return Ok(reply);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("malformed reply {reply:?}"),
    ))
}

fn checked_scan_result(reply: String) -> io::Result<Value> {
    let result = scan_result(require_framed_reply(reply)?);
    if result["verdict"] == "unexpected" || result["signature"] == "" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected scan reply {}", result["reply"]),
        ));
    }
    Ok(result)
}

fn score<'a>(files: usize, outcomes: impl Iterator<Item = (&'a Value, &'a Value)>) -> Value {
    let verdicts = ["clean", "detected", "error"];
    let mut verdict_pairs = BTreeMap::from(
        verdicts.map(|verdict| (verdict, BTreeMap::from(verdicts.map(|other| (other, 0))))),
    );
    let mut exact_reply_matches = 0;
    let mut exact_signature_matches = 0;
    for (stock, barnacle) in outcomes {
        let stock_verdict = stock["verdict"].as_str().unwrap();
        let barnacle_verdict = barnacle["verdict"].as_str().unwrap();
        *verdict_pairs
            .get_mut(stock_verdict)
            .unwrap()
            .get_mut(barnacle_verdict)
            .unwrap() += 1;
        exact_reply_matches += usize::from(stock["reply"] == barnacle["reply"]);
        exact_signature_matches += usize::from(
            stock_verdict == "detected"
                && barnacle_verdict == "detected"
                && stock["signature"] == barnacle["signature"],
        );
    }
    json!({
        "files": files,
        "exact_reply_matches": exact_reply_matches,
        "exact_signature_matches": exact_signature_matches,
        "verdict_pairs": verdict_pairs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_disallows_group_and_other_access() -> io::Result<()> {
        let workspace = private_workspace()?;
        let mode = fs::metadata(workspace.path())?.permissions().mode();
        assert_eq!(mode & 0o077, 0);
        Ok(())
    }

    #[test]
    fn score_keeps_incomplete_scans_and_wrong_signatures_distinct() {
        let clean = checked_scan_result("stream: OK\0".into()).unwrap();
        let incomplete = checked_scan_result(
            "stream: Incomplete scan: unsupported detection coverage. ERROR\0".into(),
        )
        .unwrap();
        let error = checked_scan_result("stream: I/O failed. ERROR\0".into()).unwrap();
        let detected = checked_scan_result("stream: One FOUND\0".into()).unwrap();
        let different = checked_scan_result("stream: Two FOUND\0".into()).unwrap();
        let pairs = [
            (&clean, &incomplete),
            (&detected, &different),
            (&detected, &detected),
            (&error, &error),
            (&error, &incomplete),
        ];
        let report = score(pairs.len(), pairs.into_iter());

        assert_eq!(report["files"], 5);
        assert_eq!(report["verdict_pairs"]["clean"]["error"], 1);
        assert_eq!(report["verdict_pairs"]["detected"]["detected"], 2);
        assert_eq!(report["verdict_pairs"]["error"]["error"], 2);
        assert_eq!(report["exact_reply_matches"], 2);
        assert_eq!(report["exact_signature_matches"], 1);
    }

    #[test]
    fn malformed_replies_fail_the_replay() {
        for reply in [
            "stream: OK",
            "stream: OK\0stream: OK\0",
            "stream:  FOUND\0",
            "UNKNOWN COMMAND\0",
        ] {
            assert!(checked_scan_result(reply.into()).is_err(), "{reply:?}");
        }
    }
}
