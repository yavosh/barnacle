//! Compare ordinary local detection-log timestamps against pinned Debian clamd.
#![cfg(target_os = "linux")]
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;

use daemon::{Daemon, stream_frame, unix_request};
use std::{
    fs, io,
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const RECEIPT: &[u8] = b"Receipt for office stationery";
const DETECTION: &str = "instream(local): Receipt.LogTime.UNOFFICIAL FOUND";

fn epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn stock_timestamp(second: u64, tz: &str) -> io::Result<String> {
    let output = Command::new("/usr/bin/date")
        .env("LC_ALL", "C")
        .env("TZ", tz)
        .args(["-d", &format!("@{second}"), "+%a %b %e %H:%M:%S %Y"])
        .output()?;
    assert!(output.status.success());
    Ok(String::from_utf8(output.stdout)
        .unwrap()
        .trim_end_matches('\n')
        .to_owned())
}

fn exercise(executable: &Path) -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    for tz in ["UTC", "JST-9"] {
        for timed in [false, true] {
            let root = tempfile::tempdir_in("/tmp")?;
            let db = root.path().join("db");
            fs::create_dir(&db)?;
            let hash = barnacle::hash_reader(RECEIPT)?.md5_hex();
            fs::write(
                db.join("receipt.hdb"),
                format!("{hash}:{}:Receipt.LogTime\n", RECEIPT.len()),
            )?;
            let config = root.path().join("clamd.conf");
            let socket = root.path().join("sock");
            let log = root.path().join("local.log");
            fs::write(
                &config,
                format!(
                    "Foreground yes\nSelfCheck 0\nDisableCache yes\nLogSyslog no\nLogTime {}\nDatabaseDirectory {}\nLocalSocket {}\nLogFile {}\n",
                    if timed { "yes" } else { "no" },
                    db.display(),
                    socket.display(),
                    log.display()
                ),
            )?;
            // The existing helper sets TZ=UTC for the child command. env applies
            // the selected timezone to the daemon itself, never this test process.
            let _daemon = if tz == "UTC" {
                Daemon::start(executable, &config, &socket)?
            } else {
                let mut command = Command::new("/usr/bin/env");
                command
                    .arg(format!("TZ={tz}"))
                    .arg(executable)
                    .arg("--config-file")
                    .arg(&config);
                Daemon::start_command(&mut command, &config, &socket)?
            };
            let before = epoch();
            assert_eq!(
                unix_request(&socket, &stream_frame(RECEIPT)?)?,
                "stream: Receipt.LogTime.UNOFFICIAL FOUND\0"
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            let line = loop {
                if let Some(line) = fs::read_to_string(&log)?
                    .lines()
                    .find(|line| line.ends_with(DETECTION))
                {
                    break line.to_owned();
                }
                assert!(
                    Instant::now() < deadline,
                    "receipt detection was not logged"
                );
                thread::sleep(Duration::from_millis(20));
            };
            let after = epoch();
            println!("{executable:?} TZ={tz} LogTime={timed} epoch={before}..={after}: {line:?}");
            if timed {
                assert!(
                    after >= before && after - before <= 10,
                    "unexpected scan clock interval"
                );
                let expected = (before..=after)
                    .map(|second| Ok(format!("{} -> {DETECTION}", stock_timestamp(second, tz)?)))
                    .collect::<io::Result<Vec<_>>>()?;
                assert!(
                    expected.contains(&line),
                    "timestamp mismatch: {line:?}, expected {expected:?}"
                );
            } else {
                assert_eq!(line, DETECTION);
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_local_logtime() -> io::Result<()> {
    exercise(Path::new("/usr/sbin/clamd"))
}

#[test]
#[ignore = "requires pinned Debian clamd package for the reference profile"]
fn barnacle_local_logtime() -> io::Result<()> {
    exercise(Path::new(env!("CARGO_BIN_EXE_barnacle")))
}
