//! Local syslog tests. Run only in a disposable, network-isolated Docker container.
//! Never connect to or replace an existing syslog socket.
#![cfg(target_os = "linux")]
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;

use daemon::{Daemon, stream_frame, unix_request};
use md5::{Digest, Md5};
use nix::libc;
use std::{
    fs, io,
    os::unix::{fs::MetadataExt, net::UnixDatagram},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const LOG_PATH: &str = "/dev/log";
const RECEIPT: &[u8] = b"Receipt for office stationery";
static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

struct Capture {
    identity: (u64, u64),
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    messages: Arc<Mutex<Vec<String>>>,
}

impl Capture {
    fn start() -> io::Result<Self> {
        if !Path::new("/.dockerenv").is_file()
            || std::env::var_os("BARNACLE_ISOLATED_SYSLOG_TEST").as_deref()
                != Some(std::ffi::OsStr::new("1"))
        {
            return Err(io::Error::other(
                "requires disposable isolated Docker syslog test",
            ));
        }
        match fs::symlink_metadata(LOG_PATH) {
            Ok(_) => return Err(io::Error::other("refusing to use existing syslog socket")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        let socket = UnixDatagram::bind(LOG_PATH)?;
        let metadata = fs::symlink_metadata(LOG_PATH)?;
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        let messages = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let messages = messages.clone();
            let stop = stop.clone();
            thread::spawn(move || {
                let mut buffer = [0; 8192];
                while !stop.load(Ordering::Relaxed) {
                    match socket.recv(&mut buffer) {
                        Ok(size) => {
                            let mut messages = messages.lock().unwrap();
                            if messages.len() < 1024 {
                                messages
                                    .push(String::from_utf8_lossy(&buffer[..size]).into_owned());
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                            ) =>
                        {
                            ()
                        }
                        Err(_) => return,
                    }
                }
            })
        };
        Ok(Self {
            identity: (metadata.dev(), metadata.ino()),
            stop,
            thread: Some(thread),
            messages,
        })
    }

    fn wait(&self, predicate: impl Fn(&str) -> bool) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if self
                .messages
                .lock()
                .unwrap()
                .iter()
                .any(|message| predicate(message))
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other(
                    "expected isolated syslog message was not received",
                ));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn count(&self) -> usize {
        self.messages.lock().unwrap().len()
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        // Remove only the socket created by this capture.
        if fs::symlink_metadata(LOG_PATH).is_ok_and(|m| (m.dev(), m.ino()) == self.identity) {
            let _ = fs::remove_file(LOG_PATH);
        }
    }
}

fn priority(message: &str, facility: i32, level: i32) -> bool {
    message.starts_with(&format!("<{}>", facility | level))
        && message.contains(" clamd[")
        && message.contains("]: ")
}

fn info(message: &str, facility: i32) -> bool {
    priority(message, facility, libc::LOG_INFO)
}

fn reload_failure(message: &str) -> bool {
    message.contains("Database reload failed")
        && (message.contains("keeping the previous instance")
            || message.contains("keeping current generation"))
}

fn write_rule(path: &Path, name: &str) -> io::Result<()> {
    let digest: String = Md5::digest(RECEIPT)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    fs::write(path, format!("{digest}:{}:{name}\n", RECEIPT.len()))
}

fn fixture(root: &Path, options: &str) -> io::Result<(PathBuf, PathBuf, PathBuf)> {
    let db = root.join("db");
    fs::create_dir(&db)?;
    let rule = db.join("receipt.hdb");
    let socket = root.join("sock");
    let config = root.join("clamd.conf");
    write_rule(&rule, "Receipt.SyslogFirst")?;
    fs::write(
        &config,
        format!(
            "Foreground yes\nSelfCheck 0\nDisableCache yes\nDatabaseDirectory {}\nLocalSocket {}\n{options}",
            db.display(),
            socket.display()
        ),
    )?;
    Ok((config, socket, rule))
}

fn exercise(executable: &Path) -> io::Result<()> {
    let _capture_guard = CAPTURE_LOCK.lock().unwrap();
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    for (facility, setting, local_file) in [
        (libc::LOG_LOCAL6, "", false),
        (libc::LOG_LOCAL3, "LogFacility LOG_LOCAL3\n", true),
        (libc::LOG_DAEMON, "LogFacility LOG_DAEMON\n", false),
    ] {
        let capture = Capture::start()?;
        let root = tempfile::tempdir_in("/tmp")?;
        let log = root.path().join("local.log");
        let mut options = format!("LogSyslog yes\n{setting}");
        if local_file {
            options += &format!("LogFile {}\n", log.display());
        }
        let (config, socket, rule) = fixture(root.path(), &options)?;
        let _daemon = Daemon::start(executable, &config, &socket)?;
        capture.wait(|message| info(message, facility))?;
        let frame = stream_frame(RECEIPT)?;
        assert_eq!(
            unix_request(&socket, &frame)?,
            "stream: Receipt.SyslogFirst.UNOFFICIAL FOUND\0"
        );
        capture.wait(|message| {
            info(message, facility)
                && message
                    .trim_end_matches('\0')
                    .ends_with("instream(local): Receipt.SyslogFirst.UNOFFICIAL FOUND")
        })?;
        if local_file {
            assert!(
                fs::read_to_string(&log)?
                    .contains("instream(local): Receipt.SyslogFirst.UNOFFICIAL FOUND")
            );
            write_rule(&rule, "Receipt.SyslogSecond")?;
            assert_eq!(unix_request(&socket, b"zRELOAD\0")?, "RELOADING\0");
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let reply = unix_request(&socket, &frame)?;
                if reply == "stream: Receipt.SyslogSecond.UNOFFICIAL FOUND\0" {
                    break;
                }
                assert_eq!(reply, "stream: Receipt.SyslogFirst.UNOFFICIAL FOUND\0");
                assert!(Instant::now() < deadline, "reload did not activate");
                thread::sleep(Duration::from_millis(25));
            }
            capture.wait(|message| {
                info(message, facility)
                    && (message.contains("Database correctly reloaded")
                        || message.contains("Database reloaded")
                        || message.contains("Database reload completed"))
            })?;
            capture.wait(|message| {
                info(message, facility)
                    && message
                        .trim_end_matches('\0')
                        .ends_with("instream(local): Receipt.SyslogSecond.UNOFFICIAL FOUND")
            })?;
            assert!(
                fs::read_to_string(&log)?
                    .contains("instream(local): Receipt.SyslogSecond.UNOFFICIAL FOUND")
            );
            fs::write(&rule, "ordinary receipt rule without a digest\n")?;
            assert_eq!(unix_request(&socket, b"zRELOAD\0")?, "RELOADING\0");
            capture.wait(reload_failure)?;
            {
                let messages = capture.messages.lock().unwrap();
                let terminal = messages
                    .iter()
                    .find(|message| reload_failure(message))
                    .unwrap();
                assert!(
                    priority(terminal, facility, libc::LOG_WARNING),
                    "terminal reload failure: {terminal}"
                );
            }
            // Syslog can arrive before the same event reaches the local file.
            let deadline = Instant::now() + Duration::from_secs(5);
            while !reload_failure(&fs::read_to_string(&log)?) {
                assert!(
                    Instant::now() < deadline,
                    "local reload failure was not logged"
                );
                thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(unix_request(&socket, b"zPING\0")?, "PONG\0");
            assert_eq!(
                unix_request(&socket, &frame)?,
                "stream: Receipt.SyslogSecond.UNOFFICIAL FOUND\0"
            );
        }
    }

    let capture = Capture::start()?;
    for facility in ["NOT_A_FACILITY", "log_local3"] {
        let root = tempfile::tempdir_in("/tmp")?;
        let (config, socket, _) = fixture(
            root.path(),
            &format!("LogSyslog yes\nLogFacility {facility}\n"),
        )?;
        let failure = Daemon::start(executable, &config, &socket)
            .err()
            .expect("invalid facility");
        assert!(failure.to_string().contains("LogFacility"), "{failure}");
    }

    let root = tempfile::tempdir_in("/tmp")?;
    let (config, socket, _) = fixture(root.path(), "LogSyslog no\nLogFacility NOT_A_FACILITY\n")?;
    let _daemon = Daemon::start(executable, &config, &socket)?;
    assert_eq!(
        unix_request(&socket, &stream_frame(RECEIPT)?)?,
        "stream: Receipt.SyslogFirst.UNOFFICIAL FOUND\0"
    );
    thread::sleep(Duration::from_millis(150));
    assert_eq!(capture.count(), 0, "disabled syslog sent datagrams");
    Ok(())
}

#[test]
#[ignore = "requires disposable network-isolated Docker container and private /dev/log"]
fn barnacle_local_syslog() -> io::Result<()> {
    exercise(Path::new(env!("CARGO_BIN_EXE_barnacle")))
}

#[test]
#[ignore = "requires disposable network-isolated Docker container and pinned clamd"]
fn stock_local_syslog() -> io::Result<()> {
    exercise(Path::new("/usr/sbin/clamd"))
}
