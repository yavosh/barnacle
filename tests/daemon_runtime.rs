#[path = "../examples/compat_oracle/daemon.rs"]
mod client;
#[path = "common/zip.rs"]
mod zip;

use std::fs;
use std::io;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use client::{Daemon, stream_frame, unix_request};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

fn until(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !predicate() {
        assert!(
            Instant::now() < deadline,
            "daemon did not publish the expected state"
        );
        thread::sleep(Duration::from_millis(30));
    }
}

#[test]
fn invalid_reload_preserves_generation_then_self_check_applies_repair() -> io::Result<()> {
    check_invalid_reload("no")
}

#[test]
fn concurrent_reload_preserves_generation_then_self_check_applies_repair() -> io::Result<()> {
    check_invalid_reload("yes")
}

fn check_invalid_reload(concurrent_reload: &str) -> io::Result<()> {
    let directory = tempfile::tempdir_in("/tmp")?;
    let root = directory.path();
    let db = root.join("db");
    let socket = root.join("socket");
    let pid = root.join("pid");
    let log = root.join("service.log");
    let config = root.join("clamd.conf");
    let rule = db.join("test.hdb");
    fs::create_dir(&db)?;
    let original = "e80b5017098950fc58aad83c8c14978e:6:Before\n";
    fs::write(&rule, original)?;
    fs::write(
        &config,
        format!(
            "Foreground yes\nLocalSocket {}\nDatabaseDirectory {}\nPidFile {}\nLogFile {}\nSelfCheck 1\nConcurrentDatabaseReload {concurrent_reload}\n",
            socket.display(),
            db.display(),
            pid.display(),
            log.display()
        ),
    )?;
    let _child = Daemon::start(Path::new(env!("CARGO_BIN_EXE_barnacle")), &config, &socket)?;
    let process = Pid::from_raw(
        fs::read_to_string(&pid)?
            .trim()
            .parse()
            .map_err(io::Error::other)?,
    );
    let scan = stream_frame(b"abcdef")?;
    assert_eq!(
        unix_request(&socket, &scan)?,
        "stream: Before.UNOFFICIAL FOUND\0"
    );
    fs::write(&rule, "invalid hash database\n")?;
    kill(process, Signal::SIGUSR2)?;
    until(|| fs::read_to_string(&log).is_ok_and(|s| s.contains("Database reload failed")));
    assert_eq!(
        unix_request(&socket, &scan)?,
        "stream: Before.UNOFFICIAL FOUND\0"
    );
    fs::write(&rule, original.replace("Before", "After"))?;
    until(|| unix_request(&socket, &scan).is_ok_and(|s| s == "stream: After.UNOFFICIAL FOUND\0"));
    kill(process, Signal::SIGTERM)?;
    until(|| !socket.exists() && !pid.exists());
    Ok(())
}

fn idle_session_with_one_worker(exe: &Path) -> io::Result<()> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let dir = tempfile::tempdir_in("/tmp")?;
    let root = dir.path();
    let socket = root.join("socket");
    let config = root.join("config");
    fs::write(
        root.join("test.hdb"),
        "e80b5017098950fc58aad83c8c14978e:6:Test\n",
    )?;
    fs::write(
        &config,
        format!(
            "Foreground yes\nLocalSocket {}\nDatabaseDirectory {}\nMaxThreads 1\nMaxQueue 1\n",
            socket.display(),
            root.display()
        ),
    )?;
    let _child = Daemon::start(exe, &config, &socket)?;
    let mut session = UnixStream::connect(&socket)?;
    session.set_read_timeout(Some(Duration::from_secs(5)))?;
    session.write_all(b"zIDSESSION\0zPING\0")?;
    let mut frame = [0; 8];
    session.read_exact(&mut frame)?;
    assert_eq!(&frame, b"1: PONG\0");
    let mut queued = UnixStream::connect(&socket)?;
    queued.set_read_timeout(Some(Duration::from_secs(3)))?;
    queued.write_all(b"zPING\0")?;
    let mut pong = [0; 5];
    queued.read_exact(&mut pong)?;
    assert_eq!(&pong, b"PONG\0");
    session.write_all(b"zPING\0zEND\0")?;
    session.read_exact(&mut frame)?;
    assert_eq!(&frame, b"2: PONG\0");
    Ok(())
}

#[test]
fn idle_session_leaves_one_worker_available() -> io::Result<()> {
    idle_session_with_one_worker(Path::new(env!("CARGO_BIN_EXE_barnacle")))
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3"]
fn stock_idle_session_leaves_one_worker_available() -> io::Result<()> {
    idle_session_with_one_worker(Path::new("/usr/sbin/clamd"))
}

struct ActiveScanFixture {
    _daemon: Daemon,
    _directory: tempfile::TempDir,
    socket: std::path::PathBuf,
    rule: std::path::PathBuf,
    pidfile: std::path::PathBuf,
}

impl ActiveScanFixture {
    fn start(executable: &Path, concurrent_reload: bool) -> io::Result<Self> {
        let directory = tempfile::tempdir_in("/tmp")?;
        let root = directory.path();
        let socket = root.join("socket");
        let config = root.join("config");
        let pidfile = root.join("pid");
        let db = root.join("db");
        fs::create_dir(&db)?;
        let rule = db.join("test.hdb");
        fs::write(&rule, "e80b5017098950fc58aad83c8c14978e:6:First\n")?;
        fs::write(
            &config,
            format!(
                "Foreground yes\nLocalSocket {}\nDatabaseDirectory {}\nTemporaryDirectory {}\nPidFile {}\nConcurrentDatabaseReload {}\nSelfCheck 0\nReadTimeout 120\nIdleTimeout 1\nDisableCache yes\n",
                socket.display(),
                db.display(),
                root.display(),
                pidfile.display(),
                if concurrent_reload { "yes" } else { "no" },
            ),
        )?;
        let daemon = Daemon::start(executable, &config, &socket)?;
        Ok(Self {
            _daemon: daemon,
            _directory: directory,
            socket,
            rule,
            pidfile,
        })
    }

    fn upload(&self, session: bool, frame: &[u8]) -> io::Result<std::os::unix::net::UnixStream> {
        use std::io::{Read, Write};
        let mut stream = std::os::unix::net::UnixStream::connect(&self.socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        socket2::SockRef::from(&stream).set_send_buffer_size(4096)?;
        if session {
            stream.write_all(b"zIDSESSION\0zPING\0")?;
            let mut pong = [0; 8];
            stream.read_exact(&mut pong)?;
            assert_eq!(&pong, b"1: PONG\0");
        }
        stream.write_all(frame)?;
        Ok(stream)
    }
}

#[test]
fn signal_shutdown_interrupts_pending_uploads() -> io::Result<()> {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    for signal in [Signal::SIGTERM, Signal::SIGINT] {
        let service = ActiveScanFixture::start(Path::new(env!("CARGO_BIN_EXE_barnacle")), false)?;
        let partial = b"zINSTREAM\0\0\0\0\x06abc";
        let session = service.upload(true, partial)?;
        let upload = service.upload(false, partial)?;
        let idle = UnixStream::connect(&service.socket)?;
        idle.set_read_timeout(Some(Duration::from_secs(3)))?;
        until(|| {
            unix_request(&service.socket, b"zSTATS\0")
                .is_ok_and(|s| s.matches("\tINSTREAM ").count() == 2)
        });
        let pid = fs::read_to_string(&service.pidfile)?
            .trim()
            .parse()
            .map_err(io::Error::other)?;
        kill(Pid::from_raw(pid), signal)?;
        for mut client in [upload, session, idle] {
            let mut reply = Vec::new();
            match client.read_to_end(&mut reply) {
                Ok(_) => (),
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => (),
                Err(e) => return Err(e),
            }
            assert!(!reply.ends_with(b"FOUND\0") && !reply.ends_with(b"OK\0"));
        }
        until(|| !service.pidfile.exists() && !service.socket.exists());
    }
    Ok(())
}

fn reload_during_upload(executable: &Path) -> io::Result<()> {
    let updated = b"Office supplies receipt.";
    let inner = zip::zip(
        &[("new.txt", updated), ("old.txt", b"abcdef")],
        true,
        false,
        false,
    )?;
    // Both clients send past the spool threshold before reaching the matching archive member.
    let padding = b"Office calendar\n".repeat(8192);
    let outer = zip::zip(
        &[("calendar.txt", &padding), ("receipts.zip", &inner)],
        false,
        false,
        false,
    )?;
    assert!(outer.len() > 64 * 1024);
    let frame = stream_frame(&outer)?;
    let (upload, terminator) = frame.split_at(frame.len() - 4);
    let digest = barnacle::hash_reader(&updated[..])?.md5_hex();
    let second = "stream: Second.UNOFFICIAL FOUND\0";
    for concurrent in [false, true] {
        let service = ActiveScanFixture::start(executable, concurrent)?;
        assert_eq!(
            unix_request(&service.socket, &frame)?,
            "stream: First.UNOFFICIAL FOUND\0"
        );
        let plain = service.upload(false, upload)?;
        let session = service.upload(true, upload)?;
        fs::write(
            &service.rule,
            format!("{digest}:{}:Second\n", updated.len()),
        )?;
        assert_eq!(unix_request(&service.socket, b"zRELOAD\0")?, "RELOADING\0");
        until(|| unix_request(&service.socket, &frame).is_ok_and(|s| s == second));
        assert_eq!(client::exchange(plain, terminator)?, second);
        assert_eq!(
            client::exchange(session, b"\0\0\0\0zEND\0")?,
            format!("2: {second}")
        );
    }
    Ok(())
}

#[test]
fn completed_upload_uses_the_reloaded_generation() -> io::Result<()> {
    reload_during_upload(Path::new(env!("CARGO_BIN_EXE_barnacle")))
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_completed_upload_uses_the_reloaded_generation() -> io::Result<()> {
    let package = std::process::Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    reload_during_upload(Path::new("/usr/sbin/clamd"))
}
