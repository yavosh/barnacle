use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use nix::unistd::{User, geteuid, setgid, setuid};

use super::config::{Config, invalid};
use super::listeners::OwnedPath;

// Release unused heap pages at database startup and serial reload boundaries.
pub(super) fn trim_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim only releases free pages from the process allocator.
    // It preserves live allocations and is safe with other threads.
    unsafe {
        nix::libc::malloc_trim(0);
    }
}

pub(super) fn drop_privileges(name: Option<&str>) -> io::Result<()> {
    let Some(name) = name else {
        return Ok(());
    };
    let user = User::from_name(name)?.ok_or_else(|| invalid("unknown service User"))?;
    if geteuid().is_root() {
        let name = CString::new(name).map_err(|_| invalid("invalid User"))?;
        // SAFETY: name is a valid C string and the service has not spawned threads.
        if unsafe { nix::libc::initgroups(name.as_ptr(), user.gid.as_raw() as _) } != 0 {
            return Err(io::Error::last_os_error());
        }
        setgid(user.gid)?;
        setuid(user.uid)?;
    } else if geteuid() != user.uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot switch to configured User",
        ));
    }
    Ok(())
}

pub(super) struct PidFile {
    file: File,
    _path: OwnedPath,
}

impl PidFile {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o640)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(invalid("PidFile must name a regular, unlinked-to file"));
        }
        file.try_lock().map_err(io::Error::from)?;
        if metadata.len() != 0 {
            let mut old = String::new();
            (&file).take(32).read_to_string(&mut old)?;
            let pid: i32 = old
                .trim()
                .parse()
                .map_err(|_| invalid("invalid existing PidFile"))?;
            if pid <= 0 || metadata.len() > 32 {
                return Err(invalid("invalid existing PidFile"));
            }
            if nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None)
                != Err(nix::errno::Errno::ESRCH)
            {
                return Err(invalid("PidFile belongs to a running process"));
            }
        }
        use std::io::Seek;
        file.rewind()?;
        Ok(Self {
            file,
            _path: OwnedPath::new(path, &metadata),
        })
    }

    pub(super) fn publish(&mut self) -> io::Result<()> {
        self.file.set_len(0)?;
        writeln!(self.file, "{}", std::process::id())
    }
}

pub(super) enum LogSeverity {
    Info,
    Warning,
}

fn write_log_time(file: &mut File, seconds: u64) -> io::Result<()> {
    let seconds = nix::libc::time_t::try_from(seconds)
        .map_err(|_| invalid("log timestamp outside time_t range"))?;
    let mut local = MaybeUninit::<nix::libc::tm>::zeroed();
    // SAFETY: both pointers address live storage of the required types.
    // localtime_r fills the caller-owned, zero-initialized tm on success.
    let local = unsafe {
        if nix::libc::localtime_r(&seconds, local.as_mut_ptr()).is_null() {
            return Err(io::Error::last_os_error());
        }
        local.assume_init()
    };
    write_local_timestamp(file, &local)
}

fn write_local_timestamp(file: &mut impl Write, local: &nix::libc::tm) -> io::Result<()> {
    let day = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]
        .get(local.tm_wday as usize)
        .ok_or_else(|| invalid("invalid log weekday"))?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .get(local.tm_mon as usize)
    .ok_or_else(|| invalid("invalid log month"))?;
    let year = local
        .tm_year
        .checked_add(1900)
        .filter(|year| (0..=9999).contains(year))
        .ok_or_else(|| invalid("log year outside four-digit range"))?;
    write!(
        file,
        "{day} {month} {:>2} {:02}:{:02}:{:02} {year:04} -> ",
        local.tm_mday, local.tm_hour, local.tm_min, local.tm_sec
    )
}

pub(super) struct Log {
    file: Option<File>,
    syslog: bool,
}

impl Log {
    pub(super) fn open(config: &Config) -> io::Result<Self> {
        let file = Self::open_file(config)?;
        let facility = config.syslog_facility()?;
        if let Some(facility) = facility {
            // SAFETY: the app identifier has static C-string storage.
            // The daemon owns one process-wide logger; workers serialize its writes.
            unsafe { nix::libc::openlog(c"clamd".as_ptr(), nix::libc::LOG_PID, facility) };
        }
        Ok(Self {
            file,
            syslog: facility.is_some(),
        })
    }

    fn open_file(config: &Config) -> io::Result<Option<File>> {
        config
            .log_file
            .as_ref()
            .map(|path| -> io::Result<File> {
                let file = OpenOptions::new()
                    .append(true)
                    .create(true)
                    .mode(0o640)
                    .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
                    .open(path)?;
                if !file.metadata()?.is_file() {
                    return Err(invalid("LogFile must name a regular file"));
                }
                if !config.log_unlock {
                    file.try_lock().map_err(io::Error::from)?;
                }
                Ok(file)
            })
            .transpose()
    }

    pub(super) fn reopen(&mut self, config: &Config) -> io::Result<()> {
        if let (Some(path), Some(file)) = (&config.log_file, &self.file) {
            let current = file.metadata()?;
            if fs::symlink_metadata(path)
                .is_ok_and(|m| m.ino() == current.ino() && m.dev() == current.dev())
            {
                return Ok(());
            }
        }
        self.file = Self::open_file(config)?;
        Ok(())
    }

    pub(super) fn write(
        &mut self,
        config: &Config,
        message: &str,
        severity: LogSeverity,
    ) -> io::Result<()> {
        if self.syslog {
            let priority = match severity {
                LogSeverity::Info => nix::libc::LOG_INFO,
                LogSeverity::Warning => nix::libc::LOG_WARNING,
            };
            let message = CString::new(message.trim_end_matches(['\r', '\n']).replace('\0', "\\0"))
                .map_err(|_| invalid("invalid syslog message"))?;
            // SAFETY: the fixed format takes one valid C-string pointer. The message
            // remains alive for the duration of the synchronous libc call.
            unsafe { nix::libc::syslog(priority, c"%s".as_ptr(), message.as_ptr()) };
        }
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        if let (Some(file), Some(path)) = (&self.file, &config.log_file) {
            let current = file.metadata()?;
            if config.log_max_size != 0 && current.len() >= config.log_max_size {
                if !config.log_rotate {
                    return Ok(());
                }
                let live = fs::symlink_metadata(path)?;
                if live.dev() == current.dev() && live.ino() == current.ino() {
                    let mut rotated = path.as_os_str().to_owned();
                    rotated.push(format!(".{}", time.as_nanos()));
                    fs::hard_link(path, &rotated)?;
                    fs::remove_file(path)?;
                }
                self.reopen(config)?;
            }
        }
        let Some(file) = &mut self.file else {
            if config.foreground {
                eprintln!("{message}");
            }
            return Ok(());
        };
        if config.log_time {
            write_log_time(file, time.as_secs())?;
        }
        writeln!(file, "{message}")
    }
}

impl Drop for Log {
    fn drop(&mut self) {
        if self.syslog {
            // SAFETY: this is the daemon's process-wide logger, after its workers stop.
            unsafe { nix::libc::closelog() };
        }
    }
}

pub(super) fn detach() -> io::Result<()> {
    // Darwin still exports daemon(3), although its SDK deprecates it for launchd jobs.
    // SAFETY: startup is single-threaded. No mutex, signal callback, or worker spans fork.
    unsafe extern "C" {
        fn daemon(nochdir: nix::libc::c_int, noclose: nix::libc::c_int) -> nix::libc::c_int;
    }
    if unsafe { daemon(1, 0) } == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn log_time_formats_known_local_timestamp() -> io::Result<()> {
        let local = nix::libc::tm {
            tm_sec: 9,
            tm_min: 4,
            tm_hour: 3,
            tm_mday: 5,
            tm_mon: 0,
            tm_year: 126,
            tm_wday: 1,
            tm_yday: 4,
            tm_isdst: 0,
            tm_gmtoff: 0,
            tm_zone: std::ptr::null_mut(),
        };
        let mut output = Vec::new();
        write_local_timestamp(&mut output, &local)?;
        assert_eq!(output, b"Mon Jan  5 03:04:09 2026 -> ");
        Ok(())
    }

    #[test]
    fn log_time_rejects_unrepresentable_epoch() -> io::Result<()> {
        let mut file = tempfile::tempfile()?;
        assert!(write_log_time(&mut file, u64::MAX).is_err());
        assert_eq!(file.metadata()?.len(), 0);
        Ok(())
    }

    #[test]
    fn reopen_switches_log_files_and_preserves_external_rotation() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("log");
        let rotated = dir.path().join("previous");
        let config = Config {
            log_file: Some(path.clone()),
            ..Config::default()
        };
        let mut log = Log::open(&config)?;
        log.write(&config, "before", LogSeverity::Info)?;
        fs::rename(&path, &rotated)?;
        log.reopen(&config)?;
        log.write(&config, "after", LogSeverity::Warning)?;
        assert_eq!(fs::read_to_string(&rotated)?, "before\n");
        assert_eq!(fs::read_to_string(&path)?, "after\n");
        assert!(Log::open(&config).is_err());
        Ok(())
    }

    #[test]
    fn pidfile_rejects_symlinks_and_a_live_owner() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("pid");
        let target = dir.path().join("target");
        fs::write(&target, "keep")?;
        symlink(&target, &path)?;
        assert!(PidFile::open(&path).is_err());
        assert_eq!(fs::read(&target)?, b"keep");
        fs::remove_file(&path)?;
        let mut first = PidFile::open(&path)?;
        first.publish()?;
        assert!(PidFile::open(&path).is_err());
        assert_eq!(
            fs::read_to_string(&path)?.trim(),
            std::process::id().to_string()
        );
        drop(first);
        assert!(!path.exists());
        Ok(())
    }
}
