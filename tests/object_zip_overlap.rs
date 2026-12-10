//! Compare ZIP archives whose stored members overlap, as in a non-recursive ZIP bomb.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;
#[path = "common/zip_overlap.rs"]
mod zip_overlap;
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use zip_overlap::{end_before_directory, overlapping, overlapping_with_flags, trailing_end};

const ALERT: &str = "Heuristics.Zip.OverlappingFiles";
const MEMBER: &str = "Overlap.Member.UNOFFICIAL";
const OUTER: &str = "Overlap.Outer.UNOFFICIAL";

fn hdb(label: &str, bytes: &[u8]) -> io::Result<String> {
    Ok(format!(
        "{}:{}:Overlap.{label}\n",
        barnacle::hash_reader(bytes)?.md5_hex(),
        bytes.len()
    ))
}

struct Server {
    _service: daemon::Daemon,
    _dir: tempfile::TempDir,
    socket: PathBuf,
    stock: bool,
}

impl Server {
    fn start(stock: bool, rules: &str, option: &str) -> io::Result<Self> {
        let dir = tempfile::tempdir_in("/tmp")?;
        let db = dir.path().join("db");
        fs::create_dir(&db)?;
        fs::write(db.join("local.hdb"), rules)?;
        let socket = dir.path().join("socket");
        let cfg = dir.path().join("conf");
        fs::write(
            &cfg,
            format!(
                "Foreground yes\nDisableCache yes\nDatabaseDirectory {}\nTemporaryDirectory {}\nLocalSocket {}\n{option}\n",
                db.display(),
                dir.path().display(),
                socket.display()
            ),
        )?;
        let exe = if stock {
            "/usr/sbin/clamd"
        } else {
            env!("CARGO_BIN_EXE_barnacle")
        };
        let service = daemon::Daemon::start(Path::new(exe), &cfg, &socket)?;
        Ok(Self {
            _service: service,
            _dir: dir,
            socket,
            stock,
        })
    }

    /// An empty name expects a clean stock reply and an incomplete Barnacle reply.
    fn check(&self, label: &str, bytes: &[u8], name: &str) -> io::Result<()> {
        let want = match name {
            "" if self.stock => "stream: OK\0".into(),
            "" => "stream: Incomplete scan: unsupported detection coverage. ERROR\0".into(),
            name => format!("stream: {name} FOUND\0"),
        };
        let reply = daemon::unix_request(&self.socket, &daemon::stream_frame(bytes)?)?;
        assert_eq!(reply, want, "{label}");
        Ok(())
    }
}

fn compare(stock: bool) -> io::Result<()> {
    let seven = overlapping(&[0, 40, 80, 120, 160, 200, 240], 200);
    let six = overlapping(&[0, 40, 80, 120, 160, 200], 200);
    let leading = overlapping(&[0, 0, 0, 0, 40, 80, 120], 200);
    let trailing = overlapping(&[0, 40, 80, 120, 120, 120, 120], 200);
    // Each member overlaps the next by two bytes, which stock does not count.
    let fudged = overlapping(&[0, 234, 468, 702, 936, 1170, 1404], 200);
    // The first member's data includes the later headers it overlaps, so each archive
    // has its own hash. Stock never extracts members after the overlap alert.
    let mut member = String::new();
    for archive in [&seven, &six, &trailing] {
        member += &hdb("Member", &archive[36..236])?;
    }

    let default = Server::start(stock, &member, "")?;
    default.check("seven overlapping members", &seven, ALERT)?;
    default.check("leading duplicates", &leading, ALERT)?;
    default.check("six overlapping members", &six, MEMBER)?;
    default.check("trailing duplicates", &trailing, MEMBER)?;
    default.check("two-byte overlaps", &fudged, "")?;

    let immediate = Server::start(stock, &member, "HeuristicScanPrecedence yes")?;
    immediate.check("immediate precedence", &seven, ALERT)?;

    let quiet = Server::start(stock, &member, "HeuristicAlerts no")?;
    quiet.check("heuristic alerts disabled", &seven, "")?;
    quiet.check("six without alerts", &six, MEMBER)?;

    // Stock reads a later end record without checking for a central header there.
    for offset in [0, 1] {
        default.check("trailing end record", &trailing_end(&seven, offset), "")?;
    }
    // Data-descriptor members take their sizes from the central directory.
    let starts = [0, 40, 80, 120, 160, 200, 240];
    default.check(
        "data descriptors",
        &overlapping_with_flags(&starts, 200, 8),
        ALERT,
    )?;
    // An empty member leaves stock's index, so the first member is scanned.
    let mut emptied = seven.clone();
    emptied[240 + 18..240 + 22].fill(0);
    default.check("empty member", &emptied, MEMBER)?;

    let capped = Server::start(stock, &member, "MaxFiles 7")?;
    capped.check("file cap", &seven, ALERT)?;
    // Stock leaves out a last record whose name ends at the end of the file.
    let unrelated = hdb("Unrelated", b"unrelated stock sheet")?;
    Server::start(stock, &unrelated, "MaxFiles 7")?.check(
        "file cap with a record at the end of the file",
        &end_before_directory(&seven, 8),
        "",
    )?;

    let outer = Server::start(stock, &hdb("Outer", &seven)?, "")?;
    outer.check("outer hash with deferred alert", &seven, OUTER)?;
    Ok(())
}

#[test]
fn barnacle_overlapping_zip_members() -> io::Result<()> {
    compare(false)
}

#[test]
#[ignore = "requires pinned Debian clamd"]
fn stock_overlapping_zip_members() -> io::Result<()> {
    compare(true)
}
