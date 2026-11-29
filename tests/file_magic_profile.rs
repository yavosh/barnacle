//! Compare file type signatures against the pinned stock daemon.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;
#[path = "file_magic_profile/destinations.rs"]
mod destinations;
#[path = "file_magic_profile/patterns.rs"]
mod patterns;
#[path = "file_magic_profile/wrappers.rs"]
mod wrappers;
#[path = "common/zip.rs"]
mod zip;

use daemon::{Daemon, stream_frame, unix_request};
use std::{fmt::Write, fs, io, path::Path, process::Command};

const RECEIPT: &[u8] = b"File type reference receipt, office supplies";
const OGG_RECEIPT: &[u8] = b"OggS followed by an ordinary receipt";
const ILLUSTRATION: &[u8] = b"An illustrated stationery receipt";
const COMPILED_NOTE: &[u8] = b"An encoded office note";
const FOUND: &str = "FileMagic.Receipt.UNOFFICIAL FOUND";
const INCOMPLETE: &str = "Incomplete scan: unsupported detection coverage. ERROR";
const IGNORE_RECEIPT: &str = "0:0:46696c652074797065:Receipt:CL_TYPE_ANY:CL_TYPE_IGNORED\n";
const ZIP_RULE: &str = "0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP\n";

#[derive(Clone, Copy)]
struct Profile<'a> {
    executable: &'a Path,
    miss: &'a str,
}

impl Profile<'_> {
    fn scan(
        self,
        magic: Option<&str>,
        matches: &[&[u8]],
        scans: &[(&str, &[u8], &str)],
    ) -> io::Result<()> {
        self.scan_with_options(magic, matches, scans, None, "")
    }

    fn scan_with_options(
        self,
        magic: Option<&str>,
        matches: &[&[u8]],
        scans: &[(&str, &[u8], &str)],
        root_hash: Option<&[u8]>,
        options: &str,
    ) -> io::Result<()> {
        let temp = tempfile::tempdir_in("/tmp")?;
        let db = temp.path().join("db");
        fs::create_dir(&db)?;
        let mut hdb = String::new();
        for &bytes in matches {
            writeln!(
                hdb,
                "{}:{}:FileMagic.Receipt",
                barnacle::hash_reader(bytes)?.md5_hex(),
                bytes.len()
            )
            .expect("writing to a String cannot fail");
        }
        if let Some(bytes) = root_hash {
            writeln!(
                hdb,
                "{}:{}:FileMagic.Root",
                barnacle::hash_reader(bytes)?.md5_hex(),
                bytes.len()
            )
            .expect("writing to a String cannot fail");
        }
        fs::write(db.join("receipts.hdb"), hdb)?;
        fs::write(
            db.join("target.ndb"),
            concat!(
                "FileMagic.Illustration:5:0:416e20696c6c7573747261746564\n",
                "FileMagic.EncodedNote:14:0:416e20656e636f646564\n",
                "FileMagic.Body:0:*:426f647920??61747465726e2077696e6e6572\n",
                "FileMagic.Static:0:*:5374617469632073746f636b2077696e6e6572\n",
                "FileMagic.TypedBody:5:*:547970656420??61747465726e2077696e6e6572\n",
                "FileMagic.ElfSection:6:S3+0:4120646174612d6f6e6c7920454c462073656374696f6e\n",
                "FileMagic.MachNote:9:*:5265666572656e6365206e6f74652073746f726564\n",
                "FileMagic.Internal:13:0:4c65646765722072656365697074\n",
            ),
        )?;
        fs::write(
            db.join("logic.ldb"),
            "FileMagic.Logic;Engine:51-255,Target:0;0;4c6f676963616c207061747465726e2077696e6e6572\n",
        )?;
        if let Some(magic) = magic {
            fs::write(db.join("types.ftm"), magic)?;
        }
        let socket = temp.path().join("sock");
        let config = temp.path().join("clamd.conf");
        fs::write(
            &config,
            format!(
                "Foreground yes\nDisableCache yes\nLocalSocket {}\nDatabaseDirectory {}\n{options}",
                socket.display(),
                db.display()
            ),
        )?;
        let _daemon = Daemon::start(self.executable, &config, &socket)?;
        for &(label, bytes, verdict) in scans {
            assert_eq!(
                unix_request(&socket, &stream_frame(bytes)?)?,
                format!("stream: {verdict}\0"),
                "{label}"
            );
        }
        Ok(())
    }
}

fn compare_file_types(profile: Profile<'_>) -> io::Result<()> {
    profile.scan(
        None,
        &[RECEIPT, OGG_RECEIPT],
        &[
            ("default scans the receipt", RECEIPT, FOUND),
            ("built-in Ogg ignore", OGG_RECEIPT, "OK"),
        ],
    )?;
    let masks = concat!(
        "0:0:46696c652074797065:Earlier:CL_TYPE_ANY:CL_TYPE_BINARY_DATA\n",
        "0:0:46696c652074797065:Later:CL_TYPE_PDF:CL_TYPE_IGNORED:213:213\n",
        "0:0:46696c652074797065:Future:CL_TYPE_ANY:CL_TYPE_BINARY_DATA:214\n",
        "0:0:46696c652074797065:Past:CL_TYPE_ANY:CL_TYPE_BINARY_DATA:0:212\n",
        "2:unused:unused:Unknown mode:CL_TYPE_ANY:CL_TYPE_GRAPHICS\n",
    );
    profile.scan(
        Some(masks),
        &[RECEIPT, OGG_RECEIPT],
        &[
            ("last eligible match skips the file", RECEIPT, "OK"),
            (
                "external table replaces built-in ignore",
                OGG_RECEIPT,
                FOUND,
            ),
        ],
    )?;

    let mut in_window = vec![b' '; 2048];
    in_window[1020..1024].copy_from_slice(b"mark");
    let mut past_window = in_window.clone();
    past_window[1024] = b'x';
    profile.scan(
        Some("0:1020:6d61726b:Last bytes:CL_TYPE_ANY:CL_TYPE_IGNORED\n"),
        &[&in_window],
        &[("magic ends inside first 1024 bytes", &in_window, "OK")],
    )?;
    profile.scan(
        Some("0:1020:6d61726b78:Past header:CL_TYPE_ANY:CL_TYPE_IGNORED\n"),
        &[&past_window],
        &[("magic crosses first 1024 bytes", &past_window, FOUND)],
    )?;
    profile.scan(
        None,
        &[RECEIPT],
        &[
            ("text does not enter target 5", ILLUSTRATION, profile.miss),
            ("text does not enter target 14", COMPILED_NOTE, profile.miss),
        ],
    )?;
    let typed = concat!(
        "0:0:416e20696c6c7573747261746564:Illustration:CL_TYPE_ANY:CL_TYPE_GRAPHICS\n",
        "0:0:416e20656e636f646564:Encoded note:CL_TYPE_ANY:CL_TYPE_PYTHON_COMPILED\n",
    );
    profile.scan(
        Some(typed),
        &[RECEIPT],
        &[
            (
                "fixed graphics type selects target 5",
                ILLUSTRATION,
                "FileMagic.Illustration.UNOFFICIAL FOUND",
            ),
            (
                "fixed compiled type selects target 14",
                COMPILED_NOTE,
                "FileMagic.EncodedNote.UNOFFICIAL FOUND",
            ),
        ],
    )
}

fn compare_nested_types(profile: Profile<'_>) -> io::Result<()> {
    let archive = zip::zip(&[("receipt.txt", RECEIPT)], true, false, false)?;
    let embedded = [b"Notes precede the archive\n".as_slice(), &archive].concat();
    profile.scan(
        None,
        &[RECEIPT],
        &[
            ("built-in ZIP file type", &archive, FOUND),
            ("built-in ZIP embedding", &embedded, FOUND),
        ],
    )?;
    profile.scan(
        Some(ZIP_RULE),
        &[RECEIPT],
        &[
            ("explicit ZIP file type", &archive, FOUND),
            (
                "external table replaces built-in embedding",
                &embedded,
                profile.miss,
            ),
        ],
    )?;
    let ignore_child = format!("{ZIP_RULE}{IGNORE_RECEIPT}");
    profile.scan(
        Some(&ignore_child),
        &[RECEIPT],
        &[(
            "nested ZIP receipt uses the same table",
            &archive,
            profile.miss,
        )],
    )
}

fn compare_partition_types(profile: Profile<'_>) -> io::Result<()> {
    let mut disc = vec![0; 16 * 512];
    disc[450] = 0x83;
    disc[454] = 8;
    disc[458] = 3;
    disc[510..512].copy_from_slice(&[0x55, 0xaa]);
    let mut part = vec![b' '; 3 * 512];
    part[1024..1028].copy_from_slice(b"note");
    disc[8 * 512..11 * 512].copy_from_slice(&part);

    profile.scan(
        None,
        &[&part],
        &[("built-in MBR exposes the partition", &disc, FOUND)],
    )?;
    let mbr = "0:510:55aa:MBR:CL_TYPE_ANY:CL_TYPE_MBR\n";
    profile.scan(
        Some(mbr),
        &[&part],
        &[(
            "fixed MBR type does not dispatch the raw parser",
            &disc,
            profile.miss,
        )],
    )?;
    let partition = "4:1024:6e6f7465:Partition note:CL_TYPE_PART_ANY:CL_TYPE_IGNORED\n";
    profile.scan(
        Some(partition),
        &[&part],
        &[
            (
                "partition type reads bytes 1024 to 1027",
                &disc,
                profile.miss,
            ),
            ("partition magic does not type a file", &part, FOUND),
        ],
    )
}

fn compare(executable: &Path, miss: &str) -> io::Result<()> {
    let profile = Profile { executable, miss };
    compare_file_types(profile)?;
    compare_nested_types(profile)?;
    compare_partition_types(profile)
}

#[test]
fn barnacle_fixed_file_magic() -> io::Result<()> {
    compare(Path::new(env!("CARGO_BIN_EXE_barnacle")), INCOMPLETE)
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_clamd_fixed_file_magic() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare(Path::new("/usr/sbin/clamd"), "OK")
}
