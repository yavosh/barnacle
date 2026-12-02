//! Compare ZIP container metadata signatures against the pinned stock daemon.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;
#[path = "common/zip.rs"]
mod zip;

use md5::{Digest, Md5};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

const FIRST: &[u8] = b"Quarterly stationery receipt";
const SECOND: &[u8] = b"Independent archive note";
const LOCAL_NAME: &str = "notes/local.txt";
const CENTRAL_NAME: &str = "notes/index.txt";

fn md5(bytes: &[u8]) -> String {
    Md5::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn hash_rule(bytes: &[u8], name: &str) -> String {
    format!("{}:{}:{name}\n", md5(bytes), bytes.len())
}

struct Profile<'a> {
    executable: &'a Path,
    miss: &'a str,
}

fn fixture(
    root: &Path,
    rules: &str,
    extra: &[(&str, &str)],
    options: &str,
) -> io::Result<(PathBuf, PathBuf)> {
    let db = root.join("db");
    fs::create_dir(&db)?;
    fs::write(db.join("local.cdb"), rules)?;
    for &(name, text) in extra {
        fs::write(db.join(name), text)?;
    }
    let socket = root.join("sock");
    let config = root.join("clamd.conf");
    fs::write(
        &config,
        format!(
            "Foreground yes\nDisableCache yes\nLocalSocket {}\nDatabaseDirectory {}\n{options}",
            socket.display(),
            db.display()
        ),
    )?;
    Ok((config, socket))
}

impl Profile<'_> {
    fn compare(
        &self,
        rules: &str,
        extra: &[(&str, &str)],
        options: &str,
        cases: &[(&str, &[u8], Option<&str>)],
    ) -> io::Result<()> {
        let root = tempfile::tempdir_in("/tmp")?;
        let (config, socket) = fixture(root.path(), rules, extra, options)?;
        let _daemon = daemon::Daemon::start(self.executable, &config, &socket)?;
        for &(label, bytes, finding) in cases {
            let reply = daemon::unix_request(&socket, &daemon::stream_frame(bytes)?)?;
            let expected =
                finding.map_or_else(|| self.miss.to_owned(), |name| format!("{name} FOUND"));
            assert_eq!(reply, format!("stream: {expected}\0"), "{label}");
        }
        Ok(())
    }
}

fn alternate_directory(archive: &mut [u8], new_name: &str, encrypted: bool) {
    let at = archive
        .windows(4)
        .rposition(|w| w == b"PK\x01\x02")
        .unwrap();
    assert_eq!(
        new_name.len(),
        usize::from(u16::from_le_bytes(
            archive[at + 28..at + 30].try_into().unwrap()
        ))
    );
    archive[at + 46..at + 46 + new_name.len()].copy_from_slice(new_name.as_bytes());
    if encrypted {
        archive[at + 8] |= 1;
    }
}

fn compare_metadata(profile: &Profile<'_>) -> io::Result<()> {
    let archive = zip::zip(&[(LOCAL_NAME, FIRST)], false, false, false)?;
    let size = archive.len();
    let len = FIRST.len();
    let first_match =
        format!("Metadata.First:CL_TYPE_ZIP:{size}:^notes/local[.]txt$:{len}:{len}:0:1:*:*\n");
    let priority_rules = format!(
        "{first_match}Metadata.Last:CL_TYPE_ZIP:{}-{size}:^notes/local[.]txt$:0-{len}:{len}-0:0:1:ffffffff:reserved:73:213\n\
         Metadata.WrongCase:CL_TYPE_ZIP:*:^Notes/local[.]txt$:*:*:*:*:*:*\n\
         Metadata.WrongSize:CL_TYPE_ZIP:{}:*:*:*:*:*:*:*\n\
         Metadata.WrongLength:CL_TYPE_ZIP:*:*:{}:*:*:*:*:*\n\
         Metadata.Future:CL_TYPE_ZIP:*:*:*:*:*:*:*:*:214\n\
         Metadata.Expired:CL_TYPE_ZIP:*:*:*:*:*:*:*:*:0:212\n",
        size - 1,
        size + 1,
        len + 1,
    );
    let root_and_child =
        hash_rule(&archive, "Metadata.Container") + &hash_rule(FIRST, "Metadata.Child");
    let databases = [("competing.hdb", root_and_child.as_str())];
    profile.compare(
        &priority_rules,
        &databases,
        "",
        &[
            (
                "ZIP metadata precedes root and member hashes",
                &archive,
                Some("Metadata.Last.UNOFFICIAL"),
            ),
            (
                "bare member has no ZIP metadata",
                FIRST,
                Some("Metadata.Child.UNOFFICIAL"),
            ),
        ],
    )?;
    profile.compare(
        &priority_rules,
        &databases,
        "ScanArchive no\n",
        &[(
            "disabled archive metadata",
            &archive,
            Some("Metadata.Container.UNOFFICIAL"),
        )],
    )?;
    let allow_member = hash_rule(FIRST, "AllowReceipt");
    let allow_container = hash_rule(&archive, "AllowArchive");
    profile.compare(
        &first_match,
        &[("local.fp", &allow_member)],
        "",
        &[(
            "member allowlist does not suppress owning archive metadata",
            &archive,
            Some("Metadata.First.UNOFFICIAL"),
        )],
    )?;
    profile.compare(
        &first_match,
        &[("local.fp", &allow_container)],
        "",
        &[("allowlisted archive suppresses metadata", &archive, None)],
    )?;

    let nested = zip::zip(&[("packet.zip", &archive)], true, false, false)?;
    profile.compare(
        &first_match,
        &[],
        "",
        &[(
            "metadata uses the nested ZIP size",
            &nested,
            Some("Metadata.First.UNOFFICIAL"),
        )],
    )?;
    let allow_ancestor = hash_rule(&nested, "AllowAncestor");
    profile.compare(
        &first_match,
        &[("local.fp", &allow_ancestor)],
        "",
        &[(
            "allowlisted ancestor suppresses nested metadata",
            &nested,
            None,
        )],
    )?;

    let weak = first_match.replace("Metadata.First", "Heuristics.Barnacle.Receipt");
    for (options, name) in [
        ("", "Metadata.Child.UNOFFICIAL"),
        (
            "HeuristicScanPrecedence yes\n",
            "Heuristics.Barnacle.Receipt.UNOFFICIAL",
        ),
    ] {
        profile.compare(
            &weak,
            &databases,
            options,
            &[("metadata heuristic precedence", &archive, Some(name))],
        )?;
    }

    let mut descriptor = zip::zip(&[(LOCAL_NAME, FIRST)], false, true, false)?;
    alternate_directory(&mut descriptor, CENTRAL_NAME, true);
    let central =
        format!("Metadata.Central:CL_TYPE_ZIP:*:^notes/index[.]txt$:{len}:{len}:1:1:*:\n");
    let local = "Metadata.Local:CL_TYPE_ZIP:*:^notes/local[.]txt$:0:0:0:1:*:*\n";
    profile.compare(
        &(central + local),
        &[],
        "",
        &[(
            "central metadata precedes local metadata",
            &descriptor,
            Some("Metadata.Central.UNOFFICIAL"),
        )],
    )?;
    profile.compare(
        local,
        &[],
        "",
        &[(
            "local descriptor header uses its declared zeros",
            &descriptor,
            Some("Metadata.Local.UNOFFICIAL"),
        )],
    )?;
    Ok(())
}

fn compare_order(profile: &Profile<'_>) -> io::Result<()> {
    let pair = [("paper.txt", FIRST), ("folders.txt", SECOND)];
    let ordinary = zip::zip(&pair, false, false, false)?;
    let reversed = zip::zip(&pair, false, false, true)?;
    let hash = hash_rule(FIRST, "Metadata.Child");
    let rules = concat!(
        "Metadata.Second:CL_TYPE_ZIP:*:^folders[.]txt$:*:*:*:1:*:*\n",
        "Metadata.First:CL_TYPE_ZIP:*:^paper[.]txt$:*:*:*:1:*:*\n",
    );
    profile.compare(
        rules,
        &[],
        "",
        &[
            (
                "normal central directory order",
                &ordinary,
                Some("Metadata.First.UNOFFICIAL"),
            ),
            (
                "reversed central directory order",
                &reversed,
                Some("Metadata.Second.UNOFFICIAL"),
            ),
        ],
    )?;
    let mut undercounted = ordinary.clone();
    let end = undercounted.len() - 22;
    undercounted[end + 8..end + 12].fill(0);
    profile.compare(
        "Metadata.Uncounted:CL_TYPE_ZIP:*:^folders[.]txt$:*:*:*:2:*:*\n",
        &[],
        "",
        &[(
            "metadata follows actual directory entries",
            &undercounted,
            Some("Metadata.Uncounted.UNOFFICIAL"),
        )],
    )?;
    profile.compare(
        "Metadata.LaterHeader:CL_TYPE_ZIP:*:^folders[.]txt$:*:*:*:2:*:*\n",
        &[("competing.hdb", &hash)],
        "",
        &[(
            "index all metadata before scanning the first child",
            &ordinary,
            Some("Metadata.LaterHeader.UNOFFICIAL"),
        )],
    )?;
    profile.compare(
        "Metadata.LaterHeader:CL_TYPE_ZIP:*:^folders[.]txt$:*:*:*:2:*:*\n",
        &[],
        "AlertExceedsMax yes\nMaxFiles 1\n",
        &[(
            "catalogue limit excludes the second header",
            &ordinary,
            Some("Heuristics.Limits.Exceeded.MaxFiles"),
        )],
    )?;
    let mut embedded = b"Reference package\0\x01\x02\x03\x04\xff attachments\0".to_vec();
    embedded.extend_from_slice(&ordinary);
    profile.compare(
        &format!(
            "Metadata.Embedded:CL_TYPE_ZIP:{}:^paper[.]txt$:*:*:*:0:*:*\n",
            ordinary.len()
        ),
        &[],
        "",
        &[
            (
                "embedded ZIP local header uses position zero",
                &embedded,
                Some("Metadata.Embedded.UNOFFICIAL"),
            ),
            ("root ZIP begins at position one", &ordinary, None),
        ],
    )
}

fn compare_ignores(profile: &Profile<'_>) -> io::Result<()> {
    let fixture = zip::zip(&[("notes/red.txt", FIRST)], false, false, false)?;
    let raw_rule = r"Metadata.Ignored:CL_TYPE_ZIP:*:^notes/re\d[.]txt$:*:*:*:*:*:*";
    let rules = format!("{raw_rule}\n");
    for (label, digest, expected) in [
        (
            "digest of full row does not ignore metadata",
            md5(raw_rule.as_bytes()),
            Some("Metadata.Ignored.UNOFFICIAL"),
        ),
        (
            "digest of name ignores metadata",
            md5(b"Metadata.Ignored"),
            None,
        ),
    ] {
        let ignore = format!("Metadata.Ignored:{digest}\n");
        profile.compare(
            &rules,
            &[("local.ign2", &ignore)],
            "",
            &[(label, &fixture, expected)],
        )?;
    }
    Ok(())
}

const LEGACY_CONTROL: &str = "Metadata.Legacy.Control:CL_TYPE_ZIP:*:^control[.]txt$:*:*:*:*:*:*\n";

fn compare_legacy_metadata(profile: &Profile<'_>) -> io::Result<()> {
    let archive = zip::zip(
        &[("cover.txt", SECOND), ("notes/receipt.txt", FIRST)],
        false,
        false,
        false,
    )?;
    let control = zip::zip(&[("control.txt", SECOND)], false, false, false)?;
    let len = FIRST.len();
    let mut crc = flate2::Crc::new();
    crc.update(FIRST);
    let crc = crc.sum();
    let wrong_crc = if crc == 1 { 2 } else { 1 };
    let zmd = format!(
        "Metadata.Legacy.First:0:^notes/receipt[.]txt$:{len}:{len}:*:*:2:*\n\
         Metadata.Legacy.Last:0:^notes/receipt[.]txt$:{len}:{len}:{crc:08x}:8:2:7\n\
         Metadata.Legacy.WrongFilename:0:^notes/other[.]txt$:{len}:{len}:*:*:2:*\n\
         Metadata.Legacy.WrongSize:0:^notes/receipt[.]txt$:{}:{len}:*:*:2:*\n\
         Metadata.Legacy.WrongCompressed:0:^notes/receipt[.]txt$:{len}:{}:*:*:2:*\n\
         Metadata.Legacy.WrongPosition:0:^notes/receipt[.]txt$:{len}:{len}:*:*:1:*\n\
         Metadata.Legacy.WrongEncryption:1:^notes/receipt[.]txt$:{len}:{len}:*:*:2:*\n\
         Metadata.Legacy.WrongCrc:0:^notes/receipt[.]txt$:{len}:{len}:{wrong_crc:08x}:*:2:*\n",
        len + 1,
        len + 1,
    );
    let hashes = hash_rule(&archive, "Metadata.Legacy.Container")
        + &hash_rule(FIRST, "Metadata.Legacy.Child");
    let databases = [
        ("local.zmd", zmd.as_str()),
        ("competing.hdb", hashes.as_str()),
    ];
    profile.compare(
        LEGACY_CONTROL,
        &databases,
        "",
        &[
            (
                "last matching legacy ZIP rule and CRC take precedence",
                &archive,
                Some("Metadata.Legacy.Last.UNOFFICIAL"),
            ),
            (
                "ordinary CDB rule coexists with ZMD rules",
                &control,
                Some("Metadata.Legacy.Control.UNOFFICIAL"),
            ),
            (
                "bare content uses its ordinary hash",
                FIRST,
                Some("Metadata.Legacy.Child.UNOFFICIAL"),
            ),
        ],
    )?;
    profile.compare(
        LEGACY_CONTROL,
        &databases,
        "ScanArchive no\n",
        &[(
            "disabled archive metadata leaves the outer hash",
            &archive,
            Some("Metadata.Legacy.Container.UNOFFICIAL"),
        )],
    )?;
    profile.compare(
        LEGACY_CONTROL,
        &[(
            "local.zmd",
            "Metadata.Legacy.Zero:0:^notes/receipt[.]txt$:*:*:00:*:2:*\n",
        )],
        "",
        &[(
            "zero legacy CRC is unconstrained",
            &archive,
            Some("Metadata.Legacy.Zero.UNOFFICIAL"),
        )],
    )?;
    let descriptor = zip::zip(&[("notes/receipt.txt", FIRST)], true, true, false)?;
    let descriptor_rule =
        format!("Metadata.Legacy.Descriptor:0:^notes/receipt[.]txt$:{len}:*:{crc:08x}:*:1:*\n");
    profile.compare(
        LEGACY_CONTROL,
        &[("local.zmd", &descriptor_rule)],
        "",
        &[(
            "legacy CRC in a ZIP with a data descriptor",
            &descriptor,
            Some("Metadata.Legacy.Descriptor.UNOFFICIAL"),
        )],
    )?;
    profile.compare(
        LEGACY_CONTROL,
        &[(
            "local.rmd",
            "Metadata.Legacy.Rar:0:^notes/receipt[.]txt$:*:*:*:*:2:*\n",
        )],
        "",
        &[(
            "legacy RAR metadata does not match ordinary ZIPs",
            &archive,
            None,
        )],
    )?;

    let raw_rule = "Metadata.Legacy.Ignored:0:^notes/receipt[.]txt$:*:*:*:*:2:*";
    let rule = format!("{raw_rule}\n");
    for (label, ignore, expected) in [
        (
            "digest of legacy metadata row does not ignore",
            format!("Metadata.Legacy.Ignored:{}\n", md5(raw_rule.as_bytes())),
            Some("Metadata.Legacy.Ignored.UNOFFICIAL"),
        ),
        (
            "digest of legacy metadata name ignores",
            format!(
                "Metadata.Legacy.Ignored:{}\n",
                md5(b"Metadata.Legacy.Ignored")
            ),
            None,
        ),
        (
            "legacy metadata name ignores",
            "Metadata.Legacy.Ignored\n".into(),
            None,
        ),
    ] {
        profile.compare(
            LEGACY_CONTROL,
            &[("local.zmd", &rule), ("local.ign2", &ignore)],
            "",
            &[(label, &archive, expected)],
        )?;
    }

    for (name, rule) in [
        ("local.zmd", "Metadata.Legacy.Invalid:0:*:*:*:*:*:*\n"),
        ("local.zmd", "Metadata.Legacy.Invalid:bad:*:*:*:*:*:*:*\n"),
        ("local.zmd", "Metadata.Legacy.Invalid:0:*:bad:*:*:*:*:*\n"),
        ("local.zmd", "Metadata.Legacy.Invalid:0:*:*:bad:*:*:*:*\n"),
        ("local.zmd", "Metadata.Legacy.Invalid:0:*:*:*:abc:*:*:*\n"),
        ("local.zmd", "Metadata.Legacy.Invalid:0:*:*:*:*:bad:*:*\n"),
        ("local.rmd", "Metadata.Legacy.Invalid:0:*:*:*:*:*:bad:*\n"),
        ("local.rmd", "Metadata.Legacy.Invalid:0:*:*:*:*:*:*:bad\n"),
    ] {
        let root = tempfile::tempdir_in("/tmp")?;
        let (config, socket) = fixture(root.path(), LEGACY_CONTROL, &[(name, rule)], "")?;
        assert!(
            daemon::Daemon::start(profile.executable, &config, &socket).is_err(),
            "invalid legacy rule in {name}: {rule:?}"
        );
    }
    Ok(())
}

fn zip_with_protected_members(count: usize) -> io::Result<Vec<u8>> {
    let mut zip = zip::zip(
        &[
            ("readable.txt", FIRST),
            ("closed1.txt", SECOND),
            ("closed2.txt", SECOND),
            ("closed3.txt", SECOND),
        ][..count],
        false,
        false,
        true,
    )?;
    let mut directory_at = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    while zip[directory_at..].starts_with(b"PK\x01\x02") {
        let n = usize::from(u16::from_le_bytes(
            zip[directory_at + 28..directory_at + 30]
                .try_into()
                .unwrap(),
        ));
        let offset = u32::from_le_bytes(
            zip[directory_at + 42..directory_at + 46]
                .try_into()
                .unwrap(),
        ) as usize;
        if offset != 0 {
            // With no passwords, stock skips members marked encrypted.
            zip[directory_at + 8] |= 1;
            zip[offset + 6] |= 1;
        }
        directory_at += 46 + n;
    }
    Ok(zip)
}

fn compare_local_header_retry(profile: &Profile<'_>) -> io::Result<()> {
    for (count, label, expected) in [
        (
            4,
            "local retry uses physical header order after partial extraction",
            "Metadata.Retry.UNOFFICIAL",
        ),
        (
            3,
            "local retry requires a low unpacked-to-catalogued ratio",
            "Metadata.Container.UNOFFICIAL",
        ),
    ] {
        let zip = zip_with_protected_members(count)?;
        let hash = hash_rule(&zip, "Metadata.Container");
        profile.compare(
            "Metadata.Retry:CL_TYPE_ZIP:*:^readable[.]txt$:*:*:0:1:*:*\n",
            &[("competing.hdb", &hash)],
            "",
            &[(label, &zip, Some(expected))],
        )?;
    }
    let single = zip::zip(&[("readable.txt", FIRST)], true, false, false)?;
    let four = zip_with_protected_members(4)?;
    let retry_limits = format!("ScanHTML no\nMaxScanSize {}\n", four.len() + FIRST.len());
    for (label, archive, options) in [
        (
            "local retry preserves the outer hash after its scan limit",
            &four,
            retry_limits.as_str(),
        ),
        (
            "limited single-member ZIP still checks its own hash",
            &single,
            "MaxFiles 1\n",
        ),
    ] {
        let hash = hash_rule(archive, "Metadata.Container");
        profile.compare(
            "Metadata.Unrelated:CL_TYPE_ZIP:*:^stocklist[.]txt$:*:*:*:*:*:*\n",
            &[("competing.hdb", &hash)],
            options,
            &[(label, archive, Some("Metadata.Container.UNOFFICIAL"))],
        )?;
    }
    Ok(())
}

fn compare_filename_bytes(profile: &Profile<'_>) -> io::Result<()> {
    let long_name = format!("{}tail.txt", "a".repeat(255));
    let long = zip::zip(&[(&long_name, FIRST)], false, false, false)?;
    let nul = zip::zip(&[("notes/tab\0tail.txt", FIRST)], false, false, false)?;
    let newline = zip::zip(&[("notes/blue\npaper.txt", FIRST)], false, false, false)?;
    let uppercase = zip::zip(&[("notes/RECEIPT.TXT", FIRST)], false, false, false)?;
    let rules = concat!(
        "Metadata.Truncated:CL_TYPE_ZIP:*:^a{255}$:*:*:*:*:*:*\n",
        "Metadata.Nul:CL_TYPE_ZIP:*:^notes/tab$:*:*:*:*:*:*\n",
        "Metadata.Newline:CL_TYPE_ZIP:*:^notes/blue.paper[.]txt$:*:*:*:*:*:*\n",
        "Metadata.Folded:CL_TYPE_ZIP:*:(?i)^notes/receipt[.]txt$:*:*:*:*:*:*\n",
    );
    profile.compare(
        rules,
        &[],
        "",
        &[
            (
                "stock filename length cap",
                &long,
                Some("Metadata.Truncated.UNOFFICIAL"),
            ),
            (
                "embedded NUL ends the filename",
                &nul,
                Some("Metadata.Nul.UNOFFICIAL"),
            ),
            (
                "ERE dot includes newline",
                &newline,
                Some("Metadata.Newline.UNOFFICIAL"),
            ),
            (
                "leading inline case option",
                &uppercase,
                Some("Metadata.Folded.UNOFFICIAL"),
            ),
        ],
    )
}

fn compare(executable: &Path, miss: &str) -> io::Result<()> {
    let profile = Profile { executable, miss };
    compare_metadata(&profile)?;
    compare_order(&profile)?;
    compare_ignores(&profile)?;
    compare_local_header_retry(&profile)?;
    compare_filename_bytes(&profile)
}

#[test]
fn barnacle_zip_container_metadata() -> io::Result<()> {
    compare(
        Path::new(env!("CARGO_BIN_EXE_barnacle")),
        "Incomplete scan: unsupported detection coverage. ERROR",
    )
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_clamd_zip_container_metadata() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare(Path::new("/usr/sbin/clamd"), "OK")
}

#[test]
fn barnacle_legacy_container_metadata() -> io::Result<()> {
    compare_legacy_metadata(&Profile {
        executable: Path::new(env!("CARGO_BIN_EXE_barnacle")),
        miss: "Incomplete scan: unsupported detection coverage. ERROR",
    })
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_clamd_legacy_container_metadata() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare_legacy_metadata(&Profile {
        executable: Path::new("/usr/sbin/clamd"),
        miss: "OK",
    })
}
