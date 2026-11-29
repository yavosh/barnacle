//! Compare PUA activation, category selection, and verdicts with the pinned daemon.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;
#[path = "common/pe.rs"]
mod pe;
#[path = "common/zip.rs"]
mod zip;

use md5::{Digest, Md5};
use sha2::Sha256;
use std::{fs, io, path::Path, process::Command};

const ON: &str = "DetectPUA yes\n";
const FIRST: &str = "DetectPUA yes\nHeuristicScanPrecedence yes\n";

struct Profile<'a> {
    executable: &'a Path,
    miss: &'a str,
}

impl Profile<'_> {
    fn scan(
        &self,
        options: &str,
        rules: &[(&str, String)],
        cases: &[(&[u8], Option<&str>)],
    ) -> io::Result<()> {
        let root = tempfile::tempdir_in("/tmp")?;
        let config = fixture(root.path(), options, rules)?;
        let socket = root.path().join("sock");
        let _daemon = daemon::Daemon::start(self.executable, &config, &socket)?;
        for &(bytes, expected) in cases {
            let actual = daemon::unix_request(&socket, &daemon::stream_frame(bytes)?)?;
            let expected = expected.map_or_else(
                || self.miss.to_owned(),
                |name| format!("{name}.UNOFFICIAL FOUND"),
            );
            assert_eq!(actual, format!("stream: {expected}\0"), "{options}");
        }
        Ok(())
    }
}

fn fixture(root: &Path, options: &str, rules: &[(&str, String)]) -> io::Result<std::path::PathBuf> {
    let db = root.join("db");
    fs::create_dir(&db)?;
    for (name, rules) in rules {
        fs::write(db.join(name), rules)?;
    }
    let config = root.join("clamd.conf");
    fs::write(
        &config,
        format!(
            "Foreground yes\nDisableCache yes\nLocalSocket {}\nDatabaseDirectory {}\n{options}",
            root.join("sock").display(),
            db.display()
        ),
    )?;
    Ok(config)
}

fn body(name: &str, bytes: &[u8]) -> String {
    format!("{name}:0:*:{}\n", hex(bytes))
}

fn logical(name: &str, bytes: &[u8]) -> String {
    format!("{name};Target:0;0;{}\n", hex(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn families(profile: &Profile<'_>) -> io::Result<()> {
    let md5 = b"Receipt for the MD5 file rule";
    let sha = b"Receipt for the SHA-256 file rule";
    let raw = b"Receipt for the body rule";
    let logic = b"Receipt for the logical rule";
    let pe_md5 = pe::benign_pe();
    let mut pe_sha = pe_md5.clone();
    pe_sha[512] ^= 1;
    let rules = [
        (
            "file.hdu",
            format!(
                "{}:{}:PUA.Alpha.FileMd5\n",
                hex(&Md5::digest(md5)),
                md5.len()
            ),
        ),
        (
            "file.hsu",
            format!(
                "{}:{}:PUA.Alpha.FileSha\n",
                hex(&Sha256::digest(sha)),
                sha.len()
            ),
        ),
        (
            "section.mdu",
            format!(
                "512:{}:PUA.Alpha.SectionMd5\n",
                hex(&Md5::digest(&pe_md5[512..]))
            ),
        ),
        (
            "section.msu",
            format!(
                "512:{}:PUA.Alpha.SectionSha\n",
                hex(&Sha256::digest(&pe_sha[512..]))
            ),
        ),
        ("body.ndu", body("PUA.Alpha.Body", raw)),
        ("logical.ldu", logical("PUA.Alpha.Logical", logic)),
        (
            "ordinary.ndb",
            body("Receipt.Anchor", b"Unrelated ordinary receipt"),
        ),
    ];
    let positive = [
        (md5.as_slice(), Some("PUA.Alpha.FileMd5")),
        (sha.as_slice(), Some("PUA.Alpha.FileSha")),
        (pe_md5.as_slice(), Some("PUA.Alpha.SectionMd5")),
        (pe_sha.as_slice(), Some("PUA.Alpha.SectionSha")),
        (raw.as_slice(), Some("PUA.Alpha.Body")),
        (logic.as_slice(), Some("PUA.Alpha.Logical")),
    ];
    profile.scan(ON, &rules, &positive)?;
    profile.scan("DetectPUA yes\nIncludePUA Alpha\n", &rules, &positive)?;
    let misses = positive.map(|(bytes, _)| (bytes, None));
    profile.scan("", &rules, &misses)?;
    profile.scan("DetectPUA yes\nExcludePUA Alpha\n", &rules, &misses)
}

fn categories(profile: &Profile<'_>) -> io::Result<()> {
    let first = b"Alpha then Beta category";
    let reverse = b"Beta then Alpha category";
    let nonadjacent = b"Alpha and Beta separated";
    let ordinary = b"Ordinary database PUA name";
    let unprefixed = b"PUA database plain name";
    let ignored = b"PUA receipt with an ignored name";
    let rules = [
        (
            "receipts.ndu",
            [
                body("PUA.Alpha.Beta.First", first),
                body("PUA.Beta.Alpha.Reverse", reverse),
                body("PUA.Alpha.Other.Beta.Nonadjacent", nonadjacent),
                body("Receipt.Unprefixed", unprefixed),
                body("PUA.Alpha.Beta.Ignored", ignored),
            ]
            .concat(),
        ),
        ("ordinary.ndb", body("PUA.Other.Ordinary", ordinary)),
        ("ignore.ign2", "PUA.Alpha.Beta.Ignored\n".into()),
    ];
    profile.scan(
        "DetectPUA yes\nIncludePUA Alpha\nIncludePUA Beta\n",
        &rules,
        &[
            (first, Some("PUA.Alpha.Beta.First")),
            (reverse, None),
            (nonadjacent, None),
            (unprefixed, None),
            (ordinary, Some("PUA.Other.Ordinary")),
            (ignored, None),
        ],
    )?;
    profile.scan(
        "DetectPUA yes\nIncludePUA Beta\nIncludePUA Alpha\n",
        &rules,
        &[(first, None), (reverse, Some("PUA.Beta.Alpha.Reverse"))],
    )?;
    profile.scan(ON, &rules, &[(unprefixed, Some("Receipt.Unprefixed"))])?;
    profile.scan(
        "IncludePUA Alpha\nExcludePUA Beta\n",
        &rules,
        &[(first, None), (ordinary, Some("PUA.Other.Ordinary"))],
    )?;
    let root = tempfile::tempdir_in("/tmp")?;
    let config = fixture(
        root.path(),
        "DetectPUA yes\nIncludePUA Alpha\nExcludePUA Beta\n",
        &rules,
    )?;
    let error = daemon::Daemon::start(profile.executable, &config, &root.path().join("sock"))
        .err()
        .expect("both category policies must prevent startup");
    assert!(
        error.to_string().contains("ExcludePUA and IncludePUA"),
        "{error}"
    );
    Ok(())
}

fn competing(profile: &Profile<'_>) -> io::Result<()> {
    let across = b"Receipt with competing body and hash rules";
    let file_hash = b"Receipt with competing digest algorithms";
    let logical_hit = b"Receipt with competing logical signatures";
    let static_only = b"Alpha weak marker; Beta static strong marker";
    let automaton = b"Alpha weak marker; Beta ac strong marker";
    let weak = b"Alpha weak archive member";
    let strong = b"Beta strong archive member";
    let archive = zip::zip(
        &[("first.txt", weak), ("next.txt", strong)],
        true,
        false,
        false,
    )?;
    let pe = pe::benign_pe();
    let rules = [
        (
            "weak.ndu",
            [
                body("PUA.Alpha.Raw", across),
                body("PUA.Alpha.Static", b"Alpha weak marker"),
                body("PUA.Alpha.Member", weak),
            ]
            .concat(),
        ),
        (
            "strong.ndb",
            [
                body("Receipt.StrongStatic", b"Beta static strong marker"),
                "Receipt.StrongAc:0:*:4265746120????207374726f6e67206d61726b6572\n".into(),
                body("Receipt.StrongMember", strong),
            ]
            .concat(),
        ),
        (
            "weak.hdu",
            format!(
                "{}:{}:PUA.Alpha.Hash\n",
                hex(&Md5::digest(file_hash)),
                file_hash.len()
            ),
        ),
        (
            "strong.hsb",
            format!(
                "{}:{}:Receipt.StrongCross\n{}:{}:Receipt.StrongHash\n",
                hex(&Sha256::digest(across)),
                across.len(),
                hex(&Sha256::digest(file_hash)),
                file_hash.len()
            ),
        ),
        (
            "rules.ldu",
            [
                logical("PUA.Alpha.Logical", logical_hit),
                logical("Receipt.StrongLogical", logical_hit),
            ]
            .concat(),
        ),
        (
            "weak.mdu",
            format!("512:{}:PUA.Alpha.Section\n", hex(&Md5::digest(&pe[512..]))),
        ),
        (
            "strong.msb",
            format!(
                "512:{}:Receipt.StrongSection\n",
                hex(&Sha256::digest(&pe[512..]))
            ),
        ),
    ];
    profile.scan(
        ON,
        &rules,
        &[
            (across, Some("Receipt.StrongCross")),
            (file_hash, Some("Receipt.StrongHash")),
            (logical_hit, Some("Receipt.StrongLogical")),
            (static_only, Some("PUA.Alpha.Static")),
            (automaton, Some("Receipt.StrongAc")),
            (&archive, Some("Receipt.StrongMember")),
            (&pe, Some("Receipt.StrongSection")),
        ],
    )?;
    profile.scan(
        FIRST,
        &rules,
        &[
            (across, Some("PUA.Alpha.Raw")),
            (file_hash, Some("PUA.Alpha.Hash")),
            (logical_hit, Some("PUA.Alpha.Logical")),
            (static_only, Some("PUA.Alpha.Static")),
            (automaton, Some("PUA.Alpha.Static")),
            (&archive, Some("PUA.Alpha.Member")),
            (&pe, Some("PUA.Alpha.Section")),
        ],
    )
}

fn compare(profile: Profile<'_>) -> io::Result<()> {
    families(&profile)?;
    categories(&profile)?;
    competing(&profile)?;
    profile.scan(
        ON,
        &[
            (
                "weak.ndb",
                "PUA.Alpha.WeakAc:0:*:7765616b??72656365697074\n".into(),
            ),
            (
                "strong.ldb",
                "Receipt.StrongLogical;Target:0;0;7374726f6e67??72656365697074\n".into(),
            ),
        ],
        &[
            (
                b"\x00weak receipt ..... strong receipt .....",
                Some("PUA.Alpha.WeakAc"),
            ),
            (
                b"\x00strong receipt ..... weak receipt .....",
                Some("Receipt.StrongLogical"),
            ),
        ],
    )?;
    profile.scan(
        ON,
        &[
            (
                "weak.ndu",
                "PUA.Alpha.WeakAc:0:*:7765616b??72656365697074\n".into(),
            ),
            (
                "rules.ldu",
                concat!(
                    "PUA.Alpha.Ambiguous;Target:0;0;7765616b??72656365697074\n",
                    "Receipt.ProvenStrong;Target:0;0;7374726f6e67??72656365697074\n",
                )
                .into(),
            ),
        ],
        &[(
            b"\x00strong receipt ..... weak receipt .....",
            Some("Receipt.ProvenStrong"),
        )],
    )
}

#[test]
fn barnacle_pua_signatures() -> io::Result<()> {
    compare(Profile {
        executable: Path::new(env!("CARGO_BIN_EXE_barnacle")),
        miss: "Incomplete scan: unsupported detection coverage. ERROR",
    })
}

#[test]
fn equal_position_pua_and_logical_hits_report_unknown_order() -> io::Result<()> {
    let root = tempfile::tempdir_in("/tmp")?;
    let rules = [
        (
            "weak.ndu",
            "PUA.Alpha.WeakAc:0:*:7765616b??72656365697074\n".into(),
        ),
        (
            "strong.ldb",
            "Receipt.TiedLogical;Target:0;0;7765616b??72656365697074\n".into(),
        ),
    ];
    let config = fixture(root.path(), ON, &rules)?;
    let socket = root.path().join("sock");
    let executable = Path::new(env!("CARGO_BIN_EXE_barnacle"));
    let _daemon = daemon::Daemon::start(executable, &config, &socket)?;
    let frame = daemon::stream_frame(b"\x00weak receipt marker")?;
    let actual = daemon::unix_request(&socket, &frame)?;
    assert_eq!(
        actual,
        "stream: unresolved equal-position PUA and logical AC matches. ERROR\0"
    );
    Ok(())
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_clamd_pua_signatures() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare(Profile {
        executable: Path::new("/usr/sbin/clamd"),
        miss: "OK",
    })
}
