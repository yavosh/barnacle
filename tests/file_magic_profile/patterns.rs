use super::{FOUND, ILLUSTRATION, INCOMPLETE, Profile, RECEIPT, zip};
use std::{io, path::Path, process::Command};

#[path = "../common/dmg.rs"]
mod dmg;

const FIXED: &str = "0:0:4e657665722074686973:Other header:CL_TYPE_ANY:CL_TYPE_BINARY_DATA\n";
const ZIP_MARKER: &str = "504b0304";
const GRAPHICS: &str = "FileMagic.Illustration.UNOFFICIAL FOUND";

fn compare_header(profile: Profile<'_>) -> io::Result<()> {
    let rules = format!(
        "{FIXED}1:0,16:46696c65{{1-2}}74797065:Receipt:CL_TYPE_TEXT_ASCII:CL_TYPE_IGNORED:213:213\n\
         1:bad:bad:Future record:CL_TYPE_ANY:CL_TYPE_IGNORED:214\n"
    );
    let mut displaced = b"Plain control prefix ".to_vec();
    displaced.extend(RECEIPT);
    profile.scan(
        Some(&rules),
        &[RECEIPT, &displaced],
        &[
            ("mode 1 matches a ranged multipart pattern", RECEIPT, "OK"),
            (
                "the same marker outside its offset range",
                &displaced,
                FOUND,
            ),
        ],
    )?;
    let ineligible = "1:0:46696c65:Wrong prior type:CL_TYPE_TEXT_UTF16LE:CL_TYPE_IGNORED\n";
    profile.scan(
        Some(ineligible),
        &[RECEIPT],
        &[("required type filters an initial match", RECEIPT, FOUND)],
    )?;
    let graphics =
        "1:0:416e20696c6c7573747261746564:Illustration:CL_TYPE_TEXT_ASCII:CL_TYPE_GRAPHICS\n";
    profile.scan(
        Some(graphics),
        &[RECEIPT],
        &[(
            "mode 1 alone augments built-in typing",
            ILLUSTRATION,
            GRAPHICS,
        )],
    )?;
    let ranked = format!("{FIXED}{graphics}1:0:416e20:Java type:CL_TYPE_TEXT_ASCII:CL_TYPE_JAVA\n");
    profile.scan(
        Some(&ranked),
        &[RECEIPT],
        &[(
            "higher type rank wins over a later hit",
            ILLUSTRATION,
            profile.miss,
        )],
    )?;
    let html = b"<html> Retail note. Archive marker follows the opening tag. </html>";
    profile.scan(
        Some("1:*:41726368697665206d61726b6572:Deferred type:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n"),
        &[html],
        &[(
            "deferred type replaces the built-in header runner-up",
            html,
            FOUND,
        )],
    )?;
    profile.scan(
        Some("1:*:41726368697665206d61726b6572:Later type:CL_TYPE_ANY:CL_TYPE_MSEXE\n"),
        &[html],
        &[("later PE type can override the HTML priority", html, FOUND)],
    )?;
    let pdf = b"%PDF-1.4\nOrdinary report\n%%EOF\n";
    profile.scan(
        Some("1:0:255044462d:Unreached pattern:CL_TYPE_ANY:CL_TYPE_IGNORED\n"),
        &[pdf],
        &[(
            "built-in fixed PDF type bypasses header patterns",
            pdf,
            FOUND,
        )],
    )
}

fn compare_windows(profile: Profile<'_>) -> io::Result<()> {
    let mut at_boundary = vec![b' '; 2048];
    at_boundary[1020..1024].copy_from_slice(b"mark");
    let mut after_boundary = at_boundary.clone();
    after_boundary[1024] = b'x';
    let exact = format!("{FIXED}1:1020:6d61726b:Ends at boundary:CL_TYPE_ANY:CL_TYPE_IGNORED\n");
    let crosses = format!("{FIXED}1:1020:6d61726b78:Ends later:CL_TYPE_ANY:CL_TYPE_IGNORED\n");
    profile.scan(
        Some(&exact),
        &[&at_boundary],
        &[("header match ends at 1024", &at_boundary, "OK")],
    )?;
    profile.scan(
        Some(&crosses),
        &[&after_boundary],
        &[(
            "late ignored type leaves the earlier raw finding",
            &after_boundary,
            FOUND,
        )],
    )?;
    let relative = format!(
        "{FIXED}1:EOF-{}:46696c65:Relative header:CL_TYPE_ANY:CL_TYPE_IGNORED\n",
        RECEIPT.len()
    );
    profile.scan(
        Some(&relative),
        &[RECEIPT],
        &[(
            "initial typing does not calculate relative offsets",
            RECEIPT,
            FOUND,
        )],
    )?;
    let markup = b"<html><p>file type receipt</p></html>";
    let little: Vec<_> = markup.iter().flat_map(|&byte| [byte, 0]).collect();
    let html = format!("{FIXED}1:*:3c68746d6c3e:Markup:CL_TYPE_TEXT_ASCII:CL_TYPE_HTML\n");
    profile.scan(
        Some(&html),
        &[markup],
        &[(
            "header probe projects UTF-16 before choosing HTML",
            &little,
            FOUND,
        )],
    )
}

fn compare_embedded(profile: Profile<'_>) -> io::Result<()> {
    let zip = zip::zip(&[("receipt.txt", RECEIPT)], true, false, false)?;
    let mut carrier = vec![b' '; 132_000];
    carrier.extend(&zip);
    let mut shifted = carrier.clone();
    shifted.push(b'x');

    let rules = format!(
        "{FIXED}1:EOF-{}:{ZIP_MARKER}:Embedded receipt:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n",
        zip.len()
    );
    profile.scan(
        Some(&rules),
        &[RECEIPT],
        &[
            (
                "raw typing computes the relative ZIP offset",
                &carrier,
                FOUND,
            ),
            (
                "relative ZIP offset changes when the file grows",
                &shifted,
                profile.miss,
            ),
        ],
    )?;
    let scoped =
        format!("{FIXED}1:*:{ZIP_MARKER}:Embedded receipt:CL_TYPE_TEXT_ASCII:CL_TYPE_ZIPSFX\n");
    profile.scan(
        Some(&scoped),
        &[RECEIPT],
        &[(
            "raw ASCII scans supply ANY as the required type",
            &carrier,
            profile.miss,
        )],
    )?;
    let unrestricted =
        format!("{FIXED}1:*:{ZIP_MARKER}:Embedded receipt:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n");
    profile.scan_with_options(
        Some(&unrestricted),
        &[RECEIPT],
        &[(
            "parent hash is evaluated before its embedded ZIP",
            &carrier,
            "FileMagic.Root.UNOFFICIAL FOUND",
        )],
        Some(&carrier),
        "",
    )?;

    let decoy = super::zip::zip(
        &[("blank.txt", b"Unmatched office note")],
        true,
        false,
        false,
    )?;
    let mut multipart = vec![b' '; 2048];
    multipart.extend(decoy);
    multipart.extend(zip);
    multipart.extend(b"Tail note");
    let multipart_rule = format!(
        "{FIXED}1:*:{ZIP_MARKER}{{0-1024}}5461696c206e6f7465:Two archives:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n"
    );
    profile.scan(
        Some(&multipart_rule),
        &[RECEIPT],
        &[(
            "multipart recognition dispatches every retained start",
            &multipart,
            FOUND,
        )],
    )
}

fn compare_raw_ignore(profile: Profile<'_>) -> io::Result<()> {
    let mut early_ignore = vec![b'0'; 1200];
    early_ignore.extend(b"Ignore office note before Body pattern winner");
    let mut early_body = vec![b'0'; 1200];
    early_body.extend(b"Body pattern winner before Ignore office note");
    let mut static_body = vec![b'0'; 1200];
    static_body.extend(b"Ignore office note before Static stock winner");
    let mut logical = vec![b'0'; 1200];
    logical.extend(b"Ignore office note before Logical pattern winner");
    let found = "FileMagic.Body.UNOFFICIAL FOUND";
    profile.scan(
        None,
        &[RECEIPT],
        &[
            ("control detects the body pattern", &early_ignore, found),
            (
                "control detects the logical pattern",
                &logical,
                "FileMagic.Logic.UNOFFICIAL FOUND",
            ),
        ],
    )?;
    let ignore =
        "1:1200,128:49676e6f7265206f6666696365206e6f7465:Raw type:CL_TYPE_ANY:CL_TYPE_IGNORED\n";
    profile.scan_with_options(
        Some(ignore),
        &[RECEIPT],
        &[
            (
                "earlier body match stops before the raw ignore",
                &early_body,
                found,
            ),
            (
                "late ignore stops AC but leaves whole-file matching",
                &early_ignore,
                "FileMagic.Root.UNOFFICIAL FOUND",
            ),
        ],
        Some(&early_ignore),
        "",
    )?;
    profile.scan(
        Some(ignore),
        &[RECEIPT],
        &[
            (
                "late ignore cuts off generic AC in this window",
                &early_ignore,
                profile.miss,
            ),
            (
                "late ignore cuts off logical AC evidence in this window",
                &logical,
                profile.miss,
            ),
            (
                "generic static matching runs before generic AC",
                &static_body,
                "FileMagic.Static.UNOFFICIAL FOUND",
            ),
        ],
    )?;
    let mut typed = vec![b'0'; 1200];
    typed[..5].copy_from_slice(b"Glass");
    typed.extend(b"Ignore office note before Typed pattern winner");
    let typed_rules = format!("0:0:476c617373:Drawing:CL_TYPE_ANY:CL_TYPE_GRAPHICS\n{ignore}");
    profile.scan(
        Some(&typed_rules),
        &[RECEIPT],
        &[(
            "target-specific AC runs before generic file typing",
            &typed,
            "FileMagic.TypedBody.UNOFFICIAL FOUND",
        )],
    )?;

    let mut binary = early_ignore.clone();
    binary[..1200].fill(0);
    profile.scan(
        Some(ignore),
        &[RECEIPT],
        &[(
            "the final binary pass runs generic AC without type recognition",
            &binary,
            found,
        )],
    )
}

fn compare_builtin_order(profile: Profile<'_>) -> io::Result<()> {
    let ignore =
        "1:1200:49676e6f7265206f6666696365206e6f7465:Raw type:CL_TYPE_ANY:CL_TYPE_IGNORED\n";
    let mut prefix = vec![b' '; 1200];
    prefix.extend(b"Ignore office note");
    let archive = zip::zip(&[("receipt.txt", RECEIPT)], true, false, false)?;
    let mut embedded = prefix.clone();
    embedded.extend(&archive);
    let mut later = prefix.clone();
    later.resize(132_000, b' ');
    later.extend(&archive);
    let mut overlap = prefix.clone();
    overlap.resize(131_072 - 28, b' ');
    overlap.extend(&archive);
    let mut partition = prefix;
    partition.resize(2048, b' ');
    let (disk, _) = dmg::single(dmg::RAW, &partition, "receipt")?;
    profile.scan(
        None,
        &[RECEIPT, &partition],
        &[
            ("built-in ZIP control reaches its child", &embedded, FOUND),
            ("built-in DMG control reaches its partition", &disk, FOUND),
        ],
    )?;
    profile.scan(
        Some(ignore),
        &[RECEIPT, &partition],
        &[
            (
                "raw cutoff suppresses a later built-in ZIP",
                &embedded,
                profile.miss,
            ),
            (
                "raw cutoff suppresses a later built-in disk event",
                &disk,
                profile.miss,
            ),
            ("another raw window can type built-in ZIP", &later, FOUND),
            (
                "built-in ZIP can match again in the overlapping window",
                &overlap,
                FOUND,
            ),
        ],
    )
}

fn compare_duplicate_type_hits(profile: Profile<'_>) -> io::Result<()> {
    let first = zip::zip(
        &[("first.txt", b"Ordinary inventory note")],
        true,
        false,
        false,
    )?;
    let second = zip::zip(&[("second.txt", RECEIPT)], true, false, false)?;
    let mut carrier = vec![b' '; 2048];
    carrier.extend(first);
    carrier.extend(second);
    let limits = "MaxFiles 3\nAlertExceedsMax yes\n";
    profile.scan_with_options(
        None,
        &[RECEIPT],
        &[(
            "one type rule leaves room for the second archive",
            &carrier,
            FOUND,
        )],
        None,
        limits,
    )?;
    let rule = "1:*:504b0304:Zip:CL_TYPE_ANY:CL_TYPE_ZIPSFX\n";
    profile.scan_with_options(
        Some(rule),
        &[RECEIPT],
        &[(
            "the duplicate ZIP event also uses the file budget",
            &carrier,
            "Heuristics.Limits.Exceeded.MaxFiles FOUND",
        )],
        None,
        limits,
    )
}

fn compare(executable: &Path, miss: &str) -> io::Result<()> {
    let profile = Profile { executable, miss };
    compare_header(profile)?;
    compare_windows(profile)?;
    compare_embedded(profile)?;
    compare_raw_ignore(profile)?;
    compare_builtin_order(profile)?;
    compare_duplicate_type_hits(profile)
}

#[test]
fn barnacle_pattern_file_magic() -> io::Result<()> {
    compare(Path::new(env!("CARGO_BIN_EXE_barnacle")), INCOMPLETE)
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_clamd_pattern_file_magic() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare(Path::new("/usr/sbin/clamd"), "OK")
}
