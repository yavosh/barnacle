//! Compare local mail URL rules with the pinned stock daemon.
#[path = "../examples/compat_oracle/daemon.rs"]
mod daemon;

use daemon::{Daemon, stream_frame, unix_request};
use sha2::{Digest, Sha256};
use std::{fs, io, path::Path, process::Command};

const HOSTS: &str = concat!(
    "H:example.com\n",
    "R:https://monitor\\.example\\.net:https://accounts\\.example\\.org\n",
);
const SPOOFED: &str = "Heuristics.Phishing.Email.SpoofedDomain FOUND";
const SSL: &str = "Heuristics.Phishing.Email.SSL-Spoof FOUND";
const CLOAKED: &str = "Heuristics.Phishing.Email.Cloaked.Null FOUND";
const RAW: &str = "Receipt.Content.UNOFFICIAL FOUND";
const INCOMPLETE: &str = "Incomplete scan: unsupported detection coverage. ERROR";
const LINK: &str = r#"<a href="https://receipt.example.net/">https://accounts.example.com/</a>"#;
const SSL_LINK: &str = r#"<a href="http://receipt.example.net/">https://accounts.example.com/</a>"#;
const MAIL_HEADERS: &str =
    "From: sender@example.net\nTo: reader@example.org\nSubject: Receipt\nMIME-Version: 1.0\n";

#[derive(Clone, Copy)]
struct Profile<'a> {
    executable: &'a Path,
    miss: &'a str,
    stock: bool,
}

impl Profile<'_> {
    fn scan(
        self,
        allow: Option<&str>,
        body_rule: &str,
        options: &str,
        cases: &[(&str, &str, &[&str])],
    ) -> io::Result<()> {
        let mut rules = vec![("receipt.pdb", HOSTS)];
        if let Some(allow) = allow {
            rules.push(("receipt.wdb", allow));
        }
        self.scan_rules(&rules, body_rule, options, cases)
    }

    fn scan_rules(
        self,
        rules: &[(&str, &str)],
        body_rule: &str,
        options: &str,
        cases: &[(&str, &str, &[&str])],
    ) -> io::Result<()> {
        let temp = tempfile::tempdir_in("/tmp")?;
        let db = temp.path().join("db");
        fs::create_dir(&db)?;
        for (name, contents) in rules {
            fs::write(db.join(name), contents)?;
        }
        fs::write(
            db.join("receipt.ndb"),
            format!("Receipt.Control:0:*:436f6e74726f6c20696e766f696365\n{body_rule}"),
        )?;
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
        for &(label, bytes, verdicts) in cases {
            let actual = unix_request(&socket, &stream_frame(bytes.as_bytes())?)?;
            let expected = verdicts
                .iter()
                .map(|verdict| format!("stream: {verdict}\0"))
                .collect::<Vec<_>>();
            assert!(
                expected.contains(&actual),
                "{label}: {actual:?}, expected {expected:?}"
            );
        }
        Ok(())
    }
}

fn message(media: &str, html: &str) -> String {
    format!("{MAIL_HEADERS}Content-Type: {media}\n\n<html>{html}</html>\n")
}

fn compare_url_hashes(profile: Profile<'_>) -> io::Result<()> {
    const HASH0: &str = "Heuristics.Safebrowsing.Suspected-malware_safebrowsing.clamav.net FOUND";
    const HASH1: &str = "Heuristics.Phishing.URL.Blocked FOUND";
    const HASH2: &str = "Heuristics.Safebrowsing.Suspected-phishing_safebrowsing.clamav.net FOUND";

    let digest = |path: &str| -> String {
        Sha256::digest(path.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    };
    let link = |path: &str, displayed: &str| {
        message(
            "text/html",
            &format!(r#"<a href="https://{path}">{displayed}</a>"#),
        )
    };

    let archive = "example.net/archive";
    let invoice = "example.com/invoice";
    let newsletter = "example.org/newsletter";
    let help = "example.com/help";
    let calendar = "example.net/calendar";
    let report = "example.net/report?page=1";
    let index = "example.com/index";
    let local = format!(
        "S0:F:{}\nS:W:{}\nS:F:{}\n",
        digest(archive),
        digest(help),
        digest(report),
    );
    let other = format!(
        "S1:F:{invoice}\nS1:F:{invoice}\nS2:F:{newsletter}\nS1:F:{help}\nS1:P:{prefix}\n\
         S1:F:{directory}\nS2:F:{exact}\nS2:F:{suffix}\nS1:F:{index}\n",
        invoice = digest(invoice),
        newsletter = digest(newsletter),
        help = digest(help),
        prefix = &digest(calendar)[..8],
        directory = digest("example.net/library/"),
        exact = digest("example.net/library/receipt"),
        suffix = digest("example.org/resources"),
        index = digest(index),
    );
    let rules = [
        ("receipt.pdb", other.as_str()),
        ("local.gdb", local.as_str()),
    ];

    let archive_mail = link(archive, "Archive");
    let invoice_mail = link(invoice, "https://example.com/invoice");
    let newsletter_mail = link(newsletter, "Newsletter");
    let help_mail = link(help, "Help");
    let calendar_mail = link(calendar, "Calendar");
    let unmatched = link("example.org/about", "About");
    let directory_mail = link("example.net/library/receipt", "Receipt");
    let suffix_mail = link("catalog.example.org/resources", "Resources");
    let report_mail = link(report, "Report");
    let index_mail = link(index, "Index");
    let index_query_mail = link("example.com/index?id=2", "Index");
    let relative_mail = message("text/html", r#"<a href="documents/receipt">Receipt</a>"#);
    profile.scan_rules(
        &rules,
        "",
        "",
        &[
            ("URL hash 0 in GDB", &archive_mail, &[HASH0]),
            ("duplicate URL hash 1 in PDB", &invoice_mail, &[HASH1]),
            ("URL hash 2 in PDB", &newsletter_mail, &[HASH2]),
            ("explicit local allowance", &help_mail, &[profile.miss]),
            ("standalone prefix record", &calendar_mail, &[profile.miss]),
            ("unmatched URL", &unmatched, &[profile.miss]),
            (
                "competing directory and exact URL hashes",
                &directory_mail,
                &[HASH1],
            ),
            ("subdomain URL hash", &suffix_mail, &[HASH2]),
            ("default URL hash with query", &report_mail, &[HASH0]),
            ("query-free URL hash", &index_mail, &[HASH1]),
            ("ordinary URL with query", &index_query_mail, &[HASH1]),
            ("relative link", &relative_mail, &[profile.miss]),
        ],
    )?;
    profile.scan_rules(
        &rules,
        "",
        "PhishingScanURLs no\n",
        &[("URL hash checks disabled", &invoice_mail, &[profile.miss])],
    )?;
    let competing = link(invoice, "Stock receipt marker");
    let body_rule = "Receipt.Content:0:*:53746f636b2072656365697074206d61726b6572\n";
    profile.scan_rules(
        &rules,
        body_rule,
        "",
        &[("strong signature beats hash heuristic", &competing, &[RAW])],
    )?;
    profile.scan_rules(
        &rules,
        body_rule,
        "HeuristicScanPrecedence yes\n",
        &[("immediate hash heuristic", &competing, &[HASH1])],
    )
}

fn compare(profile: Profile<'_>) -> io::Result<()> {
    let simple = message("text/html", LINK);
    let ssl = message("text/html", SSL_LINK);
    let same_domain = message(
        "text/html",
        &LINK.replace("accounts.example.com", "accounts.example.net"),
    );
    let unrelated = message(
        "text/html",
        &LINK.replace("accounts.example.com", "example.org"),
    );
    let monitored_pair = message(
        "text/html",
        &LINK
            .replace("receipt.example.net", "monitor.example.net")
            .replace("accounts.example.com", "accounts.example.org"),
    );
    let display_prose = message(
        "text/html",
        &LINK.replace(
            "https://accounts.example.com/",
            "Visit accounts.example.com",
        ),
    );
    let trailing_prose = message(
        "text/html",
        &LINK.replace(
            "https://accounts.example.com/",
            "https://accounts.example.com please read",
        ),
    );
    let long = message(
        "text/html",
        &format!("{LINK}{}", "Stock receipt line.\n".repeat(5500)),
    );
    let alternate = format!(
        "{MAIL_HEADERS}Content-Type: multipart/alternative; boundary=receipt\n\n\
         --receipt\nContent-Type: text/plain\n\nA receipt\n\
         --receipt\nContent-Type: text/html\n\n<html>{LINK}</html>\n--receipt--\n"
    );
    let attachment = format!(
        "{MAIL_HEADERS}Content-Type: multipart/mixed; boundary=receipt\n\n\
         --receipt\nContent-Type: text/plain\n\nA receipt\n\
         --receipt\nContent-Type: text/html\nContent-Disposition: attachment; filename=receipt.html\n\n\
         <html>{LINK}</html>\n--receipt--\n"
    );
    let base64 = concat!(
        "PGh0bWw+PGEgaHJlZj0iaHR0cHM6Ly9yZWNlaXB0LmV4YW1wbGUubmV0LyI+",
        "aHR0cHM6Ly9hY2NvdW50cy5leGFtcGxlLmNvbS88L2E+PC9odG1sPgo=",
    );
    let encoded = format!(
        "{MAIL_HEADERS}Content-Type: text/html\nContent-Transfer-Encoding: base64\n\n{base64}\n"
    );
    let form = message(
        "text/html",
        r#"<form action="https://receipt.example.net/"><a href="https://accounts.example.com/">Receipt</a></form>"#,
    );
    let title = message(
        "text/html",
        r#"<a href="https://receipt.example.net/" title="https://accounts.example.com/">Receipt</a>"#,
    );
    let embedded = message(
        "text/html",
        r#"<a href="https://receipt.example.net/"><img src="https://accounts.example.com/">Receipt</a>"#,
    );
    let nested = message(
        "text/html",
        &LINK.replace("accounts.example.com", "accounts.<b>example</b>.com"),
    );
    let reference = message(
        "text/html",
        &LINK.replace("https://receipt", "https&#58;//receipt"),
    );
    let escaped_host = message(
        "text/html",
        &LINK.replace("receipt.example.net", "receipt%252eexample.net"),
    );
    let cloaked_host = message(
        "text/html",
        &LINK.replace("receipt.example.net", "receipt%00.example.net"),
    );
    let comment = message("text/html", &format!("<!-- {LINK} -->"));
    let unclosed = message("text/html", LINK.strip_suffix("</a>").unwrap());
    let standalone = format!("<html>{LINK}</html>\n");
    profile.scan(
        None,
        "",
        "",
        &[
            ("monitored domain mismatch", &simple, &[SPOOFED]),
            ("monitored HTTPS display", &ssl, &[SSL]),
            ("same registered domain", &same_domain, &[profile.miss]),
            ("unmonitored display domain", &unrelated, &[profile.miss]),
            (
                "monitored regular expression pair",
                &monitored_pair,
                &[SPOOFED],
            ),
            ("display prose before a domain", &display_prose, &[SPOOFED]),
            (
                "display prose inside a URL",
                &trailing_prose,
                &[profile.miss],
            ),
            (
                "HTML in text/plain mail",
                &message("text/plain", LINK),
                &[SPOOFED],
            ),
            ("standalone HTML", &standalone, &[profile.miss]),
            ("inline MIME alternative", &alternate, &[SPOOFED]),
            ("HTML attachment", &attachment, &[profile.miss]),
            ("base64 MIME body", &encoded, &[SPOOFED]),
            ("anchor title", &title, &[SPOOFED]),
            ("form action", &form, &[SPOOFED]),
            ("anchor image", &embedded, &[SPOOFED]),
            ("markup inside displayed URL", &nested, &[SPOOFED]),
            ("reference in href", &reference, &[SPOOFED]),
            ("nested escape in real host", &escaped_host, &[SPOOFED]),
            ("escaped null in real host", &cloaked_host, &[CLOAKED]),
            ("commented markup", &comment, &[profile.miss]),
            ("unclosed anchor", &unclosed, &[SPOOFED]),
            ("decoded message exceeds URL limit", &long, &[profile.miss]),
        ],
    )?;

    for allow in [
        "M:receipt.example.net:accounts.example.com\n",
        r"X:https://receipt\.example\.net:https://accounts\.example\.com",
        r"X:^receipt\.example\.net:accounts\.example\.com",
    ] {
        let allow = format!("M:ignored.example.net:example.com:214-\n{allow}\n");
        profile.scan(
            Some(&allow),
            "",
            "",
            &[(
                "URL allowlist overrides monitored host",
                &simple,
                &[profile.miss],
            )],
        )?;
    }
    profile.scan(
        Some("Unsupported:unused when URL scans are disabled\n"),
        "",
        "PhishingScanURLs no\n",
        &[("URL checks disabled", &simple, &[profile.miss])],
    )?;
    profile.scan(
        None,
        "",
        "PhishingSignatures no\nHeuristicAlerts no\nScanHTML no\n",
        &[("independent mail URL gate", &simple, &[SPOOFED])],
    )?;
    profile.scan(
        None,
        "",
        "ScanMail no\n",
        &[("mail parser disabled", &simple, &[profile.miss])],
    )?;
    let ssl_outside_database = message(
        "text/html",
        &SSL_LINK.replace("accounts.example.com", "accounts.example.org"),
    );
    profile.scan(
        None,
        "",
        "PhishingAlwaysBlockSSLMismatch yes\n",
        &[("always check HTTPS display", &ssl_outside_database, &[SSL])],
    )?;

    let ssl_last = message("text/html", &format!("{LINK}{SSL_LINK}"));
    let ssl_first = message("text/html", &format!("{SSL_LINK}{LINK}"));
    let competing = message("text/html", &format!("{LINK}Stock receipt marker"));
    let ambiguous = competing.replace("accounts.example.com", "accounts.e xample.com");
    let body_rule = "Receipt.Content:0:*:53746f636b2072656365697074206d61726b6572\n";
    // Stock chooses an unordered evidence entry. Barnacle reports the last URL alert.
    let stock_names = [SPOOFED, SSL];
    let ssl_last_names: &[&str] = if profile.stock { &stock_names } else { &[SSL] };
    let ssl_first_names: &[&str] = if profile.stock {
        &stock_names
    } else {
        &[SPOOFED]
    };
    profile.scan(
        None,
        body_rule,
        "",
        &[
            ("competing URLs ending with SSL", &ssl_last, ssl_last_names),
            (
                "competing URLs ending with domain mismatch",
                &ssl_first,
                ssl_first_names,
            ),
            ("strong signature beats URL heuristic", &competing, &[RAW]),
            (
                "strong signature beats an ambiguous URL",
                &ambiguous,
                &[RAW],
            ),
        ],
    )?;
    profile.scan(
        None,
        body_rule,
        "HeuristicScanPrecedence yes\n",
        &[
            ("first domain alert wins", &ssl_last, &[SPOOFED]),
            ("first SSL alert wins", &ssl_first, &[SSL]),
            (
                "early URL heuristic beats strong signature",
                &competing,
                &[SPOOFED],
            ),
        ],
    )
}

#[test]
fn barnacle_mail_url_rules() -> io::Result<()> {
    compare(Profile {
        executable: Path::new(env!("CARGO_BIN_EXE_barnacle")),
        miss: INCOMPLETE,
        stock: false,
    })
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_clamd_mail_url_rules() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare(Profile {
        executable: Path::new("/usr/sbin/clamd"),
        miss: "OK",
        stock: true,
    })
}

#[test]
fn barnacle_mail_url_hashes() -> io::Result<()> {
    compare_url_hashes(Profile {
        executable: Path::new(env!("CARGO_BIN_EXE_barnacle")),
        miss: INCOMPLETE,
        stock: false,
    })
}

#[test]
#[ignore = "requires pinned Debian clamd 1.4.3+dfsg-1"]
fn stock_clamd_mail_url_hashes() -> io::Result<()> {
    let package = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "clamav-daemon"])
        .output()?;
    assert!(package.status.success());
    assert_eq!(package.stdout, b"1.4.3+dfsg-1");
    compare_url_hashes(Profile {
        executable: Path::new("/usr/sbin/clamd"),
        miss: "OK",
        stock: true,
    })
}
