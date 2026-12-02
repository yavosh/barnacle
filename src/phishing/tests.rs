use super::*;
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
};

#[test]
fn nested_host_escapes_preserve_the_url_finding() -> io::Result<()> {
    let display = b"https://accounts.example.com";
    let nested = b"https://receipt%252eexample.net";
    let clean =
        |real: &[u8]| Ok::<_, io::Error>(url::pair(real, display, &mut || Ok(()))?.unwrap().real);
    assert_eq!(clean(nested)?, b"https://receipt.example.net");
    assert_eq!(
        clean(b"https://receipt.example.net%252e")?,
        b"https://receipt.example.net%2e"
    );
    let mut rules = PhishingRules::default();
    rules.domains.insert(b"example.com".to_vec());
    let finding = |real: &[u8]| {
        rules.check_link(
            real,
            display,
            LinkKind::Anchor,
            &Options::default(),
            &mut || Ok(()),
        )
    };
    assert_eq!(
        finding(nested)?,
        Some("Heuristics.Phishing.Email.SpoofedDomain")
    );
    assert_eq!(
        finding(b"https://receipt%00example.net")?,
        Some("Heuristics.Phishing.Email.Cloaked.Null")
    );
    let deep = format!("https://receipt%{}2eexample.net", "25".repeat(40));
    assert_eq!(clean(deep.as_bytes())?, b"https://receipt.example.net");
    assert_eq!(
        finding(deep.as_bytes())?,
        Some("Heuristics.Phishing.Email.SpoofedDomain")
    );
    let mut checks = 0;
    let cancelled = url::pair(deep.as_bytes(), display, &mut || {
        checks += 1;
        if checks == 2 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    });
    assert!(matches!(cancelled, Err(e) if e.kind() == io::ErrorKind::Interrupted));
    assert_eq!(checks, 2);
    Ok(())
}

#[test]
fn whole_pairs_host_pairs_and_visible_words() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let domains = dir.path().join("receipts.pdb");
    let allowed = dir.path().join("receipts.wdb");
    let real = b"https://receipt.example.net/";
    let display = b"https://accounts.example.com";
    let match_link = |rules: &PhishingRules, text: &[u8]| {
        rules.check_link(
            real,
            text,
            LinkKind::Anchor,
            &Options::default(),
            &mut || Ok(()),
        )
    };
    let spoof = Some("Heuristics.Phishing.Email.SpoofedDomain");
    fs::write(
        &domains,
        r"R:^https://receipt\.example\.net:https://accounts\.example\.com",
    )?;
    let rules = PhishingRules::load(&[&domains], 213)?;
    assert_eq!(match_link(&rules, display)?, spoof);
    assert_eq!(match_link(&rules, b"Visit accounts.example.com")?, None);
    fs::write(&domains, "H:example.com")?;
    let rules = PhishingRules::load(&[&domains], 213)?;
    assert_eq!(match_link(&rules, b"Visit accounts.example.com")?, spoof);
    assert_eq!(
        match_link(&rules, b"https://accounts.example.com please read")?,
        None
    );
    fs::write(&allowed, r"X:^receipt\.example\.net:accounts\.example\.com")?;
    let rules = PhishingRules::load(&[&domains, &allowed], 213)?;
    assert_eq!(match_link(&rules, display)?, None);
    Ok(())
}

#[test]
fn unsupported_active_rule_is_located_after_level_filter() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("local.gdb");
    fs::write(&db, "S:no hash:214-\n")?;
    assert!(!PhishingRules::load(&[&db], 213)?.has_domains());
    fs::write(&db, "# hash rules\nS:no hash:213-\n")?;
    let error = PhishingRules::load(&[&db], 213).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(error.to_string().contains("local.gdb:2:"));
    Ok(())
}

#[test]
fn malformed_and_conflicting_url_hashes_report_line_numbers() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("receipt.pdb");
    let digest = "ab".repeat(32);
    fs::write(&db, format!("S1:F:{digest}\nS2:F:ab\n"))?;
    let error = PhishingRules::load(&[&db], 213).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("receipt.pdb:2:"));

    fs::write(&db, format!("S1:F:{digest}\nS2:F:{digest}\n"))?;
    let error = PhishingRules::load(&[&db], 213).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(error.to_string().contains("receipt.pdb:2:"));
    fs::write(&db, "S1:P:abcd\n")?;
    let error = PhishingRules::load(&[&db], 213).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("receipt.pdb:1:"));
    Ok(())
}

#[test]
fn url_hash_checks_report_unverified_inputs_and_cancellation() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("receipt.pdb");
    fs::write(&db, format!("S1:F:{}\n", "ab".repeat(32)))?;
    let rules = PhishingRules::load(&[&db], 213)?;
    let input = format!("https://example.org/{}", "a".repeat(1024));
    let error = rules
        .check_link(
            input.as_bytes(),
            b"Receipt",
            LinkKind::Anchor,
            &Options::default(),
            &mut || Ok(()),
        )
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(!error.to_string().contains("example.org"));
    let mut checks = 0;
    let error = rules
        .check_link(
            b"https://example.org/receipt",
            b"Receipt",
            LinkKind::Anchor,
            &Options::default(),
            &mut || {
                checks += 1;
                if checks == 2 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            },
        )
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(checks, 2);
    Ok(())
}

#[test]
#[ignore = "requires the pinned daily.cvd in BARNACLE_CVD_DIR"]
fn pinned_mail_url_members_load() -> io::Result<()> {
    use sha2::{Digest, Sha256};

    let directory = std::env::var_os("BARNACLE_CVD_DIR").expect("set BARNACLE_CVD_DIR");
    let mut cvd = fs::File::open(Path::new(&directory).join("daily.cvd"))?;
    cvd.seek(SeekFrom::Start(512))?;
    let scratch = tempfile::tempdir()?;
    for entry in tar::Archive::new(flate2::read::GzDecoder::new(cvd)).entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let hash = match path.to_str() {
            Some("daily.pdb") => "a91d665e4ed0c0aac187d1c400ef7623849331059f117024355f52c6074ab3c9",
            Some("daily.wdb") => "de752436b1358e82151bb0db31c9d8b723dc0bdc9a03357eff1d0cef244bb63f",
            _ => continue,
        };
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        let mut digest = [0; 32];
        crate::feed::decode_hex(hash, &mut digest)?;
        assert_eq!(Sha256::digest(&bytes).as_slice(), digest);
        fs::write(scratch.path().join(path), bytes)?;
    }
    let rules = PhishingRules::load(
        &[
            &scratch.path().join("daily.pdb"),
            &scratch.path().join("daily.wdb"),
        ],
        crate::PINNED_FLEVEL,
    )?;
    assert_eq!(
        (
            rules.domains.len(),
            rules.hosts.len(),
            rules.expressions.len()
        ),
        (263, 89, 96)
    );
    Ok(())
}
