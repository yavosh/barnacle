//! Certificate decisions for PE images at the start of stock raw matching.

mod catalog;
mod der;
mod pe;
mod rules;
mod trust;

pub use rules::CertificateRules;

use crate::{Algorithm, FileAllowlist};
use der::{Certificate, Envelope, HashAlgorithm};
use rules::Rule;
use std::io;

#[derive(Default)]
pub(crate) struct Decision<'a> {
    pub(crate) trusted: bool,
    pub(crate) blocked: Option<&'a str>,
    pub(crate) heuristics: Vec<&'a str>,
}

pub(crate) fn check<'a>(
    bytes: &[u8],
    rules: Option<&'a CertificateRules>,
    allowlist: Option<&FileAllowlist>,
    suppressed: bool,
    heuristic_precedence: bool,
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<Decision<'a>> {
    let catalog = [
        (Algorithm::Sha1, HashAlgorithm::Sha1),
        (Algorithm::Sha256, HashAlgorithm::Sha256),
    ];
    let catalog_enabled = allowlist.is_some_and(|list| {
        catalog
            .iter()
            .any(|&(algorithm, _)| list.has_authenticode(algorithm))
    });
    let rules = rules.filter(|store| !store.rules.is_empty());
    let mut decision = Decision::default();
    if rules.is_none() && !catalog_enabled {
        return Ok(decision);
    }
    let Some(image) = pe::Image::parse(bytes, catalog_enabled) else {
        return Ok(decision);
    };
    if let Some(rules) = rules
        && let Some(signature) = image.signature
        && let Some(envelope) = Envelope::parse(signature, check)?
    {
        if !suppressed {
            for cert in envelope.certificates.iter().rev() {
                check()?;
                let blocked = rules.blocked(cert, check)?;
                if let Some(rule) = blocked {
                    let name = rule.name.as_ref();
                    if heuristic_precedence || !is_heuristic(name) {
                        decision.blocked = Some(name);
                        return Ok(decision);
                    }
                    if !decision.heuristics.contains(&name) {
                        decision.heuristics.push(name);
                    }
                }
            }
        }
        if rules
            .rules
            .iter()
            .any(|rule| !rule.blocked && rule.code_sign)
            && let Some(signed) = envelope.signature(check)?
            && rules.verify_image(&envelope, &signed.signed, check)?
        {
            let actual = signed.file_digest_algorithm.digest(image.regions, check)?;
            if actual.as_ref() == signed.file_digest {
                decision.trusted = true;
                return Ok(decision);
            }
        }
    }
    if let Some(list) = allowlist {
        for (algorithm, digest) in catalog {
            if list.has_authenticode(algorithm) {
                let actual = digest.digest(image.regions, check)?;
                if list.matches_authenticode(algorithm, actual.as_ref()) {
                    decision.trusted = true;
                    break;
                }
            }
        }
    }
    Ok(decision)
}

fn is_heuristic(name: &str) -> bool {
    ["PUA.", "Heuristics.", "BC.Heuristics."]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn same_identity(rule: &Rule, cert: &Certificate<'_>) -> bool {
    rule.subject == cert.subject
        && rule.modulus.as_ref() == cert.modulus
        && (rule.ignore_serial || rule.serial == Some(cert.serial))
}
