//! Certificate decisions for PE images at the start of stock raw matching.

mod der;
mod pe;
mod rules;

pub use rules::CertificateRules;

use crate::{Algorithm, FileAllowlist};
use der::{Certificate, Envelope, HashAlgorithm, SignedImage, ValidityTime};
use rules::Rule;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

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
    let rules = rules.map_or(&[][..], |store| store.rules.as_slice());
    let mut decision = Decision::default();
    if rules.is_empty() && !catalog_enabled {
        return Ok(decision);
    }
    let Some(image) = pe::Image::parse(bytes, catalog_enabled) else {
        return Ok(decision);
    };
    if !rules.is_empty()
        && let Some(signature) = image.signature
        && let Some(envelope) = Envelope::parse(signature, check)?
    {
        if !suppressed {
            for cert in envelope.certificates.iter().rev() {
                check()?;
                let blocked = rules
                    .iter()
                    .find(|rule| rule.blocked && same_identity(rule, cert));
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
        if rules.iter().any(|rule| !rule.blocked && rule.code_sign)
            && let Some(signed) = envelope.signature(check)?
            && trusted_signature(rules, &envelope.certificates, &signed, check)?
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

#[derive(Clone, Copy, Eq, PartialEq)]
struct Usage {
    code: bool,
    time: bool,
}

impl Usage {
    fn intersect(self, parent: Self) -> Self {
        Self {
            code: self.code && parent.code,
            time: self.time && parent.time,
        }
    }

    fn count(self) -> u8 {
        u8::from(self.code) + u8::from(self.time)
    }
}

struct Authority<'a> {
    subject: &'a [u8; 20],
    modulus: &'a [u8],
    exponent: &'a [u8],
    usage: Usage,
}

fn parent_usage<'a>(
    cert: &Certificate<'_>,
    authorities: impl Iterator<Item = Authority<'a>>,
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<Option<Usage>> {
    let desired = Usage {
        code: cert.code_sign,
        time: cert.time_sign,
    };
    let mut best = None;
    for issuer in authorities {
        if issuer.subject != &cert.issuer {
            continue;
        }
        check()?;
        if cert.verify_issued_by(issuer.modulus, issuer.exponent) {
            let usage = desired.intersect(issuer.usage);
            if usage == desired {
                return Ok(Some(usage));
            }
            if usage.count() > best.map_or(0, Usage::count) {
                best = Some(usage);
            }
        }
    }
    Ok(best)
}

fn trusted_signature(
    rules: &[Rule],
    certs: &[Certificate<'_>],
    signed: &SignedImage<'_>,
    check: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<bool> {
    let mut usages = vec![None; certs.len()];
    // Each newly trusted certificate takes precedence over earlier entries.
    let mut order = Vec::with_capacity(certs.len());
    for (index, cert) in certs.iter().enumerate().rev() {
        check()?;
        if rules.iter().any(|rule| {
            !rule.blocked
                && same_identity(rule, cert)
                && cert.not_before.utc >= rule.not_before
                && cert.not_before.stock_utc >= rule.not_before
                && (!cert.code_sign || rule.code_sign)
                && (!cert.time_sign || rule.time_sign)
                && (!cert.cert_sign || rule.cert_sign)
        }) {
            usages[index] = Some(Usage {
                code: cert.code_sign,
                time: cert.time_sign,
            });
            order.push(index);
        }
    }

    loop {
        let mut added = false;
        for (index, cert) in certs.iter().enumerate().rev() {
            check()?;
            if usages[index].is_some() {
                continue;
            }
            let embedded = order.iter().rev().filter_map(|&prior| {
                let issuer = &certs[prior];
                issuer.cert_sign.then(|| Authority {
                    subject: &issuer.subject,
                    modulus: issuer.modulus,
                    exponent: issuer.exponent,
                    usage: usages[prior].expect("trusted certificate has usage"),
                })
            });
            let roots = rules.iter().rev().filter_map(|rule| {
                (!rule.blocked && rule.cert_sign).then_some(Authority {
                    subject: &rule.subject,
                    modulus: &rule.modulus,
                    exponent: b"\x01\x00\x01",
                    usage: Usage {
                        code: rule.code_sign,
                        time: rule.time_sign,
                    },
                })
            });
            if let Some(usage) = parent_usage(cert, embedded.chain(roots), check)? {
                usages[index] = Some(usage);
                order.push(index);
                added = true;
                // Stock restarts the chain search after each enrollment.
                break;
            }
        }
        if !added {
            break;
        }
    }

    for &index in order.iter().rev() {
        let cert = &certs[index];
        if !usages[index].is_some_and(|usage| usage.code)
            || cert.issuer != signed.signer.issuer
            || cert.serial != signed.signer.serial
        {
            continue;
        }
        check()?;
        if !signed.signer.verify(cert.modulus, cert.exponent) {
            continue;
        }
        if let Some(timestamp) = &signed.timestamp {
            if !cert.valid_at(timestamp.signing_time) {
                return Ok(false);
            }
            for &index in order.iter().rev() {
                let cert = &certs[index];
                if usages[index].is_some_and(|usage| usage.time)
                    && cert.issuer == timestamp.signer.issuer
                    && cert.serial == timestamp.signer.serial
                {
                    check()?;
                    if timestamp.signer.verify(cert.modulus, cert.exponent) {
                        return Ok(true);
                    }
                }
            }
            return Ok(false);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|time| i64::try_from(time.as_secs()).ok());
        return Ok(now.is_some_and(|time| cert.valid_at(ValidityTime::from_utc(time))));
    }
    Ok(false)
}
