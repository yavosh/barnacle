//! Certificate enrollment and signer verification shared by PE images and catalogs.
use super::der::{Certificate, Envelope, HashAlgorithm, Signed, Signer, ValidityTime};
use super::{CertificateRules, Rule, same_identity};
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

type Check<'a> = dyn FnMut() -> io::Result<()> + 'a;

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

#[derive(Clone, Copy)]
struct Identity {
    subject: [u8; 20],
    issuer: [u8; 20],
    serial: [u8; 20],
    algorithm: HashAlgorithm,
    not_before: ValidityTime,
    not_after: ValidityTime,
    cert_sign: bool,
    usage: Usage,
}

// A scan borrows its keys. Only a verified catalog adds owned keys to the generation.
#[derive(Clone, Copy)]
pub(super) struct Key<B> {
    id: Identity,
    modulus: B,
    exponent: B,
}

impl<'a> Key<&'a [u8]> {
    fn from_cert(cert: &Certificate<'a>) -> Self {
        Self {
            id: Identity {
                subject: cert.subject,
                issuer: cert.issuer,
                serial: cert.serial,
                algorithm: cert.algorithm,
                not_before: cert.not_before,
                not_after: cert.not_after,
                cert_sign: cert.cert_sign,
                usage: Usage {
                    code: cert.code_sign,
                    time: cert.time_sign,
                },
            },
            modulus: cert.modulus,
            exponent: cert.exponent,
        }
    }

    fn owned(self) -> Key<Box<[u8]>> {
        Key {
            id: self.id,
            modulus: self.modulus.into(),
            exponent: self.exponent.into(),
        }
    }

    fn covers(self, other: Self) -> bool {
        let a = self.id;
        let b = other.id;
        a.algorithm == b.algorithm
            && a.issuer == b.issuer
            && a.serial == b.serial
            && a.subject == b.subject
            && self.modulus == other.modulus
            && self.exponent == other.exponent
            && a.not_before.stock_utc <= b.not_before.stock_utc
            && a.not_after.stock_utc >= b.not_after.stock_utc
            && (!b.cert_sign || a.cert_sign)
            && b.usage.intersect(a.usage) == b.usage
    }

    fn verifies(self, signer: &Signer<'_>) -> bool {
        self.id.issuer == signer.issuer
            && self.id.serial == signer.serial
            && signer.verify(self.modulus, self.exponent)
    }
}

impl Key<Box<[u8]>> {
    fn borrowed(&self) -> Key<&[u8]> {
        Key {
            id: self.id,
            modulus: &self.modulus,
            exponent: &self.exponent,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Scope {
    Catalog,
    Image,
}

struct Authority<'a> {
    subject: &'a [u8; 20],
    modulus: &'a [u8],
    exponent: &'a [u8],
    usage: Usage,
}

impl<'a> Authority<'a> {
    fn from_rule(rule: &'a Rule) -> Option<Self> {
        (!rule.blocked && rule.cert_sign).then_some(Self {
            subject: &rule.subject,
            modulus: &rule.modulus,
            exponent: &[1, 0, 1],
            usage: Usage {
                code: rule.code_sign,
                time: rule.time_sign,
            },
        })
    }

    fn from_key<B: AsRef<[u8]>>(key: &'a Key<B>) -> Option<Self> {
        key.id.cert_sign.then_some(Self {
            subject: &key.id.subject,
            modulus: key.modulus.as_ref(),
            exponent: key.exponent.as_ref(),
            usage: key.id.usage,
        })
    }
}

// Store certificates in insertion order. New signers take precedence over older ones.
struct Chain<'a> {
    added: Vec<Key<&'a [u8]>>,
    store: &'a CertificateRules,
    scope: Scope,
}

impl<'a> Chain<'a> {
    fn enroll(
        store: &'a CertificateRules,
        certs: &[Certificate<'a>],
        scope: Scope,
        check: &mut Check<'_>,
    ) -> io::Result<Self> {
        let mut chain = Chain {
            added: Vec::new(),
            store,
            scope,
        };
        let mut handled = vec![false; certs.len()];
        for (index, cert) in certs.iter().enumerate().rev() {
            check()?;
            for rules in store.rules.chunks(64) {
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
                    chain.insert(Key::from_cert(cert), check)?;
                    handled[index] = true;
                    break;
                }
            }
        }

        loop {
            let mut added = false;
            for (index, cert) in certs.iter().enumerate().rev() {
                check()?;
                if handled[index] {
                    continue;
                }
                let mut key = Key::from_cert(cert);
                if chain.contains(key, check)? {
                    handled[index] = true;
                } else if let Some(usage) = chain.parent_usage(cert, check)? {
                    key.id.usage = usage;
                    chain.insert(key, check)?;
                    handled[index] = true;
                    added = true;
                    break;
                }
            }
            if !added {
                return Ok(chain);
            }
        }
    }

    fn prior(&self) -> impl Iterator<Item = &Key<Box<[u8]>>> {
        let (catalog, image) = match self.scope {
            Scope::Catalog => (self.store.enrolled.as_slice(), &[][..]),
            Scope::Image => (&[][..], self.store.image_order.as_slice()),
        };
        catalog
            .iter()
            .rev()
            .chain(image.iter().map(|&i| &self.store.enrolled[i]))
    }

    fn keys(&self) -> impl Iterator<Item = Key<&[u8]>> {
        self.added
            .iter()
            .rev()
            .copied()
            .chain(self.prior().map(Key::borrowed))
    }

    fn contains(&self, key: Key<&[u8]>, check: &mut Check<'_>) -> io::Result<bool> {
        for (i, prior) in self.keys().enumerate() {
            if i % 64 == 0 {
                check()?;
            }
            if prior.covers(key) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn insert(&mut self, key: Key<&'a [u8]>, check: &mut Check<'_>) -> io::Result<()> {
        if !self.contains(key, check)? {
            self.added.push(key);
        }
        Ok(())
    }

    fn parent_usage(
        &self,
        cert: &Certificate<'_>,
        check: &mut Check<'_>,
    ) -> io::Result<Option<Usage>> {
        let recent = self.added.iter().rev().filter_map(Authority::from_key);
        let prior = self.prior().filter_map(Authority::from_key);
        let roots = self.store.rules.iter().filter_map(Authority::from_rule);
        // Catalogs search newest global keys before CRBs. A PE scan reverses the manager copy.
        match self.scope {
            Scope::Catalog => select_parent(cert, recent.chain(prior).chain(roots), check),
            Scope::Image => select_parent(cert, recent.chain(roots.rev()).chain(prior), check),
        }
    }

    fn authenticates(&self, signed: &Signed<'_>, check: &mut Check<'_>) -> io::Result<bool> {
        for key in self.keys() {
            check()?;
            if !key.id.usage.code || !key.verifies(&signed.signer) {
                continue;
            }
            if let Some(timestamp) = &signed.timestamp {
                if !timestamp
                    .signing_time
                    .within(key.id.not_before, key.id.not_after)
                {
                    return Ok(false);
                }
                for stamp in self.keys() {
                    check()?;
                    if stamp.id.usage.time && stamp.verifies(&timestamp.signer) {
                        return Ok(true);
                    }
                }
                return Ok(false);
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|time| i64::try_from(time.as_secs()).ok());
            return Ok(now.is_some_and(|t| {
                ValidityTime::from_utc(t).within(key.id.not_before, key.id.not_after)
            }));
        }
        Ok(false)
    }
}

fn select_parent<'a>(
    cert: &Certificate<'_>,
    authorities: impl Iterator<Item = Authority<'a>>,
    check: &mut Check<'_>,
) -> io::Result<Option<Usage>> {
    let desired = Usage {
        code: cert.code_sign,
        time: cert.time_sign,
    };
    let mut best = None;
    for issuer in authorities {
        check()?;
        if issuer.subject == &cert.issuer && cert.verify_issued_by(issuer.modulus, issuer.exponent)
        {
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

impl CertificateRules {
    pub(super) fn blocked(
        &self,
        cert: &Certificate<'_>,
        check: &mut Check<'_>,
    ) -> io::Result<Option<&Rule>> {
        for rules in self.rules.chunks(64) {
            check()?;
            if let Some(rule) = rules
                .iter()
                .find(|rule| rule.blocked && same_identity(rule, cert))
            {
                return Ok(Some(rule));
            }
        }
        Ok(None)
    }

    pub(super) fn verify_image(
        &self,
        envelope: &Envelope<'_>,
        signed: &Signed<'_>,
        check: &mut Check<'_>,
    ) -> io::Result<bool> {
        Chain::enroll(self, &envelope.certificates, Scope::Image, check)?
            .authenticates(signed, check)
    }

    pub(super) fn verify_catalog(
        &mut self,
        envelope: &Envelope<'_>,
        check: &mut Check<'_>,
    ) -> io::Result<bool> {
        for cert in &envelope.certificates {
            check()?;
            if self.blocked(cert, check)?.is_some() {
                return Ok(false);
            }
        }
        let Some(signed) = envelope.signed(check)? else {
            return Ok(false);
        };
        let chain = Chain::enroll(self, &envelope.certificates, Scope::Catalog, check)?;
        if !chain.authenticates(&signed, check)? {
            return Ok(false);
        }
        let mut additions = Vec::new();
        for key in chain.added {
            check()?;
            additions.push(key.owned());
        }
        self.retain_keys(additions, check)?;
        Ok(true)
    }

    fn retain_keys(
        &mut self,
        additions: Vec<Key<Box<[u8]>>>,
        check: &mut Check<'_>,
    ) -> io::Result<()> {
        if additions.is_empty() {
            return Ok(());
        }
        // A PE scan copies the global manager newest first. A later, broader key
        // removes any older key it covers from this copy.
        let old_len = self.enrolled.len();
        let mut image_order = Vec::with_capacity(self.image_order.len() + additions.len());
        'keys: for index in self
            .image_order
            .iter()
            .copied()
            .chain(old_len..old_len + additions.len())
        {
            let (key, newer) = if index < old_len {
                (&self.enrolled[index], additions.as_slice())
            } else {
                let index = index - old_len;
                (&additions[index], &additions[index + 1..])
            };
            for chunk in newer.chunks(64) {
                check()?;
                if chunk
                    .iter()
                    .any(|new| new.borrowed().covers(key.borrowed()))
                {
                    continue 'keys;
                }
            }
            image_order.push(index);
        }
        self.image_order = image_order;
        self.enrolled.extend(additions);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
