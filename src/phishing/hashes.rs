use super::unsupported;
use crate::feed::decode_hex;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, io};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Rule {
    Allowed,
    Blocked(&'static str),
}

#[derive(Default)]
pub(super) struct HashRules {
    full: HashMap<[u8; 32], Rule>,
}

impl HashRules {
    pub(super) fn is_empty(&self) -> bool {
        self.full.is_empty()
    }

    pub(super) fn add(&mut self, kind: &str, value: &str) -> io::Result<()> {
        let (format, value) = value
            .split_once(':')
            .ok_or_else(|| unsupported("unsupported mail URL rule"))?;
        let rule = match (kind, format) {
            ("S", "W") => Rule::Allowed,
            ("S" | "S0", "F" | "P") => {
                Rule::Blocked("Heuristics.Safebrowsing.Suspected-malware_safebrowsing.clamav.net")
            }
            ("S1", "F" | "P") => Rule::Blocked("Heuristics.Phishing.URL.Blocked"),
            ("S2", "F" | "P") => {
                Rule::Blocked("Heuristics.Safebrowsing.Suspected-phishing_safebrowsing.clamav.net")
            }
            _ => return Err(unsupported("unsupported mail URL hash rule")),
        };
        if format == "P" {
            // The pinned engine loads prefix records but does not use them for verdicts.
            return decode_hex(value, &mut [0; 4]);
        }
        let mut digest = [0; 32];
        decode_hex(value, &mut digest)?;
        if let Some(prior) = self.full.get(&digest) {
            if *prior == rule || *prior == Rule::Allowed {
                return Ok(());
            }
            return Err(unsupported("conflicting mail URL hash rules"));
        }
        self.full.insert(digest, rule);
        Ok(())
    }

    pub(super) fn find(
        &self,
        input: &[u8],
        check: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<Option<&'static str>> {
        if self.is_empty() || input.is_empty() {
            return Ok(None);
        }
        if input.len() > 1024 {
            return Err(unsupported("unverified mail URL hash input"));
        }
        if !input.contains(&b':') && super::url::recognized(input, false).is_none() {
            return Ok(None);
        }
        let (host, path) = ordinary_url(input)?;

        // Stock considers the shorter applicable host suffixes before the full host.
        let hosts: Vec<_> = host
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, b)| **b == b'.')
            .skip(1)
            .take(4)
            .map(|(i, _)| &host[i + 1..])
            .chain(std::iter::once(host.as_slice()))
            .collect();
        let mut lengths = vec![path.len()];
        if !path.is_empty() {
            let path_len = path.iter().position(|&b| b == b'?').unwrap_or(path.len());
            if path_len != path.len() {
                lengths.push(path_len);
            }
            lengths.push(0);
            lengths.extend(
                path[..path_len]
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| **b == b'/')
                    .take(6 - lengths.len())
                    .map(|(i, _)| i + 1),
            );
        }
        for len in lengths.into_iter().rev() {
            for host in &hosts {
                check()?;
                let mut hash = Sha256::new();
                hash.update(host);
                hash.update(b"/");
                hash.update(&path[..len]);
                let digest: [u8; 32] = hash.finalize().into();
                if let Some(Rule::Blocked(name)) = self.full.get(&digest) {
                    return Ok(Some(name));
                }
            }
        }
        Ok(None)
    }
}

fn ordinary_url(input: &[u8]) -> io::Result<(Vec<u8>, &[u8])> {
    let unverified = || unsupported("unverified mail URL hash input");
    let address = input
        .strip_prefix(b"http://")
        .or_else(|| input.strip_prefix(b"https://"))
        .ok_or_else(unverified)?;
    let slash = address.iter().position(|&b| b == b'/');
    let (host, path) = match slash {
        Some(i) => (&address[..i], &address[i + 1..]),
        None => (address, &[][..]),
    };
    let path_part = path.split(|&b| b == b'?').next().unwrap_or_default();
    let path_char = |&b: &u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
    if path_part.len() != path.len() {
        let query = &path[path_part.len() + 1..];
        if !query.split(|&b| b == b'&').all(|parameter| {
            parameter.iter().position(|&b| b == b'=').is_some_and(|i| {
                i > 0
                    && i + 1 < parameter.len()
                    && parameter[..i].iter().all(path_char)
                    && parameter[i + 1..].iter().all(path_char)
            })
        }) {
            return Err(unverified());
        }
    }
    if host.len() > 253
        || !host.contains(&b'.')
        || !host.split(|&b| b == b'.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.first().is_some_and(u8::is_ascii_alphanumeric)
                && label.last().is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || !host
            .rsplit(|&b| b == b'.')
            .next()
            .is_some_and(|label| label.iter().any(u8::is_ascii_alphabetic))
        || !path_part.iter().all(|b| path_char(b) || *b == b'/')
        || path_part.starts_with(b"/")
        || path_part.windows(2).any(|pair| pair == b"//")
        || path_part
            .split(|&b| b == b'/')
            .any(|part| matches!(part, b"." | b".."))
    {
        return Err(unverified());
    }
    Ok((host.to_ascii_lowercase(), path))
}
