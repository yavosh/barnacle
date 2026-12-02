//! Mail URL domain signatures and allowed link pairs.

mod domains;
mod hashes;
mod url;

use crate::{container_metadata::pattern, feed::read_database, objects::Options};
use regex::bytes::Regex;
use std::{collections::HashSet, io, path::Path};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum LinkKind {
    Anchor,
    Image,
    Other,
}

#[derive(Default)]
pub struct PhishingRules {
    domains: HashSet<Vec<u8>>,
    hosts: HashSet<Vec<u8>>,
    expressions: Vec<Regex>,
    monitored_pairs: Vec<Regex>,
    hashes: hashes::HashRules,
}

fn unsupported(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

fn eligible(line: &str, flevel: u32) -> io::Result<Option<&str>> {
    let Some((rule, level)) = line.rsplit_once(':') else {
        return Ok(Some(line));
    };
    let Some((min, max)) = level.split_once('-') else {
        return Ok(Some(line));
    };
    if !min.bytes().chain(max.bytes()).all(|b| b.is_ascii_digit()) {
        return Ok(Some(line));
    }
    let bound = |n: &str, default| {
        if n.is_empty() {
            Ok(default)
        } else {
            crate::feed::decimal(n, "URL functionality level")
        }
    };
    Ok((bound(min, 0)? <= flevel && flevel <= bound(max, u32::MAX)?).then_some(rule))
}

impl PhishingRules {
    pub fn load(paths: &[&Path], flevel: u32) -> io::Result<Self> {
        let mut rules = Self::default();
        for path in paths {
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !matches!(ext.as_str(), "pdb" | "wdb" | "gdb") {
                return Err(unsupported("expected a mail URL database"));
            }
            read_database(path, false, |line, _| {
                if line.is_empty() {
                    return Ok(());
                }
                let Some(line) = eligible(line, flevel)? else {
                    return Ok(());
                };
                let (kind, value) = line.split_once(':').ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing mail URL rule separator",
                    )
                })?;
                let valid_host = |host: &str| {
                    !host.is_empty()
                        && host
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
                };
                match (ext.as_str(), kind) {
                    ("pdb" | "gdb", "S" | "S0" | "S1" | "S2") => {
                        rules.hashes.add(kind, value)?;
                    }
                    ("pdb", "H") if valid_host(value) => {
                        rules.domains.insert(value.as_bytes().to_vec());
                    }
                    ("wdb", "M")
                        if value.bytes().all(|b| b.is_ascii_graphic())
                            && value
                                .split_once(':')
                                .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty()) =>
                    {
                        rules.hosts.insert(value.as_bytes().to_vec());
                    }
                    ("wdb", "X") | ("pdb", "R") if !value.starts_with("(?") => {
                        let expression = value
                            .strip_suffix("([/?].*)?")
                            .or_else(|| value.strip_suffix("([/?].*)"))
                            .unwrap_or(value);
                        let table = if kind == "R" {
                            &mut rules.monitored_pairs
                        } else {
                            &mut rules.expressions
                        };
                        table.push(pattern::compile(&format!("{expression}/"))?);
                    }
                    _ => return Err(unsupported("unsupported mail URL rule")),
                }
                Ok(())
            })?;
        }
        Ok(rules)
    }

    pub(crate) fn has_domains(&self) -> bool {
        !self.domains.is_empty() || !self.monitored_pairs.is_empty()
    }

    pub(crate) fn has_hashes(&self) -> bool {
        !self.hashes.is_empty()
    }

    fn suffix(set: &HashSet<Vec<u8>>, key: &[u8]) -> bool {
        if set.is_empty() {
            return false;
        }
        let mut rest = key;
        loop {
            if set.contains(rest) {
                return true;
            }
            let Some(dot) = rest.iter().position(|&b| matches!(b, b'.' | b':')) else {
                return false;
            };
            if rest[dot] == b':' {
                return false;
            }
            rest = &rest[dot + 1..];
        }
    }

    fn key(real: &[u8], displayed: &[u8]) -> Vec<u8> {
        let mut pair = Vec::with_capacity(real.len() + displayed.len() + 2);
        pair.extend_from_slice(real);
        pair.push(b':');
        pair.extend_from_slice(displayed);
        pair.push(b'/');
        pair
    }

    fn regexes(
        rules: &[Regex],
        key: &[u8],
        check: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<bool> {
        for (i, expr) in rules.iter().enumerate() {
            if i % 16 == 0 {
                check()?;
            }
            if expr.is_match(key) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn allowed(&self, key: &[u8], check: &mut dyn FnMut() -> io::Result<()>) -> io::Result<bool> {
        if Self::suffix(&self.hosts, &key[..key.len() - 1]) {
            return Ok(true);
        }
        Self::regexes(&self.expressions, key, check)
    }

    pub(crate) fn check_link(
        &self,
        real: &[u8],
        displayed: &[u8],
        kind: LinkKind,
        options: &Options,
        check: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<Option<&'static str>> {
        check()?;
        if let Some(name) = self.hashes.find(real, check)? {
            return Ok(Some(name));
        }
        let Some(url::Pair {
            real,
            displayed,
            word_prefix,
        }) = url::pair(real, displayed, check)?
        else {
            return Ok(None);
        };
        let pair = Self::key(&real, &displayed);
        if self.allowed(&pair, check)? {
            return Ok(None);
        }
        let a = url::host(&real);
        let b = url::host(&displayed);
        if a.is_empty()
            || b.is_empty()
            || a.windows(2).any(|s| s == b"..")
            || real.starts_with(b"mailto:")
        {
            return Ok(None);
        }
        if self.allowed(&Self::key(a, b), check)? {
            return Ok(None);
        }
        let after_word = word_prefix
            .and_then(|offset| b.get(offset..))
            .filter(|host| self.domains.contains(*host));
        let listed = after_word.is_some()
            || Self::suffix(&self.domains, b)
            || (!self.monitored_pairs.is_empty()
                && Self::regexes(&self.monitored_pairs, &[b, b"/"].concat(), check)?);
        if kind == LinkKind::Image && !listed {
            return Ok(None);
        }
        if (listed || options.alert_phishing_cloak) && real.contains(&1) {
            return Ok(Some("Heuristics.Phishing.Email.Cloaked.Null"));
        }
        if kind == LinkKind::Anchor
            && (listed || options.alert_phishing_ssl)
            && displayed.starts_with(b"https:")
            && !real.starts_with(b"https:")
        {
            return Ok(Some("Heuristics.Phishing.Email.SSL-Spoof"));
        }
        let monitored = listed || Self::regexes(&self.monitored_pairs, &pair, check)?;
        if monitored && domains::domain(a) != domains::domain(after_word.unwrap_or(b)) {
            return Ok(Some("Heuristics.Phishing.Email.SpoofedDomain"));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
