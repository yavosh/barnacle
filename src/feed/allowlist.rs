use super::{Family, HashScope, IgnoreSet, family, invalid, parse_rule, read_database};
use crate::{Algorithm, FileHashes};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;

#[derive(Default)]
pub struct FileAllowlist {
    buckets: HashMap<(Algorithm, Option<u32>), HashSet<[u8; 32]>>,
}

impl FileAllowlist {
    pub fn load(paths: &[&Path], flevel: u32, ignores: &IgnoreSet) -> io::Result<Self> {
        let mut table = Self::default();
        for &path in paths {
            if family(path)? != Family::Allowlist {
                return Err(invalid(format!(
                    "{}: expected a file allowlist",
                    path.display()
                )));
            }
            read_database(path, true, |line, stats| {
                if let Some(rule) = parse_rule(
                    line,
                    HashScope::File,
                    false,
                    flevel,
                    ignores,
                    &super::PuaPolicy::All,
                    stats,
                )? {
                    table.insert_digest(rule.algorithm, rule.size, rule.digest);
                }
                Ok(())
            })?;
        }
        Ok(table)
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    pub(crate) fn insert_digest(
        &mut self,
        algorithm: Algorithm,
        size: Option<u32>,
        digest: [u8; 32],
    ) {
        self.buckets
            .entry((algorithm, size))
            .or_default()
            .insert(digest);
    }

    // Stock reserves SHA-1 and SHA-256 hashes with size 2 for PE image digests.
    pub(crate) fn has_authenticode(&self, alg: Algorithm) -> bool {
        alg != Algorithm::Md5 && self.buckets.contains_key(&(alg, Some(2)))
    }

    pub(crate) fn matches_authenticode(&self, alg: Algorithm, digest: &[u8]) -> bool {
        if digest.len() != alg.digest_len() || alg == Algorithm::Md5 {
            return false;
        }
        let mut key = [0; 32];
        key[..digest.len()].copy_from_slice(digest);
        self.buckets
            .get(&(alg, Some(2)))
            .is_some_and(|set| set.contains(&key))
    }

    fn eligible(&self, size: u64) -> [bool; 3] {
        let size = u32::try_from(size).ok();
        Algorithm::ALL.map(|alg| {
            self.buckets.contains_key(&(alg, None))
                || size.is_some_and(|n| {
                    (n != 2 || alg == Algorithm::Md5) && self.buckets.contains_key(&(alg, Some(n)))
                })
                || alg == Algorithm::Sha1 && self.buckets.contains_key(&(alg, Some(1)))
        })
    }

    pub(crate) fn may_match_size(&self, size: u64) -> bool {
        self.eligible(size).contains(&true)
    }

    /// A scan-size alert can require a digest after the upload exceeded its capture limit.
    pub fn may_match_above(&self, limit: u64) -> bool {
        self.buckets.keys().any(|&(algorithm, size)| {
            size.is_none_or(|n| u64::from(n) > limit && (n != 2 || algorithm == Algorithm::Md5))
                || algorithm == Algorithm::Sha1 && size == Some(1)
        })
    }

    pub fn matches_hashes(&self, hashes: &FileHashes) -> bool {
        let eligible = self.eligible(hashes.size);
        let size = u32::try_from(hashes.size).ok();
        Algorithm::ALL.into_iter().any(|alg| {
            let contains = |size| {
                self.buckets
                    .get(&(alg, size))
                    .is_some_and(|set| set.contains(&hashes.digests[alg as usize]))
            };
            eligible[alg as usize]
                && (size.is_some_and(|n| (n != 2 || alg == Algorithm::Md5) && contains(Some(n)))
                    || contains(None)
                    || alg != Algorithm::Md5 && contains(Some(1)))
        })
    }

    pub(crate) fn matches_bytes(
        &self,
        bytes: &[u8],
        check: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<bool> {
        let eligible = self.eligible(bytes.len() as u64);
        if !eligible.contains(&true) {
            return Ok(false);
        }
        Ok(self.matches_hashes(&FileHashes::selected(bytes, eligible, check)?))
    }
}
