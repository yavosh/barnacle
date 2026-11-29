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
                if let Some(rule) =
                    parse_rule(line, HashScope::File, false, flevel, ignores, stats)?
                {
                    if rule.algorithm != Algorithm::Md5 && rule.size == Some(2) {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "unsupported Authenticode allowlist entry",
                        ));
                    }
                    table
                        .buckets
                        .entry((rule.algorithm, rule.size))
                        .or_default()
                        .insert(rule.digest);
                }
                Ok(())
            })?;
        }
        Ok(table)
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    fn eligible(&self, size: u64) -> [bool; 3] {
        let size = u32::try_from(size).ok();
        Algorithm::ALL.map(|alg| {
            self.buckets.contains_key(&(alg, None))
                || size.is_some_and(|n| self.buckets.contains_key(&(alg, Some(n))))
                || alg == Algorithm::Sha1 && self.buckets.contains_key(&(alg, Some(1)))
        })
    }

    pub(crate) fn may_match_size(&self, size: u64) -> bool {
        self.eligible(size).contains(&true)
    }

    /// A scan-size alert can require a digest after the upload exceeded its capture limit.
    pub fn may_match_above(&self, limit: u64) -> bool {
        self.buckets.keys().any(|&(algorithm, size)| {
            size.is_none_or(|n| u64::from(n) > limit)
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
                && (contains(size) || contains(None) || alg != Algorithm::Md5 && contains(Some(1)))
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
