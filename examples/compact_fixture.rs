//! Generate a deterministic synthetic index and lookup trace without signed rules.
use barnacle::{Algorithm, Rule, index};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, BufWriter, Write},
    path::Path,
};

const LOOKUPS: u64 = 262144;

fn rule(algorithm: Algorithm, i: u64) -> Rule {
    let mut seed = [0u8; 21];
    seed[..12].copy_from_slice(b"Ledger rule ");
    seed[12] = algorithm as u8;
    seed[13..].copy_from_slice(&i.to_be_bytes());
    let mut digest: [u8; 32] = Sha256::digest(seed).into();
    digest[algorithm.digest_len()..].fill(0);
    Rule {
        algorithm,
        digest,
        size: (!i.is_multiple_of(4)).then_some((i % 65536 + 1) as u32),
        name: format!("Ledger.Office.Receipt.{algorithm:?}.{i:08}"),
    }
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [index_path, queries, md5, sha1, sha256] = args.as_slice() else {
        return Err(io::Error::other(
            "usage: compact_fixture INDEX TRACE MD5 SHA1 SHA256",
        ));
    };
    let parse = |s: &str| s.parse::<u64>().map_err(io::Error::other);
    let counts = [parse(md5)?, parse(sha1)?, parse(sha256)?];
    let total = counts
        .iter()
        .try_fold(0u64, |sum, count| sum.checked_add(*count))
        .filter(|total| *total != 0)
        .ok_or_else(|| io::Error::other("invalid synthetic row count"))?;
    let mut rules = Vec::with_capacity(usize::try_from(total).map_err(io::Error::other)?);
    for (algorithm, count) in Algorithm::ALL.into_iter().zip(counts) {
        rules.extend((0..count).map(|i| rule(algorithm, i)));
    }
    index::build(Path::new(index_path), &mut rules)?;
    drop(rules);

    let mut out = BufWriter::new(File::create(queries)?);
    for i in 0..LOOKUPS {
        let random = Sha256::digest(i.to_be_bytes());
        let mut position = u64::from_be_bytes(random[..8].try_into().unwrap()) % total;
        for (algorithm, count) in Algorithm::ALL.into_iter().zip(counts) {
            if position >= count {
                position -= count;
                continue;
            }
            let mut rule = rule(algorithm, position);
            if i % 2 == 1 {
                rule.digest[0] ^= 0x80;
            }
            out.write_all(&[algorithm as u8])?;
            out.write_all(&rule.digest)?;
            out.write_all(&rule.size.unwrap_or(65536).to_le_bytes())?;
            break;
        }
    }
    out.flush()
}
