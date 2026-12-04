use super::*;

fn rule(i: u16) -> Rule {
    let mut digest = [0; 32];
    digest[..2].copy_from_slice(&i.to_be_bytes());
    Rule {
        algorithm: Algorithm::Md5,
        digest,
        size: Some(11),
        name: format!("Example.{i}"),
    }
}

#[test]
fn extracted_hashes_keep_reference_order_and_check_cancellation() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let payload = vec![b'Q'; 96 * 1024];
    let hashes = crate::hash_reader(&payload[..])?;
    let mut rows = Vec::new();
    hashes.lookup(|algorithm, digest, size| {
        rows.push(Rule {
            algorithm,
            digest: *digest,
            size,
            name: format!("{algorithm:?}.{size:?}"),
        });
        Ok(None)
    })?;
    // Remove each winning rule in turn. Both exact and wildcard lookups must
    // still precede the next algorithm, including when only SHA-256 remains.
    for start in 0..=rows.len() {
        let path = directory.path().join(start.to_string());
        let mut rules = rows[start..].to_vec();
        let mut unrelated = rows[0].clone();
        unrelated.size = Some(8);
        rules.push(unrelated);
        build(&path, &mut rules)?;
        let index = Index::open_pread(&path)?;
        let actual = index.match_bytes(&payload, &mut || Ok(()))?;
        let reference = hashes.lookup(|a, d, s| index.lookup(a, d, s))?;
        let compact = Index::open_compact_memory(&path)?;
        assert_eq!(compact.match_bytes(&payload, &mut || Ok(()))?, reference);
        let mut candidates = Vec::new();
        assert_eq!(
            compact.match_bytes_with(&payload, &mut || Ok(()), |name| {
                candidates.push(name.to_owned());
                false
            })?,
            None
        );
        assert_eq!(
            candidates,
            rows[start..]
                .iter()
                .map(|row| row.name.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(actual, reference);
        assert_eq!(actual.as_ref(), rows.get(start).map(|r| &r.name));
        if start == 0 {
            let mut checks = 0;
            let error = index
                .match_bytes(&payload, &mut || {
                    checks += 1;
                    if checks == 3 {
                        Err(io::ErrorKind::TimedOut.into())
                    } else {
                        Ok(())
                    }
                })
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }
    }
    Ok(())
}

#[test]
fn all_backends_agree_across_record_blocks() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("generation");
    let mut rules: Vec<_> = (0..140).rev().map(rule).collect();
    let mut wildcard = rule(64);
    wildcard.size = None;
    wildcard.name = "Wildcard".into();
    rules.push(wildcard);
    build(&path, &mut rules)?;
    // SAFETY: this private test directory has no writers for the lifetime of the map.
    let mapped = unsafe { Index::open_mapped(&path)? };
    for index in [
        Index::open_memory(&path)?,
        Index::open_compact_memory(&path)?,
        Index::open_pread(&path)?,
        mapped,
    ] {
        for i in [0, 1, 63, 64, 65, 127, 128, 139] {
            let r = rule(i);
            assert_eq!(index.lookup(r.algorithm, &r.digest, r.size)?, Some(r.name));
        }
        let r = rule(64);
        assert_eq!(
            index.lookup(r.algorithm, &r.digest, None)?.as_deref(),
            Some("Wildcard")
        );
        assert_eq!(index.lookup(r.algorithm, &r.digest, Some(12))?, None);
        assert_eq!(index.lookup(r.algorithm, &rule(141).digest, r.size)?, None);
    }
    Ok(())
}

#[test]
fn publication_preserves_existing_generation() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("generation");
    build(&path, &mut [rule(8)])?;
    let original = std::fs::read(&path)?;
    assert!(build(&path, &mut [rule(4)]).is_err());
    assert_eq!(std::fs::read(&path)?, original);
    let mut malformed = rule(0);
    malformed.name = "nested\nreply".into();
    let fresh = directory.path().join("fresh");
    assert!(build(&fresh, &mut [malformed]).is_err());
    assert!(!fresh.exists());
    Ok(())
}

#[test]
fn corrupt_indexes_fail_closed_on_open() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("generation");
    build(&path, &mut [rule(0)])?;
    let original = std::fs::read(&path)?;
    let mut corruptions = Vec::new();
    for byte in [
        0,
        8,
        HEADER,
        HEADER + KEY,
        HEADER + RECORD,
        original.len() - 1,
    ] {
        let mut damaged = original.clone();
        damaged[byte] ^= 0x80;
        corruptions.push(damaged);
    }
    corruptions.push(original[..HEADER].to_vec());
    for (i, damaged) in corruptions.iter().enumerate() {
        let broken = directory.path().join(format!("broken-{i}"));
        std::fs::write(&broken, damaged)?;
        assert!(Index::open_memory(&broken).is_err());
        assert!(Index::open_compact_memory(&broken).is_err());
        assert!(Index::open_pread(&broken).is_err());
        // SAFETY: the completed damaged file remains unchanged while mapped.
        assert!(unsafe { Index::open_mapped(&broken) }.is_err());
    }
    Ok(())
}

#[test]
fn reserved_exact_sizes_are_rejected() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let valid = directory.path().join("valid");
    build(&valid, &mut [rule(0)])?;
    for size in [0, u32::MAX] {
        let path = directory.path().join(format!("reserved-{size}"));
        let mut r = rule(0);
        r.size = Some(size);
        assert_eq!(
            build(&path, &mut [r]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(!path.exists());

        let mut bytes = std::fs::read(&valid)?;
        bytes[HEADER + 34..HEADER + KEY].copy_from_slice(&size.to_be_bytes());
        // With one record, checksum order is identical to on-disk byte order.
        let end = bytes.len() - CHECKSUM;
        let checksum = Sha256::digest(&bytes[..end]);
        bytes[end..].copy_from_slice(&checksum);
        std::fs::write(&path, bytes)?;
        assert!(Index::open_memory(&path).is_err());
        assert!(Index::open_compact_memory(&path).is_err());
        assert!(Index::open_pread(&path).is_err());
        // SAFETY: the test does not modify the file after writing it.
        assert!(unsafe { Index::open_mapped(&path) }.is_err());
    }
    Ok(())
}

#[test]
fn truncated_positional_read_is_an_error() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("generation");
    let r = rule(0);
    build(&path, &mut [rule(0)])?;
    let index = Index::open_pread(&path)?;
    std::fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    File::options()
        .write(true)
        .open(&path)?
        .set_len(HEADER as u64)?;
    assert_eq!(
        index
            .lookup(r.algorithm, &r.digest, r.size)
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
    Ok(())
}

#[test]
fn compact_memory_preserves_every_key_and_name_across_groups() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    for counts in [
        [0u16, 0, 0],
        [1, 0, 1],
        [0, 65, 0],
        [63, 65, 67],
        [64, 64, 65],
    ] {
        let path = directory.path().join(format!("{counts:?}"));
        let mut rules = Vec::new();
        for (algorithm, count) in Algorithm::ALL.into_iter().zip(counts) {
            for i in 0..count {
                let mut digest = [0; 32];
                // Each neighboring group of three names competes for one digest.
                digest[..2].copy_from_slice(&(i / 3).to_be_bytes());
                digest[algorithm.digest_len() - 1] = 1;
                let size = match i % 3 {
                    0 => None,
                    1 => Some(1),
                    _ => Some(u32::MAX - 1),
                };
                rules.push(Rule {
                    algorithm,
                    digest,
                    size,
                    name: format!(
                        "Ledger.{algorithm:?}.{i}.{}",
                        "é".repeat(usize::from(i % 11))
                    ),
                });
            }
        }
        rules.reverse();
        build(&path, &mut rules)?;
        let reference = Index::open_memory(&path)?;
        let compact = Index::open_compact_memory(&path)?;
        assert!(matches!(compact.data, Storage::Compact(_)));
        for r in &rules {
            assert_eq!(
                compact.lookup(r.algorithm, &r.digest, r.size)?,
                Some(r.name.clone())
            );
            for size in [
                None,
                Some(0),
                Some(1),
                Some(2),
                Some(u32::MAX - 1),
                Some(u32::MAX),
            ] {
                assert_eq!(
                    compact.lookup(r.algorithm, &r.digest, size)?,
                    reference.lookup(r.algorithm, &r.digest, size)?
                );
            }
            let mut miss = r.digest;
            miss[r.algorithm.digest_len() - 1] ^= 2;
            assert_eq!(compact.lookup(r.algorithm, &miss, r.size)?, None);
            if r.algorithm.digest_len() < 32 {
                let mut invalid = r.digest;
                invalid[31] = 1;
                assert_eq!(compact.lookup(r.algorithm, &invalid, r.size)?, None);
            }
        }
        for algorithm in Algorithm::ALL {
            assert_eq!(
                compact.lookup(algorithm, &[0; 32], None)?,
                reference.lookup(algorithm, &[0; 32], None)?
            );
        }
    }
    Ok(())
}
