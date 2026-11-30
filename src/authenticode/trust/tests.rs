use super::*;

fn key(serial: u8, start: i64) -> Key<Box<[u8]>> {
    Key {
        id: Identity {
            subject: [0; 20],
            issuer: [0; 20],
            serial: [serial; 20],
            algorithm: HashAlgorithm::Sha256,
            not_before: ValidityTime::from_utc(start),
            not_after: ValidityTime::from_utc(100),
            cert_sign: false,
            usage: Usage {
                code: true,
                time: false,
            },
        },
        modulus: Box::new([3]),
        exponent: Box::new([3]),
    }
}

#[test]
fn catalogs_and_images_search_retained_keys_in_their_own_order() -> io::Result<()> {
    let mut rules = CertificateRules::default();
    let mut check = || Ok(());
    rules.retain_keys(vec![key(1, 30), key(2, 0)], &mut check)?;
    rules.retain_keys(vec![key(1, 20), key(3, 0), key(1, 10)], &mut check)?;
    let mut identities = |scope| -> io::Result<Vec<_>> {
        let chain = Chain::enroll(&rules, &[], scope, &mut check)?;
        Ok(chain
            .keys()
            .map(|k| (k.id.serial[0], k.id.not_before.utc))
            .collect())
    };
    assert_eq!(
        identities(Scope::Catalog)?,
        [(1, 10), (3, 0), (1, 20), (2, 0), (1, 30)]
    );
    assert_eq!(identities(Scope::Image)?, [(2, 0), (3, 0), (1, 10)]);
    Ok(())
}
