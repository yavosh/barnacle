use super::*;

#[test]
fn certificate_is_available_when_signer_info_is_invalid() {
    let input = envelope(&test_certificate(&[0, 0x82]), &[0x31, 0xff]);
    let parsed = Envelope::parse(&input, &mut || Ok(())).unwrap().unwrap();
    assert_eq!(parsed.certificates.len(), 1);

    let certificate = &parsed.certificates[0];
    assert_eq!(
        certificate.subject,
        sha1(b"Subject", &mut || Ok(())).unwrap()
    );
    assert_eq!(certificate.issuer, sha1(b"Issuer", &mut || Ok(())).unwrap());
    assert_eq!(
        certificate.serial,
        sha1(&[0, 0x82], &mut || Ok(())).unwrap()
    );
    assert_eq!(certificate.modulus, [0x81; 128]);
    assert_eq!(certificate.exponent, [3]);
    assert!(parsed.signature(&mut || Ok(())).unwrap().is_none());
}

#[test]
fn duplicate_keeps_the_original_certificate_order() {
    let first = test_certificate(&[1]);
    let second = test_certificate(&[2]);
    let entries = [first.clone(), second, first].concat();
    let input = envelope(&entries, &[]);
    let parsed = Envelope::parse(&input, &mut || Ok(())).unwrap().unwrap();
    assert_eq!(parsed.certificates.len(), 2);
    assert_eq!(
        parsed.certificates[0].serial,
        sha1(&[1], &mut || Ok(())).unwrap()
    );
    assert_eq!(
        parsed.certificates[1].serial,
        sha1(&[2], &mut || Ok(())).unwrap()
    );
}

#[test]
fn truncated_or_indefinite_values_fail_bounds_checks() {
    for bytes in [
        &b"\x30"[..],
        b"\x30\x80\x01\x00\x00",
        b"\x30\x85\x01\x00\x00\x00\x00",
        b"\x30\x84\xff\xff\xff\xff",
        b"\x30\x82\x01",
        b"\x30\x02\x00",
    ] {
        assert!(Reader(bytes).expect(SEQUENCE).is_err());
    }
    assert!(Reader(b"\x30\x00\x00").only(SEQUENCE).is_err());
}

#[test]
fn long_digests_poll_cancellation() {
    let bytes = vec![0; 3 * 64 * 1024];
    let mut calls = 0;
    let error = HashAlgorithm::Sha256
        .digest([bytes.as_slice()], &mut || {
            calls += 1;
            if calls == 2 {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(())
        })
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(calls, 2);
}

#[test]
fn utc_time_supports_two_digit_years_and_missing_seconds() {
    let time = |tag, bytes: &[u8]| {
        certificate::parse_time(Tlv {
            tag,
            full: &[],
            bytes,
        })
    };
    assert_eq!(time(0x17, b"7001010000Z").ok(), Some(0));
    assert_eq!(time(0x17, b"491231235959Z").ok(), Some(2_524_607_999));
    assert_eq!(time(0x17, b"691231235959Z").ok(), Some(-1));
    assert_eq!(time(0x18, b"19691231235959Z").ok(), Some(-1));
    assert_eq!(time(0x17, b"000229000000Z").ok(), Some(951_782_400));
    assert!(time(0x18, b"19000229000000Z").is_err());
}

#[test]
fn legacy_timestamp_binds_to_primary_signature_bytes() {
    let primary_signature = [7; 128];
    let digest = HashAlgorithm::Sha256
        .digest([primary_signature.as_slice()], &mut || Ok(()))
        .unwrap();
    let attrs = [
        attribute(CONTENT_TYPE, OID, PKCS7_DATA),
        attribute(MESSAGE_DIGEST, OCTET_STRING, digest.as_ref()),
        attribute(SIGNING_TIME, 0x17, b"700102000000Z"),
    ];
    let signature = [
        der(INTEGER, &[0]),
        der(
            SEQUENCE,
            &[der(SEQUENCE, b"Issuer"), der(INTEGER, &[2])].concat(),
        ),
        sha256(),
        der(EXPLICIT_ZERO, &attrs.concat()),
        der(SEQUENCE, &der(OID, crypto::RSA_ENCRYPTION)),
        der(OCTET_STRING, &[5; 128]),
    ]
    .concat();
    let attrs = attribute(COUNTERSIGNATURE, SEQUENCE, &signature);
    let parsed = optional(parse_unsigned_attributes(
        Reader(&attrs),
        &primary_signature,
        &mut || Ok(()),
    ))
    .unwrap()
    .flatten()
    .unwrap();
    assert_eq!(parsed.signing_time, 86_400);
    assert_eq!(
        parsed.signer.issuer,
        sha1(b"Issuer", &mut || Ok(())).unwrap()
    );
    assert_eq!(parsed.signer.serial, sha1(&[2], &mut || Ok(())).unwrap());
    assert!(parse_unsigned_attributes(Reader(&attrs), &[8; 128], &mut || Ok(())).is_err());
}

fn envelope(certificates: &[u8], signer_tail: &[u8]) -> Vec<u8> {
    let version = der(INTEGER, &[1]);
    let algorithms = der(SET, &sha256());
    let content = der(EXPLICIT_ZERO, &der(SEQUENCE, b""));
    let content = der(SEQUENCE, &[der(OID, SPC_INDIRECT_DATA), content].concat());
    let certs = der(EXPLICIT_ZERO, certificates);
    let mut fields = [version, algorithms, content, certs].concat();
    fields.extend_from_slice(signer_tail);
    let fields = der(EXPLICIT_ZERO, &der(SEQUENCE, &fields));
    der(SEQUENCE, &[der(OID, SIGNED_DATA), fields].concat())
}

fn attribute(id: &[u8], value_tag: u8, value: &[u8]) -> Vec<u8> {
    der(
        SEQUENCE,
        &[der(OID, id), der(SET, &der(value_tag, value))].concat(),
    )
}

fn sha256() -> Vec<u8> {
    der(SEQUENCE, &der(OID, b"\x60\x86\x48\x01\x65\x03\x04\x02\x01"))
}

fn test_certificate(serial: &[u8]) -> Vec<u8> {
    let algorithm = der(SEQUENCE, &der(OID, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"));
    let validity = der(
        SEQUENCE,
        &[der(0x17, b"700101000000Z"), der(0x17, b"710101000000Z")].concat(),
    );
    let mut key = vec![0];
    key.extend(der(
        SEQUENCE,
        &[der(INTEGER, &[0x81; 128]), der(INTEGER, &[3])].concat(),
    ));
    let spki = der(
        SEQUENCE,
        &[
            der(SEQUENCE, &der(OID, crypto::RSA_ENCRYPTION)),
            der(BIT_STRING, &key),
        ]
        .concat(),
    );
    let tbs = der(
        SEQUENCE,
        &[
            der(INTEGER, serial),
            algorithm.clone(),
            der(SEQUENCE, b"Issuer"),
            validity,
            der(SEQUENCE, b"Subject"),
            spki,
        ]
        .concat(),
    );
    der(SEQUENCE, &[tbs, algorithm, der(BIT_STRING, &[0])].concat())
}

fn der(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let mut output = vec![tag];
    if bytes.len() < 128 {
        output.push(bytes.len() as u8);
    } else {
        output.push(0x82);
        output.extend(u16::try_from(bytes.len()).unwrap().to_be_bytes());
    }
    output.extend(bytes);
    output
}
