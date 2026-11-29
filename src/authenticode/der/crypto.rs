use std::io;

use md5::Md5;
use rsa::{BoxedUint, PublicKey};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};

use super::{Check, NULL, OID, ParseError, Parsed, Reader, SEQUENCE, require};

pub(super) const RSA_ENCRYPTION: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
const RSA_MD5: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x04";
const RSA_SHA1: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05";
const RSA_SHA1_OIW: &[u8] = b"\x2b\x0e\x03\x02\x1d";
const RSA_SHA256: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b";
const RSA_SHA384: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c";
const RSA_SHA512: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d";
const MD5: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x02\x05";
const SHA1: &[u8] = b"\x2b\x0e\x03\x02\x1a";
const SHA256: &[u8] = b"\x60\x86\x48\x01\x65\x03\x04\x02\x01";
const SHA384: &[u8] = b"\x60\x86\x48\x01\x65\x03\x04\x02\x02";
const SHA512: &[u8] = b"\x60\x86\x48\x01\x65\x03\x04\x02\x03";

const HASH_CHUNK: usize = 64 * 1024;
const MAX_MODULUS_BYTES: usize = 4096 / 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::authenticode) enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlgorithm {
    pub(in crate::authenticode) fn size(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub(in crate::authenticode) fn digest<'a>(
        self,
        parts: impl IntoIterator<Item = &'a [u8]>,
        check: &mut Check<'_>,
    ) -> io::Result<Digest> {
        match self {
            Self::Md5 => digest::<Md5>(parts, check),
            Self::Sha1 => digest::<Sha1>(parts, check),
            Self::Sha256 => digest::<Sha256>(parts, check),
            Self::Sha384 => digest::<Sha384>(parts, check),
            Self::Sha512 => digest::<Sha512>(parts, check),
        }
    }

    pub(super) fn verify(
        self,
        modulus: &[u8],
        exponent: &[u8],
        digest: &Digest,
        signature: &[u8],
    ) -> bool {
        let modulus = unsigned(modulus);
        let exponent = unsigned(exponent);
        let signature = unsigned(signature);
        // ClamAV 1.4.3 rejects unsigned widths that differ by more than one byte.
        if !(128..=MAX_MODULUS_BYTES).contains(&modulus.len())
            || !(1..=5).contains(&exponent.len())
            || !(modulus.len() - 1..=modulus.len()).contains(&signature.len())
        {
            return false;
        }
        let mut encoded = [0u8; MAX_MODULUS_BYTES];
        let encoded = &mut encoded[..modulus.len()];
        encoded[modulus.len() - signature.len()..].copy_from_slice(signature);

        let Ok(n) = BoxedUint::from_be_slice(modulus, modulus.len() as u32 * 8) else {
            return false;
        };
        let Ok(e) = BoxedUint::from_be_slice(exponent, 64) else {
            return false;
        };
        let Ok(key) = PublicKey::new_with_size_limits(n, e, 1024..=4096) else {
            return false;
        };
        let hash = digest.as_ref();
        match self {
            Self::Md5 => key.pkcs1v15_verify_prehash::<Md5>(hash, encoded),
            Self::Sha1 => key.pkcs1v15_verify_prehash::<Sha1>(hash, encoded),
            Self::Sha256 => key.pkcs1v15_verify_prehash::<Sha256>(hash, encoded),
            Self::Sha384 => key.pkcs1v15_verify_prehash::<Sha384>(hash, encoded),
            Self::Sha512 => key.pkcs1v15_verify_prehash::<Sha512>(hash, encoded),
        }
        .is_ok()
    }
}

pub(in crate::authenticode) struct Digest {
    bytes: [u8; 64],
    size: usize,
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.size]
    }
}

fn digest<'a, H: sha2::Digest>(
    parts: impl IntoIterator<Item = &'a [u8]>,
    check: &mut Check<'_>,
) -> io::Result<Digest> {
    let mut hasher = H::new();
    for part in parts {
        for chunk in part.chunks(HASH_CHUNK) {
            check()?;
            hasher.update(chunk);
        }
    }
    let hash = hasher.finalize();
    let mut bytes = [0; 64];
    bytes[..hash.len()].copy_from_slice(&hash);
    Ok(Digest {
        bytes,
        size: hash.len(),
    })
}

pub(super) fn sha1(bytes: &[u8], check: &mut Check<'_>) -> io::Result<[u8; 20]> {
    let digest = digest::<Sha1>([bytes], check)?;
    let mut fingerprint = [0; 20];
    fingerprint.copy_from_slice(digest.as_ref());
    Ok(fingerprint)
}

pub(super) fn unsigned(bytes: &[u8]) -> &[u8] {
    let first = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len());
    &bytes[first..]
}

pub(super) fn algorithm_oid<'a>(fields: &mut Reader<'a>) -> Parsed<&'a [u8]> {
    let mut algorithm = fields.expect(SEQUENCE)?.reader();
    let oid = algorithm.expect(OID)?.bytes;
    if !algorithm.is_empty() {
        require(algorithm.only(NULL)?.bytes.is_empty())?;
    }
    Ok(oid)
}

pub(super) fn digest_algorithm(fields: &mut Reader<'_>) -> Parsed<HashAlgorithm> {
    match algorithm_oid(fields)? {
        MD5 | RSA_MD5 => Ok(HashAlgorithm::Md5),
        SHA1 | RSA_SHA1 => Ok(HashAlgorithm::Sha1),
        SHA256 | RSA_SHA256 => Ok(HashAlgorithm::Sha256),
        SHA384 | RSA_SHA384 => Ok(HashAlgorithm::Sha384),
        SHA512 | RSA_SHA512 => Ok(HashAlgorithm::Sha512),
        _ => Err(ParseError::Invalid),
    }
}

pub(super) fn rsa_algorithm(fields: &mut Reader<'_>) -> Parsed<Option<HashAlgorithm>> {
    let algorithm = match algorithm_oid(fields)? {
        RSA_ENCRYPTION => return Ok(None),
        RSA_MD5 => HashAlgorithm::Md5,
        RSA_SHA1 | RSA_SHA1_OIW => HashAlgorithm::Sha1,
        RSA_SHA256 => HashAlgorithm::Sha256,
        RSA_SHA384 => HashAlgorithm::Sha384,
        RSA_SHA512 => HashAlgorithm::Sha512,
        _ => return Err(ParseError::Invalid),
    };
    Ok(Some(algorithm))
}
