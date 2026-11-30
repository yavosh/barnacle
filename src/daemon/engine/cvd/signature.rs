//! Authentication for ClamAV CVD and CLD database metadata.

use super::invalid;
use rsa::{BoxedUint, PublicKey, hazmat, traits::PublicKeyParts};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, io, str::FromStr};

pub(super) const HEADER_BYTES: usize = 512;
pub(super) const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

// Public verification keys from ClamAV 1.4.3 libclamav/dsig.c and readdb.c.
const LEGACY_MODULUS: &str = concat!(
    "1186409955516453426030700016584531897515277744120277437465994057432431426074641447",
    "6736106064065584474976078889002228342492276248891756555100246777110966959818941043",
    "4699034532232228621591089508178591428456220796841621637175567590476666928698770143",
    "328137383952820383197532047771780196576957695822641224262693037",
);
const LEGACY_EXPONENT: u32 = 100_001_027;
const MANIFEST_MODULUS: &str = concat!(
    "1108889498304854547365955610662719492392894179179504762059165869741358104332271591",
    "2172496806525381055880964520618400224333320534660299233983755341740679502866829909",
    "6799557343913926683783612215242053966310901051516412708572770803107343209516537005",
    "0894171741916872394250789070290470270758745162169105075430785038339986534648720379",
    "8464178537392211402786481359824461197231102895415093770394216666324484593935762408",
    "4685168266331921408266679234948220458053478099328484548458869717064243605586678627",
    "7587607205943770336538020910169773857751547693508546945527999411314597799408461832",
    "8482151013142393373316337519977244732747977",
);
const MANIFEST_EXPONENT: u32 = 100_002_049;
const MANIFEST_SIGNATURE_BYTES: usize = 256;
const MANIFEST_DIGEST_BYTES: usize = 32;

#[derive(Debug)]
pub(super) struct Header {
    pub(super) version: u32,
    pub(super) signatures: u32,
    pub(super) functionality: u32,
    pub(super) timestamp: u64,
    legacy: Option<LegacySignature>,
}

#[derive(Debug)]
struct LegacySignature {
    md5: [u8; 16],
    signature: [u8; 128],
}

impl Header {
    pub(super) fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() != HEADER_BYTES {
            return Err(invalid("expected 512-byte ClamAV archive header"));
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| invalid("invalid ClamAV archive header"))?;
        Self::parse_line(text.trim_end_matches([' ', '\r', '\n']))
    }

    fn parse_line(line: &str) -> io::Result<Self> {
        if !line.bytes().all(|byte| (b' '..=b'~').contains(&byte)) {
            return Err(invalid("expected printable ASCII in ClamAV archive header"));
        }
        let fields: Vec<_> = line.split(':').collect();
        let [
            "ClamAV-VDB",
            date,
            version,
            signatures,
            functionality,
            md5,
            signature,
            builder,
            timestamp,
        ] = fields.as_slice()
        else {
            return Err(invalid("invalid ClamAV archive header fields"));
        };
        if date.is_empty() || builder.is_empty() {
            return Err(invalid("missing ClamAV archive date or builder"));
        }
        let version = decimal(version).ok_or_else(|| invalid("invalid ClamAV archive version"))?;
        let signatures =
            decimal(signatures).ok_or_else(|| invalid("invalid ClamAV signature count"))?;
        let functionality =
            decimal(functionality).ok_or_else(|| invalid("invalid ClamAV functionality level"))?;
        let timestamp =
            decimal(timestamp).ok_or_else(|| invalid("invalid ClamAV archive timestamp"))?;
        let legacy = match (*md5, *signature) {
            // FreshClam copies the signed .info header into the outer CLD block.
            ("X", "X") => None,
            (md5, signature) => Some(LegacySignature {
                md5: hex_bytes(md5).ok_or_else(|| invalid("invalid CVD payload MD5"))?,
                signature: decode_signature(signature)?,
            }),
        };
        Ok(Self {
            version,
            signatures,
            functionality,
            timestamp,
            legacy,
        })
    }

    pub(super) fn verify_legacy(&self, payload_md5: &[u8; 16]) -> io::Result<()> {
        let legacy = self
            .legacy
            .as_ref()
            .ok_or_else(|| invalid("CVD legacy signature is missing"))?;
        if &legacy.md5 != payload_md5 {
            return Err(invalid("CVD payload MD5 differs from its header"));
        }
        let key = public_key(LEGACY_MODULUS, LEGACY_EXPONENT, 1024);
        let representative = BoxedUint::from_be_slice(&legacy.signature, 1024)
            .map_err(|_| invalid("invalid CVD signature representative"))?;
        if representative >= *key.n().as_ref() {
            return Err(invalid(
                "CVD signature representative is outside the RSA modulus",
            ));
        }
        // The historical CVD scheme signs the MD5 integer directly.
        let recovered = hazmat::rsa_encrypt(&key, &representative)
            .map_err(|_| invalid("CVD signature recovery failed"))?
            .to_be_bytes();
        let (left, right) = recovered.split_at(recovered.len() - payload_md5.len());
        if left.iter().any(|&byte| byte != 0) || right != payload_md5 {
            return Err(invalid("invalid CVD legacy signature"));
        }
        Ok(())
    }

    fn same_generation(&self, other: &Self) -> bool {
        self.version == other.version
            && self.signatures == other.signatures
            && self.functionality == other.functionality
            && self.timestamp == other.timestamp
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Member {
    pub(super) size: u64,
    pub(super) sha256: [u8; 32],
}

#[derive(Debug)]
pub(super) struct Manifest {
    pub(super) members: HashMap<String, Member>,
}

impl Manifest {
    pub(super) fn verify(bytes: &[u8], outer: &Header) -> io::Result<Self> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(invalid("ClamAV archive manifest exceeds 1 MiB"));
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| invalid("invalid ClamAV archive manifest"))?;
        let trailer_end = text.strip_suffix('\n').unwrap_or(text);
        let trailer_at = trailer_end
            .rfind('\n')
            .ok_or_else(|| invalid("ClamAV archive manifest is missing its signature"))?;
        let (signed, trailer) = trailer_end.split_at(trailer_at + 1);
        let trailer = trailer.strip_suffix('\r').unwrap_or(trailer);
        let signature = trailer
            .strip_prefix("DSIG:")
            .ok_or_else(|| invalid("ClamAV archive manifest is missing its signature"))?;
        let signature = decode_signature::<MANIFEST_SIGNATURE_BYTES>(signature)?;
        let digest = Sha256::digest(signed.as_bytes()).into();
        if !manifest_signature_matches(&digest, &signature) {
            return Err(invalid("invalid ClamAV archive manifest signature"));
        }
        Self::parse_signed(signed, outer)
    }

    fn parse_signed(text: &str, outer: &Header) -> io::Result<Self> {
        let mut lines = text.lines();
        let first = lines
            .next()
            .ok_or_else(|| invalid("empty ClamAV archive manifest"))?;
        let inner = Header::parse_line(first)?;
        if !outer.same_generation(&inner) {
            return Err(invalid(
                "ClamAV archive header differs from signed manifest",
            ));
        }

        let mut members = HashMap::new();
        for line in lines {
            let mut fields = line.split(':');
            let (Some(name), Some(size), Some(sha256), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(invalid("invalid ClamAV archive manifest row"));
            };
            if name.is_empty()
                || name.len() > 100
                || matches!(name, "." | "..")
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            {
                return Err(invalid("invalid ClamAV archive manifest member name"));
            }
            let size =
                decimal(size).ok_or_else(|| invalid("invalid ClamAV manifest member size"))?;
            let sha256 = hex_bytes(sha256)
                .ok_or_else(|| invalid("invalid ClamAV manifest member SHA-256"))?;
            if members
                .insert(name.to_owned(), Member { size, sha256 })
                .is_some()
            {
                return Err(invalid("duplicate ClamAV archive manifest member"));
            }
        }
        if members.is_empty() {
            return Err(invalid("ClamAV archive manifest has no members"));
        }
        Ok(Self { members })
    }
}

fn manifest_signature_matches(
    digest: &[u8; MANIFEST_DIGEST_BYTES],
    signature: &[u8; MANIFEST_SIGNATURE_BYTES],
) -> bool {
    const DB_BYTES: usize = MANIFEST_SIGNATURE_BYTES - MANIFEST_DIGEST_BYTES - 1;
    let key = public_key(MANIFEST_MODULUS, MANIFEST_EXPONENT, 2048);
    let Ok(representative) = BoxedUint::from_be_slice(signature, 2048) else {
        return false;
    };
    if representative >= *key.n().as_ref() {
        return false;
    }
    let Ok(recovered) = hazmat::rsa_encrypt(&key, &representative) else {
        return false;
    };
    let mut encoded = recovered.to_be_bytes();
    let (db, remainder) = encoded.split_at_mut(DB_BYTES);
    let (expected_hash, trailer) = remainder.split_at(MANIFEST_DIGEST_BYTES);
    // ClamAV reserves one high bit in the fixed 256-byte PSS encoding,
    // even with a modulus whose actual bit length is 2047.
    if db[0] & 0x80 != 0 || trailer != [0xbc] {
        return false;
    }
    for (counter, block) in db.chunks_mut(MANIFEST_DIGEST_BYTES).enumerate() {
        let mut mgf = Sha256::new();
        mgf.update(expected_hash);
        mgf.update((counter as u32).to_be_bytes());
        for (byte, mask) in block.iter_mut().zip(mgf.finalize()) {
            *byte ^= mask;
        }
    }
    db[0] &= 0x7f;
    let (prefix, salt) = db.split_at(DB_BYTES - MANIFEST_DIGEST_BYTES);
    let [padding @ .., 1] = prefix else {
        return false;
    };
    if padding.iter().any(|&byte| byte != 0) {
        return false;
    }

    let mut hash = Sha256::new();
    hash.update([0; 8]);
    hash.update(digest);
    hash.update(salt);
    hash.finalize().as_slice() == expected_hash
}

fn public_key(modulus: &str, exponent: u32, width: u32) -> PublicKey {
    let modulus = BoxedUint::from_str_radix_with_precision_vartime(modulus, 10, width)
        .expect("pinned RSA modulus fits its width");
    PublicKey::new(modulus, BoxedUint::from(exponent)).expect("pinned RSA public key is valid")
}

fn decimal<T: FromStr>(value: &str) -> Option<T> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn hex_bytes<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; N];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

fn decode_signature<const N: usize>(text: &str) -> io::Result<[u8; N]> {
    if text.is_empty() || text.len() > (N * 8).div_ceil(6) || text.ends_with('a') {
        return Err(invalid("invalid ClamAV archive signature length"));
    }
    // ClamAV encodes the RSA integer in radix 64, starting with the low digits.
    let mut signature = [0; N];
    let mut output = signature.iter_mut().rev();
    let mut pending = 0u16;
    let mut bits = 0;
    for ch in text.bytes() {
        let digit = match ch {
            b'a'..=b'z' => ch - b'a',
            b'A'..=b'Z' => ch - b'A' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(invalid("invalid ClamAV archive signature digit")),
        };
        pending |= u16::from(digit) << bits;
        bits += 6;
        if bits >= 8 {
            *output
                .next()
                .ok_or_else(|| invalid("ClamAV archive signature exceeds its RSA width"))? =
                pending as u8;
            pending >>= 8;
            bits -= 8;
        }
    }
    if pending != 0 {
        *output
            .next()
            .ok_or_else(|| invalid("ClamAV archive signature exceeds its RSA width"))? =
            pending as u8;
    }
    Ok(signature)
}

#[cfg(test)]
mod tests;
