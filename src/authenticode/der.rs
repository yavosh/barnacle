//! Borrowed parsers for Authenticode images and signed Windows catalogs.

mod catalog;
mod certificate;
mod crypto;

use std::io;

pub(super) use self::certificate::{Certificate, ValidityTime};
pub(super) use self::crypto::HashAlgorithm;
use self::crypto::{Digest, algorithm_oid, digest_algorithm, rsa_algorithm, sha1};

const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const NULL: u8 = 0x05;
const OID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const EXPLICIT_ZERO: u8 = 0xa0;
const EXPLICIT_ONE: u8 = 0xa1;

const PKCS7_DATA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
const SIGNED_DATA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";
const CONTENT_TYPE: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x03";
const MESSAGE_DIGEST: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x04";
const SIGNING_TIME: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x05";
const COUNTERSIGNATURE: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x06";
const TIMESTAMP_TOKEN: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04";
const SPC_INDIRECT_DATA: &[u8] = b"\x2b\x06\x01\x04\x01\x82\x37\x02\x01\x04";
const SPC_PE_IMAGE_DATA: &[u8] = b"\x2b\x06\x01\x04\x01\x82\x37\x02\x01\x0f";
const CATALOG_CONTENT: &[u8] = b"\x2b\x06\x01\x04\x01\x82\x37\x0a\x01";
const NESTED_SIGNATURES: &[u8] = b"\x2b\x06\x01\x04\x01\x82\x37\x02\x04\x01";
const RFC3161_COUNTERSIGNATURE: &[u8] = b"\x2b\x06\x01\x04\x01\x82\x37\x03\x03\x01";

type Check<'a> = dyn FnMut() -> io::Result<()> + 'a;
type Parsed<T> = Result<T, ParseError>;

enum ParseError {
    Invalid,
    Interrupted(io::Error),
}

impl From<io::Error> for ParseError {
    fn from(error: io::Error) -> Self {
        Self::Interrupted(error)
    }
}

fn optional<T>(result: Parsed<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(ParseError::Invalid) => Ok(None),
        Err(ParseError::Interrupted(error)) => Err(error),
    }
}

fn require(condition: bool) -> Parsed<()> {
    condition.then_some(()).ok_or(ParseError::Invalid)
}

struct Tlv<'a> {
    tag: u8,
    full: &'a [u8],
    bytes: &'a [u8],
}

impl<'a> Tlv<'a> {
    fn reader(&self) -> Reader<'a> {
        Reader(self.bytes)
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn take(&mut self) -> Parsed<Tlv<'a>> {
        let [tag, first_length, rest @ ..] = self.0 else {
            return Err(ParseError::Invalid);
        };
        let (length, payload) = if first_length & 0x80 == 0 {
            (usize::from(*first_length), rest)
        } else {
            let width = usize::from(first_length & 0x7f);
            require((1..=4).contains(&width))?;
            let (length_bytes, payload) =
                rest.split_at_checked(width).ok_or(ParseError::Invalid)?;
            let length = length_bytes
                .iter()
                .fold(0usize, |length, &byte| (length << 8) | usize::from(byte));
            (length, payload)
        };
        let (bytes, remaining) = payload
            .split_at_checked(length)
            .ok_or(ParseError::Invalid)?;
        let full = &self.0[..self.0.len() - remaining.len()];
        self.0 = remaining;
        Ok(Tlv {
            tag: *tag,
            full,
            bytes,
        })
    }

    fn expect(&mut self, tag: u8) -> Parsed<Tlv<'a>> {
        let value = self.take()?;
        require(value.tag == tag)?;
        Ok(value)
    }

    fn take_if(&mut self, tag: u8) -> Parsed<Option<Tlv<'a>>> {
        if self.0.first() == Some(&tag) {
            return self.expect(tag).map(Some);
        }
        Ok(None)
    }

    fn only(mut self, tag: u8) -> Parsed<Tlv<'a>> {
        let value = self.expect(tag)?;
        self.finish()?;
        Ok(value)
    }

    fn finish(self) -> Parsed<()> {
        require(self.is_empty())
    }
}

pub(super) struct Envelope<'a> {
    pub certificates: Vec<Certificate<'a>>,
    content: &'a [u8],
    signer_infos: Reader<'a>,
    algorithm: HashAlgorithm,
    content_type: &'static [u8],
}

impl<'a> Envelope<'a> {
    pub fn parse(input: &'a [u8], check: &mut Check<'_>) -> io::Result<Option<Self>> {
        optional(Self::parse_inner(input, SPC_INDIRECT_DATA, check))
    }

    pub fn parse_catalog(input: &'a [u8], check: &mut Check<'_>) -> io::Result<Option<Self>> {
        optional(Self::parse_inner(input, CATALOG_CONTENT, check))
    }

    fn parse_inner(
        input: &'a [u8],
        content_type: &'static [u8],
        check: &mut Check<'_>,
    ) -> Parsed<Self> {
        check()?;
        // Stock accepts alignment bytes after the outer sequence.
        let mut envelope = Reader(input).expect(SEQUENCE)?.reader();
        require(envelope.expect(OID)?.bytes == SIGNED_DATA)?;
        let wrapper = envelope.expect(EXPLICIT_ZERO)?;
        envelope.finish()?;
        let mut fields = wrapper.reader().only(SEQUENCE)?.reader();
        require(fields.expect(INTEGER)?.bytes == [1])?;

        let mut algorithms = fields.expect(SET)?.reader();
        let algorithm = digest_algorithm(&mut algorithms)?;
        algorithms.finish()?;

        let mut content_info = fields.expect(SEQUENCE)?.reader();
        require(content_info.expect(OID)?.bytes == content_type)?;
        let content = content_info
            .expect(EXPLICIT_ZERO)?
            .reader()
            .only(SEQUENCE)?
            .bytes;
        content_info.finish()?;

        let mut entries = fields.expect(EXPLICIT_ZERO)?.reader();
        let mut certificates: Vec<Certificate<'a>> = Vec::new();
        'entries: while !entries.is_empty() {
            check()?;
            let entry = entries.expect(SEQUENCE)?;
            // A malformed certificate can be skipped when its enclosing length is valid.
            let Some(certificate) = optional(Certificate::parse(entry, check))? else {
                continue;
            };
            for existing in certificates.chunks(64) {
                check()?;
                if existing.iter().any(|prior| prior.covers(&certificate)) {
                    continue 'entries;
                }
            }
            certificates.push(certificate);
        }
        Ok(Self {
            certificates,
            content,
            signer_infos: fields,
            algorithm,
            content_type,
        })
    }

    pub fn signature(&self, check: &mut Check<'_>) -> io::Result<Option<SignedImage<'a>>> {
        optional(self.parse_image(check))
    }

    pub fn signed(&self, check: &mut Check<'_>) -> io::Result<Option<Signed<'a>>> {
        optional(self.parse_signed(check))
    }

    fn parse_signed(&self, check: &mut Check<'_>) -> Parsed<Signed<'a>> {
        check()?;
        let mut infos = Reader(self.signer_infos.0);
        infos.take_if(EXPLICIT_ONE)?;
        let mut fields = infos.only(SET)?.reader().only(SEQUENCE)?.reader();
        let (signer, _) = Signer::parse(
            &mut fields,
            Purpose::Code {
                algorithm: self.algorithm,
                content_type: self.content_type,
            },
            self.content,
            check,
        )?;
        let timestamp = match fields.take_if(EXPLICIT_ONE)? {
            Some(attributes) => {
                parse_unsigned_attributes(attributes.reader(), signer.signature, check)?
            }
            None => None,
        };
        fields.finish()?;
        Ok(Signed { signer, timestamp })
    }

    fn parse_image(&self, check: &mut Check<'_>) -> Parsed<SignedImage<'a>> {
        let signed = self.parse_signed(check)?;
        let mut content = Reader(self.content);
        let mut subject = content.expect(SEQUENCE)?.reader();
        require(subject.expect(OID)?.bytes == SPC_PE_IMAGE_DATA)?;
        let mut digest_info = content.only(SEQUENCE)?.reader();
        let file_digest_algorithm = digest_algorithm(&mut digest_info)?;
        let file_digest = digest_info.only(OCTET_STRING)?.bytes;
        require(file_digest.len() == file_digest_algorithm.size())?;
        Ok(SignedImage {
            signed,
            file_digest_algorithm,
            file_digest,
        })
    }
}

pub(super) struct SignedImage<'a> {
    pub signed: Signed<'a>,
    pub file_digest_algorithm: HashAlgorithm,
    pub file_digest: &'a [u8],
}

pub(super) struct Signed<'a> {
    pub signer: Signer<'a>,
    pub timestamp: Option<Timestamp<'a>>,
}

pub(super) struct Timestamp<'a> {
    pub signer: Signer<'a>,
    pub signing_time: ValidityTime,
}

#[derive(Clone, Copy)]
enum Purpose {
    Code {
        algorithm: HashAlgorithm,
        content_type: &'static [u8],
    },
    Timestamp,
}

pub(super) struct Signer<'a> {
    pub issuer: [u8; 20],
    pub serial: [u8; 20],
    signature: &'a [u8],
    algorithm: HashAlgorithm,
    attrs_digest: Digest,
}

impl<'a> Signer<'a> {
    fn parse(
        fields: &mut Reader<'a>,
        purpose: Purpose,
        message: &[u8],
        check: &mut Check<'_>,
    ) -> Parsed<(Self, Option<ValidityTime>)> {
        let version = fields.expect(INTEGER)?.bytes;
        require(version == [1] || matches!(purpose, Purpose::Timestamp) && version == [0])?;

        let mut identity = fields.expect(SEQUENCE)?.reader();
        let issuer = sha1(identity.expect(SEQUENCE)?.bytes, check)?;
        let serial = sha1(identity.only(INTEGER)?.bytes, check)?;
        let algorithm = digest_algorithm(fields)?;
        let attrs = fields.expect(EXPLICIT_ZERO)?;
        let attrs_values = Attributes::parse(attrs.reader(), purpose, check)?;

        match purpose {
            Purpose::Code {
                algorithm: expected,
                ..
            } => {
                require(expected == algorithm)?;
                require(algorithm_oid(fields)? == crypto::RSA_ENCRYPTION)?;
            }
            Purpose::Timestamp => {
                require(rsa_algorithm(fields)?.is_none_or(|signature| signature == algorithm))?;
            }
        }
        let signature = fields.expect(OCTET_STRING)?.bytes;
        require((128..=513).contains(&signature.len()))?;

        let message_digest = algorithm.digest([message], check)?;
        require(attrs_values.message_digest == Some(message_digest.as_ref()))?;
        // PKCS #7 signs the SET encoding, including length, of the implicit [0] field.
        let attrs_digest = algorithm.digest([&[SET][..], &attrs.full[1..]], check)?;
        Ok((
            Self {
                issuer,
                serial,
                signature,
                algorithm,
                attrs_digest,
            },
            attrs_values.signing_time,
        ))
    }

    pub fn verify(&self, modulus: &[u8], exponent: &[u8]) -> bool {
        self.algorithm
            .verify(modulus, exponent, &self.attrs_digest, self.signature)
    }
}

#[derive(Default)]
struct Attributes<'a> {
    message_digest: Option<&'a [u8]>,
    signing_time: Option<ValidityTime>,
}

impl<'a> Attributes<'a> {
    fn parse(mut attrs: Reader<'a>, purpose: Purpose, check: &mut Check<'_>) -> Parsed<Self> {
        let mut parsed = Self::default();
        let mut content_type = false;
        while !attrs.is_empty() {
            check()?;
            let mut attr = attrs.expect(SEQUENCE)?.reader();
            match attr.expect(OID)?.bytes {
                CONTENT_TYPE => {
                    require(!content_type)?;
                    let value = attr.only(SET)?.reader().only(OID)?.bytes;
                    require(match purpose {
                        Purpose::Code { content_type, .. } => value == content_type,
                        Purpose::Timestamp => matches!(value, PKCS7_DATA | TIMESTAMP_TOKEN),
                    })?;
                    content_type = true;
                }
                MESSAGE_DIGEST => {
                    require(parsed.message_digest.is_none())?;
                    parsed.message_digest =
                        Some(attr.only(SET)?.reader().only(OCTET_STRING)?.bytes);
                }
                SIGNING_TIME if matches!(purpose, Purpose::Timestamp) => {
                    require(parsed.signing_time.is_none())?;
                    let mut value = attr.only(SET)?.reader();
                    parsed.signing_time = Some(certificate::parse_time(value.take()?)?);
                    value.finish()?;
                }
                _ => {}
            }
        }
        require(content_type)?;
        Ok(parsed)
    }
}

fn parse_unsigned_attributes<'a>(
    mut attrs: Reader<'a>,
    message: &[u8],
    check: &mut Check<'_>,
) -> Parsed<Option<Timestamp<'a>>> {
    let mut timestamp = None;
    let mut nested = false;
    let mut rfc3161 = false;
    while !attrs.is_empty() {
        check()?;
        let mut attr = attrs.expect(SEQUENCE)?.reader();
        match attr.expect(OID)?.bytes {
            COUNTERSIGNATURE => {
                require(timestamp.is_none())?;
                let mut fields = attr.only(SET)?.reader().only(SEQUENCE)?.reader();
                let (signer, signing_time) =
                    Signer::parse(&mut fields, Purpose::Timestamp, message, check)?;
                fields.finish()?;
                timestamp = Some(Timestamp {
                    signer,
                    signing_time: signing_time.ok_or(ParseError::Invalid)?,
                });
            }
            // The stock profile recognizes these OIDs and ignores their values.
            NESTED_SIGNATURES => {
                require(!nested)?;
                attr.only(SET)?;
                nested = true;
            }
            RFC3161_COUNTERSIGNATURE => {
                require(!rfc3161)?;
                attr.only(SET)?;
                rfc3161 = true;
            }
            _ => {}
        }
    }
    Ok(timestamp)
}

#[cfg(test)]
mod tests;
