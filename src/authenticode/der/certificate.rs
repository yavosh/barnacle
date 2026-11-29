use super::crypto::{Digest, RSA_ENCRYPTION, algorithm_oid, rsa_algorithm, sha1, unsigned};
use super::{
    BIT_STRING, BOOLEAN, Check, EXPLICIT_ONE, EXPLICIT_ZERO, HashAlgorithm, INTEGER, OCTET_STRING,
    OID, ParseError, Parsed, Reader, SEQUENCE, Tlv, require,
};

const SUBJECT_ID: u8 = 0xa2;
const EXTENSIONS: u8 = 0xa3;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;

const KEY_USAGE: &[u8] = b"\x55\x1d\x0f";
const BASIC_CONSTRAINTS: &[u8] = b"\x55\x1d\x13";
const EXTENDED_KEY_USAGE: &[u8] = b"\x55\x1d\x25";
const CODE_SIGNING: &[u8] = b"\x2b\x06\x01\x05\x05\x07\x03\x03";
const TIME_SIGNING: &[u8] = b"\x2b\x06\x01\x05\x05\x07\x03\x08";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::authenticode) struct ValidityTime {
    pub utc: i64,
    pub stock_utc: i64,
}

impl ValidityTime {
    pub fn from_utc(seconds: i64) -> Self {
        Self {
            utc: seconds,
            stock_utc: seconds,
        }
    }
}

pub(in crate::authenticode) struct Certificate<'a> {
    pub subject: [u8; 20],
    pub issuer: [u8; 20],
    pub serial: [u8; 20],
    pub modulus: &'a [u8],
    pub exponent: &'a [u8],
    pub code_sign: bool,
    pub time_sign: bool,
    pub cert_sign: bool,
    pub not_before: ValidityTime,
    pub not_after: ValidityTime,
    pub algorithm: HashAlgorithm,
    signature: &'a [u8],
    tbs_digest: Digest,
}

impl<'a> Certificate<'a> {
    pub(super) fn parse(value: Tlv<'a>, check: &mut Check<'_>) -> Parsed<Self> {
        let mut fields = value.reader();
        let tbs = fields.expect(SEQUENCE)?;
        let mut body = tbs.reader();
        let version = match body.take_if(EXPLICIT_ZERO)? {
            Some(version) => {
                require(version.reader().only(INTEGER)?.bytes == [2])?;
                Version::V3
            }
            None => Version::V1,
        };
        let serial = body.expect(INTEGER)?.bytes;
        let algorithm = rsa_algorithm(&mut body)?.ok_or(ParseError::Invalid)?;
        let issuer = body.expect(SEQUENCE)?.bytes;
        let mut validity = body.expect(SEQUENCE)?.reader();
        let not_before = parse_time(validity.take()?)?;
        let not_after = parse_time(validity.take()?)?;
        validity.finish()?;
        require(not_before.utc < not_after.utc && not_before.stock_utc < not_after.stock_utc)?;
        let subject = body.expect(SEQUENCE)?.bytes;
        let (modulus, exponent) = public_key(body.expect(SEQUENCE)?.reader())?;
        let Usage {
            code_sign,
            time_sign,
            cert_sign,
        } = version.usage(body, check)?;

        require(rsa_algorithm(&mut fields)? == Some(algorithm))?;
        let signature = fields.only(BIT_STRING)?.bytes;
        require(signature.len() <= 513)?;
        // Stock interprets the raw BIT STRING as an unsigned RSA integer.

        Ok(Self {
            subject: sha1(subject, check)?,
            issuer: sha1(issuer, check)?,
            serial: sha1(serial, check)?,
            modulus,
            exponent,
            code_sign,
            time_sign,
            cert_sign,
            not_before,
            not_after,
            algorithm,
            signature,
            tbs_digest: algorithm.digest([tbs.full], check)?,
        })
    }

    pub fn verify_issued_by(&self, modulus: &[u8], exponent: &[u8]) -> bool {
        self.algorithm
            .verify(modulus, exponent, &self.tbs_digest, self.signature)
    }

    pub fn covers(&self, other: &Self) -> bool {
        self.algorithm == other.algorithm
            && self.issuer == other.issuer
            && self.serial == other.serial
            && self.subject == other.subject
            && self.exponent == other.exponent
            && self.modulus == other.modulus
            && self.not_before.stock_utc <= other.not_before.stock_utc
            && self.not_after.stock_utc >= other.not_after.stock_utc
            && (!other.code_sign || self.code_sign)
            && (!other.time_sign || self.time_sign)
            && (!other.cert_sign || self.cert_sign)
    }

    pub fn valid_at(&self, time: ValidityTime) -> bool {
        (self.not_before.utc..=self.not_after.utc).contains(&time.utc)
            && (self.not_before.stock_utc..=self.not_after.stock_utc).contains(&time.stock_utc)
    }
}

fn public_key(mut fields: Reader<'_>) -> Parsed<(&[u8], &[u8])> {
    require(algorithm_oid(&mut fields)? == RSA_ENCRYPTION)?;
    let value = fields.only(BIT_STRING)?;
    let bytes = value.bytes.strip_prefix(&[0]).ok_or(ParseError::Invalid)?;
    let mut key = Reader(bytes).only(SEQUENCE)?.reader();
    let modulus = key.expect(INTEGER)?.bytes;
    let exponent = key.only(INTEGER)?.bytes;
    require((128..=513).contains(&modulus.len()))?;
    require((1..=modulus.len()).contains(&exponent.len()))?;
    Ok((unsigned(modulus), unsigned(exponent)))
}

enum Version {
    V1,
    V3,
}

impl Version {
    fn usage(self, mut body: Reader<'_>, check: &mut Check<'_>) -> Parsed<Usage> {
        let usage = match self {
            Self::V1 => Usage {
                code_sign: false,
                time_sign: true,
                cert_sign: true,
            },
            Self::V3 => {
                body.take_if(EXPLICIT_ONE)?;
                body.take_if(SUBJECT_ID)?;
                match body.take_if(EXTENSIONS)? {
                    Some(extensions) => {
                        Usage::parse(extensions.reader().only(SEQUENCE)?.reader(), check)?
                    }
                    None => Usage::default(),
                }
            }
        };
        body.finish()?;
        Ok(usage)
    }
}

#[derive(Default)]
struct Usage {
    code_sign: bool,
    time_sign: bool,
    cert_sign: bool,
}

impl Usage {
    fn parse(mut extensions: Reader<'_>, check: &mut Check<'_>) -> Parsed<Self> {
        let mut usage = Self::default();
        let mut has_key_usage = false;
        let mut has_extended_key_usage = false;
        while !extensions.is_empty() {
            check()?;
            let mut extension = extensions.expect(SEQUENCE)?.reader();
            let id = extension.expect(OID)?.bytes;
            if let Some(critical) = extension.take_if(BOOLEAN)? {
                require(critical.bytes.len() == 1)?;
            }
            let value = extension.only(OCTET_STRING)?.bytes;
            match id {
                KEY_USAGE => {
                    has_key_usage = true;
                    usage.cert_sign = key_usage(value)?;
                }
                EXTENDED_KEY_USAGE => {
                    has_extended_key_usage = true;
                    let mut purposes = Reader(value).only(SEQUENCE)?.reader();
                    while !purposes.is_empty() {
                        check()?;
                        match purposes.expect(OID)?.bytes {
                            CODE_SIGNING => usage.code_sign = true,
                            TIME_SIGNING => usage.time_sign = true,
                            _ => {}
                        }
                    }
                }
                BASIC_CONSTRAINTS => usage.cert_sign = certificate_authority(value)?,
                _ => {}
            }
        }
        // Match stock usage defaults for legacy chains with missing extensions.
        if !has_extended_key_usage {
            usage.code_sign = true;
            usage.time_sign = true;
        }
        if !has_key_usage {
            usage.cert_sign = true;
        }
        Ok(usage)
    }
}

fn key_usage(value: &[u8]) -> Parsed<bool> {
    let first_bits = match value {
        [BIT_STRING, 2, unused @ 0..=7, first] => first & (0xff << unused),
        [BIT_STRING, 3, 0..=7, first, _] => *first,
        _ => return Err(ParseError::Invalid),
    };
    Ok(first_bits & 4 != 0)
}

fn certificate_authority(value: &[u8]) -> Parsed<bool> {
    let mut fields = Reader(value).only(SEQUENCE)?.reader();
    let ca = match fields.take_if(BOOLEAN)? {
        Some(flag) => {
            let [flag] = flag.bytes else {
                return Err(ParseError::Invalid);
            };
            *flag != 0
        }
        None => false,
    };
    if !fields.is_empty() {
        fields.only(INTEGER)?;
    }
    Ok(ca)
}

pub(super) fn parse_time(value: Tlv<'_>) -> Parsed<ValidityTime> {
    let year_width = match value.tag {
        UTC_TIME => 2,
        GENERALIZED_TIME => 4,
        _ => return Err(ParseError::Invalid),
    };
    let bytes = value.bytes.strip_suffix(b"Z").ok_or(ParseError::Invalid)?;
    let (year, fields) = bytes
        .split_at_checked(year_width)
        .ok_or(ParseError::Invalid)?;
    let year = decimal(year)?;
    let (year, stock_year) = if year_width == 2 {
        let year = year + if year >= 50 { 1900 } else { 2000 };
        (year, year)
    } else {
        // ClamAV 1.4.3 reads the first two GeneralizedTime year digits twice.
        let century = year / 100;
        (year, century * 100 + century)
    };
    require(matches!(fields.len(), 8 | 10))?;
    let month = decimal(&fields[..2])?;
    let day = decimal(&fields[2..4])?;
    let hour = decimal(&fields[4..6])?;
    let minute = decimal(&fields[6..8])?;
    // A legacy timestamp certificate may omit seconds.
    let second = decimal(&fields[8..])?;

    const MONTH_STARTS: [i64; 13] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365];
    require((1..=12).contains(&month))?;
    let month_index = (month - 1) as usize;
    let month_days = MONTH_STARTS[month_index + 1] - MONTH_STARTS[month_index]
        + i64::from(month == 2 && is_leap(year));
    require((1..=month_days).contains(&day))?;
    require(hour < 24 && minute < 60 && second < 60)?;

    let timestamp = |year| {
        let leap_day = i64::from(month > 2 && is_leap(year));
        let day_of_year = MONTH_STARTS[month_index] + day - 1 + leap_day;
        let days = days_before_year(year) - days_before_year(1970) + day_of_year;
        days * 86_400 + hour * 3600 + minute * 60 + second
    };
    // An out-of-month day in the stock year rolls over as it does in mktime.
    Ok(ValidityTime {
        utc: timestamp(year),
        stock_utc: timestamp(stock_year),
    })
}

fn decimal(bytes: &[u8]) -> Parsed<i64> {
    bytes.iter().try_fold(0, |value, &digit| {
        require(digit.is_ascii_digit())?;
        Ok(value * 10 + i64::from(digit - b'0'))
    })
}

fn days_before_year(year: i64) -> i64 {
    let years = year - 1;
    years * 365 + years.div_euclid(4) - years.div_euclid(100) + years.div_euclid(400)
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}
