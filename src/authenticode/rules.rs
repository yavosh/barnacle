//! Certificate rule records from local and verified ClamAV databases.
use crate::feed::{decimal, decode_hex, read_database};
use std::{io, path::Path};

#[derive(Default)]
pub struct CertificateRules {
    pub(super) rules: Vec<Rule>,
    pub(super) enrolled: Vec<super::trust::Key<Box<[u8]>>>,
    pub(super) image_order: Vec<usize>,
}

pub(super) struct Rule {
    pub(super) name: Box<str>,
    pub(super) blocked: bool,
    pub(super) subject: [u8; 20],
    pub(super) serial: Option<[u8; 20]>,
    pub(super) ignore_serial: bool,
    pub(super) modulus: Box<[u8]>,
    pub(super) code_sign: bool,
    pub(super) time_sign: bool,
    pub(super) cert_sign: bool,
    pub(super) not_before: i64,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn flag(field: &str) -> io::Result<bool> {
    match field.as_bytes().first() {
        Some(b'1') => Ok(true),
        Some(b'0') => Ok(false),
        _ => Err(invalid("expected a certificate rule flag of 0 or 1")),
    }
}

fn level(field: &str) -> io::Result<u32> {
    if field.is_empty() {
        Ok(0)
    } else {
        decimal(field, "certificate rule feature level")
    }
}

fn digest(field: &str) -> io::Result<[u8; 20]> {
    let mut hash = [0; 20];
    decode_hex(field, &mut hash)?;
    Ok(hash)
}

fn modulus(field: &str) -> io::Result<Box<[u8]>> {
    if field.is_empty() || !field.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("invalid hexadecimal RSA modulus"));
    }
    let digits = field.trim_start_matches('0');
    if digits.is_empty() {
        return Ok(Box::new([0]));
    }
    let mut bytes = vec![0; digits.len().div_ceil(2)];
    if digits.len() % 2 == 1 {
        bytes[0] = u8::from_str_radix(&digits[..1], 16).expect("checked hexadecimal digit");
        decode_hex(&digits[1..], &mut bytes[1..])?;
    } else {
        decode_hex(digits, &mut bytes)?;
    }
    Ok(bytes.into_boxed_slice())
}

impl Rule {
    fn covers_duplicate(&self, next: &Self) -> bool {
        if self.blocked != next.blocked
            || self.subject != next.subject
            || self.modulus != next.modulus
        {
            return false;
        }
        // Stock fills the serial digest with this value when the field is empty.
        if !self.ignore_serial && self.serial != Some(next.serial.unwrap_or([0xca; 20])) {
            return false;
        }
        self.blocked
            || (self.ignore_serial == next.ignore_serial
                && self.not_before <= next.not_before
                && (!next.code_sign || self.code_sign)
                && (!next.time_sign || self.time_sign)
                && (!next.cert_sign || self.cert_sign))
    }
}

impl CertificateRules {
    pub fn load(paths: &[&Path], flevel: u32) -> io::Result<Self> {
        let mut rules: Vec<Rule> = Vec::new();
        for path in paths {
            // These fields retain their previous value within one stock CRB source.
            let mut ignore_serial = false;
            let mut not_before = 0;
            read_database(path, false, |line, _| {
                if line.is_empty() {
                    return Ok(());
                }
                let fields: Vec<_> = line.split(';').take(14).collect();
                if !(11..=13).contains(&fields.len()) {
                    return Err(invalid("expected 11 to 13 certificate rule fields"));
                }
                if let Some(min) = fields.get(11)
                    && level(min)? > flevel
                {
                    return Ok(());
                }
                if let Some(max) = fields.get(12)
                    && level(max)? < flevel
                {
                    return Ok(());
                }

                let serial = (!fields[3].is_empty())
                    .then(|| digest(fields[3]))
                    .transpose()?;
                ignore_serial |= serial.is_none();
                if !fields[9].is_empty() {
                    not_before = i64::from(
                        fields[9]
                            .parse::<i32>()
                            .map_err(|_| invalid("invalid certificate rule start time"))?,
                    );
                }
                let rule = Rule {
                    name: if fields[0].is_empty() {
                        "(unnamed CRB rule)"
                    } else {
                        fields[0]
                    }
                    .into(),
                    blocked: !flag(fields[1])?,
                    subject: digest(fields[2])?,
                    serial,
                    ignore_serial,
                    modulus: modulus(fields[4])?,
                    code_sign: flag(fields[6])?,
                    time_sign: flag(fields[7])?,
                    cert_sign: flag(fields[8])?,
                    not_before,
                };
                if !rules.iter().any(|old| old.covers_duplicate(&rule)) {
                    rules.push(rule);
                }
                Ok(())
            })?;
        }
        rules.reverse();
        Ok(Self {
            rules,
            ..Self::default()
        })
    }
}

#[cfg(test)]
mod tests;
