//! Dynamic engine settings for the pinned ClamAV profile.
use super::invalid;
use barnacle::PINNED_FLEVEL;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

const ZIP: u32 = 0x2;
const PDF: u32 = 0x4;
const IMP: u32 = 0x80000;
// Module, stock default mask, and bits this implementation can change.
const MODULES: [(&str, u32, u32); 11] = [
    ("PE", 0x000f_ff7f, IMP),
    ("ELF", 1, 0),
    ("MACHO", 1, 0),
    ("ARCHIVE", 0x3fff_ffff, ZIP),
    ("DOCUMENT", 0x7ff, PDF),
    ("MAIL", 3, 0),
    ("OTHER", 0x7fff, 0),
    ("PHISHING", 3, 0),
    ("BYTECODE", 7, 0),
    ("STATS", 0, 0),
    ("PCRE", 7, 0),
];

struct Assignment {
    mask: u32,
    path: PathBuf,
    line: usize,
}

#[derive(Default)]
pub(super) struct DynamicConfig {
    overrides: [Option<Assignment>; MODULES.len()],
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Settings {
    pub(super) zip: bool,
    pub(super) pdf: bool,
    pub(super) imports: bool,
}

impl DynamicConfig {
    pub(super) fn load(&mut self, path: &Path) -> io::Result<()> {
        const LINE_LIMIT: u64 = 8192;
        let file = File::open(path)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        let mut input = BufReader::new(file);
        let mut bytes = Vec::new();
        for line in 1.. {
            bytes.clear();
            let size = (&mut input)
                .take(LINE_LIMIT)
                .read_until(b'\n', &mut bytes)
                .map_err(|e| io::Error::new(e.kind(), format!("{}:{line}: {e}", path.display())))?;
            if size == 0 {
                break;
            }
            if size == LINE_LIMIT as usize {
                return Err(invalid(format!(
                    "{}:{line}: configuration line exceeds 8191 bytes",
                    path.display()
                )));
            }
            let mut row = bytes.split(|&b| b == 0).next().unwrap_or_default();
            while matches!(row.last(), Some(b'\r' | b'\n')) {
                row = &row[..row.len() - 1];
            }
            let Some(colon) = row.iter().position(|&b| b == b':') else {
                continue;
            };
            let Some(index) = MODULES
                .iter()
                .position(|(name, _, _)| name.as_bytes() == &row[..colon])
            else {
                continue;
            };
            let fields = &row[colon + 1..];
            // Stock skips empty fields when looking up the two optional level bounds.
            let mut bounds = fields
                .split(|&b| b == b':')
                .filter(|s| !s.is_empty())
                .skip(1);
            if bounds
                .next()
                .is_some_and(|s| level(s).is_none_or(|v| v > PINNED_FLEVEL))
                || bounds
                    .next()
                    .is_some_and(|s| level(s).is_none_or(|v| v < PINNED_FLEVEL))
            {
                continue;
            }
            let mask = mask(fields).ok_or_else(|| {
                invalid(format!(
                    "{}:{line}: invalid {} configuration mask",
                    path.display(),
                    MODULES[index].0
                ))
            })?;
            self.overrides[index] = Some(Assignment {
                mask,
                path: path.to_owned(),
                line,
            });
        }
        Ok(())
    }

    pub(super) fn validate(&self) -> io::Result<Settings> {
        let mut settings = Settings {
            zip: true,
            pdf: true,
            imports: true,
        };
        for (&(name, default, supported), assignment) in MODULES.iter().zip(&self.overrides) {
            let Some(row) = assignment else { continue };
            let unsupported = (row.mask ^ default) & !supported;
            if unsupported != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "{}:{}: unsupported {name} configuration change 0x{unsupported:x}",
                        row.path.display(),
                        row.line
                    ),
                ));
            }
            match name {
                "PE" => settings.imports = row.mask & IMP != 0,
                "ARCHIVE" => settings.zip = row.mask & ZIP != 0,
                "DOCUMENT" => settings.pdf = row.mask & PDF != 0,
                _ => {}
            }
        }
        Ok(settings)
    }
}

fn digits(input: &[u8], radix: u32) -> Option<&str> {
    let len = input
        .iter()
        .take_while(|&&b| char::from(b).is_digit(radix))
        .count();
    (len != 0).then(|| std::str::from_utf8(&input[..len]).expect("ASCII digits"))
}

fn level(input: &[u8]) -> Option<u32> {
    let number = digits(input, 10)?;
    Some(number.parse::<i64>().unwrap_or(i64::MAX) as u32)
}

fn mask(input: &[u8]) -> Option<u32> {
    // Stock requires a literal lowercase prefix and scans a hexadecimal integer after it.
    let field = input.strip_prefix(b"0x")?.trim_ascii_start();
    let (negative, field) = match field {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, field),
    };
    let number = match field {
        [b'0', b'x' | b'X', rest @ ..] => digits(rest, 16).unwrap_or("0"),
        _ => digits(field, 16)?,
    };
    let value = match u64::from_str_radix(number, 16) {
        Ok(value) if negative => value.wrapping_neg(),
        Ok(value) => value,
        Err(_) => u64::MAX,
    };
    Some(value as u32)
}

#[cfg(test)]
mod tests;
