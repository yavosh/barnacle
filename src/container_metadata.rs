//! Container metadata signatures for the pinned ClamAV database format.

pub(crate) mod pattern;

use crate::IgnoreSet;
use crate::feed::{decimal, read_database};
use regex::bytes::Regex;
use std::{collections::BTreeMap, io, path::Path};

const CONTAINER_TYPES: &[&str] = &[
    "CL_TYPE_ZIP",
    "CL_TYPE_OOXML_WORD",
    "CL_TYPE_OOXML_XL",
    "CL_TYPE_OOXML_PPT",
    "CL_TYPE_RAR",
];

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Default)]
pub struct ContainerMetadata {
    zip: BTreeMap<&'static str, Vec<Rule>>,
    rar_count: usize,
}

pub(crate) struct Member<'a> {
    pub name: &'a [u8],
    pub compressed: u32,
    pub expanded: u32,
    pub crc: u32,
    pub encrypted: bool,
    pub position: usize,
}

pub(crate) struct Rule {
    name: String,
    filename: Option<Regex>,
    container: Bounds,
    compressed: Bounds,
    expanded: Bounds,
    position: Bounds,
    encrypted: Option<bool>,
    crc: Option<u32>,
}

struct Bounds(u32, u32);

impl Bounds {
    fn parse(field: &str) -> io::Result<Self> {
        if field == "*" {
            return Ok(Self(u32::MAX, u32::MAX));
        }
        let (low, high) = field.split_once('-').unwrap_or((field, field));
        Ok(Self(
            decimal(low, "metadata bound")?,
            decimal(high, "metadata bound")?,
        ))
    }

    fn legacy(field: &str) -> io::Result<Self> {
        if field == "*" {
            return Ok(Self(u32::MAX, u32::MAX));
        }
        let value = decimal(field, "legacy metadata bound")?;
        if value > i32::MAX as u32 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unqualified legacy metadata bound",
            ));
        }
        Ok(Self(value, value))
    }

    fn contains(&self, value: u64) -> bool {
        self.0 == u32::MAX
            || if self.0 == self.1 {
                value == u64::from(self.0)
            } else {
                (self.0 == 0 || u64::from(self.0) <= value)
                    && (self.1 == 0 || u64::from(self.1) >= value)
            }
    }
}

fn signature_name(source: &str, official: bool, ignores: &IgnoreSet) -> io::Result<Option<String>> {
    let base = source
        .split_once(" (Clam)")
        .map_or(source, |(name, _)| name);
    let name = if official {
        base.to_owned()
    } else {
        format!("{base}.UNOFFICIAL")
    };
    // The reference checks ignores after tokenizing the line and trimming the name.
    if ignores.matches(&name, base) {
        return Ok(None);
    }
    if base.is_empty() || base.chars().any(char::is_control) {
        return Err(invalid("unsupported empty or control-containing name"));
    }
    Ok(Some(name))
}

impl ContainerMetadata {
    pub fn load(paths: &[(&Path, bool)], flevel: u32, ignores: &IgnoreSet) -> io::Result<Self> {
        let mut result = Self::default();
        for &(path, official) in paths {
            let legacy_zip = path.extension().and_then(|ext| {
                if ext.eq_ignore_ascii_case("zmd") {
                    Some(true)
                } else if ext.eq_ignore_ascii_case("rmd") {
                    Some(false)
                } else {
                    None
                }
            });
            read_database(path, true, |line, _| match legacy_zip {
                Some(zip) => result.add_legacy(line, official, zip, ignores),
                None => result.add(line, official, flevel, ignores),
            })?;
        }
        Ok(result)
    }

    fn add(
        &mut self,
        line: &str,
        official: bool,
        flevel: u32,
        ignores: &IgnoreSet,
    ) -> io::Result<()> {
        let fields: Vec<_> = line.split(':').collect();
        if !(10..=12).contains(&fields.len()) {
            return Err(invalid("expected 10 to 12 container metadata fields"));
        }
        if let Some(min) = fields.get(10)
            && decimal(min, "minimum functionality level")? > flevel
        {
            return Ok(());
        }
        if let Some(max) = fields.get(11)
            && decimal(max, "maximum functionality level")? < flevel
        {
            return Ok(());
        }
        let Some(name) = signature_name(fields[0], official, ignores)? else {
            return Ok(());
        };
        let container_type = CONTAINER_TYPES
            .iter()
            .copied()
            .find(|&container_type| container_type == fields[1])
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported metadata container type {}", fields[1]),
                )
            })?;
        let rule = Rule {
            name,
            filename: if fields[3] == "*" {
                None
            } else {
                Some(pattern::compile(fields[3])?)
            },
            container: Bounds::parse(fields[2])?,
            compressed: Bounds::parse(fields[4])?,
            expanded: Bounds::parse(fields[5])?,
            encrypted: match fields[6] {
                "*" => None,
                "0" => Some(false),
                "1" => Some(true),
                _ => return Err(invalid("invalid metadata encryption flag")),
            },
            position: Bounds::parse(fields[7])?,
            crc: None,
        };
        self.push_rule(rule, container_type);
        Ok(())
    }

    fn add_legacy(
        &mut self,
        line: &str,
        official: bool,
        zip: bool,
        ignores: &IgnoreSet,
    ) -> io::Result<()> {
        let fields: Vec<_> = line.split(':').collect();
        if fields.len() != 9 {
            return Err(invalid("expected nine legacy container metadata fields"));
        }
        // Stock validates the numeric fields before checking name-token ignores.
        for i in [1, 3, 4, 6, 7, 8] {
            if fields[i] != "*"
                && (fields[i].is_empty() || !fields[i].bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(invalid("invalid numeric legacy metadata field"));
            }
        }
        let Some(name) = signature_name(fields[0], official, ignores)? else {
            return Ok(());
        };
        let encrypted = if fields[1] == "*" {
            None
        } else {
            match decimal(fields[1], "legacy metadata encryption flag")? {
                0 => Some(false),
                1 => Some(true),
                2 => None,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "unqualified legacy metadata encryption flag",
                    ));
                }
            }
        };
        let crc = if fields[5] == "*" {
            None
        } else {
            let text = fields[5];
            if text.is_empty()
                || text.len() > 8
                || !text.len().is_multiple_of(2)
                || !text.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(invalid("invalid legacy metadata CRC"));
            }
            let crc = u32::from_str_radix(text, 16)
                .map_err(|_| invalid("invalid legacy metadata CRC"))?;
            if crc == u32::MAX {
                return Err(invalid("invalid legacy metadata CRC"));
            }
            (crc != 0).then_some(crc)
        };
        let rule = Rule {
            name,
            filename: if fields[2] == "*" {
                None
            } else {
                Some(pattern::compile(fields[2])?)
            },
            container: Bounds::legacy("*")?,
            expanded: Bounds::legacy(fields[3])?,
            compressed: Bounds::legacy(fields[4])?,
            position: Bounds::legacy(fields[7])?,
            encrypted,
            crc,
        };
        self.push_rule(rule, if zip { "CL_TYPE_ZIP" } else { "CL_TYPE_RAR" });
        Ok(())
    }

    fn push_rule(&mut self, rule: Rule, container_type: &'static str) {
        if container_type == "CL_TYPE_RAR" {
            // The pinned Debian package has no UnRAR reader.
            self.rar_count += 1;
        } else {
            self.zip.entry(container_type).or_default().push(rule);
        }
    }

    pub fn rule_count(&self) -> usize {
        self.zip.values().map(Vec::len).sum::<usize>() + self.rar_count
    }

    /// Whether ZIP cataloging must evaluate header rules for this container type.
    pub fn has_zip(&self, container_type: &str) -> bool {
        self.zip.contains_key(container_type)
    }

    pub(crate) fn zip_rules(&self, container_type: &str) -> impl Iterator<Item = &Rule> {
        self.zip.get(container_type).into_iter().flatten().rev()
    }
}

impl Rule {
    pub(crate) fn match_name(&self, container_size: usize, member: &Member<'_>) -> Option<&str> {
        let matched = self.container.contains(container_size as u64)
            && self.compressed.contains(u64::from(member.compressed))
            && self.expanded.contains(u64::from(member.expanded))
            && self.position.contains(member.position as u64)
            && self.crc.is_none_or(|crc| crc == member.crc)
            && self
                .encrypted
                .is_none_or(|encrypted| encrypted == member.encrypted)
            && self
                .filename
                .as_ref()
                .is_none_or(|re| re.is_match(member.name));
        matched.then_some(self.name.as_str())
    }
}

#[cfg(test)]
mod tests;
