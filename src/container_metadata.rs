//! Container metadata signatures for the pinned ClamAV database format.

pub(crate) mod pattern;

use crate::IgnoreSet;
use crate::feed::{decimal, read_database};
use regex::bytes::Regex;
use std::{io, path::Path};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Default)]
pub struct ContainerMetadata {
    zip: Vec<Rule>,
    rar_count: usize,
}

pub(crate) struct Member<'a> {
    pub name: &'a [u8],
    pub compressed: u32,
    pub expanded: u32,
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

impl ContainerMetadata {
    pub fn load(paths: &[(&Path, bool)], flevel: u32, ignores: &IgnoreSet) -> io::Result<Self> {
        let mut result = Self::default();
        for &(path, official) in paths {
            read_database(path, true, |line, _| {
                result.add(line, official, flevel, ignores)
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
        let base = fields[0]
            .split_once(" (Clam)")
            .map_or(fields[0], |(name, _)| name);
        let name = if official {
            base.to_owned()
        } else {
            format!("{base}.UNOFFICIAL")
        };
        // The reference checks ignores after tokenizing the line and trimming the name.
        if ignores.matches(&name, base) {
            return Ok(());
        }
        if base.is_empty() || base.chars().any(char::is_control) {
            return Err(invalid("unsupported empty or control-containing name"));
        }
        if !matches!(fields[1], "CL_TYPE_ZIP" | "CL_TYPE_RAR") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported metadata container type {}", fields[1]),
            ));
        }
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
        };
        if fields[1] == "CL_TYPE_ZIP" {
            self.zip.push(rule);
        } else {
            // The pinned Debian package has no UnRAR reader.
            self.rar_count += 1;
        }
        Ok(())
    }

    pub fn rule_count(&self) -> usize {
        self.zip.len() + self.rar_count
    }

    pub(crate) fn has_zip(&self) -> bool {
        !self.zip.is_empty()
    }

    pub(crate) fn zip_rules(&self) -> impl Iterator<Item = &Rule> {
        self.zip.iter().rev()
    }
}

impl Rule {
    pub(crate) fn match_name(&self, container_size: usize, member: &Member<'_>) -> Option<&str> {
        let matched = self.container.contains(container_size as u64)
            && self.compressed.contains(u64::from(member.compressed))
            && self.expanded.contains(u64::from(member.expanded))
            && self.position.contains(member.position as u64)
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
