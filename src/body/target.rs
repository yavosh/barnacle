//! Target identifiers and object-relative offsets for ClamAV 1.4.3 body rules.
use std::io;
use std::ops::RangeInclusive;

mod executable;
pub(crate) use executable::{PeMetadata, pe_metadata};
mod icons;
pub(crate) use icons::{IconMetric, IconSamples};
mod version_info;
use executable::Executable;

// Stock skips virtual sections and caps the bytes hashed by cli_hashsect.
const PE_SECTION_HASH_SIZES: RangeInclusive<usize> = 1..=(1 << 30);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Target {
    Generic = 0,
    Pe = 1,
    Ole2 = 2,
    Html = 3,
    Mail = 4,
    Graphics = 5,
    Elf = 6,
    Ascii = 7,
    MachO = 9,
    Pdf = 10,
    Flash = 11,
    Java = 12,
    Internal = 13,
    Other = 14,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn decimal(value: &str) -> io::Result<u32> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(format!(
            "expected unsigned decimal number: {value}"
        )));
    }
    value
        .parse()
        .map_err(|_| invalid(format!("number exceeds 32 bits: {value}")))
}

impl Target {
    pub fn id(self) -> u8 {
        self as u8
    }

    pub fn parse(id: &str) -> io::Result<Self> {
        match decimal(id)? {
            0 => Ok(Self::Generic),
            1 => Ok(Self::Pe),
            2 => Ok(Self::Ole2),
            3 => Ok(Self::Html),
            4 => Ok(Self::Mail),
            5 => Ok(Self::Graphics),
            6 => Ok(Self::Elf),
            7 => Ok(Self::Ascii),
            9 => Ok(Self::MachO),
            10 => Ok(Self::Pdf),
            11 => Ok(Self::Flash),
            12 => Ok(Self::Java),
            13 => Ok(Self::Internal),
            14 => Ok(Self::Other),
            _ => Err(invalid(format!("unsupported signature target: {id}"))),
        }
    }

    pub(super) fn executable(self) -> bool {
        matches!(self, Self::Pe | Self::Elf | Self::MachO)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Base {
    Any,
    Absolute,
    End,
    EntryPlus,
    EntryMinus,
    LastSection,
    Section(u32),
    EntireSection(u32),
    VersionInfo,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Offset {
    base: Base,
    displacement: u32,
    shift: u32,
}

impl Offset {
    pub(super) fn is_version_info(&self) -> bool {
        self.base == Base::VersionInfo
    }

    pub(super) fn is_any(&self) -> bool {
        self.base == Base::Any
    }

    pub(super) fn has_shift(&self) -> bool {
        self.shift != 0 || matches!(self.base, Base::EntireSection(_))
    }

    pub(super) fn is_relative(&self) -> bool {
        !matches!(self.base, Base::Any | Base::Absolute)
    }

    pub fn parse(text: &str, target: Target) -> io::Result<Self> {
        if text.len() > 64 {
            return Err(invalid("offset exceeds 64 bytes"));
        }
        if text == "*" {
            return Ok(Self {
                base: Base::Any,
                displacement: 0,
                shift: 0,
            });
        }
        let (position, shift) = match text.split_once(',') {
            Some((position, shift)) => (position, decimal(shift)?),
            None => (text, 0),
        };
        let (base, displacement) = if position == "VI" {
            if !target.executable() {
                return Err(invalid("VI requires an executable target"));
            }
            (Base::VersionInfo, 0)
        } else if let Some(n) = position.strip_prefix("EOF-") {
            (Base::End, decimal(n)?)
        } else if position.starts_with(['E', 'S']) {
            if !target.executable() {
                return Err(invalid(format!(
                    "executable offset on target {}: {text}",
                    target.id()
                )));
            }
            if let Some(n) = position.strip_prefix("EP+") {
                (Base::EntryPlus, decimal(n)?)
            } else if let Some(n) = position.strip_prefix("EP-") {
                (Base::EntryMinus, decimal(n)?)
            } else if let Some(n) = position.strip_prefix("SL+") {
                (Base::LastSection, decimal(n)?)
            } else if let Some(n) = position.strip_prefix("SE") {
                (Base::EntireSection(decimal(n)?), 0)
            } else if let Some((index, displacement)) =
                position.strip_prefix('S').and_then(|s| s.split_once('+'))
            {
                (Base::Section(decimal(index)?), decimal(displacement)?)
            } else {
                return Err(invalid(format!("unsupported offset: {text}")));
            }
        } else {
            (Base::Absolute, decimal(position)?)
        };
        Ok(Self {
            base,
            displacement,
            shift,
        })
    }
}

/// Describes one raw, extracted, or normalized object. Offset zero belongs to that object.
#[derive(Clone, Debug)]
pub struct ObjectContext {
    target: Target,
    exe: Option<Executable>,
}

impl ObjectContext {
    pub(crate) fn icon_metrics(
        &self,
        bytes: &[u8],
        max_icons: usize,
        check: &mut impl FnMut() -> io::Result<()>,
    ) -> io::Result<icons::IconSamples> {
        if self.target == Target::Pe
            && let Some(exe) = &self.exe
        {
            icons::metrics(bytes, &exe.sections, max_icons, check)
        } else {
            Ok(icons::IconSamples::default())
        }
    }

    /// Infer raw targets with unambiguous header markers from the pinned built-in file types.
    /// Target 7 applies to a normalized ASCII object. Raw text only selects generic rules.
    pub fn raw(bytes: &[u8]) -> Self {
        use Target::*;
        let target = match bytes {
            [b'M', b'Z', ..] => Pe,
            [0x7f, b'E', b'L', b'F', ..] => Elf,
            [0xce | 0xcf, 0xfa, 0xed, 0xfe, ..] | [0xfe, 0xed, 0xfa, 0xce | 0xcf, ..] => MachO,
            [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0..=31, ..] => MachO,
            [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 32..=63, ..] => Java,
            [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, ..] => Ole2,
            [b'%', b'P', b'D', b'F', b'-', ..] => Pdf,
            [b'F' | b'C' | b'Z', b'W', b'S', ..] => Flash,
            [b'B', b'M', ..]
            | [b'G', b'I', b'F', ..]
            | [0x89, b'P', b'N', b'G', ..]
            | [0xff, 0xd8, 0xff, ..]
            | [b'I', b'I', 42, 0, ..]
            | [b'M', b'M', ..]
            | [0, 0, 0, 12, b'j', b'P', 32, 32, 13, 10, 0x87, 10, ..] => Graphics,
            _ if bytes.starts_with(b"From ")
                || bytes.starts_with(b"Received: ")
                || bytes.starts_with(b"From: ") =>
            {
                Mail
            }
            _ => Generic,
        };
        Self::typed(target, bytes)
    }

    /// Use the type supplied by the caller that produced this object's bytes.
    pub fn typed(target: Target, bytes: &[u8]) -> Self {
        let exe = match target {
            Target::Pe => executable::pe(bytes),
            Target::Elf => executable::elf(bytes),
            Target::MachO => executable::macho(bytes),
            _ => None,
        };
        Self { target, exe }
    }

    pub fn target(&self) -> Target {
        self.target
    }

    pub fn is_valid_pe(&self) -> bool {
        self.target == Target::Pe && self.exe.is_some()
    }

    pub(crate) fn has_entry(&self) -> bool {
        self.exe.as_ref().is_some_and(|layout| layout.entry != 0)
    }

    pub(crate) fn has_executable_layout(&self) -> bool {
        self.exe.is_some()
    }

    pub(super) fn executable_metadata(&self) -> Option<(usize, usize)> {
        let executable = self.exe.as_ref()?;
        Some((executable.entry, executable.sections.len()))
    }

    pub(crate) fn pe_overlay(&self) -> Option<usize> {
        self.exe.as_ref()?.pe_overlay
    }

    pub(crate) fn last_section_entry(&self) -> Option<usize> {
        let layout = self.exe.as_ref()?;
        let last = &layout.sections[usize::from(layout.last_pe_section?)];
        (last.raw == layout.entry).then_some(layout.entry)
    }

    pub(crate) fn entry_in_last_pe_section(&self, length: usize) -> Option<usize> {
        let layout = self.exe.as_ref()?;
        let last = &layout.sections[usize::from(layout.last_pe_section?)];
        let offset = layout.entry.checked_sub(last.raw)?;
        (last.size.checked_sub(offset)? >= length).then_some(layout.entry)
    }

    /// Table index, mapped offset and size of the last section in a multi-section PE.
    pub(crate) fn last_pe_section(&self) -> Option<(usize, usize, usize)> {
        let layout = self.exe.as_ref()?;
        let index = usize::from(layout.last_pe_section?);
        let last = &layout.sections[index];
        layout
            .multiple_pe_sections
            .then_some((index, last.raw, last.size))
    }

    pub(crate) fn pe_sections<'a>(&self, bytes: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
        self.exe
            .iter()
            .filter(|_| self.target == Target::Pe)
            .flat_map(|exe| &exe.sections)
            .filter(|section| PE_SECTION_HASH_SIZES.contains(&section.size))
            .filter_map(move |section| bytes.get(section.raw..)?.get(..section.size))
    }

    pub fn accepts(&self, target: Target) -> bool {
        target == Target::Generic || target == self.target
    }

    pub(super) fn version_keys(
        &self,
        bytes: &[u8],
        check: &mut impl FnMut() -> io::Result<()>,
    ) -> io::Result<Vec<usize>> {
        if let Some(exe) = &self.exe
            && self.target == Target::Pe
        {
            return version_info::keys(bytes, &exe.sections, check);
        }
        Ok(Vec::new())
    }

    /// Inclusive range of eligible pattern starts, clipped to the object.
    pub fn offset_range(&self, offset: &Offset, size: usize) -> Option<RangeInclusive<usize>> {
        let n = offset.displacement as usize;
        let mut shift = offset.shift as usize;
        let exe = self.exe.as_ref();
        let start = match offset.base {
            // VI is a disjoint set of resource string keys, not an interval.
            Base::VersionInfo => return None,
            Base::Any => return Some(0..=size),
            Base::Absolute => n,
            Base::End if self.target.executable() && exe.is_none() => return None,
            Base::End => size.checked_sub(n)?,
            Base::EntryPlus => exe?.entry.checked_add(n)?,
            Base::EntryMinus => exe?.entry.checked_sub(n)?,
            Base::LastSection => exe?.sections.last()?.raw.checked_add(n)?,
            Base::Section(i) => exe?.sections.get(i as usize)?.raw.checked_add(n)?,
            Base::EntireSection(i) => {
                let sec = exe?.sections.get(i as usize)?;
                // cli_caloff includes raw + raw_size + MaxShift as the last start.
                shift = shift.checked_add(sec.size)?;
                sec.raw
            }
        };
        (start <= size).then(|| start..=start.saturating_add(shift).min(size))
    }
}

#[cfg(test)]
mod tests {
    use super::PE_SECTION_HASH_SIZES;

    #[test]
    fn section_hash_size_limit_matches_stock() {
        let gibibyte = 1024 * 1024 * 1024;
        assert!(!PE_SECTION_HASH_SIZES.contains(&0));
        assert!(PE_SECTION_HASH_SIZES.contains(&1));
        assert!(PE_SECTION_HASH_SIZES.contains(&gibibyte));
        assert!(!PE_SECTION_HASH_SIZES.contains(&(gibibyte + 1)));
    }
}
