//! File and partition type signatures from one database generation.

use super::{
    ChildSink, InputKind, archive,
    classify::{FileType, Parser},
    office, partition, text, xml,
};
use crate::{
    body::{BodyIndex, LogicalIndex, ObjectContext, Target, known_file_type},
    feed::{decimal, decode_hex, read_database},
};
use std::{io, path::Path};

mod patterns;
pub(super) use patterns::{RawTypeScan, RawTypes};

/// Generic raw AC windows affected by configured file type rules.
pub trait RawPatternOrder {
    fn overlap(&self) -> usize;
    fn cutoff(
        &self,
        base: usize,
        check: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<Option<usize>>;
}

#[derive(Default)]
pub struct FileMagic {
    files: Vec<Rule>,
    partitions: Vec<Rule>,
    patterns: Option<patterns::Patterns>,
    matcher_overlap: [usize; Target::Other as usize + 1],
}

struct Rule {
    offset: usize,
    magic: Box<[u8]>,
    destination: Destination,
}

#[derive(Clone, Copy)]
struct Destination {
    name: &'static str,
    target: Target,
    parser: Parser,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl Destination {
    fn new(name: &'static str) -> io::Result<Self> {
        let (target, parser) = match name {
            "CL_TYPE_TEXT_ASCII"
            | "CL_TYPE_TEXT_UTF8"
            | "CL_TYPE_TEXT_UTF16LE"
            | "CL_TYPE_TEXT_UTF16BE" => (Target::Generic, Parser::Text),
            "CL_TYPE_BINARY_DATA"
            | "CL_TYPE_PYTHON_COMPILED"
            | "CL_TYPE_IGNORED"
            | "CL_TYPE_MBR"
            | "CL_TYPE_SFX"
            | "CL_TYPE_ZIPSFX"
            | "CL_TYPE_RARSFX"
            | "CL_TYPE_7ZSFX"
            | "CL_TYPE_CABSFX"
            | "CL_TYPE_ARJSFX"
            | "CL_TYPE_EGGSFX"
            | "CL_TYPE_ISHIELD_MSI"
            | "CL_TYPE_ISO9660"
            | "CL_TYPE_UDF"
            | "CL_TYPE_DMG"
            | "CL_TYPE_LNK"
            | "CL_TYPE_PS"
            | "CL_TYPE_RIFF" => (Target::Generic, Parser::Raw),
            "CL_TYPE_JAVA" => (Target::Java, Parser::Raw),
            "CL_TYPE_INTERNAL" => (Target::Internal, Parser::Raw),
            "CL_TYPE_GRAPHICS" | "CL_TYPE_GIF" | "CL_TYPE_PNG" | "CL_TYPE_JPEG"
            | "CL_TYPE_TIFF" => (Target::Graphics, Parser::Image),
            "CL_TYPE_MACHO_UNIBIN" => (Target::MachO, Parser::UniversalMachO),
            "CL_TYPE_MACHO" => (Target::MachO, Parser::ThinMachO),
            "CL_TYPE_ELF" => (Target::Elf, Parser::Elf { has_layout: false }),
            "CL_TYPE_SIS" | "CL_TYPE_LHA_LZH" | "CL_TYPE_ALZ" | "CL_TYPE_XAR" | "CL_TYPE_BZ"
            | "CL_TYPE_MSCHM" | "CL_TYPE_EGG" | "CL_TYPE_ARJ" | "CL_TYPE_GZ" | "CL_TYPE_7Z"
            | "CL_TYPE_CPIO_NEWC" | "CL_TYPE_CPIO_OLD" | "CL_TYPE_CPIO_ODC"
            | "CL_TYPE_CPIO_CRC" | "CL_TYPE_RAR" | "CL_TYPE_MSCAB" | "CL_TYPE_BINHEX"
            | "CL_TYPE_MSSZDD" | "CL_TYPE_XZ" => (Target::Generic, Parser::TypedArchive(name)),
            "CL_TYPE_NULSFT" => (Target::Generic, Parser::Nsis),
            "CL_TYPE_AUTOIT" => (Target::Generic, Parser::AutoIt),
            "CL_TYPE_ZIP" | "CL_TYPE_OOXML_WORD" | "CL_TYPE_OOXML_PPT" | "CL_TYPE_OOXML_XL"
            | "CL_TYPE_OOXML_HWP" => (Target::Generic, Parser::Zip),
            "CL_TYPE_APM" | "CL_TYPE_GPT" => (Target::Generic, Parser::PartitionMap(name)),
            "CL_TYPE_PART_ANY" => (Target::Generic, Parser::Partition),
            "CL_TYPE_PART_HFSPLUS" => (Target::Generic, Parser::HfsPlus),
            "CL_TYPE_PDF" => (Target::Pdf, Parser::Pdf),
            "CL_TYPE_MSEXE" => (Target::Pe, Parser::Pe),
            "CL_TYPE_MSOLE2" => (Target::Ole2, Parser::Ole2),
            "CL_TYPE_HWPOLE2" => (Target::Generic, Parser::HwpOle2),
            "CL_TYPE_HWP3" => (Target::Generic, Parser::Hwp3),
            "CL_TYPE_ONENOTE" => (Target::Generic, Parser::OneNote),
            "CL_TYPE_SWF" => (Target::Flash, Parser::Swf),
            "CL_TYPE_RTF" => (Target::Generic, Parser::Rtf),
            "CL_TYPE_TNEF" => (Target::Generic, Parser::Tnef),
            "CL_TYPE_UUENCODED" => (Target::Generic, Parser::Uuencoded),
            "CL_TYPE_CRYPTFF" => (Target::Generic, Parser::CryptFf),
            "CL_TYPE_SCRENC" => (Target::Generic, Parser::ScriptEncoded),
            "CL_TYPE_MAIL" => (Target::Mail, Parser::Mail),
            "CL_TYPE_MHTML" => (Target::Generic, Parser::Mail),
            "CL_TYPE_SCRIPT" => (Target::Generic, Parser::Script),
            "CL_TYPE_HTML" => (Target::Html, Parser::Html { big_endian: false }),
            "CL_TYPE_HTML_UTF16" => (Target::Generic, Parser::Utf16Html),
            "CL_TYPE_XDP" => (Target::Generic, Parser::Xdp),
            "CL_TYPE_XML_WORD" => (Target::Generic, Parser::Xml(xml::Format::Word)),
            "CL_TYPE_XML_XL" => (Target::Generic, Parser::Xml(xml::Format::Excel)),
            "CL_TYPE_XML_HWP" => (Target::Generic, Parser::Xml(xml::Format::Hwp)),
            "CL_TYPE_POSIX_TAR" | "CL_TYPE_OLD_TAR" => (
                Target::Generic,
                Parser::Tar {
                    posix: name == "CL_TYPE_POSIX_TAR",
                },
            ),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported file type destination {name}"),
                ));
            }
        };
        Ok(Self {
            name,
            target,
            parser,
        })
    }

    fn classify(self, bytes: &[u8]) -> FileType {
        let context = ObjectContext::typed(self.target, bytes);
        let parser = match self.parser {
            Parser::UniversalMachO if !super::macho::recognized(bytes) => Parser::Raw,
            Parser::ThinMachO if !context.has_executable_layout() => Parser::None,
            Parser::Elf { .. } => Parser::Elf {
                has_layout: context.has_executable_layout(),
            },
            parser => parser,
        };
        FileType {
            name: self.name,
            context,
            parser,
        }
    }
}

impl FileMagic {
    pub fn load(paths: &[&Path], flevel: u32) -> io::Result<Self> {
        let mut table = Self::default();
        let mut definitions = Vec::new();
        for &path in paths {
            if !path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("ftm"))
            {
                return Err(invalid(&format!(
                    "{}: expected a file type database",
                    path.display()
                )));
            }
            let before = table.files.len() + table.partitions.len() + definitions.len();
            read_database(path, false, |line, _| {
                table.add(line, flevel, &mut definitions)
            })?;
            if table.files.len() + table.partitions.len() + definitions.len() == before {
                return Err(invalid(&format!(
                    "{}: no eligible file type rules",
                    path.display()
                )));
            }
        }
        if !definitions.is_empty() {
            table.patterns = Some(patterns::Patterns::build(definitions)?);
        }
        Ok(table)
    }

    fn add(
        &mut self,
        line: &str,
        flevel: u32,
        definitions: &mut Vec<patterns::Definition>,
    ) -> io::Result<()> {
        let fields: Vec<_> = line.split(':').collect();
        if !(6..=8).contains(&fields.len()) {
            return Err(invalid("expected 6 to 8 file type fields"));
        }
        // The pinned loader reads an empty version field as zero.
        let level = |value: &str, label: &str| match value {
            "" => Ok(0),
            _ => decimal(value, label),
        };
        if let Some(min) = fields.get(6)
            && level(min, "minimum functionality level")? > flevel
        {
            return Ok(());
        }
        if let Some(max) = fields.get(7)
            && level(max, "maximum functionality level")? < flevel
        {
            return Ok(());
        }
        let required =
            known_file_type(fields[4]).ok_or_else(|| invalid("unknown required file type"))?;
        let name =
            known_file_type(fields[5]).ok_or_else(|| invalid("unknown destination file type"))?;
        let mode = decimal(fields[0], "file type mode")?;
        let rules = match mode {
            0 => &mut self.files,
            4 => &mut self.partitions,
            1 => {
                definitions.push(patterns::Definition::compile(
                    required, name, fields[1], fields[2],
                )?);
                return Ok(());
            }
            // Stock discards modes it does not recognize.
            _ => return Ok(()),
        };
        if mode == 4
            && !matches!(
                name,
                "CL_TYPE_PART_ANY"
                    | "CL_TYPE_PART_HFSPLUS"
                    | "CL_TYPE_IGNORED"
                    | "CL_TYPE_GRAPHICS"
                    | "CL_TYPE_JAVA"
            )
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported partition type destination {name}"),
            ));
        }
        let offset = decimal(fields[1], "file type offset")? as usize;
        let mut magic = vec![0; fields[2].len() / 2];
        decode_hex(fields[2], &mut magic)?;
        rules.push(Rule {
            offset,
            magic: magic.into(),
            destination: Destination::new(name)?,
        });
        Ok(())
    }

    pub(super) fn replaces_files(&self) -> bool {
        !self.files.is_empty()
    }

    /// An eligible file requires raw pattern matching when this table contains patterns.
    pub fn has_patterns(&self) -> bool {
        self.patterns.is_some()
    }

    /// Include the applicable body matcher roots in the raw scan window overlap.
    pub fn set_matcher_windows(&mut self, body: &BodyIndex, logical: &LogicalIndex) {
        for (target, span) in body.window_overlaps().chain(logical.window_overlaps()) {
            let overlap = &mut self.matcher_overlap[target as usize];
            *overlap = (*overlap).max(span);
        }
    }

    pub(super) fn raw_scan<'a>(
        &'a self,
        bytes: &'a [u8],
        file_type: &'a FileType,
        max_files: usize,
    ) -> io::Result<Option<RawTypeScan<'a>>> {
        self.patterns
            .as_ref()
            .map(|patterns| {
                let target = file_type.context.target() as usize;
                // The pinned built-in image pattern spans 32 bytes.
                let builtin_overlap = if self.replaces_files() { 0 } else { 32 };
                let overlap = builtin_overlap
                    .max(self.matcher_overlap[0])
                    .max(self.matcher_overlap[target]);
                patterns.raw_scan(
                    bytes,
                    file_type.name,
                    &file_type.context,
                    overlap,
                    max_files,
                )
            })
            .transpose()
    }

    pub(super) fn classify(
        &self,
        bytes: &[u8],
        input_kind: InputKind,
        sink: &mut dyn ChildSink,
    ) -> io::Result<FileType> {
        let is_partition = input_kind == InputKind::Partition;
        if !is_partition && !self.replaces_files() {
            let builtin = FileType::classify(bytes, input_kind, sink)?;
            if let Some(patterns) = &self.patterns
                && let Some(prior) = builtin_pattern_input(bytes, &builtin)
                && let Some(hit) = patterns.initial(bytes, prior, &mut || sink.check())?
            {
                let kind = hit.destination;
                let local_rank = patterns::rank(kind.name);
                let builtin_rank = patterns::rank(builtin.name);
                let ordered = hit.trigger.zip(builtin_trigger(bytes, builtin.name));
                let local_sfx = local_rank.is_some_and(|rank| rank >= patterns::SFX_RANK);
                let builtin_sfx = builtin_rank.is_some_and(|rank| rank >= patterns::SFX_RANK);
                let later = ordered.is_some_and(|(local, stock)| local > stock);
                let override_by_order = (kind.name == "CL_TYPE_MSEXE" || local_sfx) && later;
                let outranks = local_rank > builtin_rank
                    && (!(local_sfx && builtin_sfx) || ordered.is_none() || later);
                if patterns::deferred(kind.name) {
                    // Stock defers the winning embedded type. It does not retry
                    // the runner-up from the same header.
                    if builtin.name != prior
                        && builtin.name != "CL_TYPE_HTML_UTF16"
                        && (override_by_order
                            || builtin_rank.is_some_and(|rank| rank < patterns::SFX_RANK))
                    {
                        return Ok(Destination::new(prior)?.classify(bytes));
                    }
                } else if kind.name == "CL_TYPE_IGNORED"
                    || patterns::provisional(builtin.name)
                    || override_by_order
                    || (builtin.name == "CL_TYPE_HTML_UTF16" && hit.trigger.is_some())
                    || outranks
                {
                    return Ok(kind.classify(bytes));
                }
            }
            return Ok(builtin);
        }
        let (rules, window) = if is_partition {
            if !self.replaces_files()
                && matches!(bytes.get(1024..1028), Some(b"H+\x00\x04" | b"HX\x00\x05"))
            {
                return Ok(Destination::new("CL_TYPE_PART_HFSPLUS")?.classify(bytes));
            }
            (&self.partitions, 1028)
        } else {
            (&self.files, patterns::HEADER_SIZE)
        };
        let head = &bytes[..bytes.len().min(window)];
        let mut selected = None;
        for (i, rule) in rules.iter().rev().enumerate() {
            if i % 32 == 0 {
                sink.check()?;
            }
            if head
                .get(rule.offset..)
                .is_some_and(|suffix| suffix.starts_with(&rule.magic))
            {
                selected = Some(rule.destination);
                break;
            }
        }
        if is_partition {
            return Ok(selected
                .unwrap_or(Destination::new("CL_TYPE_PART_ANY")?)
                .classify(bytes));
        }
        let mut kind = match selected {
            Some(kind) => kind,
            None => Destination::new(text::file_type(head))?,
        };
        match kind.name {
            "CL_TYPE_BINARY_DATA" => {
                if let Some(name) = archive::structural_tar(head) {
                    kind = Destination::new(name)?;
                }
            }
            "CL_TYPE_ZIP" => kind.name = office::classify(bytes, sink)?,
            "CL_TYPE_MBR" => {
                kind =
                    Destination::new(partition::fixed_mbr(bytes).unwrap_or("CL_TYPE_BINARY_DATA"))?
            }
            _ => (),
        }
        if patterns::provisional(kind.name)
            && let Some(patterns) = &self.patterns
            && let Some(found) = patterns.initial(head, kind.name, &mut || sink.check())?
            && !patterns::deferred(found.destination.name)
        {
            kind = found.destination;
        }
        Ok(kind.classify(bytes))
    }
}

fn builtin_pattern_input(bytes: &[u8], builtin: &FileType) -> Option<&'static str> {
    // The current built-in classifier also recognizes pattern types. Their
    // header evidence must still compete with a configured mode 1 rule.
    let head = &bytes[..bytes.len().min(patterns::HEADER_SIZE)];
    let possible = match builtin.name {
        "CL_TYPE_PDF" => !head.starts_with(b"%PDF-"),
        "CL_TYPE_MSEXE" => !head.starts_with(b"MZ"),
        "CL_TYPE_MAIL" => !text::fixed_mail_header(head),
        "CL_TYPE_AUTOIT"
        | "CL_TYPE_APM"
        | "CL_TYPE_SIS"
        | "CL_TYPE_LHA_LZH"
        | "CL_TYPE_HTML"
        | "CL_TYPE_HTML_UTF16"
        | "CL_TYPE_MACHO_UNIBIN"
        | "CL_TYPE_JAVA"
        | "CL_TYPE_XDP"
        | "CL_TYPE_XML_WORD"
        | "CL_TYPE_XML_XL"
        | "CL_TYPE_XML_HWP" => true,
        name => patterns::provisional(name),
    };
    possible.then(|| text::file_type(head))
}

fn builtin_trigger(bytes: &[u8], name: &str) -> Option<usize> {
    let head = &bytes[..bytes.len().min(patterns::HEADER_SIZE)];
    match name {
        "CL_TYPE_HTML" => text::last_html_type_trigger(head),
        "CL_TYPE_XDP" => head
            .windows(super::xdp::MAGIC.len())
            .rposition(|window| window == super::xdp::MAGIC)
            .map(|at| at + 3),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
