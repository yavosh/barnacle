//! Fixed-offset local file and partition type signatures.

use super::{
    ChildSink, archive,
    classify::{FileType, Parser},
    office, partition, text, xml,
};
use crate::{
    body::{ObjectContext, Target, known_file_type},
    feed::{decimal, decode_hex, read_database},
};
use std::{io, path::Path};

#[derive(Default)]
pub struct FileMagic {
    files: Vec<Rule>,
    partitions: Vec<Rule>,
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
            | "CL_TYPE_RIFF" => (Target::Generic, Parser::Raw),
            "CL_TYPE_JAVA" => (Target::Java, Parser::Raw),
            "CL_TYPE_GRAPHICS" => (Target::Graphics, Parser::Image),
            "CL_TYPE_ZIP" | "CL_TYPE_OOXML_WORD" | "CL_TYPE_OOXML_PPT" | "CL_TYPE_OOXML_XL"
            | "CL_TYPE_OOXML_HWP" => (Target::Generic, Parser::Zip),
            "CL_TYPE_APM" | "CL_TYPE_GPT" => (Target::Generic, Parser::PartitionMap(name)),
            "CL_TYPE_PART_ANY" => (Target::Generic, Parser::Partition),
            "CL_TYPE_PART_HFSPLUS" => (Target::Generic, Parser::HfsPlus),
            "CL_TYPE_PDF" => (Target::Pdf, Parser::Pdf),
            "CL_TYPE_MSEXE" => (Target::Pe, Parser::Pe),
            "CL_TYPE_MSOLE2" => (Target::Ole2, Parser::Ole2),
            "CL_TYPE_SWF" => (Target::Flash, Parser::Swf),
            "CL_TYPE_RTF" => (Target::Generic, Parser::Rtf),
            "CL_TYPE_TNEF" => (Target::Generic, Parser::Tnef),
            "CL_TYPE_UUENCODED" => (Target::Generic, Parser::Uuencoded),
            "CL_TYPE_MAIL" => (Target::Mail, Parser::Mail),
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
                    format!("unsupported fixed file type destination {name}"),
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
        FileType {
            name: self.name,
            context: ObjectContext::typed(self.target, bytes),
            parser: self.parser,
        }
    }
}

impl FileMagic {
    pub fn load(paths: &[&Path], flevel: u32) -> io::Result<Self> {
        let mut table = Self::default();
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
            let before = table.files.len() + table.partitions.len();
            read_database(path, false, |line, _| table.add(line, flevel))?;
            if table.files.len() + table.partitions.len() == before {
                return Err(invalid(&format!(
                    "{}: no eligible file type rules",
                    path.display()
                )));
            }
        }
        Ok(table)
    }

    fn add(&mut self, line: &str, flevel: u32) -> io::Result<()> {
        let fields: Vec<_> = line.split(':').collect();
        if !(6..=8).contains(&fields.len()) {
            return Err(invalid("expected 6 to 8 file type fields"));
        }
        if let Some(min) = fields.get(6)
            && decimal(min, "minimum functionality level")? > flevel
        {
            return Ok(());
        }
        if let Some(max) = fields.get(7)
            && decimal(max, "maximum functionality level")? < flevel
        {
            return Ok(());
        }
        known_file_type(fields[4]).ok_or_else(|| invalid("unknown required file type"))?;
        let name =
            known_file_type(fields[5]).ok_or_else(|| invalid("unknown destination file type"))?;
        let mode = decimal(fields[0], "file type mode")?;
        let rules = match mode {
            0 => &mut self.files,
            4 => &mut self.partitions,
            1 => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported file type mode {mode}"),
                ));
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

    pub(super) fn classify(
        &self,
        bytes: &[u8],
        is_partition: bool,
        sink: &mut dyn ChildSink,
    ) -> io::Result<FileType> {
        let (rules, window) = if is_partition {
            if !self.replaces_files()
                && matches!(bytes.get(1024..1028), Some(b"H+\x00\x04" | b"HX\x00\x05"))
            {
                return Ok(Destination::new("CL_TYPE_PART_HFSPLUS")?.classify(bytes));
            }
            (&self.partitions, 1028)
        } else {
            (&self.files, 1024)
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
        Ok(kind.classify(bytes))
    }
}

#[cfg(test)]
mod tests;
