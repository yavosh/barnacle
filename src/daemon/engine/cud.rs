//! Load standard unsigned local databases without using the signed archive path.
use super::{Source, cvd, invalid};
use barnacle::PINNED_FLEVEL;
use flate2::read::MultiGzDecoder;
use md5::Md5;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

const HEADER_BYTES: usize = 512;
const MAX_ARCHIVE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EXPANDED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_COPYING_BYTES: u64 = 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

#[derive(PartialEq, Eq)]
struct Header<'a> {
    date: &'a str,
    version: u32,
    signatures: u32,
    functionality: u32,
    builder: &'a str,
    timestamp: u64,
}

impl<'a> Header<'a> {
    fn parse(line: &'a str, payload_md5: Option<&[u8]>) -> io::Result<Self> {
        if !line.bytes().all(|byte| (b' '..=b'~').contains(&byte)) {
            return Err(invalid("invalid local CUD header text"));
        }
        let fields: Vec<_> = line.split(':').collect();
        let [
            "ClamAV-VDB",
            date,
            version,
            signatures,
            functionality,
            md5,
            "X",
            builder,
            timestamp,
        ] = fields.as_slice()
        else {
            return Err(invalid("expected standard unsigned CUD header"));
        };
        if date.is_empty() || builder.is_empty() {
            return Err(invalid("missing local CUD date or builder"));
        }
        match payload_md5 {
            Some(digest) if md5.eq_ignore_ascii_case(&cvd::hex(digest)) => {}
            None if *md5 == "X" => {}
            _ => return Err(invalid("local CUD payload or manifest checksum differs")),
        }
        Ok(Self {
            date,
            version: number(version)?,
            signatures: number(signatures)?,
            functionality: number(functionality)?,
            builder,
            timestamp: number(timestamp)?,
        })
    }
}

fn number<T: std::str::FromStr>(value: &str) -> io::Result<T> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid("invalid local CUD numeric field"));
    }
    value
        .parse()
        .map_err(|_| invalid("invalid local CUD numeric field"))
}

fn local_stem(path: &Path) -> io::Result<&str> {
    let stem = path
        .file_stem()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    if stem.is_empty()
        || stem.len() > 31
        || matches!(stem, "." | "..")
        || !stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
        || ["main", "daily", "bytecode"]
            .iter()
            .any(|name| stem.eq_ignore_ascii_case(name))
    {
        return Err(invalid("unsupported local CUD name"));
    }
    Ok(stem)
}

pub(super) fn extract(
    source: &Source,
    directory: &Path,
    paths: &mut Vec<(PathBuf, bool)>,
) -> io::Result<String> {
    let located = |error: io::Error| {
        io::Error::new(error.kind(), format!("{}: {error}", source.path.display()))
    };
    load(source, directory, paths).map_err(located)
}

fn load(source: &Source, directory: &Path, paths: &mut Vec<(PathBuf, bool)>) -> io::Result<String> {
    let stem = local_stem(&source.path)?;
    if !(HEADER_BYTES as u64 + 2..=MAX_ARCHIVE_BYTES).contains(&source.length) {
        return Err(invalid("local CUD size outside the supported range"));
    }
    // Copy the complete bounded local source before interpreting it.
    let mut bytes = Vec::with_capacity(source.length as usize);
    source.copy_into(&mut bytes)?;
    let (header, payload) = bytes.split_at(HEADER_BYTES);
    if !payload.starts_with(&[0x1f, 0x8b]) {
        return Err(invalid("expected gzip payload in local CUD"));
    }
    let text = std::str::from_utf8(header).map_err(|_| invalid("invalid local CUD header"))?;
    let outer = Header::parse(text.trim_end_matches(' '), Some(&Md5::digest(payload)))?;
    if outer.functionality > PINNED_FLEVEL {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "local CUD functionality level exceeds pinned engine",
        ));
    }
    fs::create_dir(directory)?;
    let mut input = MultiGzDecoder::new(payload).take(MAX_EXPANDED_BYTES + 1);
    let mut extracted = read_members(&mut input, stem, &outer, directory)?;
    if input.limit() <= 1 {
        return Err(invalid("local CUD exceeds expanded size limit"));
    }
    // Only publish validated local members, never official signatures.
    paths.append(&mut extracted);
    Ok(format!(
        "{} version={} flevel={} sha256={}",
        source
            .path
            .file_name()
            .expect("source name")
            .to_string_lossy(),
        outer.version,
        outer.functionality,
        cvd::hex(&Sha256::digest(&bytes)),
    ))
}

fn read_members(
    input: &mut dyn Read,
    stem: &str,
    outer: &Header<'_>,
    directory: &Path,
) -> io::Result<Vec<(PathBuf, bool)>> {
    let mut archive = tar::Archive::new(input);
    let mut members = archive.entries()?.raw(true);
    let mut copying = members
        .next()
        .transpose()?
        .ok_or_else(|| invalid("empty local CUD"))?;
    if cvd::member_name(&copying)? != "COPYING" || copying.size() > MAX_COPYING_BYTES {
        return Err(invalid("expected bounded COPYING in local CUD"));
    }
    if io::copy(&mut copying, &mut io::sink())? != copying.size() {
        return Err(invalid("truncated local CUD COPYING"));
    }
    let mut info = members
        .next()
        .transpose()?
        .ok_or_else(|| invalid("missing local CUD manifest"))?;
    if cvd::member_name(&info)? != format!("{stem}.info") || info.size() > MAX_MANIFEST_BYTES {
        return Err(invalid("expected bounded local CUD manifest"));
    }
    let mut text = String::new();
    if info.read_to_string(&mut text)? as u64 != info.size() {
        return Err(invalid("truncated local CUD manifest"));
    }
    let mut declared = manifest(&text, stem, outer)?;
    let mut paths = Vec::new();
    for member in members {
        let mut member = member?;
        let name = cvd::member_name(&member)?;
        let (size, digest) = declared
            .remove(name.as_str())
            .ok_or_else(|| invalid("undeclared or duplicate local CUD member"))?;
        if size != member.size() {
            return Err(invalid("local CUD member size differs"));
        }
        let path = directory.join(name);
        let (written, actual) = cvd::copy_member(&mut member, File::create_new(&path)?)?;
        if written != size || !digest.eq_ignore_ascii_case(&cvd::hex(&actual)) {
            return Err(invalid("local CUD member checksum differs"));
        }
        paths.push((path, false));
    }
    if !declared.is_empty() {
        return Err(invalid("local CUD is missing declared members"));
    }
    cvd::validate_padding(archive.into_inner())?;
    Ok(paths)
}

fn manifest<'a>(
    text: &'a str,
    stem: &str,
    outer: &Header<'_>,
) -> io::Result<HashMap<&'a str, (u64, &'a str)>> {
    let mut lines = text.lines();
    let first = lines
        .next()
        .ok_or_else(|| invalid("empty local CUD manifest"))?;
    if Header::parse(first, None)? != *outer {
        return Err(invalid("local CUD header differs from manifest"));
    }
    let supported = [
        format!("{stem}.hdb"),
        format!("{stem}.hsb"),
        format!("{stem}.ndb"),
    ];
    let mut entries = HashMap::new();
    let mut total = 0u64;
    for line in lines {
        let fields: Vec<_> = line.split(':').collect();
        let [name, size, digest] = fields.as_slice() else {
            return Err(invalid("invalid local CUD manifest row"));
        };
        if !supported.iter().any(|allowed| allowed == name) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported local CUD database member",
            ));
        }
        let size = number::<u64>(size)?;
        total = total
            .checked_add(size)
            .ok_or_else(|| invalid("local CUD size overflow"))?;
        if size == 0
            || total > MAX_EXPANDED_BYTES
            || digest.len() != 64
            || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(invalid("invalid local CUD member size or checksum"));
        }
        if entries.insert(*name, (size, *digest)).is_some() {
            return Err(invalid("duplicate local CUD manifest member"));
        }
    }
    if entries.is_empty() {
        return Err(invalid("local CUD has no database members"));
    }
    Ok(entries)
}
