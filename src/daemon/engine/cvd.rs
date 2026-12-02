//! Authenticate ClamAV archives before building a daemon generation.
mod signature;

use super::{Source, invalid};
use barnacle::{PINNED_FLEVEL, bytecode::MAX_MEMBER_BYTES};
use flate2::read::MultiGzDecoder;
use md5::Md5;
use sha2::{Digest, Sha256};
use signature::{HEADER_BYTES, Header, MAX_MANIFEST_BYTES, Manifest};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

const MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_COPYING_BYTES: u64 = 1024 * 1024;
const MAX_PADDING_BYTES: u64 = 1024 * 1024;

#[cfg(test)]
pub(super) const PINNED: [(&str, u64, &str); 3] = [
    (
        "daily.cvd",
        23_450_852,
        "423f7774182bfbc82b50c7796c68a93f8b1817ef7ebbc88d7def444bc2c8f35b",
    ),
    (
        "main.cvd",
        89_072_577,
        "0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365",
    ),
    barnacle::bytecode::PINNED_ARCHIVE,
];

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Kind {
    Main,
    Daily,
    Bytecode,
}

impl Kind {
    fn from_path(path: &Path) -> io::Result<Self> {
        match path.file_stem().and_then(|part| part.to_str()) {
            Some("main") => Ok(Self::Main),
            Some("daily") => Ok(Self::Daily),
            Some("bytecode") => Ok(Self::Bytecode),
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported database archive: {}", path.display()),
            )),
        }
    }

    fn info(self) -> &'static str {
        match self {
            Self::Main => "main.info",
            Self::Daily => "daily.info",
            Self::Bytecode => "bytecode.info",
        }
    }

    fn matches_member(self, path: &Path) -> bool {
        match self {
            Self::Main => path.file_stem().is_some_and(|stem| stem == "main"),
            Self::Daily => path.file_stem().is_some_and(|stem| stem == "daily"),
            Self::Bytecode => {
                path.extension().is_some_and(|ext| ext == "cbc")
                    || path.file_name().is_some_and(|name| name == "last.hdb")
            }
        }
    }
}

struct Archive {
    file: File,
    gzip: bool,
    cld: bool,
    kind: Kind,
    header: Header,
    name: String,
    sha256: [u8; 32],
}

pub(super) struct VerifiedArchive {
    archive: Archive,
    manifest: Manifest,
}

pub(super) fn open_archives(
    inputs: &[Source],
    directory: &Path,
) -> io::Result<HashMap<usize, VerifiedArchive>> {
    let mut selected: HashMap<Kind, (usize, Archive)> = HashMap::new();
    for (index, source) in inputs.iter().enumerate() {
        let is_cld = source
            .path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("cld"));
        let is_cvd = source
            .path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("cvd"));
        if !is_cld && !is_cvd {
            continue;
        }
        let archive = Archive::open(source, directory, is_cld).map_err(|err| {
            io::Error::new(err.kind(), format!("{}: {err}", source.path.display()))
        })?;
        if selected.get(&archive.kind).is_none_or(|(_, old)| {
            (archive.header.version, archive.cld) > (old.header.version, old.cld)
        }) {
            selected.insert(archive.kind, (index, archive));
        }
    }
    // Select header versions first. A losing CLD never contributes a manifest.
    selected
        .into_values()
        .map(|(index, archive)| archive.verify().map(|archive| (index, archive)))
        .collect()
}

impl Archive {
    fn open(source: &Source, directory: &Path, cld: bool) -> io::Result<Self> {
        let kind = Kind::from_path(&source.path)?;
        if !(HEADER_BYTES as u64 + 2..=MAX_ARCHIVE_BYTES).contains(&source.length) {
            return Err(invalid("archive size outside the supported range"));
        }
        let mut file = tempfile::tempfile_in(directory)?;
        let mut snapshot = SnapshotWriter {
            file: &mut file,
            archive: Sha256::new(),
            payload: (!cld).then(Md5::new),
            header_remaining: HEADER_BYTES,
        };
        source.copy_into(&mut snapshot)?;
        let sha256 = snapshot.archive.finalize().into();
        let payload = snapshot.payload.map(|hash| hash.finalize().into());
        file.rewind()?;
        let mut bytes = [0; HEADER_BYTES];
        file.read_exact(&mut bytes)?;
        let header = Header::parse(&bytes)?;
        if let Some(digest) = payload {
            header.verify_legacy(&digest)?;
        }
        let mut magic = [0; 2];
        file.read_exact(&mut magic)?;
        let gzip = magic == [0x1f, 0x8b];
        let name = source
            .path
            .file_name()
            .expect("archive path has a file name")
            .to_string_lossy()
            .into_owned();
        Ok(Self {
            file,
            gzip,
            cld,
            kind,
            header,
            name,
            sha256,
        })
    }

    fn verify(mut self) -> io::Result<VerifiedArchive> {
        let manifest = with_archive(&mut self.file, self.gzip, |input| {
            read_manifest(input, self.kind, &self.header)
        })
        .map_err(|err| io::Error::new(err.kind(), format!("{}: {err}", self.name)))?;
        Ok(VerifiedArchive {
            archive: self,
            manifest,
        })
    }
}

impl VerifiedArchive {
    pub(super) fn daily(&self) -> Option<(u32, u64)> {
        let archive = &self.archive;
        (archive.kind == Kind::Daily).then_some((archive.header.version, archive.header.timestamp))
    }

    pub(super) fn provenance(&self) -> String {
        let archive = &self.archive;
        format!(
            "{} version={} flevel={} sha256={}",
            archive.name,
            archive.header.version,
            archive.header.functionality,
            hex(&archive.sha256)
        )
    }

    pub(super) fn extract(
        self,
        directory: &Path,
        paths: &mut Vec<(PathBuf, bool)>,
        bytecode: Option<&mut HashMap<PathBuf, Box<[u8]>>>,
        load_pua: bool,
    ) -> io::Result<()> {
        let Archive {
            mut file,
            gzip,
            kind,
            header,
            name,
            ..
        } = self.archive;
        if header.functionality > PINNED_FLEVEL {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "{} requires functionality level {}",
                    name, header.functionality
                ),
            ));
        }
        let mut extraction = Extraction {
            directory,
            paths,
            bytecode,
            load_pua,
        };
        with_archive(&mut file, gzip, |input| {
            extraction.read(input, kind, self.manifest)
        })
        .map_err(|err| io::Error::new(err.kind(), format!("{name}: {err}")))
    }
}

fn with_archive<T>(
    file: &mut File,
    gzip: bool,
    read: impl FnOnce(&mut dyn Read) -> io::Result<T>,
) -> io::Result<T> {
    file.seek(SeekFrom::Start(HEADER_BYTES as u64))?;
    if gzip {
        read(&mut MultiGzDecoder::new(file))
    } else {
        read(file)
    }
}

pub(super) fn member_name<R: Read>(member: &tar::Entry<'_, R>) -> io::Result<String> {
    let path = member.path()?;
    let mut components = path.components();
    let Some(Component::Normal(name)) = components.next() else {
        return Err(invalid("invalid archive member name"));
    };
    let name = name
        .to_str()
        .ok_or_else(|| invalid("archive member name is not UTF-8"))?;
    if components.next().is_some()
        || path.as_os_str() != name
        || !member.header().entry_type().is_file()
    {
        return Err(invalid(
            "expected an ordinary archive file with a flat name",
        ));
    }
    Ok(name.to_owned())
}

fn read_manifest(input: &mut dyn Read, kind: Kind, header: &Header) -> io::Result<Manifest> {
    let mut tar = tar::Archive::new(input);
    let mut members = tar.entries()?.raw(true);
    let mut member = members
        .next()
        .transpose()?
        .ok_or_else(|| invalid("empty archive"))?;
    let mut name = member_name(&member)?;
    if name == "COPYING" && member.size() <= MAX_COPYING_BYTES {
        member = members
            .next()
            .transpose()?
            .ok_or_else(|| invalid("archive manifest is missing"))?;
        name = member_name(&member)?;
    }
    if name != kind.info() || member.size() > MAX_MANIFEST_BYTES as u64 {
        return Err(invalid(
            "expected a bounded signed archive manifest before database members",
        ));
    }
    let mut contents = Vec::new();
    member.read_to_end(&mut contents)?;
    if contents.len() as u64 != member.size() {
        return Err(invalid("truncated archive manifest"));
    }
    Manifest::verify(&contents, header)
}

struct Extraction<'a> {
    directory: &'a Path,
    paths: &'a mut Vec<(PathBuf, bool)>,
    bytecode: Option<&'a mut HashMap<PathBuf, Box<[u8]>>>,
    load_pua: bool,
}

impl Extraction<'_> {
    fn read(&mut self, input: &mut dyn Read, kind: Kind, mut manifest: Manifest) -> io::Result<()> {
        let mut tar = tar::Archive::new(input);
        let mut copying = false;
        let mut info = false;
        for file in tar.entries()?.raw(true) {
            let mut file = file?;
            let name = member_name(&file)?;
            if name == "COPYING" && !copying && file.size() <= MAX_COPYING_BYTES {
                copying = true;
                continue;
            }
            if name == kind.info() && !info {
                info = true;
                continue;
            }
            let expected = manifest
                .members
                .remove(&name)
                .ok_or_else(|| invalid(format!("undeclared or duplicate archive member {name}")))?;
            if file.size() != expected.size {
                return Err(invalid(format!(
                    "archive member {name} has a different size"
                )));
            }
            let path = self.directory.join(&name);
            if !kind.matches_member(&path) {
                return Err(invalid(format!(
                    "archive member {name} does not belong to this database"
                )));
            }
            let extension = path
                .extension()
                .and_then(|part| part.to_str())
                .unwrap_or("");
            let (bytes, written, digest) = match extension {
                "cbc" if kind == Kind::Bytecode && expected.size <= MAX_MEMBER_BYTES => {
                    if self.bytecode.is_some() {
                        let mut program = Vec::new();
                        let (written, digest) = copy_member(&mut file, &mut program)?;
                        (Some(program), written, digest)
                    } else {
                        let (written, digest) = copy_member(&mut file, io::sink())?;
                        (None, written, digest)
                    }
                }
                "hdu" | "hsu" | "mdu" | "msu" | "ndu" | "ldu"
                    if !self.load_pua && kind != Kind::Bytecode =>
                {
                    let (written, digest) = copy_member(&mut file, io::sink())?;
                    (None, written, digest)
                }
                "hdb" | "hsb" | "db" | "ndb" | "sdb" | "ldb" | "idb" | "cdb" | "zmd" | "rmd"
                | "crb" | "ftm" | "pdb" | "wdb" | "mdb" | "msb" | "imp" | "ign" | "ign2" | "fp"
                | "sfp" | "cfg" | "hdu" | "hsu" | "mdu" | "msu" | "ndu" | "ldu"
                    if kind != Kind::Bytecode || name == "last.hdb" =>
                {
                    let (written, digest) = copy_member(&mut file, File::create_new(&path)?)?;
                    self.paths.push((path.clone(), true));
                    (None, written, digest)
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!("unsupported archive member {name}"),
                    ));
                }
            };
            if written != expected.size || digest != expected.sha256 {
                return Err(invalid(format!(
                    "archive member {name} SHA-256 or size differs from its manifest"
                )));
            }
            if let Some(program) = bytes {
                let programs = self
                    .bytecode
                    .as_deref_mut()
                    .expect("bytecode selected for loading");
                if programs
                    .insert(path.clone(), program.into_boxed_slice())
                    .is_some()
                {
                    return Err(invalid(format!("duplicate bytecode member {name}")));
                }
                self.paths.push((path, true));
            }
        }
        if !info || !manifest.members.is_empty() {
            return Err(invalid("archive is missing declared members"));
        }
        validate_padding(tar.into_inner())
    }
}

pub(super) fn validate_padding(mut input: impl Read) -> io::Result<()> {
    let mut left = MAX_PADDING_BYTES;
    let mut block = [0; 8192];
    loop {
        let size = input.read(&mut block)?;
        left = left
            .checked_sub(size as u64)
            .ok_or_else(|| invalid("archive padding exceeds limit"))?;
        if block[..size].iter().any(|&byte| byte != 0) {
            return Err(invalid("unexpected archive data after terminator"));
        }
        if size == 0 {
            return Ok(());
        }
    }
}

pub(super) fn copy_member(
    mut input: impl Read,
    mut output: impl Write,
) -> io::Result<(u64, [u8; 32])> {
    let mut hash = Sha256::new();
    let mut total = 0;
    let mut block = [0; 64 * 1024];
    loop {
        let size = input.read(&mut block)?;
        if size == 0 {
            return Ok((total, hash.finalize().into()));
        }
        output.write_all(&block[..size])?;
        hash.update(&block[..size]);
        total += size as u64;
    }
}

pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(value, "{byte:02x}").expect("writing a String cannot fail");
    }
    value
}

struct SnapshotWriter<'a> {
    file: &'a mut File,
    archive: Sha256,
    payload: Option<Md5>,
    header_remaining: usize,
}

impl Write for SnapshotWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let size = self.file.write(bytes)?;
        self.archive.update(&bytes[..size]);
        let header = size.min(self.header_remaining);
        self.header_remaining -= header;
        if let Some(hash) = &mut self.payload {
            hash.update(&bytes[header..size]);
        }
        Ok(size)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
pub(super) fn extract(
    path: &Path,
    directory: &Path,
    paths: &mut Vec<(PathBuf, bool)>,
    bytecode: Option<&mut HashMap<PathBuf, Box<[u8]>>>,
    load_pua: bool,
) -> io::Result<()> {
    let source = Source::new(path.to_owned(), &std::fs::metadata(path)?);
    Archive::open(&source, directory, false)?
        .verify()?
        .extract(directory, paths, bytecode, load_pua)
}

#[cfg(test)]
mod tests;
