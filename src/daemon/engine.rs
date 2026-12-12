//! One immutable database generation, shared by all commands in an active scan.
mod coverage;
mod cud;
mod cvd;
mod dconf;
mod precedence;
mod raw;

use super::Config;
use barnacle::body::{BodyIndex, BodyWindowStops, LogicalIndex};
use barnacle::bytecode::MAX_MEMBER_BYTES;
use barnacle::index::{self, Index};
use barnacle::objects::{self, Limit, Options, Snapshot, TraversalResult, Verdict};
use barnacle::{
    ContainerMetadata, Feed, FileAllowlist, FileHashes, IgnoreSet, PINNED_FLEVEL, hash_reader,
};
use nix::libc;
use std::collections::HashMap;
use std::ffi::CStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn open_database(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid(format!(
            "expected a regular database: {}",
            path.display()
        )));
    }
    Ok(file)
}

#[derive(Eq, PartialEq)]
struct Source {
    path: PathBuf,
    inode: u64,
    device: u64,
    length: u64,
    changed: (i64, i64),
    modified: (i64, i64),
}

impl Source {
    fn new(path: PathBuf, m: &fs::Metadata) -> Self {
        Self {
            path,
            inode: m.ino(),
            device: m.dev(),
            length: m.len(),
            changed: (m.ctime(), m.ctime_nsec()),
            modified: (m.mtime(), m.mtime_nsec()),
        }
    }

    fn copy_to(&self, destination: &Path) -> io::Result<()> {
        self.copy_into(File::create_new(destination)?)
    }

    fn copy_into(&self, mut output: impl Write) -> io::Result<()> {
        let mut input = open_database(&self.path)?;
        let consistent = |m: fs::Metadata| Self::new(self.path.clone(), &m) == *self;
        if !consistent(input.metadata()?)
            || io::copy(
                &mut (&mut input).take(self.length.saturating_add(1)),
                &mut output,
            )? != self.length
            || !consistent(input.metadata()?)
        {
            return Err(invalid(format!(
                "{} changed while loading",
                self.path.display()
            )));
        }
        Ok(())
    }
}

fn extension(path: &Path) -> String {
    path.extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn sources(config: &Config) -> io::Result<Vec<Source>> {
    let mut inputs = Vec::new();
    for item in fs::read_dir(&config.database_directory)? {
        let path = item?.path();
        let ext = extension(&path);
        if !matches!(
            ext.as_str(),
            "db" | "hdb"
                | "hsb"
                | "hdu"
                | "hsu"
                | "fp"
                | "sfp"
                | "ign"
                | "ign2"
                | "cvd"
                | "cld"
                | "cud"
                | "crb"
                | "mdb"
                | "msb"
                | "imp"
                | "mdu"
                | "msu"
                | "ndb"
                | "ndu"
                | "ldb"
                | "ldu"
                | "cbc"
                | "sdb"
                | "zmd"
                | "rmd"
                | "cfg"
                | "info"
                | "wdb"
                | "pdb"
                | "gdb"
                | "ftm"
                | "idb"
                | "cdb"
                | "cat"
                | "ioc"
                | "yar"
                | "yara"
                | "pwdb"
        ) {
            continue;
        }
        if config.official_database_only
            && !matches!(ext.as_str(), "cvd" | "cld" | "ign" | "ign2")
            && !path.ends_with("daily.cfg")
            && !path.ends_with("local.gdb")
        {
            continue;
        }
        let m = fs::metadata(&path)?;
        if !m.is_file() {
            return Err(invalid(format!(
                "expected a regular database: {}",
                path.display()
            )));
        }
        inputs.push(Source::new(path, &m));
    }
    // clamd retains readdir order among databases with the same load priority.
    inputs.sort_by_key(|s| match extension(&s.path).as_str() {
        "ign" | "ign2" => 0,
        _ if s.path.ends_with("daily.cld") => 1,
        _ if s.path.ends_with("daily.cvd") => 2,
        _ if s.path.ends_with("local.gdb") => 3,
        _ if s.path.ends_with("daily.cfg") => 4,
        _ => 5,
    });
    Ok(inputs)
}

pub(super) struct Detection {
    pub name: String,
    pub hashes: Option<FileHashes>,
}

pub(super) enum ScanResult {
    Found(Detection),
    Clean,
    Incomplete,
    Skipped,
}

pub(super) struct Generation {
    sources: Vec<Source>,
    index: Index,
    section_hashes: Option<Index>,
    import_hashes: Option<Index>,
    allowlist: FileAllowlist,
    metadata: ContainerMetadata,
    file_magic: Option<objects::FileMagic>,
    phishing: Option<barnacle::PhishingRules>,
    certificates: Option<barnacle::CertificateRules>,
    body: BodyIndex,
    logical: LogicalIndex,
    early_raw: bool,
    temporary_directory: PathBuf,
    version: String,
    archive_provenance: Vec<String>,
    local_archive_provenance: Vec<String>,
    scan_limit: u64,
    objects: Options,
    disable_cache: bool,
    scan_time: Duration,
    has_archive: bool,
    qualification_identity: Option<coverage::QualificationIdentity>,
    needs_hashes: bool,
    has_hash_rules: bool,
}

fn daily_version(version: u32, timestamp: u64) -> io::Result<String> {
    let stamp =
        libc::time_t::try_from(timestamp).map_err(|_| invalid("invalid daily database time"))?;
    let mut local = std::mem::MaybeUninit::uninit();
    let mut output = [0 as libc::c_char; 64];
    // SAFETY: the two writable buffers belong to this call. localtime_r initializes
    // local on success, and strftime writes a NUL-terminated string on success.
    unsafe {
        if libc::localtime_r(&stamp, local.as_mut_ptr()).is_null()
            || libc::strftime(
                output.as_mut_ptr(),
                output.len(),
                c"%a %b %e %T %Y".as_ptr(),
                local.as_ptr(),
            ) == 0
        {
            return Err(invalid("cannot format daily database time"));
        }
        Ok(format!(
            "ClamAV 1.4.3/{version}/{}",
            CStr::from_ptr(output.as_ptr()).to_string_lossy()
        ))
    }
}

impl Generation {
    pub(super) fn load(config: &Config) -> io::Result<Self> {
        // Stock loads the initial databases before applying DisableCertCheck.
        Self::load_sources(config, true)
    }

    pub(super) fn reload(config: &Config) -> io::Result<Self> {
        Self::load_sources(config, config.objects.check_pe_certificates)
    }

    fn load_sources(config: &Config, load_certificates: bool) -> io::Result<Self> {
        let pua = config.pua_policy()?;
        let inputs = sources(config)?;
        let scratch_binding = coverage::ScratchBinding::capture(&config.temporary_directory);
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&config.temporary_directory)?;
        let mut archives = cvd::open_archives(&inputs, temp.path())?;
        let has_archive = !archives.is_empty();
        let mut qualification_inputs =
            if coverage::archive_inputs_only(config, &inputs, archives.len()) {
                coverage::Inputs::Archives
            } else {
                coverage::Inputs::Other
            };
        let local_receipt = !has_archive && coverage::local_inputs_only(config, &inputs);
        let daily = archives.values().find_map(cvd::VerifiedArchive::daily);
        if let Some(days) = config.fail_if_cvd_older_than {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_secs();
            if daily.is_none_or(|(_, timestamp)| {
                now.saturating_sub(timestamp) > days.saturating_mul(86_400)
            }) {
                return Err(invalid("database exceeds FailIfCvdOlderThan"));
            }
        }
        let local_dir = temp.path().join("local");
        fs::create_dir(&local_dir)?;
        let mut paths = Vec::new();
        let mut catalogs = Vec::new();
        let mut signed_bytecode = HashMap::new();
        let mut has_local_bytecode = false;
        let mut archive_provenance = Vec::with_capacity(archives.len());
        let mut local_archive_provenance = Vec::new();
        for (position, source) in inputs.iter().enumerate() {
            let path = &source.path;
            let ext = extension(path);
            match ext.as_str() {
                "pdb" | "wdb" | "gdb" if !config.phishing_urls => continue,
                "cat" => {
                    if load_certificates {
                        catalogs.push(source);
                    }
                }
                "cud" => {
                    local_archive_provenance.push(cud::extract(
                        source,
                        &local_dir.join(format!("cud-{position}")),
                        &mut paths,
                    )?);
                }
                "cvd" | "cld" => {
                    if let Some(archive) = archives.remove(&position) {
                        let provenance = archive.provenance();
                        archive.extract(
                            temp.path(),
                            &mut paths,
                            config.bytecode.then_some(&mut signed_bytecode),
                            pua.enabled(),
                        )?;
                        archive_provenance.push(provenance);
                    }
                }
                "hdu" | "hsu" | "mdu" | "msu" | "ndu" | "ldu" if !pua.enabled() => continue,
                "cbc" => {
                    has_local_bytecode = true;
                    if !config.bytecode || !config.bytecode_unsigned {
                        continue;
                    }
                    if source.length > MAX_MEMBER_BYTES {
                        return Err(invalid(format!(
                            "bytecode database exceeds 1 MiB: {}",
                            path.display()
                        )));
                    }
                    let output =
                        local_dir.join(path.file_name().expect("directory entry has a name"));
                    source.copy_to(&output)?;
                    paths.push((output, false));
                }
                "hdb" | "hsb" | "ioc" | "db" | "ndb" | "ndu" | "sdb" | "ldb" | "ldu" | "ign"
                | "ign2" | "fp" | "sfp" | "idb" | "mdb" | "msb" | "imp" | "cdb" | "zmd" | "rmd"
                | "ftm" | "pdb" | "wdb" | "gdb" | "crb" | "hdu" | "hsu" | "mdu" | "msu" | "cfg"
                | "yar" | "yara" => {
                    let output =
                        local_dir.join(path.file_name().expect("directory entry has a name"));
                    source.copy_to(&output)?;
                    // Compare the same bounded private snapshot that the matcher will load.
                    if local_receipt
                        && source.length == coverage::LOCAL_RECEIPT.len() as u64
                        && fs::read(&output)? == coverage::LOCAL_RECEIPT
                    {
                        qualification_inputs = coverage::Inputs::LocalReceipt;
                    }
                    paths.push((output, false));
                }
                _ => return Err(invalid(format!("unsupported database: {}", path.display()))),
            }
        }
        let mut dynamic_config = dconf::DynamicConfig::default();
        let mut body_paths = Vec::new();
        let mut logical_paths = Vec::new();
        let mut hash_paths = Vec::new();
        let mut section_paths = Vec::new();
        let mut import_paths = Vec::new();
        let mut allowlist_paths = Vec::new();
        let mut metadata_paths = Vec::new();
        let mut magic_paths = Vec::new();
        let mut phishing_paths = Vec::new();
        let mut certificate_paths = Vec::new();
        let mut icon_paths = Vec::new();
        for (path, official) in &paths {
            let group = match extension(path).as_str() {
                "db" | "ndb" | "ndu" | "sdb" => &mut body_paths,
                "ldb" | "ldu" | "cbc" | "yar" | "yara" => &mut logical_paths,
                "mdb" | "msb" | "mdu" | "msu" => &mut section_paths,
                "imp" => &mut import_paths,
                "cdb" | "zmd" | "rmd" => &mut metadata_paths,
                "cfg" => {
                    dynamic_config.load(path)?;
                    continue;
                }
                "crb" => {
                    certificate_paths.push(path.as_path());
                    continue;
                }
                "ftm" => {
                    magic_paths.push(path.as_path());
                    continue;
                }
                "pdb" | "wdb" | "gdb" => {
                    if config.phishing_urls {
                        phishing_paths.push(path.as_path());
                    }
                    continue;
                }
                "fp" | "sfp" => {
                    allowlist_paths.push(path.as_path());
                    continue;
                }
                "idb" => {
                    icon_paths.push(path.as_path());
                    continue;
                }
                _ => &mut hash_paths,
            };
            group.push((path.as_path(), *official));
        }
        let settings = dynamic_config.validate()?;
        let (mut feed, ignores) = if hash_paths.is_empty()
            && (has_archive
                || has_local_bytecode
                || !body_paths.is_empty()
                || !logical_paths.is_empty()
                || !icon_paths.is_empty()
                || !section_paths.is_empty()
                || !import_paths.is_empty()
                || !metadata_paths.is_empty()
                || !certificate_paths.is_empty()
                || !magic_paths.is_empty()
                || inputs.iter().any(|s| {
                    matches!(
                        extension(&s.path).as_str(),
                        "pdb"
                            | "wdb"
                            | "gdb"
                            | "hdu"
                            | "hsu"
                            | "mdu"
                            | "msu"
                            | "ndu"
                            | "ldu"
                            | "cat"
                            | "cfg"
                    )
                })
                || !allowlist_paths.is_empty())
        {
            (Feed::default(), IgnoreSet::default())
        } else {
            Feed::load_sources_with_ignores_and_pua(&hash_paths, PINNED_FLEVEL, &pua)?
        };
        // The feed and ignore set own their data from these private snapshots.
        for (path, _) in &hash_paths {
            fs::remove_file(path)?;
        }
        // FP and SFP sources route to the allowlist loader above, not the matcher.
        if feed.inventory.iter().any(|i| i.outside_matcher > 0) {
            return Err(invalid("unhandled hash database records"));
        }
        let has_hash_rules = !feed.rules.is_empty();
        let mut file_magic = (!magic_paths.is_empty())
            .then(|| objects::FileMagic::load(&magic_paths, PINNED_FLEVEL))
            .transpose()?;
        let metadata = ContainerMetadata::load(&metadata_paths, PINNED_FLEVEL, &ignores)?;
        let phishing = (config.phishing_urls
            && (!phishing_paths.is_empty()
                || config.objects.alert_phishing_ssl
                || config.objects.alert_phishing_cloak))
            .then(|| barnacle::PhishingRules::load(&phishing_paths, PINNED_FLEVEL))
            .transpose()?;
        let mut certificates = (load_certificates && !certificate_paths.is_empty())
            .then(|| barnacle::CertificateRules::load(&certificate_paths, PINNED_FLEVEL))
            .transpose()?;
        let mut allowlist = FileAllowlist::load(&allowlist_paths, PINNED_FLEVEL, &ignores)?;
        if let Some(rules) = &mut certificates {
            // All CRB roots precede local catalogs. Preserve catalog database order.
            for catalog in catalogs {
                let mut snapshot = Snapshot::new(temp.path());
                catalog.copy_into(&mut snapshot)?;
                snapshot.with_bytes(|bytes| rules.load_catalog(bytes, &mut allowlist))?;
            }
        }
        let needs_hashes = has_hash_rules
            || config.extended_detection_info
            || (config.objects.alert_exceeds_max
                && config.objects.max_scan_size != 0
                && (config.objects.max_file_size == 0
                    || config.objects.max_file_size > config.objects.max_scan_size)
                && allowlist.may_match_above(config.objects.max_scan_size));
        let db = temp.path().join("index.bhi");
        index::build(&db, &mut feed.rules)?;
        drop(feed);
        let index = Index::open_pread(&db)?;
        let section_hashes = if section_paths.is_empty() {
            None
        } else {
            let mut sections =
                Feed::load_section_sources_with_pua(&section_paths, PINNED_FLEVEL, &ignores, &pua)?;
            for (path, _) in &section_paths {
                fs::remove_file(path)?;
            }
            let table = temp.path().join("sections.bhi");
            index::build(&table, &mut sections.rules)?;
            drop(sections);
            let index = Index::open_compact_memory(&table)?;
            fs::remove_file(&table)?;
            Some(index)
        };
        let mut imports = Feed::load_import_sources(&import_paths, PINNED_FLEVEL, &ignores)?;
        let import_hashes = if settings.imports && !imports.rules.is_empty() {
            let table = temp.path().join("imports.bhi");
            index::build(&table, &mut imports.rules)?;
            Some(Index::open_memory(&table)?)
        } else {
            None
        };
        drop(imports);
        // Unlink each private rule source after opening it so its pages can be released.
        let open_snapshot = |path: &Path| {
            let file = File::open(path)?;
            fs::remove_file(path)?;
            Ok(file)
        };
        let body = BodyIndex::load_with_pua(
            &body_paths,
            PINNED_FLEVEL,
            &ignores,
            config.phishing_signatures,
            &pua,
            open_snapshot,
        )?;
        let early_raw = body.inventory.iter().any(|source| {
            source.active != 0
                && source
                    .path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("sdb"))
        });
        let logical = LogicalIndex::load_with_bytecode_and_pua(
            &logical_paths,
            PINNED_FLEVEL,
            &ignores,
            config.bytecode_timeout,
            &pua,
            |path| -> io::Result<Box<dyn Read>> {
                if path.parent() == Some(temp.path())
                    && path.extension().is_some_and(|s| s == "cbc")
                {
                    let bytes = signed_bytecode
                        .remove(path)
                        .ok_or_else(|| invalid("missing verified bytecode member"))?;
                    Ok(Box::new(io::Cursor::new(bytes)))
                } else {
                    Ok(Box::new(open_snapshot(path)?))
                }
            },
        )?
        .with_bytecode_debug(config.debug)
        .with_pcre_limits(config.pcre)
        .with_image_fuzzy_hash(config.objects.scan_image && config.scan_image_fuzzy_hash)
        .with_icons(&icon_paths, &ignores, config.max_icons_pe, open_snapshot)?;
        if let Some(magic) = &mut file_magic {
            magic.set_matcher_windows(&body, &logical);
        }
        if inputs != sources(config)? {
            return Err(invalid("database changed while loading"));
        }
        let scan_limit = [config.objects.max_file_size, config.objects.max_scan_size]
            .into_iter()
            .filter(|&n| n != 0)
            .min()
            .unwrap_or(u64::MAX);
        let mut objects = config.objects.clone();
        objects.scan_zip &= settings.zip;
        objects.scan_pdf &= settings.pdf;
        objects.scan_normalized_script =
            body.needs_normalized_script() || logical.needs_normalized_script();
        objects.map_normalized_script =
            body.needs_normalized_script_map() || logical.needs_normalized_script_map();
        let qualification_identity = coverage::QualificationIdentity::capture(
            config,
            &inputs,
            qualification_inputs,
            &archive_provenance,
            scratch_binding,
            pua,
            coverage::EffectiveProfile {
                objects: objects.clone(),
                dconf_imports: settings.imports,
                load_certificates,
                certificates_loaded: certificates.is_some(),
                phishing_loaded: phishing.is_some(),
                file_magic_loaded: file_magic.is_some(),
                section_hashes_loaded: section_hashes.is_some(),
                import_hashes_loaded: import_hashes.is_some(),
                allowlist_active: !allowlist.is_empty(),
                scan_limit,
                early_raw,
                needs_hashes,
                has_hash_rules,
            },
        );
        Ok(Self {
            sources: inputs,
            index,
            section_hashes,
            import_hashes,
            allowlist,
            metadata,
            file_magic,
            phishing,
            certificates,
            body,
            logical,
            early_raw,
            temporary_directory: config.temporary_directory.clone(),
            scan_limit,
            objects,
            disable_cache: config.disable_cache,
            scan_time: config.max_scan_time,
            has_archive,
            qualification_identity,
            needs_hashes,
            has_hash_rules,
            version: if let Some((version, timestamp)) = daily {
                daily_version(version, timestamp)?
            } else {
                "ClamAV 1.4.3".into()
            },
            archive_provenance,
            local_archive_provenance,
        })
    }

    pub(super) fn version(&self) -> &str {
        &self.version
    }

    pub(super) fn local_archive_provenance(&self) -> &[String] {
        &self.local_archive_provenance
    }

    pub(super) fn archive_provenance(&self) -> &[String] {
        &self.archive_provenance
    }

    pub(super) fn changed(&self, config: &Config) -> io::Result<bool> {
        Ok(self.sources != sources(config)?)
    }

    #[cfg(test)]
    fn scan(&self, reader: impl Read) -> io::Result<Option<Detection>> {
        Ok(match self.scan_checked(reader, || Ok(()))? {
            ScanResult::Found(hit) => Some(hit),
            ScanResult::Clean | ScanResult::Incomplete | ScanResult::Skipped => None,
        })
    }

    pub(super) fn scan_checked(
        &self,
        reader: impl Read,
        alive: impl FnMut() -> io::Result<()>,
    ) -> io::Result<ScanResult> {
        self.scan_checked_observed(reader, alive, |_| {})
    }

    fn scan_checked_observed(
        &self,
        reader: impl Read,
        mut alive: impl FnMut() -> io::Result<()>,
        observe: impl FnOnce(&TraversalResult),
    ) -> io::Result<ScanResult> {
        let mut input = ScanInput {
            reader: reader.take(root_read_limit(self.objects.max_file_size)),
            object: Some(Snapshot::new(&self.temporary_directory)),
            capture_left: self.scan_limit,
            check: &mut alive,
        };
        let (size, hashes) = if self.needs_hashes {
            let hashes = hash_reader(&mut input)?;
            (hashes.size, Some(hashes))
        } else {
            (io::copy(&mut input, &mut io::sink())?, None)
        };
        let object = input.object;
        self.scan_prepared(size, hashes, alive, observe, |visit| {
            object
                .expect("active matcher owns an object snapshot")
                .with_bytes(visit)
        })
    }

    pub(super) fn scan_upload(
        &self,
        object: Snapshot,
        size: u64,
        mut alive: impl FnMut() -> io::Result<()>,
    ) -> io::Result<ScanResult> {
        if self.needs_hashes && !self.exceeds_file_size(size) {
            return object.with_bytes(|bytes| {
                let hashes = FileHashes::from_bytes_checked(bytes, &mut alive)?;
                self.scan_prepared(size, Some(hashes), alive, |_| {}, |visit| visit(bytes))
            });
        }
        self.scan_prepared(size, None, alive, |_| {}, |visit| object.with_bytes(visit))
    }

    fn exceeds_file_size(&self, size: u64) -> bool {
        self.objects.max_file_size != 0 && size > self.objects.max_file_size
    }

    fn scan_prepared(
        &self,
        size: u64,
        hashes: Option<FileHashes>,
        mut alive: impl FnMut() -> io::Result<()>,
        observe: impl FnOnce(&TraversalResult),
        with_bytes: impl FnOnce(
            &mut dyn FnMut(&[u8]) -> io::Result<TraversalResult>,
        ) -> io::Result<TraversalResult>,
    ) -> io::Result<ScanResult> {
        alive()?;
        if self.exceeds_file_size(size) {
            return Ok(self.limit_result(Limit::MaxFileSize, None));
        }
        if size > self.scan_limit {
            if self.objects.alert_exceeds_max
                && hashes
                    .as_ref()
                    .is_some_and(|h| self.allowlist.matches_hashes(h))
            {
                return Ok(ScanResult::Skipped);
            }
            return Ok(self.limit_result(Limit::MaxScanSize, hashes));
        }
        // The pinned engine skips files of five bytes or less.
        if size <= 5 {
            return Ok(ScanResult::Skipped);
        }
        if size > i32::MAX as u64 {
            return Ok(ScanResult::Incomplete);
        }
        let mut clean_identity = coverage::identity_for_scan(
            self.qualification_identity.as_ref(),
            &self.temporary_directory,
        );
        let deadline = (!self.scan_time.is_zero())
            .then(|| Instant::now().checked_add(self.scan_time))
            .flatten();
        let mut expired = false;
        let verdict = with_bytes(&mut |bytes| {
            clean_identity = clean_identity.filter(|_| coverage::short_text(bytes));
            objects::scan_with_document_evidence(
                objects::ScanInput {
                    bytes,
                    options: &self.objects,
                    temporary_directory: &self.temporary_directory,
                    file_magic: self.file_magic.as_ref(),
                    rules: objects::ScanRules {
                        early_raw: self.early_raw,
                        pdf_hooks: self.logical.pdf_hooks(),
                        pe_hooks: self.logical.pe_hooks(),
                        section_hashes: self.section_hashes.as_ref(),
                        import_hashes: self.import_hashes.as_ref(),
                        metadata: Some(&self.metadata),
                        phishing: self.phishing.as_ref(),
                        certificates: self.certificates.as_ref(),
                        allowlist: (!self.allowlist.is_empty()).then_some(&self.allowlist),
                        root_hashes: hashes.as_ref(),
                    },
                },
                || {
                    self.has_archive
                        && self.disable_cache
                        && !self.early_raw
                        && coverage::document_profile(
                            self.qualification_identity.as_ref(),
                            &self.temporary_directory,
                        )
                },
                |mut obj, check| {
                    if !obj.logical_step.is_resuming() {
                        let header = &obj.bytes[..obj.bytes.len().min(raw::HEADER_SIZE)];
                        let eligible = obj.normalized
                            || obj.handled_format
                            || raw::eligible(header, obj.layer.file_type);
                        if !eligible && !obj.context.is_valid_pe() {
                            return Ok(Verdict::Incomplete);
                        }
                        let suppressed = obj.logical_step.suppressed();
                        let mut body_stops = if self.objects.heuristic_scan_precedence || suppressed
                        {
                            BodyWindowStops::default()
                        } else {
                            BodyWindowStops::new(&self.body, &self.logical, obj.context)
                        };
                        let name = self.body.first_match_ordered_with_pua(
                            obj.bytes,
                            obj.context,
                            obj.logical_step.raw_pattern_order(),
                            &mut body_stops,
                            &mut *check,
                            |name| !suppressed && obj.logical_step.defer_pua(name),
                        )?;
                        obj.logical_step.set_body_stops(body_stops);
                        if let Some(name) = name.filter(|_| !suppressed) {
                            return Ok(Verdict::Found(name.to_owned()));
                        }
                        // The script buffer goes directly to the body matcher. HTML parser
                        // artifacts are files and also pass through whole-file matching.
                        if self.has_hash_rules && eligible && !obj.body_only && !suppressed {
                            let mut accept = |name: &str| !obj.logical_step.defer_pua(name);
                            let found = if obj.parents.is_empty() && !obj.normalized {
                                hashes
                                    .as_ref()
                                    .expect("hash rules require root digests")
                                    .lookup(|a, d, s| {
                                        Ok(self.index.lookup(a, d, s)?.filter(|name| accept(name)))
                                    })?
                            } else {
                                self.index.match_bytes_with(obj.bytes, check, accept)?
                            };
                            if let Some(name) = found {
                                return Ok(Verdict::Found(name));
                            }
                        }
                    }
                    let matches = self.logical.match_step(
                        obj.bytes,
                        obj.context,
                        obj.logical,
                        !self.disable_cache && obj.logical_rescan,
                        Some(obj.logical_step),
                        &mut &mut *check,
                    )?;
                    if let Some(hits) = obj.pe_hook_hits {
                        hits.extend(matches.pe_hooks);
                    }
                    if let Some(hits) = obj.pdf_hook_hits {
                        hits.extend(matches.pdf_hooks);
                    }
                    if !matches.handlers.is_empty() {
                        return Ok(Verdict::Handlers {
                            rules: matches
                                .handlers
                                .into_iter()
                                .map(|(name, kind)| {
                                    (name.map(|name| name.map(str::to_owned)), kind)
                                })
                                .collect(),
                            finding: matches.finding.map(|name| name.map(str::to_owned)),
                        });
                    }
                    Ok(matches
                        .finding
                        .map_err(|error| io::Error::new(io::ErrorKind::Unsupported, error))?
                        .map_or(Verdict::Miss, |name| Verdict::Found(name.to_owned())))
                },
                || {
                    alive()?;
                    if deadline.is_some_and(|when| Instant::now() >= when) {
                        expired = true;
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    Ok(())
                },
            )
        });
        if expired {
            if self.objects.alert_exceeds_max && !self.allowlist.is_empty() {
                // Allowlist precedence during an interrupted scan is not qualified.
                return Ok(ScanResult::Incomplete);
            }
            return Ok(self.limit_result(Limit::MaxScanTime, hashes));
        }
        let result = verdict?;
        observe(&result);
        // A later TAR sibling can establish a synchronous finding after a gzip recursion denial.
        if self.has_archive
            && (result.deferred_finding
                || (matches!(result.verdict, Verdict::Found(_))
                    && !precedence::permits_finding(self, &result))
                || (result.limit_reached
                    && !coverage::permits_tar_sibling(
                        self.qualification_identity.as_ref(),
                        &result,
                    ))
                || result.skipped_object
                || result.handler_omission
                || result.verdict == Verdict::Skipped)
        {
            return Ok(ScanResult::Incomplete);
        }
        Ok(match result.verdict {
            Verdict::Found(name) => ScanResult::Found(Detection { name, hashes }),
            Verdict::Miss
                if coverage::permits_clean(clean_identity, &self.temporary_directory, &result) =>
            {
                ScanResult::Clean
            }
            Verdict::Incomplete | Verdict::Miss | Verdict::Handlers { .. } => {
                ScanResult::Incomplete
            }
            Verdict::Skipped => ScanResult::Skipped,
        })
    }

    fn limit_result(&self, limit: Limit, hashes: Option<FileHashes>) -> ScanResult {
        if self.objects.alert_exceeds_max {
            ScanResult::Found(Detection {
                name: limit.signature(),
                hashes,
            })
        } else if limit == Limit::MaxScanTime {
            ScanResult::Incomplete
        } else {
            ScanResult::Skipped
        }
    }
}

pub(super) fn root_read_limit(max_file_size: u64) -> u64 {
    if max_file_size == 0 {
        u64::MAX
    } else {
        max_file_size.saturating_add(1)
    }
}

struct ScanInput<'a, R> {
    reader: R,
    object: Option<Snapshot>,
    capture_left: u64,
    check: &'a mut dyn FnMut() -> io::Result<()>,
}

impl<R: Read> Read for ScanInput<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        (self.check)()?;
        let n = self.reader.read(buffer)?;
        if let Some(object) = &mut self.object {
            if n as u64 > self.capture_left {
                self.object = None;
            } else {
                object.write_all(&buffer[..n])?;
                self.capture_left -= n as u64;
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests;
