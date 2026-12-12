//! Private, fail-closed policy for publishing a completed scan as clean.
mod local;
mod release;

use super::super::config::BytecodeMode;
use super::{Config, Source};
use barnacle::body::PcreLimits;
use barnacle::objects::{
    Options, ReceiptKind, ReceiptPattern, ReceiptStage, ReceiptTerminal, Stage, StageOutcome,
    StageScope, TraversalResult, Verdict,
};
use barnacle::{PINNED_FLEVEL, PuaPolicy};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

/// A single audited local database. Compare these bytes with the immutable load snapshot.
pub(super) const LOCAL_RECEIPT: &[u8] = b"372d30dd2849813ef674855253900679:9:Receipt\n";

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Inputs {
    Archives,
    LocalReceipt,
    Other,
}

pub(super) fn short_text(bytes: &[u8]) -> bool {
    (6..=64).contains(&bytes.len()) && bytes.iter().all(u8::is_ascii_lowercase)
}

pub(super) fn local_inputs_only(config: &Config, inputs: &[Source]) -> bool {
    matches!(inputs, [source] if source.path == config.database_directory.join("receipt.hdb")
        && source.length == LOCAL_RECEIPT.len() as u64)
        && exact_inventory(config, inputs)
}

/// Require exactly the selected, verified main, daily and bytecode inputs.
/// Check directory entries without opening non-archive files, including ignored local overlays.
pub(super) fn archive_inputs_only(config: &Config, inputs: &[Source], selected: usize) -> bool {
    if selected != 3
        || inputs.len() != selected
        || !inputs.iter().all(|source| {
            matches!(
                source.path.file_name().and_then(|name| name.to_str()),
                Some(
                    "main.cvd"
                        | "main.cld"
                        | "daily.cvd"
                        | "daily.cld"
                        | "bytecode.cvd"
                        | "bytecode.cld"
                )
            )
        })
        || !["main", "daily", "bytecode"].iter().all(|kind| {
            inputs
                .iter()
                .any(|source| source.path.file_stem().and_then(|stem| stem.to_str()) == Some(*kind))
        })
    {
        return false;
    }
    exact_inventory(config, inputs)
}

fn exact_inventory(config: &Config, inputs: &[Source]) -> bool {
    let Ok(entries) = fs::read_dir(&config.database_directory) else {
        return false;
    };
    let mut count = 0;
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        if !inputs.iter().any(|source| source.path == entry.path()) {
            return false;
        }
        count += 1;
    }
    count == inputs.len()
}

#[derive(Clone, Eq, PartialEq)]
enum BuildIdentity {
    Unverified,
    Release {
        revision: [u8; 20],
        sha256: [u8; 32],
    },
    #[cfg(test)]
    ModeledVerified(&'static str),
}

impl BuildIdentity {
    fn independently_verified(&self) -> bool {
        match self {
            Self::Unverified => false,
            Self::Release { .. } => true,
            #[cfg(test)]
            Self::ModeledVerified(_) => true,
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
struct BuildScope {
    identity: BuildIdentity,
    reference: &'static str,
    functionality_level: u32,
    candidate_os: &'static str,
    candidate_arch: &'static str,
    candidate_package_version: &'static str,
    debug_assertions: bool,
    qualification_instrumentation: bool,
}

impl BuildScope {
    fn current() -> Self {
        Self {
            identity: release::current(),
            reference: "Debian 13 arm64 clamd/libclamav12 1.4.3+dfsg-1",
            functionality_level: PINNED_FLEVEL,
            candidate_os: std::env::consts::OS,
            candidate_arch: std::env::consts::ARCH,
            candidate_package_version: env!("CARGO_PKG_VERSION"),
            debug_assertions: cfg!(debug_assertions),
            qualification_instrumentation: cfg!(feature = "qualification"),
        }
    }
}

/// Bind the exact configured scratch path to its resolved directory, without reading contents.
#[derive(Clone, Eq, PartialEq)]
pub(super) struct ScratchBinding {
    configured_root: PathBuf,
    resolved_root: PathBuf,
    device: u64,
    inode: u64,
}

impl ScratchBinding {
    pub(super) fn capture(root: &Path) -> Option<Self> {
        let resolved_root = fs::canonicalize(root).ok()?;
        let configured = fs::metadata(root).ok()?;
        let resolved = fs::metadata(&resolved_root).ok()?;
        if !configured.is_dir()
            || !resolved.is_dir()
            || configured.dev() != resolved.dev()
            || configured.ino() != resolved.ino()
        {
            return None;
        }
        Some(Self {
            configured_root: root.to_owned(),
            resolved_root,
            device: resolved.dev(),
            inode: resolved.ino(),
        })
    }

    fn matches_current(&self, root: &Path) -> bool {
        Self::capture(root).as_ref() == Some(self)
    }
}

/// Directory identity alone cannot establish equivalent scratch ordering.
enum ScratchOrderingEvidence {
    /// This scope has one in-memory text map. No handler enumerates scratch files.
    SingleTextMap,
    #[cfg(test)]
    Unverified,
    #[cfg(test)]
    ModeledVerified(ScratchBinding),
}

impl ScratchOrderingEvidence {
    fn permits(&self, identity: &QualificationIdentity, result: &TraversalResult) -> bool {
        match self {
            Self::SingleTextMap => {
                result.root_type == Some(local::TEXT)
                    && result.encountered_types == [local::TEXT]
                    && result.stage_evidence.receipts().count() == 1
                    && identity.inputs == Inputs::LocalReceipt
            }
            #[cfg(test)]
            Self::Unverified => false,
            #[cfg(test)]
            Self::ModeledVerified(approved) => approved == &identity.scratch,
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
struct RequestedProfile {
    objects: Options,
    pcre: PcreLimits,
    official_database_only: bool,
    fail_if_cvd_older_than: Option<u64>,
    bytecode: bool,
    bytecode_unsigned: bool,
    bytecode_mode: BytecodeMode,
    bytecode_timeout: Duration,
    debug: bool,
    pua: PuaPolicy,
    detect_pua: bool,
    include_pua: Vec<String>,
    exclude_pua: Vec<String>,
    phishing_urls: bool,
    phishing_signatures: bool,
    scan_image_fuzzy_hash: bool,
    max_icons_pe: usize,
    disable_cache: bool,
    max_scan_time: Duration,
    stream_max_length: u64,
    command_read_timeout: Duration,
    read_timeout: Duration,
    send_buf_timeout: Duration,
    max_directory_recursion: usize,
    follow_directory_symlinks: bool,
    follow_file_symlinks: bool,
    cross_filesystems: bool,
    allow_all_match_scan: bool,
    max_threads: usize,
    max_queue: usize,
    extended_detection_info: bool,
    partial_engine_options: Vec<String>,
}

impl RequestedProfile {
    fn capture(config: &Config, pua: PuaPolicy) -> Self {
        Self {
            objects: config.objects.clone(),
            pcre: config.pcre,
            official_database_only: config.official_database_only,
            fail_if_cvd_older_than: config.fail_if_cvd_older_than,
            bytecode: config.bytecode,
            bytecode_unsigned: config.bytecode_unsigned,
            bytecode_mode: config.bytecode_mode,
            bytecode_timeout: config.bytecode_timeout,
            debug: config.debug,
            pua,
            detect_pua: config.detect_pua,
            include_pua: config.include_pua.clone(),
            exclude_pua: config.exclude_pua.clone(),
            phishing_urls: config.phishing_urls,
            phishing_signatures: config.phishing_signatures,
            scan_image_fuzzy_hash: config.scan_image_fuzzy_hash,
            max_icons_pe: config.max_icons_pe,
            disable_cache: config.disable_cache,
            max_scan_time: config.max_scan_time,
            stream_max_length: config.stream_max_length,
            command_read_timeout: config.command_read_timeout,
            read_timeout: config.read_timeout,
            send_buf_timeout: config.send_buf_timeout,
            max_directory_recursion: config.max_directory_recursion,
            follow_directory_symlinks: config.follow_directory_symlinks,
            follow_file_symlinks: config.follow_file_symlinks,
            cross_filesystems: config.cross_filesystems,
            allow_all_match_scan: config.allow_all_match_scan,
            max_threads: config.max_threads,
            max_queue: config.max_queue,
            extended_detection_info: config.extended_detection_info,
            partial_engine_options: config.partial_engine_options.clone(),
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(super) struct EffectiveProfile {
    pub(super) objects: Options,
    pub(super) dconf_imports: bool,
    pub(super) load_certificates: bool,
    pub(super) certificates_loaded: bool,
    pub(super) phishing_loaded: bool,
    pub(super) file_magic_loaded: bool,
    pub(super) section_hashes_loaded: bool,
    pub(super) import_hashes_loaded: bool,
    pub(super) allowlist_active: bool,
    pub(super) scan_limit: u64,
    pub(super) early_raw: bool,
    pub(super) needs_hashes: bool,
    pub(super) has_hash_rules: bool,
}

#[derive(Clone, Eq, PartialEq)]
pub(super) struct QualificationIdentity {
    inputs: Inputs,
    // The original load order matters. Keep verified name, version, flevel, and SHA-256 together.
    archive_provenance: Vec<String>,
    build: BuildScope,
    scratch: ScratchBinding,
    report_block_size: Option<u64>,
    requested: RequestedProfile,
    effective: EffectiveProfile,
}

impl QualificationIdentity {
    pub(super) fn capture(
        config: &Config,
        inputs: &[Source],
        database: Inputs,
        archive_provenance: &[String],
        scratch: Option<ScratchBinding>,
        pua: PuaPolicy,
        effective: EffectiveProfile,
    ) -> Option<Self> {
        let scratch = scratch?;
        // Recheck the directory inventory after constructing all matchers from the snapshots.
        let current = match database {
            Inputs::Archives => archive_inputs_only(config, inputs, archive_provenance.len()),
            Inputs::LocalReceipt => {
                archive_provenance.is_empty() && local_inputs_only(config, inputs)
            }
            Inputs::Other => false,
        };
        if !current
            || !config.exclude_paths.is_empty()
            || !scratch.matches_current(&config.temporary_directory)
        {
            return None;
        }
        // Debian stdio buffers the BIFF listing using the scratch file's block
        // size. Probe a regular file once, without affecting unrelated scopes.
        let report_block_size = if database == Inputs::Archives {
            tempfile::tempfile_in(&config.temporary_directory)
                .and_then(|file| file.metadata())
                .ok()
                .filter(|file| file.dev() == scratch.device)
                .map(|file| file.blksize())
        } else {
            None
        };
        Some(Self {
            inputs: database,
            archive_provenance: archive_provenance.to_vec(),
            build: BuildScope::current(),
            scratch,
            report_block_size,
            requested: RequestedProfile::capture(config, pua),
            effective,
        })
    }
}

enum ApprovedIdentity {
    LocalReceipt {
        requested: Box<RequestedProfile>,
        effective: EffectiveProfile,
    },
    #[cfg(test)]
    Modeled(Box<QualificationIdentity>),
}

impl ApprovedIdentity {
    fn permits(&self, identity: &QualificationIdentity) -> bool {
        match self {
            Self::LocalReceipt {
                requested,
                effective,
            } => {
                identity.inputs == Inputs::LocalReceipt
                    && identity.archive_provenance.is_empty()
                    && identity.build.reference == "Debian 13 arm64 clamd/libclamav12 1.4.3+dfsg-1"
                    && identity.build.functionality_level == 213
                    && identity.build.candidate_os == "linux"
                    && identity.build.candidate_arch == "aarch64"
                    && identity.build.candidate_package_version == "0.1.0"
                    && !identity.build.debug_assertions
                    && !identity.build.qualification_instrumentation
                    && &identity.requested == requested.as_ref()
                    && &identity.effective == effective
            }
            #[cfg(test)]
            Self::Modeled(approved) => approved.as_ref() == identity,
        }
    }
}

/// One independently audited scope, never inferred from a successful call return.
struct ApprovedScope {
    identity: ApprovedIdentity,
    scratch_ordering: ScratchOrderingEvidence,
    root_type: &'static str,
    encountered_types: Vec<&'static str>,
    patterns: Vec<ApprovedPattern>,
}

/// Bind an exact attributed receipt to an independently authored applicability audit.
struct ApprovedPattern {
    receipt: ReceiptPattern,
    stages: Vec<StagePolicy>,
}

struct StagePolicy {
    file_type: &'static str,
    stage: ReceiptStage,
    disposition: StageDisposition,
}

enum StageDisposition {
    /// The audit explains the stage-specific meaning of each expected outcome.
    Observed {
        returned: u64,
        unrecognized: u64,
        rationale: &'static str,
    },
    /// The audit explains why this stage must be absent for this type in this receipt.
    Excluded { rationale: &'static str },
}

impl StageDisposition {
    fn matches(&self, observed: (u64, u64)) -> bool {
        match *self {
            Self::Observed {
                returned,
                unrecognized,
                rationale,
            } => {
                observed == (returned, unrecognized)
                    && returned
                        .checked_add(unrecognized)
                        .is_some_and(|count| count != 0 && count != u64::MAX)
                    && !rationale.trim().is_empty()
            }
            Self::Excluded { rationale } => observed == (0, 0) && !rationale.trim().is_empty(),
        }
    }
}

impl ApprovedPattern {
    fn stages_cover(&self, receipt: &ReceiptPattern) -> bool {
        let mut remaining = BTreeMap::new();
        for &file_type in &receipt.encountered_types {
            for &stage in ReceiptStage::OBJECT_STAGES.iter() {
                if remaining.insert((file_type, stage), (0, 0)).is_some() {
                    return false;
                }
            }
        }
        for observation in &receipt.observations {
            let StageScope::Object(file_type) = observation.scope else {
                return false;
            };
            let Some((returned, unrecognized)) = remaining.get_mut(&(file_type, observation.stage))
            else {
                return false;
            };
            let count = match observation.outcome {
                StageOutcome::Returned => returned,
                StageOutcome::Unrecognized => unrecognized,
                StageOutcome::Stopped | StageOutcome::Incomplete => return false,
            };
            if *count != 0 || observation.count == 0 || observation.count == u64::MAX {
                return false;
            }
            *count = observation.count;
        }
        for policy in &self.stages {
            let Some(counts) = remaining.remove(&(policy.file_type, policy.stage)) else {
                return false;
            };
            if !policy.disposition.matches(counts) {
                return false;
            }
        }
        remaining.is_empty()
    }
}

// Every scope needs independent stage dispositions and a scratch ordering audit.
static APPROVED_SCOPES: OnceLock<Vec<ApprovedScope>> = OnceLock::new();

fn built_in_approved_scopes() -> Vec<ApprovedScope> {
    vec![local::scope()]
}

/// Admit an identity only if the verified build and scratch binding are current at scan start.
pub(super) fn identity_for_scan<'a>(
    identity: Option<&'a QualificationIdentity>,
    scratch_root: &Path,
) -> Option<&'a QualificationIdentity> {
    identity.filter(|identity| {
        identity.build.identity.independently_verified()
            && identity.scratch.matches_current(scratch_root)
    })
}

/// Qualify only a synchronous PE finding in a later member of the same TAR.
pub(super) fn permits_tar_sibling(
    identity: Option<&QualificationIdentity>,
    result: &TraversalResult,
) -> bool {
    if !matches!(result.verdict, Verdict::Found(_))
        || result.deferred_finding
        || result.handler_omission
        || result.skipped_object
        || result.root_type != Some("CL_TYPE_GZ")
        || result.encountered_types != ["CL_TYPE_GZ", "CL_TYPE_POSIX_TAR", "CL_TYPE_MSEXE"]
        || !result.stage_evidence.receipts_accounted()
    {
        return false;
    }
    let count = |kind, stage, outcome| {
        result
            .stage_evidence
            .count(StageScope::Object(kind), stage, outcome)
    };
    if count(
        "CL_TYPE_GZ",
        Stage::GzipRecursionDenial,
        StageOutcome::Unrecognized,
    ) != 1
        || count(
            "CL_TYPE_POSIX_TAR",
            Stage::TarSiblingFinding,
            StageOutcome::Stopped,
        ) != 1
        || count(
            "CL_TYPE_MSEXE",
            Stage::RawSignatureEvaluation,
            StageOutcome::Stopped,
        ) != 1
        || result
            .stage_evidence
            .entries()
            .any(|entry| entry.outcome == StageOutcome::Incomplete)
    {
        return false;
    }
    corpus_profile(identity)
}

/// Only the two authenticated archive-only snapshots and their tested daemon options.
pub(super) fn corpus_profile(identity: Option<&QualificationIdentity>) -> bool {
    let Some(identity) = identity else {
        return false;
    };
    let config = Config {
        disable_cache: true,
        stream_max_length: 25 << 20,
        ..Config::default()
    };
    if identity.inputs != Inputs::Archives
        || identity.requested != RequestedProfile::capture(&config, PuaPolicy::Disabled)
    {
        return false;
    }
    let [daily, second, third] = identity.archive_provenance.as_slice() else {
        return false;
    };
    const MAIN: &str = "main.cvd version=63 flevel=90 sha256=0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365";
    const BYTECODE: &str = "bytecode.cvd version=339 flevel=90 sha256=6d4aa01f219e988060fc419f495d07f27e0cdf1a2cccc065971da922c76f7ffb";
    matches!(
        (second.as_str(), third.as_str()),
        (MAIN, BYTECODE) | (BYTECODE, MAIN)
    ) && matches!(
        daily.as_str(),
        "daily.cvd version=28187 flevel=90 sha256=423f7774182bfbc82b50c7796c68a93f8b1817ef7ebbc88d7def444bc2c8f35b"
            | "daily.cld version=28197 flevel=90 sha256=616426628a8d10596e32fd3a392a1b70b8e5923fd3848636f221269664bb1084"
    )
}

// Stock handler_writefile uses a 1,024-byte buffer. Reserve two cli_genfname
// components (including fallback names), 100 storage folders, /<md5>_<u32> and NUL.
// KeepTemporaryFiles is off, so nested maps reuse the scan directory.
const DOCUMENT_ROOT_LIMIT: usize = 1024 - 2 * 60 - 100 * 7 - (1 + 32 + 1 + 10) - 1;

pub(super) fn workbook_report_profile(identity: Option<&QualificationIdentity>) -> bool {
    identity.is_some_and(|id| id.report_block_size == Some(4096))
}

#[cfg(test)]
pub(super) fn replace_report_block_size(
    generation: &mut super::Generation,
    size: Option<u64>,
) -> Option<u64> {
    let identity = generation.qualification_identity.as_mut().unwrap();
    std::mem::replace(&mut identity.report_block_size, size)
}

/// Both pinned generations produced the same effective modules and matcher options.
pub(super) fn document_profile(identity: Option<&QualificationIdentity>, scratch: &Path) -> bool {
    let Some(identity) = identity else {
        return false;
    };
    let effective = EffectiveProfile {
        objects: Options {
            map_normalized_script: true,
            ..Options::default()
        },
        dconf_imports: true,
        load_certificates: true,
        certificates_loaded: true,
        phishing_loaded: true,
        file_magic_loaded: true,
        section_hashes_loaded: true,
        import_hashes_loaded: false,
        allowlist_active: true,
        scan_limit: 100 << 20,
        early_raw: false,
        needs_hashes: true,
        has_hash_rules: true,
    };
    corpus_profile(Some(identity))
        && identity.effective == effective
        && identity.build.functionality_level == 213
        && identity.build.candidate_os == "linux"
        && identity.build.candidate_arch == "aarch64"
        && scratch.as_os_str().len() <= DOCUMENT_ROOT_LIMIT
        && identity.scratch.configured_root.as_os_str().len() <= DOCUMENT_ROOT_LIMIT
        && identity.scratch.resolved_root.as_os_str().len() <= DOCUMENT_ROOT_LIMIT
        && identity.scratch.matches_current(scratch)
}

pub(super) fn permits_clean(
    identity: Option<&QualificationIdentity>,
    scratch_root: &Path,
    result: &TraversalResult,
) -> bool {
    let Some(identity) =
        identity.filter(|identity| identity.build.identity.independently_verified())
    else {
        return false;
    };
    APPROVED_SCOPES
        .get_or_init(built_in_approved_scopes)
        .iter()
        .any(|scope| scope.permits(identity, scratch_root, result))
}

pub(super) fn valid_classification(pattern: &ReceiptPattern) -> bool {
    let mut observations = pattern
        .observations
        .iter()
        .filter(|observation| observation.stage == ReceiptStage::Classification);
    if pattern.kind == ReceiptKind::Classified {
        matches!(
            observations.next(),
            Some(observation)
                if observation.scope == StageScope::Object(pattern.initial_type)
                    && observation.outcome == StageOutcome::Returned
                    && observation.count == 1
        ) && observations.next().is_none()
    } else {
        observations.next().is_none()
    }
}

impl ApprovedScope {
    fn permits(
        &self,
        identity: &QualificationIdentity,
        scratch_root: &Path,
        result: &TraversalResult,
    ) -> bool {
        if !identity.build.identity.independently_verified()
            || !self.identity.permits(identity)
            || !self.scratch_ordering.permits(identity, result)
            || !identity.scratch.matches_current(scratch_root)
            || result.verdict != Verdict::Miss
            || result.root_type != Some(self.root_type)
            || result.encountered_types != self.encountered_types
            || !result.encountered_types.contains(&self.root_type)
            || result.deferred_finding
            || result.limit_reached
            || result.skipped_object
            || result.handler_omission
            || result.consumed_stop
            || !result.finished
            || !result.stage_evidence.receipts_accounted()
        {
            return false;
        }
        // Finalization is a scan-level observation. Reject any other scan-level disposition.
        if result.stage_evidence.count(
            StageScope::Scan,
            Stage::Finalization,
            StageOutcome::Returned,
        ) != 1
            || result.stage_evidence.entries().any(|entry| {
                entry.count == 0
                    || entry.count == u64::MAX
                    || !matches!(
                        entry.outcome,
                        StageOutcome::Returned | StageOutcome::Unrecognized
                    )
                    || match entry.scope {
                        StageScope::Scan => {
                            entry.stage != Stage::Finalization
                                || entry.outcome != StageOutcome::Returned
                        }
                        StageScope::Object(kind) => {
                            entry.stage == Stage::Finalization
                                || !result.encountered_types.contains(&kind)
                        }
                    }
            })
        {
            return false;
        }
        let receipts: Vec<_> = result.stage_evidence.receipts().collect();
        if receipts.is_empty() || self.patterns.len() != receipts.len() {
            return false;
        }
        let mut root_receipts = 0;
        for receipt in &receipts {
            let pattern = &receipt.pattern;
            if receipt.count == 0
                || receipt.count == u64::MAX
                || pattern.terminal != ReceiptTerminal::Returned
                || !pattern.encountered_types.contains(&pattern.initial_type)
                || pattern
                    .encountered_types
                    .iter()
                    .any(|ty| !result.encountered_types.contains(ty))
                || pattern.observations.is_empty()
                || !valid_classification(pattern)
            {
                return false;
            }
            let Some(approved) = self
                .patterns
                .iter()
                .find(|approved| &approved.receipt == pattern)
            else {
                return false;
            };
            if !approved.stages_cover(pattern) {
                return false;
            }
            if pattern.root {
                if pattern.kind != ReceiptKind::Classified
                    || pattern.initial_type != self.root_type
                    || receipt.count != 1
                {
                    return false;
                }
                root_receipts += 1;
            }
        }
        root_receipts == 1
            && result.encountered_types.iter().all(|ty| {
                receipts
                    .iter()
                    .any(|receipt| receipt.pattern.encountered_types.contains(ty))
            })
    }
}

#[cfg(test)]
mod tests;
