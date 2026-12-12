//! Object traversal for one scan against one immutable database generation.
use crate::body::{BodyWindowStops, HandlerType, LogicalObject, ObjectContext, Target};
use crate::bytecode::{PdfHookContext, PdfHookResult, Program};
use crate::index::Index;
use crate::{FileAllowlist, FileHashes};
use md5::{Digest, Md5};
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Duration;

mod archive;
mod autoit;
mod classify;
mod coverage;
pub use coverage::{
    OrderedReceipt, ReceiptCount, ReceiptKind, ReceiptObservation, ReceiptPattern, ReceiptStage,
    ReceiptStep, ReceiptTerminal, Stage, StageCount, StageEvidence, StageOutcome, StageScope,
};
mod cryptff;
mod dmg;
mod embedded;
mod file_magic;
pub use file_magic::{FileMagic, RawPatternOrder};
mod hfs;
mod hwp3;
mod installer;
mod iso;
mod macho;
mod office;
mod ole;
mod onenote;
mod packers;
mod partition;
mod pdf;
mod pe_imports;
mod polipos;
mod riff;
mod rtf;
mod swf;
mod text;
mod udf;
mod upx;
mod xdp;
mod xml;

/// A handler can recognize a format without proving that it visited every object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Handling {
    Unrecognized,
    Complete,
    Incomplete,
    Stopped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HookControl {
    Continue,
    Break,
    Found,
}

enum ZipMetadataHeader {
    Central,
    Local,
}

/// Scan-time settings for the generation's PDF bytecode programs.
#[derive(Clone, Copy)]
pub struct PdfHooks<'a> {
    pub programs: &'a [(Option<u32>, Program)],
    pub debug: bool,
    pub timeout: Duration,
}

/// Scan-time settings for PE hooks in database order within each phase.
#[derive(Clone, Copy)]
pub struct PeHooks<'a> {
    pub programs: &'a [(u32, Program)],
    pub unpackers: &'a [(Option<u32>, Program)],
    pub debug: bool,
    pub timeout: Duration,
}

trait ChildSink {
    fn phishing_enabled(&self) -> bool;
    fn phishing_link(
        &mut self,
        real: &[u8],
        displayed: &[u8],
        kind: crate::phishing::LinkKind,
    ) -> io::Result<bool>;
    /// Record the header and report whether it belongs to an Office package.
    /// A single-header pass derives the offset from its enclosing Office map.
    fn office_zip_header(&mut self, directory_offset: Option<u32>, descriptor: bool) -> bool;
    fn has_zip_metadata(&self) -> bool;
    fn zip_metadata(
        &mut self,
        header: ZipMetadataHeader,
        member: crate::container_metadata::Member<'_>,
    ) -> io::Result<bool>;

    /// Visit one child synchronously. A true return stops traversal in this handler.
    fn child(
        &mut self,
        data: &mut dyn Read,
        target: Option<Target>,
        name: Option<&[u8]>,
    ) -> io::Result<bool> {
        match self.read_child(data)? {
            Some(snapshot) => self.visit_snapshot(snapshot, target, name),
            None => Ok(false),
        }
    }
    fn normalized_file(&mut self, data: &mut dyn Read) -> io::Result<bool>;
    fn mailbox_letters(&mut self, letters: &mut text::SavedLetters) -> io::Result<Handling>;
    fn read_child(&mut self, data: &mut dyn Read) -> io::Result<Option<Snapshot>>;
    fn visit_snapshot(
        &mut self,
        snapshot: Snapshot,
        target: Option<Target>,
        name: Option<&[u8]>,
    ) -> io::Result<bool>;
    fn child_bytes(&mut self, bytes: &[u8], name: Option<&[u8]>) -> io::Result<bool>;
    fn utf16_html(&mut self, bytes: &[u8]) -> io::Result<Handling>;
    fn embedded_archive(&mut self, kind: &'static str, bytes: &[u8]) -> io::Result<Handling>;
    fn embedded_xdp(&mut self, bytes: &[u8]) -> io::Result<Handling>;
    fn cooked_iso(
        &mut self,
        bytes: &[u8],
        layout: iso::Layout,
        primary: bool,
    ) -> io::Result<Handling>;
    fn match_generic_view(&mut self, bytes: &[u8]) -> io::Result<bool>;
    fn partition(&mut self, snapshot: Snapshot) -> io::Result<bool> {
        snapshot.with_bytes(|bytes| self.partition_bytes(bytes, None))
    }
    fn partition_bytes(&mut self, bytes: &[u8], name: Option<&[u8]>) -> io::Result<bool>;
    fn script_view(&mut self, source: &[u8]) -> io::Result<bool>;
    fn pdf_hooks_enabled(&self) -> bool;
    fn run_pdf_hooks(
        &mut self,
        input: &[u8],
        context: PdfHookContext<'_>,
    ) -> io::Result<HookControl>;
    fn run_pe_all_hooks(&mut self, bytes: &[u8]) -> io::Result<HookControl>;
    fn match_pe_imports(&mut self, bytes: &[u8]) -> io::Result<bool>;
    fn run_pe_unpackers(&mut self, bytes: &[u8]) -> io::Result<bool>;

    fn check(&mut self) -> io::Result<()>;
    fn at_root(&self) -> bool;
    fn ole_last_stream(&self) -> Option<usize>;
    fn continue_ole_replay(&mut self, id: usize, last: bool) -> bool;
    fn child_limit(&self) -> Option<Limit>;
    fn can_enter_child(&mut self) -> bool;
    fn autoit_child_stop(&mut self, size: u64) -> bool;
    fn remaining(&self) -> u64;
    fn max_file_size(&self) -> u64;
    fn max_files(&self) -> usize;
    fn files_scanned(&self) -> usize;
    fn record_file_limit(&mut self);
    fn record_handler_omission(&mut self);
    fn record_native_stage(&mut self, stage: Stage, outcome: StageOutcome);
    fn record_native_handling(&mut self, stage: Stage, handling: Handling);
    fn recorded_limit(&self) -> Option<Limit>;
    fn record_gzip_recursion_denial(&mut self);
    fn gzip_recursion_only(&self) -> bool;
    fn max_partitions(&self) -> usize;
    fn check_partition_intersections(&self) -> bool;
    fn heuristic_alerts(&self) -> bool;
    fn report_heuristic(&mut self, name: &str) -> bool;
    fn ole_directory_limit(&mut self, depth: usize, preceding_streams: usize) -> bool;
    fn size_limit(&self, size: u64) -> Option<Limit>;
    fn skip_declared_size(&mut self, size: u64) -> bool;
    fn text_limits(&self) -> (u64, u64, u64);
    fn temporary_directory(&self) -> &Path;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Options {
    pub max_file_size: u64,
    pub max_scan_size: u64,
    pub max_files: usize,
    pub max_partitions: usize,
    pub max_recursion: usize,
    pub max_rec_hwp3: usize,
    pub alert_exceeds_max: bool,
    pub alert_partition_intersection: bool,
    pub alert_encrypted_doc: bool,
    pub heuristic_alerts: bool,
    pub heuristic_scan_precedence: bool,
    pub scan_archive: bool,
    pub scan_zip: bool,
    pub scan_pe: bool,
    pub check_pe_certificates: bool,
    pub max_embedded_pe: u64,
    pub scan_elf: bool,
    pub scan_pdf: bool,
    pub scan_ole2: bool,
    pub scan_hwp3: bool,
    pub scan_xml_docs: bool,
    pub scan_swf: bool,
    pub scan_onenote: bool,
    pub scan_image: bool,
    pub alert_broken_media: bool,
    pub scan_html: bool,
    pub scan_mail: bool,
    pub alert_phishing_ssl: bool,
    pub alert_phishing_cloak: bool,
    pub max_html_normalize: u64,
    pub max_html_no_tags: u64,
    pub max_script_normalize: u64,
    pub scan_normalized_script: bool,
    pub map_normalized_script: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_file_size: 100 << 20,
            max_scan_size: 400 << 20,
            max_files: 10_000,
            max_partitions: 50,
            max_recursion: 17,
            max_rec_hwp3: 16,
            alert_exceeds_max: false,
            alert_partition_intersection: false,
            alert_encrypted_doc: false,
            heuristic_alerts: true,
            heuristic_scan_precedence: false,
            scan_archive: true,
            scan_zip: true,
            scan_pe: true,
            check_pe_certificates: true,
            max_embedded_pe: 40 << 20,
            scan_elf: true,
            scan_pdf: true,
            scan_ole2: true,
            scan_hwp3: true,
            scan_xml_docs: true,
            scan_swf: true,
            scan_onenote: true,
            scan_image: true,
            alert_broken_media: false,
            scan_html: true,
            scan_mail: true,
            alert_phishing_ssl: false,
            alert_phishing_cloak: false,
            max_html_normalize: 40 << 20,
            max_html_no_tags: 8 << 20,
            max_script_normalize: 20 << 20,
            scan_normalized_script: true,
            map_normalized_script: false,
        }
    }
}

#[derive(Clone)]
pub struct Layer {
    /// Stock hides this layer when matching container types.
    pub normalized: bool,
    pub file_type: &'static str,
    pub target: Target,
    pub name: Option<Box<[u8]>>,
    pub size: usize,
}

impl Layer {
    // Remove the current logical object, including any normalized copies of it.
    fn logical_parents(stack: &[Layer]) -> &[Layer] {
        let current = stack
            .iter()
            .rposition(|layer| !layer.normalized)
            .unwrap_or(0);
        &stack[..current]
    }
}

pub struct LogicalStep<'a> {
    pub(crate) allowed: bool,
    pub(crate) owner_allowed: bool,
    pub(crate) cursor: &'a mut Option<Box<crate::body::LogicalCursor>>,
    pub(crate) output: &'a std::cell::RefCell<crate::bytecode::Output>,
    pub(crate) directory: &'a Path,
    pub(crate) restored_output: &'a mut bool,
    pub(crate) raw_order: Option<&'a dyn RawPatternOrder>,
    pub(crate) body_stops: &'a mut BodyWindowStops,
    deferred_pua: &'a mut Option<Verdict>,
    defer_pua: bool,
}

impl<'a> LogicalStep<'a> {
    /// An allowlisted map suppresses known findings. Matchers must still run handlers
    /// and bytecode and propagate errors.
    pub fn suppressed(&self) -> bool {
        self.allowed
    }
    pub fn is_resuming(&self) -> bool {
        self.cursor.is_some()
    }

    pub fn raw_pattern_order(&self) -> Option<&'a dyn RawPatternOrder> {
        self.raw_order
    }

    pub fn set_body_stops(&mut self, stops: BodyWindowStops) {
        *self.body_stops = stops;
    }

    pub(crate) fn defers_pua(&self) -> bool {
        self.defer_pua
    }

    pub(crate) fn mark_pua_uncertain(&mut self) {
        *self.deferred_pua = Some(Verdict::Incomplete);
    }

    /// Record a PUA finding that allows scanning to continue.
    pub fn defer_pua(&mut self, name: &str) -> bool {
        defer_pua(self.defer_pua, self.deferred_pua, name)
    }
}

pub struct Object<'a> {
    pub logical_step: LogicalStep<'a>,

    pub bytes: &'a [u8],
    pub context: &'a ObjectContext,
    pub parents: &'a [Layer],
    pub layer: &'a Layer,
    pub normalized: bool,
    pub body_only: bool,
    /// This scan stage supplies the digest used by stock file-type rules.
    pub logical_rescan: bool,
    pub logical: LogicalObject<'a>,
    pub handled_format: bool,
    /// Matching PE prefilters belong to this map until its PE hook runs.
    pub pe_hook_hits: Option<&'a mut Vec<u32>>,
    /// Matching PDF prefilters belong to the current map through all PDF phases.
    pub pdf_hook_hits: Option<&'a mut Vec<u32>>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Verdict {
    Found(String),
    /// Run logical file-type rules before reporting the next ordinary finding.
    Handlers {
        rules: Vec<(Result<Option<String>, String>, HandlerType)>,
        finding: Result<Option<String>, String>,
    },
    Miss,
    Incomplete,
    /// The pinned engine omits this entire top-level object.
    Skipped,
}

fn record_deferred(found: &mut Option<Verdict>, name: impl Into<String> + AsRef<str>) {
    match found {
        None => *found = Some(Verdict::Found(name.into())),
        Some(Verdict::Found(prior)) if prior != name.as_ref() => *found = Some(Verdict::Incomplete),
        _ => (),
    }
}

fn defer_pua(enabled: bool, found: &mut Option<Verdict>, name: &str) -> bool {
    if enabled && crate::is_pua_name(name) {
        record_deferred(found, name);
        true
    } else {
        false
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Limit {
    MaxFileSize,
    MaxScanSize,
    MaxFiles,
    MaxRecursion,
    MaxScanTime,
}

impl Limit {
    pub fn signature(self) -> String {
        format!("Heuristics.Limits.Exceeded.{self:?}")
    }
}

fn unlimited_if_zero(n: u64) -> u64 {
    if n == 0 { u64::MAX } else { n }
}

/// Keep small objects in memory and back larger snapshots with private files.
pub struct Snapshot(tempfile::SpooledTempFile);

// A decoded stream can outlive the callback that first inspects it. The owned
// variants have no writers. Borrowed bytes keep their source lifetime.
enum ObjectBytes<'a> {
    Borrowed(&'a [u8]),
    Memory(Vec<u8>),
    Mapped(memmap2::Mmap),
}

impl AsRef<[u8]> for ObjectBytes<'_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Memory(bytes) => bytes,
            Self::Mapped(bytes) => bytes,
        }
    }
}

impl Write for Snapshot {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl std::io::Seek for Snapshot {
    fn seek(&mut self, pos: std::io::SeekFrom) -> io::Result<u64> {
        self.0.seek(pos)
    }
}

impl Snapshot {
    const MEMORY_LIMIT: usize = 64 * 1024;

    pub fn new(directory: &Path) -> Self {
        Self::with_memory(Self::MEMORY_LIMIT, directory)
    }

    fn with_memory(memory: usize, directory: &Path) -> Self {
        Self(tempfile::spooled_tempfile_in(memory, directory))
    }

    fn read_bounded(
        input: &mut dyn Read,
        directory: &Path,
        limit: u64,
        mut check: impl FnMut() -> io::Result<()>,
    ) -> io::Result<Option<Self>> {
        let mut spool = Self::new(directory);
        let mut input = input.take(limit.saturating_add(1));
        let mut size = 0u64;
        let mut buf = [0u8; 8192];
        loop {
            check()?;
            let n = match input.read(&mut buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if n == 0 {
                return Ok(Some(spool));
            }
            size += n as u64;
            if size > limit {
                return Ok(None);
            }
            spool.write_all(&buf[..n])?;
        }
    }
    fn into_bytes(self) -> io::Result<ObjectBytes<'static>> {
        match self.0.into_inner() {
            tempfile::SpooledData::InMemory(data) => Ok(ObjectBytes::Memory(data.into_inner())),
            tempfile::SpooledData::OnDisk(file) => {
                // SAFETY: the spool owns this unlinked file and has finished writing.
                // The read-only mapping keeps the contents alive after the handle closes.
                let bytes = unsafe { memmap2::Mmap::map(&file)? };
                Ok(ObjectBytes::Mapped(bytes))
            }
        }
    }

    pub fn with_bytes<T>(self, visit: impl FnOnce(&[u8]) -> io::Result<T>) -> io::Result<T> {
        visit(self.into_bytes()?.as_ref())
    }
}

type Matcher<'a> =
    dyn FnMut(Object<'_>, &mut dyn FnMut() -> io::Result<()>) -> io::Result<Verdict> + 'a;

struct Traversal<'a> {
    options: &'a Options,
    early_raw: bool,
    temporary_directory: &'a Path,
    section_hashes: Option<&'a Index>,
    import_hashes: Option<&'a Index>,
    certificates: Option<&'a crate::CertificateRules>,
    allowlist: Option<&'a FileAllowlist>,
    metadata: Option<&'a crate::ContainerMetadata>,
    phishing: Option<&'a crate::PhishingRules>,
    file_magic: Option<&'a FileMagic>,
    root_hashes: Option<&'a FileHashes>,
    allowed: bool,
    parents: Vec<Layer>,
    root_type: Option<&'static str>,
    encountered_types: Vec<&'static str>,
    stage_evidence: StageEvidence,
    allow_replay: Option<&'a mut dyn FnMut() -> bool>,
    replay_verdict: Option<&'a Verdict>,
    normalized_depth: usize,
    bytes_scanned: u64,
    files_scanned: usize,
    stopped: Option<Verdict>,
    consumed_stop: bool,
    skipped_object: bool,
    handler_omission: bool,
    first_limit: Option<(Limit, bool)>,
    gzip_recursion_only: bool,
    deferred_heuristic: Option<Verdict>,
    last_handler_hash: [u8; 16],
    pdf_hooks: Option<PdfHooks<'a>>,
    pe_hooks: Option<PeHooks<'a>>,
    pe_hook_hits: Vec<u32>,
    pdf_hook_hits: Vec<u32>,
    matcher: &'a mut Matcher<'a>,
    check: &'a mut dyn FnMut() -> io::Result<()>,
}

#[derive(Clone, Copy, PartialEq)]
enum InputKind {
    File,
    MailboxLetter,
    Normalized(Target),
    Partition,
    Handler(HandlerType),
}

pub fn scan(
    bytes: &[u8],
    options: &Options,
    temporary_directory: &Path,
    matcher: impl FnMut(Object<'_>, &mut dyn FnMut() -> io::Result<()>) -> io::Result<Verdict>,
    check: impl FnMut() -> io::Result<()>,
) -> io::Result<Verdict> {
    scan_with_hooks(
        bytes,
        options,
        temporary_directory,
        None,
        None,
        matcher,
        check,
    )
}

/// Scan objects with PDF bytecode hooks.
pub fn scan_with_pdf_hooks(
    bytes: &[u8],
    options: &Options,
    temporary_directory: &Path,
    pdf_hooks: Option<PdfHooks<'_>>,
    matcher: impl FnMut(Object<'_>, &mut dyn FnMut() -> io::Result<()>) -> io::Result<Verdict>,
    check: impl FnMut() -> io::Result<()>,
) -> io::Result<Verdict> {
    scan_with_hooks(
        bytes,
        options,
        temporary_directory,
        pdf_hooks,
        None,
        matcher,
        check,
    )
}

/// Scan objects with the bytecode hooks from the same database generation.
pub fn scan_with_hooks(
    bytes: &[u8],
    options: &Options,
    temporary_directory: &Path,
    pdf_hooks: Option<PdfHooks<'_>>,
    pe_hooks: Option<PeHooks<'_>>,
    matcher: impl FnMut(Object<'_>, &mut dyn FnMut() -> io::Result<()>) -> io::Result<Verdict>,
    check: impl FnMut() -> io::Result<()>,
) -> io::Result<Verdict> {
    scan_with_rules(
        bytes,
        options,
        temporary_directory,
        ScanRules {
            early_raw: false,
            pdf_hooks,
            pe_hooks,
            section_hashes: None,
            import_hashes: None,
            certificates: None,
            metadata: None,
            phishing: None,
            allowlist: None,
            root_hashes: None,
        },
        matcher,
        check,
    )
}

/// Rules and hooks from one database generation.
pub struct ScanRules<'a> {
    /// Active self-protection rules move the raw scan before file type parsers.
    pub early_raw: bool,
    pub pdf_hooks: Option<PdfHooks<'a>>,
    pub pe_hooks: Option<PeHooks<'a>>,
    pub section_hashes: Option<&'a Index>,
    pub import_hashes: Option<&'a Index>,
    pub certificates: Option<&'a crate::CertificateRules>,
    pub metadata: Option<&'a crate::ContainerMetadata>,
    /// URL rules for links collected from mail at this layer.
    pub phishing: Option<&'a crate::PhishingRules>,
    /// Suppress findings for matching file maps and their descendants.
    pub allowlist: Option<&'a FileAllowlist>,
    /// Optional precomputed digests of the exact root bytes passed to `scan_with_rules`.
    pub root_hashes: Option<&'a FileHashes>,
}

pub fn scan_with_rules(
    bytes: &[u8],
    options: &Options,
    temporary_directory: &Path,
    rules: ScanRules<'_>,
    matcher: impl FnMut(Object<'_>, &mut dyn FnMut() -> io::Result<()>) -> io::Result<Verdict>,
    check: impl FnMut() -> io::Result<()>,
) -> io::Result<Verdict> {
    scan_with_file_magic(
        bytes,
        options,
        temporary_directory,
        rules,
        None,
        matcher,
        check,
    )
}

pub fn scan_with_file_magic(
    bytes: &[u8],
    options: &Options,
    temporary_directory: &Path,
    rules: ScanRules<'_>,
    file_magic: Option<&FileMagic>,
    matcher: impl FnMut(Object<'_>, &mut dyn FnMut() -> io::Result<()>) -> io::Result<Verdict>,
    check: impl FnMut() -> io::Result<()>,
) -> io::Result<Verdict> {
    scan_with_file_magic_result(
        bytes,
        options,
        temporary_directory,
        rules,
        file_magic,
        matcher,
        check,
    )
    .map(|result| result.verdict)
}

/// Observed traversal evidence for the caller. This does not prove parser completeness.
pub struct TraversalResult {
    pub verdict: Verdict,
    /// First classified root type, or none if the root was not classified.
    pub root_type: Option<&'static str>,
    /// Deduplicated types of classified, retyped, and match-only layers in first-seen order.
    pub encountered_types: Vec<&'static str>,
    /// Observed common call returns, aggregated by stage and type.
    pub stage_evidence: StageEvidence,
    /// The finding was chosen by deferred heuristic, PUA, or limit finalization.
    pub deferred_finding: bool,
    /// A traversal limit prevented visiting an object or completing a stage.
    pub limit_reached: bool,
    /// A common visit path omitted a tiny, ignored, or trusted object.
    pub skipped_object: bool,
    /// A tracked native handler omitted a stage without producing a traversal limit or stop.
    pub handler_omission: bool,
    /// A handler consumed a stop before the traversal returned its final verdict.
    pub consumed_stop: bool,
    /// Finalization was reached without a pending or consumed stop verdict.
    pub finished: bool,
}

pub fn scan_with_file_magic_result(
    bytes: &[u8],
    options: &Options,
    temporary_directory: &Path,
    rules: ScanRules<'_>,
    file_magic: Option<&FileMagic>,
    mut matcher: impl FnMut(Object<'_>, &mut dyn FnMut() -> io::Result<()>) -> io::Result<Verdict>,
    mut check: impl FnMut() -> io::Result<()>,
) -> io::Result<TraversalResult> {
    let input = ScanInput {
        bytes,
        options,
        temporary_directory,
        rules,
        file_magic,
    };
    traverse(
        &input,
        StageEvidence::default(),
        None,
        None,
        &mut matcher,
        &mut check,
    )
}

/// Immutable inputs shared by a scan and its optional verification pass.
pub struct ScanInput<'a> {
    pub bytes: &'a [u8],
    pub options: &'a Options,
    pub temporary_directory: &'a Path,
    pub rules: ScanRules<'a>,
    pub file_magic: Option<&'a FileMagic>,
}

/// Recheck an early Office scratch finding with the same input and rules.
/// The matcher must be repeatable and both traversals share the caller's deadline.
pub fn scan_with_document_evidence(
    input: ScanInput<'_>,
    mut allow_replay: impl FnMut() -> bool,
    mut matcher: impl FnMut(Object<'_>, &mut dyn FnMut() -> io::Result<()>) -> io::Result<Verdict>,
    mut check: impl FnMut() -> io::Result<()>,
) -> io::Result<TraversalResult> {
    let first = traverse(
        &input,
        StageEvidence::default(),
        Some(&mut allow_replay),
        None,
        &mut matcher,
        &mut check,
    )?;
    let Some(target) = first.stage_evidence.early_office_stop() else {
        return Ok(first);
    };
    if !first.immediate_office_finding() {
        return Ok(first);
    }

    check()?;
    let replay = traverse(
        &input,
        StageEvidence::replay_office(target),
        None,
        Some(&first.verdict),
        &mut matcher,
        &mut check,
    )?;
    // Replay may continue past equal raw findings. The original winning
    // stream must still repeat its finding after every other stream.
    if replay.stage_evidence.office_order_verified()
        && replay.verdict == first.verdict
        && replay.immediate_office_finding()
    {
        Ok(replay)
    } else {
        Ok(first)
    }
}

impl TraversalResult {
    fn immediate_office_finding(&self) -> bool {
        let pdf = self.encountered_types.contains(&"CL_TYPE_PDF");
        matches!(self.verdict, Verdict::Found(_))
            && !self.deferred_finding
            && !self.consumed_stop
            && !self.limit_reached
            && !self.handler_omission
            && !self.skipped_object
            && self.stage_evidence.ordered_receipts().is_some()
            && !self
                .stage_evidence
                .entries()
                .any(|entry| entry.unresolved_for_finding(pdf))
    }
}

fn traverse<'a>(
    input: &ScanInput<'a>,
    stage_evidence: StageEvidence,
    allow_replay: Option<&'a mut dyn FnMut() -> bool>,
    replay_verdict: Option<&'a Verdict>,
    matcher: &'a mut Matcher<'a>,
    check: &'a mut dyn FnMut() -> io::Result<()>,
) -> io::Result<TraversalResult> {
    let rules = &input.rules;
    let options = input.options;
    let mut walk = Traversal {
        options,
        early_raw: rules.early_raw,
        temporary_directory: input.temporary_directory,
        section_hashes: rules.section_hashes,
        import_hashes: rules.import_hashes,
        certificates: rules.certificates,
        metadata: rules.metadata,
        phishing: rules.phishing,
        file_magic: input.file_magic,
        allowlist: rules.allowlist,
        root_hashes: rules.root_hashes,
        allowed: false,
        parents: Vec::new(),
        root_type: None,
        encountered_types: Vec::new(),
        stage_evidence,
        allow_replay,
        replay_verdict,
        normalized_depth: 0,
        bytes_scanned: 0,
        files_scanned: 0,
        stopped: None,
        consumed_stop: false,
        skipped_object: false,
        handler_omission: false,
        first_limit: None,
        gzip_recursion_only: false,
        deferred_heuristic: None,
        last_handler_hash: [0; 16],
        pdf_hooks: rules.pdf_hooks,
        pe_hooks: rules.pe_hooks,
        pe_hook_hits: Vec::new(),
        pdf_hook_hits: Vec::new(),
        matcher,
        check,
    };
    walk.visit(input.bytes, InputKind::File, None, false)?;
    let limit_reached = walk.first_limit.is_some();
    if let Some(verdict) = walk.stopped {
        return Ok(TraversalResult {
            verdict,
            root_type: walk.root_type,
            encountered_types: walk.encountered_types,
            stage_evidence: walk.stage_evidence,
            deferred_finding: false,
            limit_reached,
            skipped_object: walk.skipped_object,
            handler_omission: walk.handler_omission,
            consumed_stop: walk.consumed_stop,
            finished: false,
        });
    }
    let verdict = match (
        walk.deferred_heuristic,
        walk.first_limit
            .filter(|(_, allowed)| options.alert_exceeds_max && !allowed),
    ) {
        // Pinned daemons can select either name among distinct deferred alerts.
        (Some(_), Some(_)) => Verdict::Incomplete,
        (Some(alert), None) => alert,
        (None, Some((limit, _))) => Verdict::Found(limit.signature()),
        (None, None) => Verdict::Miss,
    };
    let outcome = if verdict == Verdict::Incomplete {
        StageOutcome::Incomplete
    } else if walk.consumed_stop {
        StageOutcome::Stopped
    } else {
        StageOutcome::Returned
    };
    walk.stage_evidence
        .record(StageScope::Scan, ReceiptStage::Finalization, outcome);
    Ok(TraversalResult {
        root_type: walk.root_type,
        encountered_types: walk.encountered_types,
        stage_evidence: walk.stage_evidence,
        deferred_finding: matches!(verdict, Verdict::Found(_)),
        limit_reached,
        skipped_object: walk.skipped_object,
        handler_omission: walk.handler_omission,
        consumed_stop: walk.consumed_stop,
        finished: !walk.consumed_stop,
        verdict,
    })
}

enum MatchFlow {
    Done,
    Handlers,
    HandlerLimit,
}

impl Traversal<'_> {
    fn record_type(&mut self, file_type: &'static str) {
        self.stage_evidence.encounter(file_type);
        if !self.encountered_types.contains(&file_type) {
            self.encountered_types.push(file_type);
        }
    }

    fn record_classified_type(&mut self, file_type: &'static str, kind: InputKind) {
        if self.parents.is_empty() && self.root_type.is_none() {
            self.root_type = Some(file_type);
        }
        self.stage_evidence.identify(
            file_type,
            kind == InputKind::File && embedded::enabled(file_type),
        );
        self.record_type(file_type);
        self.stage_evidence.record(
            StageScope::Object(file_type),
            ReceiptStage::Classification,
            StageOutcome::Returned,
        );
    }

    fn record_handling(
        &mut self,
        file_type: &'static str,
        stage: ReceiptStage,
        handling: Handling,
    ) {
        let outcome = match (handling, &self.stopped) {
            (Handling::Incomplete, _) | (_, Some(Verdict::Incomplete)) => StageOutcome::Incomplete,
            (Handling::Stopped, _) | (_, Some(_)) => StageOutcome::Stopped,
            (Handling::Unrecognized, None) => StageOutcome::Unrecognized,
            (Handling::Complete, None) => StageOutcome::Returned,
        };
        self.stage_evidence
            .record(StageScope::Object(file_type), stage, outcome);
    }

    fn receipt_terminal(&self, returned: bool) -> ReceiptTerminal {
        if !returned {
            return ReceiptTerminal::Error;
        }
        match &self.stopped {
            Some(Verdict::Incomplete) => ReceiptTerminal::Incomplete,
            Some(Verdict::Skipped) => ReceiptTerminal::Skipped,
            Some(_) => ReceiptTerminal::Stopped,
            None => ReceiptTerminal::Returned,
        }
    }

    fn take_stop(&mut self) -> Option<Verdict> {
        if self.stopped.is_some() {
            self.stage_evidence
                .mark_terminal(self.receipt_terminal(true));
        }
        let stopped = self.stopped.take();
        self.consumed_stop |= stopped.is_some();
        stopped
    }

    fn record_limit(&mut self, limit: Limit) -> (Limit, bool) {
        self.gzip_recursion_only = false;
        // Stock considers only the first limit, even if its alert is allowlisted.
        *self.first_limit.get_or_insert((limit, self.allowed))
    }

    fn with_map<T>(
        &mut self,
        bytes: &[u8],
        scan: impl FnOnce(&mut Self) -> io::Result<T>,
    ) -> io::Result<T> {
        let owner = self.allowed;
        if !owner && let Some(allowlist) = self.allowlist {
            self.allowed = match self.root_hashes.take() {
                Some(hashes) => allowlist.matches_hashes(hashes),
                None => allowlist.matches_bytes(bytes, self.check)?,
            };
        }
        self.stage_evidence.map_policy(self.allowed);
        let result = scan(self);
        self.allowed = owner;
        result
    }

    fn recursion_limit(&self) -> usize {
        match self.options.max_recursion {
            0 => 17,
            value => value,
        }
    }

    fn visit(
        &mut self,
        bytes: &[u8],
        kind: InputKind,
        name: Option<&[u8]>,
        normalized: bool,
    ) -> io::Result<()> {
        self.check()?;
        if bytes.len() <= 5 {
            self.skipped_object = true;
            return Ok(());
        }
        if self.options.max_files != 0 && self.files_scanned >= self.options.max_files {
            self.record_limit(Limit::MaxFiles);
            return Ok(());
        }
        if self.skip_declared_size(bytes.len() as u64) {
            return Ok(());
        }
        self.files_scanned += 1;
        self.bytes_scanned += bytes.len() as u64;
        let frame = self.stage_evidence.open(ReceiptKind::Classified, None);
        let result = self
            .with_map(bytes, |walk| walk.visit_map(bytes, kind, name, normalized))
            .and_then(|()| {
                self.stage_evidence
                    .bind_office_map(frame, bytes, self.check)
            });
        self.stage_evidence
            .close(frame, self.receipt_terminal(result.is_ok()));
        result
    }

    fn visit_map(
        &mut self,
        bytes: &[u8],
        kind: InputKind,
        name: Option<&[u8]>,
        normalized: bool,
    ) -> io::Result<()> {
        let replaces_files = self.file_magic.is_some_and(FileMagic::replaces_files);
        if kind == InputKind::File && !replaces_files && classify::ignored(bytes) {
            self.record_classified_type("CL_TYPE_IGNORED", kind);
            self.stage_evidence.mark_terminal(ReceiptTerminal::Skipped);
            self.skipped_object = true;
            if self.parents.is_empty() {
                self.stopped = Some(Verdict::Skipped);
            }
            return Ok(());
        }
        let custom_file = matches!(kind, InputKind::File | InputKind::MailboxLetter)
            && self
                .file_magic
                .is_some_and(|magic| replaces_files || magic.has_patterns());
        let file_type = match self.file_magic {
            Some(magic) if kind == InputKind::Partition || custom_file => {
                magic.classify(bytes, kind, self)?
            }
            _ => classify::FileType::classify(bytes, kind, self)?,
        };
        self.record_classified_type(file_type.name, kind);
        if file_type.name == "CL_TYPE_IGNORED" {
            self.stage_evidence.mark_terminal(ReceiptTerminal::Skipped);
            self.skipped_object = true;
            if self.parents.is_empty() {
                self.stopped = Some(Verdict::Skipped);
            }
            return Ok(());
        }
        if kind == InputKind::MailboxLetter {
            // Directory order is uncertain. Combining hits is valid only for text
            // leaves with the byte and file costs measured by the mailbox parser.
            if !matches!(file_type.parser, classify::Parser::Text)
                || (!replaces_files
                    && (self.options.scan_archive && partition::from_mbr(bytes).is_some()
                        || embedded::possible_text_map(bytes, self)?))
            {
                self.stopped = Some(Verdict::Incomplete);
                return Ok(());
            }
            if !replaces_files && classify::ignored(bytes) {
                self.record_type("CL_TYPE_IGNORED");
                self.stage_evidence.mark_terminal(ReceiptTerminal::Skipped);
                self.skipped_object = true;
                return Ok(());
            }
        }
        if self.options.check_pe_certificates && file_type.context.is_valid_pe() {
            let decision = crate::authenticode::check(
                bytes,
                self.certificates,
                self.allowlist,
                self.allowed,
                self.options.heuristic_scan_precedence,
                self.check,
            )?;
            if let Some(name) = decision.blocked {
                self.stopped = Some(Verdict::Found(name.to_owned()));
                return Ok(());
            }
            for name in decision.heuristics {
                self.report_heuristic(name);
            }
            if decision.trusted {
                self.stage_evidence.mark_terminal(ReceiptTerminal::Skipped);
                self.skipped_object = true;
                if self.parents.is_empty() && self.deferred_heuristic.is_none() {
                    self.stopped = Some(Verdict::Skipped);
                }
                return Ok(());
            }
        }
        let parent_hook_hits = std::mem::take(&mut self.pe_hook_hits);
        let parent_pdf_hits = std::mem::take(&mut self.pdf_hook_hits);
        self.parents.push(Layer {
            normalized,
            target: file_type.context.target(),
            file_type: file_type.name,
            size: bytes.len(),
            name: name.map(Into::into),
        });
        let result = self.scan_classified(bytes, kind, &file_type, custom_file);
        self.parents.pop();
        self.pe_hook_hits = parent_hook_hits;
        self.pdf_hook_hits = parent_pdf_hits;
        result
    }

    fn scan_classified(
        &mut self,
        bytes: &[u8],
        kind: InputKind,
        file_type: &classify::FileType,
        custom_file: bool,
    ) -> io::Result<()> {
        let normalized = matches!(kind, InputKind::Normalized(_));
        let mut recheck_without_digest = false;
        if self.early_raw {
            if self.stopped.is_some() {
                return Ok(());
            }
            // Stock's early scanraw uses the classified type and disables raw type recognition.
            recheck_without_digest = self.match_layer(
                bytes,
                &file_type.context,
                normalized,
                !matches!(
                    file_type.parser,
                    classify::Parser::Text | classify::Parser::None
                ) || (custom_file && file_type.parser == classify::Parser::Text),
                !normalized,
                None,
            )?;
            if self.stopped.is_some() {
                return Ok(());
            }
        }
        let handling = file_type.before_raw(bytes, self.options, self)?;
        self.record_handling(file_type.name, ReceiptStage::BeforeRawDispatch, handling);
        if handling == Handling::Incomplete {
            self.stopped = Some(Verdict::Incomplete);
        }
        let recognize = !self.early_raw
            && kind == InputKind::File
            && (!matches!(file_type.parser, classify::Parser::Html { .. })
                || !self.options.scan_html)
            && embedded::enabled(file_type.name);
        let type_scan = if self.stopped.is_none()
            && recognize
            && let Some(magic) = self.file_magic
        {
            let scan = magic.raw_scan(bytes, file_type, self.options.max_files)?;
            self.stage_evidence.record(
                StageScope::Object(file_type.name),
                ReceiptStage::RawTypePrepare,
                if scan.is_some() {
                    StageOutcome::Returned
                } else {
                    StageOutcome::Unrecognized
                },
            );
            scan
        } else {
            None
        };
        if !self.early_raw
            && self.stopped.is_none()
            && (!matches!(file_type.parser, classify::Parser::Html { .. })
                || !self.options.scan_html)
        {
            recheck_without_digest = self.match_layer(
                bytes,
                &file_type.context,
                normalized,
                handling == Handling::Complete
                    || (custom_file && file_type.parser == classify::Parser::Text),
                !normalized,
                type_scan.as_ref().and_then(file_magic::RawTypeScan::order),
            )?;
        }
        if self.stopped.is_none() {
            let types = type_scan.map(|scan| scan.finish(self.check)).transpose()?;
            if types.is_some() {
                self.stage_evidence.record(
                    StageScope::Object(file_type.name),
                    ReceiptStage::RawTypeFinish,
                    StageOutcome::Returned,
                );
            }
            let handling = self.after_raw(bytes, file_type, recognize, types)?;
            self.record_handling(file_type.name, ReceiptStage::AfterRawDispatch, handling);
            if handling == Handling::Incomplete {
                self.stopped = Some(Verdict::Incomplete);
            }
            // Stock's final binary pass checks the same map with no reference digest.
            if (self.early_raw || custom_file || recheck_without_digest)
                && matches!(
                    file_type.name,
                    "CL_TYPE_BINARY_DATA" | "CL_TYPE_PYTHON_COMPILED"
                )
                && self.stopped.is_none()
            {
                let context = ObjectContext::typed(Target::Other, bytes);
                self.match_layer(bytes, &context, false, true, false, None)?;
            }
        }
        Ok(())
    }

    fn match_layer(
        &mut self,
        bytes: &[u8],
        context: &ObjectContext,
        normalized: bool,
        handled_format: bool,
        logical_rescan: bool,
        raw_order: Option<&dyn RawPatternOrder>,
    ) -> io::Result<bool> {
        let file_type = self.parents.last().expect("current layer").file_type;
        self.match_steps(bytes, file_type, None, raw_order, |walk, step| {
            let (layer, parents) = walk.parents.split_last().expect("current layer");
            let object = Object {
                logical_step: step,
                bytes,
                context,
                layer,
                parents,
                normalized,
                body_only: false,
                logical_rescan,
                logical: LogicalObject {
                    parents: Layer::logical_parents(&walk.parents),
                    recursion_level: parents.len() + walk.normalized_depth,
                    file_size: bytes.len(),
                    unmapped_script: false,
                    script_source: None,
                },
                handled_format,
                pe_hook_hits: (walk.pe_hooks.is_some() && !normalized && context.is_valid_pe())
                    .then_some(&mut walk.pe_hook_hits),
                pdf_hook_hits: (walk.pdf_hooks.is_some() && !normalized)
                    .then_some(&mut walk.pdf_hook_hits),
            };
            (walk.matcher)(object, walk.check)
        })
    }

    fn match_view(
        &mut self,
        bytes: &[u8],
        file_type: &'static str,
        virtual_layer: Option<&Layer>,
        evaluate: impl FnMut(&mut Self, LogicalStep<'_>) -> io::Result<Verdict>,
    ) -> io::Result<bool> {
        let frame = self
            .stage_evidence
            .open(ReceiptKind::Virtual, Some(file_type));
        self.record_type(file_type);
        let result = self.match_steps(bytes, file_type, virtual_layer, None, evaluate);
        self.stage_evidence
            .close(frame, self.receipt_terminal(result.is_ok()));
        result
    }

    fn match_steps(
        &mut self,
        bytes: &[u8],
        file_type: &'static str,
        virtual_layer: Option<&Layer>,
        raw_order: Option<&dyn RawPatternOrder>,
        evaluate: impl FnMut(&mut Self, LogicalStep<'_>) -> io::Result<Verdict>,
    ) -> io::Result<bool> {
        let owner = self.allowed;
        let result = if virtual_layer.is_some() {
            self.with_map(bytes, |walk| {
                walk.match_map_steps(bytes, virtual_layer, owner, raw_order, evaluate)
            })
        } else {
            self.match_map_steps(bytes, virtual_layer, owner, raw_order, evaluate)
        }?;
        let outcome = match &self.stopped {
            Some(Verdict::Incomplete) => StageOutcome::Incomplete,
            Some(_) => StageOutcome::Stopped,
            None => StageOutcome::Returned,
        };
        self.stage_evidence.record(
            StageScope::Object(file_type),
            ReceiptStage::RawSignatureEvaluation,
            outcome,
        );
        Ok(result)
    }

    fn match_map_steps(
        &mut self,
        bytes: &[u8],
        virtual_layer: Option<&Layer>,
        owner_allowed: bool,
        raw_order: Option<&dyn RawPatternOrder>,
        mut evaluate: impl FnMut(&mut Self, LogicalStep<'_>) -> io::Result<Verdict>,
    ) -> io::Result<bool> {
        let mut cursor = None;
        let mut body_stops = BodyWindowStops::default();
        let mapped_allowed = self.allowed;
        let mut recheck = false;
        loop {
            self.allowed = mapped_allowed;
            let output = self.bytecode_output();
            let mut restored_output = false;
            let mut deferred_pua = None;
            let step = LogicalStep {
                allowed: mapped_allowed,
                owner_allowed,
                cursor: &mut cursor,
                output: &output,
                directory: self.temporary_directory,
                restored_output: &mut restored_output,
                raw_order,
                body_stops: &mut body_stops,
                deferred_pua: &mut deferred_pua,
                defer_pua: !self.options.heuristic_scan_precedence,
            };
            let verdict = evaluate(self, step)?;
            match deferred_pua {
                Some(Verdict::Found(name)) => record_deferred(&mut self.deferred_heuristic, name),
                Some(Verdict::Incomplete) => self.deferred_heuristic = Some(Verdict::Incomplete),
                _ => (),
            }
            if restored_output {
                self.allowed = owner_allowed;
            }
            let output = output.into_inner();
            if let Some(reason) = output.rejected {
                self.record_limit(reason);
            }
            if let Some(snapshot) = output.snapshot {
                let layer = virtual_layer.filter(|_| !restored_output);
                if let Some(layer) = layer {
                    self.parents.push(layer.clone());
                }
                let result = self.bytecode_child(snapshot, output.size);
                if layer.is_some() {
                    self.parents.pop();
                }
                result?;
                if self.stopped.is_some() {
                    return Ok(recheck);
                }
            }
            match self.apply_verdict(bytes, verdict)? {
                MatchFlow::Handlers => recheck = true,
                MatchFlow::HandlerLimit => return Ok(true),
                MatchFlow::Done => (),
            }
            if self.stopped.is_some() || cursor.is_none() {
                return Ok(recheck);
            }
        }
    }

    fn bytecode_output(&self) -> std::cell::RefCell<crate::bytecode::Output> {
        std::cell::RefCell::new(crate::bytecode::Output::new(self.bytecode_limits()))
    }

    fn bytecode_limits(&self) -> crate::bytecode::OutputLimits {
        crate::bytecode::OutputLimits {
            file_size: self.max_file_size(),
            scan_remaining: unlimited_if_zero(self.options.max_scan_size)
                .saturating_sub(self.bytes_scanned),
            file_slot: self.options.max_files == 0 || self.files_scanned < self.options.max_files,
        }
    }

    fn bytecode_child(&mut self, snapshot: Snapshot, size: u64) -> io::Result<()> {
        if self.charge_bytecode_output(size) {
            self.scan_bytecode_child(snapshot, size)?;
        }
        Ok(())
    }

    fn charge_bytecode_output(&mut self, size: u64) -> bool {
        // Stock extract_new charges the completed output before the recursive file scan.
        if self.skip_declared_size(size) {
            return false;
        }
        if self.options.max_files != 0 && self.files_scanned >= self.options.max_files {
            self.record_limit(Limit::MaxFiles);
            return false;
        }
        self.files_scanned += 1;
        self.bytes_scanned += size;
        true
    }

    fn scan_bytecode_child(&mut self, snapshot: Snapshot, size: u64) -> io::Result<Option<Limit>> {
        self.check()?;
        // The recursive stock scanner skips tiny files, then checks bytes before count and depth.
        if size <= 5 {
            self.skipped_object = true;
            return Ok(None);
        }
        if let Some(reason) = self.size_limit(size).or_else(|| self.child_limit()) {
            self.record_limit(reason);
            return Ok(Some(reason));
        }
        self.visit_snapshot(snapshot, None, None)?;
        Ok(None)
    }

    fn extract_bytecode(
        &mut self,
        output: &std::cell::RefCell<crate::bytecode::Output>,
        first_finding: &mut Option<String>,
    ) -> io::Result<Option<u32>> {
        let (snapshot, size) = {
            let mut spool = output.borrow_mut();
            if let Some(reason) = spool.rejected.take() {
                self.record_limit(reason);
            }
            if spool.size == 0 {
                return Ok(Some(0));
            }
            if !self.charge_bytecode_output(spool.size) {
                return Ok(Some(u32::MAX));
            }
            let size = std::mem::take(&mut spool.size);
            (
                spool.snapshot.take().expect("nonempty bytecode output"),
                size,
            )
        };
        let limit = self.scan_bytecode_child(snapshot, size)?;
        output.borrow_mut().limits = self.bytecode_limits();
        if let Some(stopped) = self.take_stop() {
            if stopped == Verdict::Incomplete && first_finding.is_some() {
                // The API result is unknown. Stop this VM and retain the earlier detection.
                return Ok(None);
            }
            let Verdict::Found(name) = stopped else {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "incomplete bytecode child scan",
                ));
            };
            first_finding.get_or_insert(name);
            return Ok(Some(1));
        }
        Ok(Some(match limit {
            Some(Limit::MaxRecursion) => 23,
            Some(Limit::MaxFileSize | Limit::MaxScanSize) => 24,
            Some(Limit::MaxFiles) => 25,
            Some(Limit::MaxScanTime) => return Err(io::ErrorKind::TimedOut.into()),
            None => 0,
        }))
    }

    // Return whether a later stage on the same map may need to retry without a digest.
    fn apply_verdict(&mut self, bytes: &[u8], verdict: Verdict) -> io::Result<MatchFlow> {
        match verdict {
            Verdict::Handlers { rules, finding } => {
                let unsupported = |message| io::Error::new(io::ErrorKind::Unsupported, message);
                let mut md5 = Md5::new();
                for block in bytes.chunks(64 << 10) {
                    self.check()?;
                    md5.update(block);
                }
                let hash: [u8; 16] = md5.finalize().into();
                for (name, kind) in rules {
                    if self.last_handler_hash == hash {
                        if let Some(name) = name.map_err(unsupported)?
                            && !self.allowed
                            && self.stop_for_finding(name)
                        {
                            return Ok(MatchFlow::Done);
                        }
                        continue;
                    }
                    self.last_handler_hash = hash;
                    let limit = (self.parents.len() + self.normalized_depth
                        >= self.recursion_limit())
                    .then_some(Limit::MaxRecursion)
                    .or_else(|| self.child_limit())
                    .or_else(|| self.size_limit(bytes.len() as u64));
                    if let Some(limit) = limit {
                        self.record_limit(limit);
                        return Ok(MatchFlow::HandlerLimit);
                    }
                    let filename = self.parents.last().and_then(|p| p.name.clone());
                    self.visit(bytes, InputKind::Handler(kind), filename.as_deref(), false)?;
                    if self.stopped.is_some() {
                        return Ok(MatchFlow::Done);
                    }
                }
                if let Some(name) = finding.map_err(unsupported)?
                    && !self.allowed
                {
                    self.stop_for_finding(name);
                }
                return Ok(MatchFlow::Handlers);
            }
            Verdict::Miss => (),
            Verdict::Found(_) if self.allowed => (),
            Verdict::Found(name) => {
                self.stop_for_finding(name);
            }
            other => self.stopped = Some(other),
        }
        Ok(MatchFlow::Done)
    }

    fn stop_for_finding(&mut self, name: String) -> bool {
        if defer_pua(
            !self.options.heuristic_scan_precedence,
            &mut self.deferred_heuristic,
            &name,
        ) {
            return false;
        }
        self.stopped = Some(Verdict::Found(name));
        true
    }

    fn after_raw(
        &mut self,
        bytes: &[u8],
        file_type: &classify::FileType,
        recognize: bool,
        types: Option<file_magic::RawTypes>,
    ) -> io::Result<Handling> {
        let replaces_files = self.file_magic.is_some_and(FileMagic::replaces_files);
        let mut parsed_html = false;
        if recognize {
            let status =
                self.dispatch_raw_types(bytes, file_type, !replaces_files, types.as_ref())?;
            self.record_handling(file_type.name, ReceiptStage::RawTypeDispatch, status);
            if matches!(status, Handling::Incomplete | Handling::Stopped) || self.stopped.is_some()
            {
                return Ok(status);
            }
            let late_parser = match (file_type.name, types.and_then(|types| types.found)) {
                ("CL_TYPE_TEXT_ASCII" | "CL_TYPE_GIF", Some("CL_TYPE_HTML"))
                    if self.options.scan_html
                        && !self
                            .parents
                            .iter()
                            .rev()
                            .nth(1)
                            .is_some_and(|layer| layer.file_type == "CL_TYPE_AUTOIT") =>
                {
                    parsed_html = true;
                    Some((
                        "CL_TYPE_HTML",
                        Target::Html,
                        classify::Parser::Html { big_endian: false },
                    ))
                }
                ("CL_TYPE_TEXT_ASCII", Some("CL_TYPE_MAIL")) if self.options.scan_mail => {
                    Some(("CL_TYPE_MAIL", Target::Mail, classify::Parser::Mail))
                }
                _ => None,
            };
            if let Some((name, target, parser)) = late_parser {
                self.record_type(name);
                let layer = self.parents.last_mut().expect("current layer");
                layer.file_type = name;
                layer.target = target;
                let status = text::before_raw(parser, bytes, self)?;
                self.record_handling(name, ReceiptStage::BeforeRawDispatch, status);
                if matches!(status, Handling::Incomplete | Handling::Stopped)
                    || self.stopped.is_some()
                {
                    return Ok(status);
                }
            }
        }
        if !self.allowed
            && self.options.scan_pe
            && matches!(file_type.parser, classify::Parser::Pe)
            && let Some(index) = self.section_hashes
        {
            let defer = !self.options.heuristic_scan_precedence;
            let deferred = &mut self.deferred_heuristic;
            for section in file_type.context.pe_sections(bytes) {
                if let Some(name) = index.match_bytes_with(section, self.check, |name| {
                    !defer_pua(defer, deferred, name)
                })? {
                    self.stopped = Some(Verdict::Found(name));
                    return Ok(Handling::Stopped);
                }
            }
        }
        if parsed_html {
            return Ok(Handling::Complete);
        }
        if replaces_files
            && file_type.parser == classify::Parser::Text
            && self.options.scan_html
            && self.options.scan_normalized_script
        {
            // Built-in HTML and mail patterns did not retype this text.
            return text::script(bytes, self);
        }
        file_type.after_raw(bytes, self.options, self)
    }

    fn dispatch_raw_types(
        &mut self,
        bytes: &[u8],
        file_type: &classify::FileType,
        builtin: bool,
        types: Option<&file_magic::RawTypes>,
    ) -> io::Result<Handling> {
        let zip_eligible =
            self.options.scan_archive && self.options.scan_zip && file_type.name != "CL_TYPE_ZIP";
        if zip_eligible && types.is_some_and(|types| types.zip_collection_capped) {
            embedded::record_zip_candidate(self, true, false);
        }
        let builtin = builtin
            && (self.options.scan_archive
                || self.options.scan_pe && embedded::pe_carrier(file_type.name)
                || self.options.scan_pdf && xdp::can_retype(file_type.name));
        let mut disks = if builtin && self.options.scan_archive {
            [
                file_type.parser.disk_descriptor(),
                if matches!(
                    file_type.parser,
                    classify::Parser::PartitionMap("CL_TYPE_APM")
                ) {
                    None
                } else {
                    partition::from_mbr(bytes).map(|name| (510, classify::Disk::PartitionMap(name)))
                },
                dmg::recognized(bytes).then(|| (bytes.len() - 512, classify::Disk::Dmg)),
            ]
        } else {
            [None; 3]
        };
        if let Some(types) = types {
            for entry in &mut disks {
                if let Some((offset, disk)) = *entry {
                    let allowed = match disk {
                        classify::Disk::Iso(layout) => {
                            types.permits(offset, iso::PVD.len() - 1)
                                && types.permits(layout.next_type_part(offset), 5)
                        }
                        classify::Disk::Udf => types.permits(offset, 6),
                        classify::Disk::Dmg => types.permits(offset, 4),
                        classify::Disk::PartitionMap(_) => types.permits(offset, 2),
                    };
                    if !allowed {
                        *entry = None;
                    }
                }
            }
        }
        disks.sort_by_key(|disk| disk.map_or(usize::MAX, |(offset, _)| offset));
        let mut disks = disks.into_iter().flatten().peekable();
        let mut hits = types
            .into_iter()
            .flat_map(|types| &types.offsets)
            .peekable();
        let mut count = 0;
        let mut start = 0;
        loop {
            let disk_at = disks.peek().map(|(offset, _)| *offset);
            let hit_at = hits.peek().map(|hit| hit.trigger);
            let before = match (disk_at, hit_at) {
                (Some(disk), Some(hit)) => disk.min(hit),
                (Some(at), None) | (None, Some(at)) => at,
                (None, None) => bytes.len(),
            };
            if builtin && before > start {
                let status = embedded::extract(
                    bytes,
                    file_type.name,
                    start..before,
                    &mut count,
                    types,
                    self.options,
                    self,
                )?;
                if status == Handling::Incomplete || self.stopped.is_some() {
                    return Ok(status);
                }
                if status == Handling::Stopped {
                    // The built-in scan can end after traversing a PE suffix.
                    // Keep its existing boundary before a queued disk parser.
                    if disk_at.is_some() || hit_at.is_some() {
                        return Ok(status);
                    }
                    break;
                }
                start = before;
            }
            let status = if disk_at.is_some_and(|disk| hit_at.is_none_or(|hit| disk <= hit)) {
                let (_, disk) = disks.next().expect("queued disk");
                self.record_type(disk.name());
                self.parents.last_mut().expect("current image").file_type = disk.name();
                let status = disk.extract(bytes, self)?;
                self.record_handling(disk.name(), ReceiptStage::EmbeddedHandler, status);
                status
            } else if let Some(hit) = hits.next() {
                self.check()?;
                let queued = embedded::can_queue(hit.name, count, self.options.max_files);
                if hit.name == "CL_TYPE_ZIPSFX" {
                    let eligible = zip_eligible && (1..=bytes.len()).contains(&hit.offset);
                    embedded::record_zip_candidate(self, eligible, queued);
                }
                if !queued {
                    continue;
                }
                count += 1;
                self.dispatch_type_match(bytes, file_type.name, hit.name, hit.offset)?
            } else {
                break;
            };
            if status == Handling::Incomplete || self.stopped.is_some() {
                return Ok(status);
            }
            if status == Handling::Stopped {
                break;
            }
        }
        Ok(Handling::Unrecognized)
    }

    fn dispatch_type_match(
        &mut self,
        bytes: &[u8],
        carrier: &str,
        kind: &'static str,
        offset: usize,
    ) -> io::Result<Handling> {
        if offset == 0 {
            return Ok(Handling::Unrecognized);
        }
        let current = self.parents.last().expect("current layer").file_type;
        let disk = if self.options.scan_archive {
            match kind {
                "CL_TYPE_MBR" => partition::from_mbr(bytes).map(classify::Disk::PartitionMap),
                "CL_TYPE_DMG" => Some(classify::Disk::Dmg),
                "CL_TYPE_UDF" if offset == udf::RECOGNITION => Some(classify::Disk::Udf),
                "CL_TYPE_UDF" if offset > udf::RECOGNITION => return Ok(Handling::Incomplete),
                _ => None,
            }
        } else {
            None
        };
        if let Some(disk) = disk {
            self.record_type(disk.name());
            self.parents.last_mut().expect("current layer").file_type = disk.name();
            let status = disk.extract(bytes, self)?;
            self.record_handling(disk.name(), ReceiptStage::EmbeddedHandler, status);
            return Ok(status);
        }
        if kind == "CL_TYPE_ISO9660" && self.options.scan_archive {
            let volume = iso::Layout::recognize(bytes)
                .filter(|layout| layout.descriptor_offset() == offset)
                .map(|layout| (bytes, layout))
                .or_else(|| iso::Layout::at(bytes, offset));
            let Some((volume, layout)) = volume else {
                return Ok(Handling::Incomplete);
            };
            self.record_type(kind);
            self.parents.last_mut().expect("current layer").file_type = kind;
            let status = iso::extract(volume, layout, self)?;
            self.record_handling(kind, ReceiptStage::EmbeddedHandler, status);
            return Ok(status);
        }
        if xdp::can_retype(current) {
            let xml = match kind {
                "CL_TYPE_XML_WORD" => Some(xml::Format::Word),
                "CL_TYPE_XML_XL" => Some(xml::Format::Excel),
                "CL_TYPE_XML_HWP" => Some(xml::Format::Hwp),
                _ => None,
            };
            if let Some(xml) = xml.filter(|_| self.options.scan_xml_docs) {
                self.record_type(kind);
                self.parents.last_mut().expect("current layer").file_type = kind;
                let status = xml.extract(bytes, self)?;
                self.record_handling(kind, ReceiptStage::EmbeddedHandler, status);
                return Ok(status);
            }
            if kind == "CL_TYPE_XDP" && self.options.scan_pdf {
                return self.embedded_xdp(bytes);
            }
            if kind == "CL_TYPE_MHTML" && self.options.scan_mail {
                self.record_type(kind);
                self.parents.last_mut().expect("current layer").file_type = kind;
                let status = text::before_raw(classify::Parser::Mail, bytes, self)?;
                self.record_handling(kind, ReceiptStage::EmbeddedHandler, status);
                return Ok(status);
            }
        }
        let Some(suffix) = bytes.get(offset..) else {
            return Ok(Handling::Unrecognized);
        };
        if kind == "CL_TYPE_MSEXE"
            && self.options.scan_pe
            && embedded::pe_carrier(carrier)
            && (self.options.max_embedded_pe == 0
                || suffix.len() as u64 <= self.options.max_embedded_pe)
            && ObjectContext::raw(suffix).is_valid_pe()
        {
            let status = self.embedded_archive(kind, suffix)?;
            return Ok(if status == Handling::Incomplete {
                status
            } else {
                Handling::Stopped
            });
        }
        if !self.options.scan_archive {
            return Ok(Handling::Unrecognized);
        }
        let (kind, suffix) = match kind {
            "CL_TYPE_ZIPSFX" => ("CL_TYPE_ZIP", suffix),
            "CL_TYPE_CABSFX" => ("CL_TYPE_MSCAB", suffix),
            "CL_TYPE_ARJSFX" => ("CL_TYPE_ARJ", suffix),
            "CL_TYPE_7ZSFX" => ("CL_TYPE_7Z", suffix),
            "CL_TYPE_EGGSFX" => ("CL_TYPE_EGG", suffix),
            "CL_TYPE_AUTOIT" | "CL_TYPE_ISHIELD_MSI" if carrier == "CL_TYPE_MSEXE" => {
                (kind, suffix)
            }
            "CL_TYPE_NULSFT" if carrier == "CL_TYPE_MSEXE" && offset > 4 => {
                (kind, &bytes[offset - 4..])
            }
            _ => return Ok(Handling::Unrecognized),
        };
        if kind == carrier {
            return Ok(Handling::Unrecognized);
        }
        self.embedded_archive(kind, suffix)
    }

    fn report_hook_detection(&mut self, name: &str) -> bool {
        if self.allowed {
            return false;
        }
        if name.starts_with("BC.Heuristics") {
            return self.report_heuristic(name);
        }
        self.stopped = Some(Verdict::Found(name.to_owned()));
        true
    }

    fn native_observation(&self, outcome: StageOutcome) -> (Option<&'static str>, StageOutcome) {
        let outcome = match (&self.stopped, outcome) {
            (Some(Verdict::Incomplete), _) | (_, StageOutcome::Incomplete) => {
                StageOutcome::Incomplete
            }
            (Some(_), _) => StageOutcome::Stopped,
            (_, outcome) => outcome,
        };
        let layer_type = self.parents.last().map(|layer| layer.file_type);
        (layer_type, outcome)
    }

    fn record_native_receipt(&mut self, stage: ReceiptStage, outcome: StageOutcome) {
        let (layer_type, outcome) = self.native_observation(outcome);
        self.stage_evidence
            .record_native_receipt(layer_type, Some(stage), outcome);
    }
}

impl ChildSink for Traversal<'_> {
    fn phishing_enabled(&self) -> bool {
        !self.allowed
            && self.phishing.is_some_and(|rules| {
                rules.has_domains()
                    || rules.has_hashes()
                    || self.options.alert_phishing_ssl
                    || self.options.alert_phishing_cloak
            })
    }

    fn phishing_link(
        &mut self,
        real: &[u8],
        displayed: &[u8],
        kind: crate::phishing::LinkKind,
    ) -> io::Result<bool> {
        let Some(rules) = self.phishing else {
            return Ok(false);
        };
        let name = match rules.check_link(real, displayed, kind, self.options, self.check) {
            Ok(Some(name)) => name,
            Ok(None) => return Ok(false),
            Err(err)
                if err.kind() == io::ErrorKind::Unsupported
                    && !self.options.heuristic_scan_precedence =>
            {
                // An ordinary finding still takes precedence over this URL.
                self.deferred_heuristic = Some(Verdict::Incomplete);
                return Ok(false);
            }
            Err(err) => return Err(err),
        };
        if !self.allowed
            && !self.options.heuristic_scan_precedence
            && let Some(Verdict::Found(prior)) = &self.deferred_heuristic
            && prior.starts_with("Heuristics.Phishing.Email.")
        {
            self.deferred_heuristic = Some(Verdict::Found(name.into()));
            return Ok(false);
        }
        Ok(self.report_heuristic(name))
    }

    fn office_zip_header(&mut self, directory_offset: Option<u32>, descriptor: bool) -> bool {
        let (carrier, offset) = match (self.parents.as_slice(), directory_offset) {
            ([.., current], Some(offset)) => (current, offset),
            ([.., parent, suffix], None) => {
                let Some(offset) = parent
                    .size
                    .checked_sub(suffix.size)
                    .and_then(|n| u32::try_from(n).ok())
                else {
                    return false;
                };
                (parent, offset)
            }
            _ => return false,
        };
        if !carrier.file_type.starts_with("CL_TYPE_OOXML_") {
            return false;
        }
        self.stage_evidence.zip_header(offset, descriptor);
        true
    }

    fn has_zip_metadata(&self) -> bool {
        self.metadata.is_some_and(|metadata| {
            self.parents
                .last()
                .is_some_and(|parent| metadata.has_zip(parent.file_type))
        })
    }

    fn zip_metadata(
        &mut self,
        header: ZipMetadataHeader,
        member: crate::container_metadata::Member<'_>,
    ) -> io::Result<bool> {
        let stage = match header {
            ZipMetadataHeader::Central => ReceiptStage::ZipCentralMetadata,
            ZipMetadataHeader::Local => ReceiptStage::ZipLocalMetadata,
        };
        if self.allowed {
            self.record_native_receipt(stage, StageOutcome::Unrecognized);
            return Ok(false);
        }
        let metadata = self.metadata.expect("ZIP metadata is enabled");
        let parent = self.parents.last().expect("active ZIP map");
        let size = parent.size;
        for (index, rule) in metadata.zip_rules(parent.file_type).enumerate() {
            if index % 32 == 0
                && let Err(error) = (self.check)()
            {
                self.record_native_receipt(stage, StageOutcome::Incomplete);
                return Err(error);
            }
            let Some(name) = rule.match_name(size, &member) else {
                continue;
            };
            let stopped = if name.starts_with("PUA.")
                || name.starts_with("Heuristics.")
                || name.starts_with("BC.Heuristics.")
            {
                self.report_heuristic(name)
            } else {
                self.stopped = Some(Verdict::Found(name.to_owned()));
                true
            };
            if stopped {
                self.record_native_receipt(stage, StageOutcome::Stopped);
                return Ok(true);
            }
        }
        self.record_native_receipt(stage, StageOutcome::Returned);
        Ok(false)
    }
    fn pdf_hooks_enabled(&self) -> bool {
        self.pdf_hooks.is_some_and(|hooks| {
            hooks
                .programs
                .iter()
                .any(|(condition, _)| condition.is_none_or(|id| self.pdf_hook_hits.contains(&id)))
        })
    }

    fn run_pdf_hooks(
        &mut self,
        input: &[u8],
        context: PdfHookContext<'_>,
    ) -> io::Result<HookControl> {
        let mut control = HookControl::Continue;
        if let Some(hooks) = self.pdf_hooks {
            self.pdf_hook_hits.sort_unstable();
            for (condition, program) in hooks.programs {
                if condition.is_some_and(|id| self.pdf_hook_hits.binary_search(&id).is_err()) {
                    continue;
                }
                match program.run_pdf(
                    input,
                    context,
                    hooks.debug,
                    hooks.timeout,
                    &mut *self.check,
                )? {
                    PdfHookResult::Found(name) if self.report_hook_detection(name) => {
                        return Ok(HookControl::Found);
                    }
                    PdfHookResult::Found(_) | PdfHookResult::Continue => (),
                    PdfHookResult::Break => control = HookControl::Break,
                }
            }
        }
        Ok(control)
    }

    fn run_pe_all_hooks(&mut self, bytes: &[u8]) -> io::Result<HookControl> {
        let Some(hooks) = self.pe_hooks.filter(|_| !self.pe_hook_hits.is_empty()) else {
            return Ok(HookControl::Continue);
        };
        let mut control = HookControl::Continue;
        self.pe_hook_hits.sort_unstable();
        for (id, program) in hooks.programs {
            if self.pe_hook_hits.binary_search(id).is_err() {
                continue;
            }
            match program.run_pe_all(bytes, hooks.debug, hooks.timeout, &mut *self.check)? {
                PdfHookResult::Found(name) if self.report_hook_detection(name) => {
                    return Ok(HookControl::Found);
                }
                PdfHookResult::Break => control = HookControl::Break,
                PdfHookResult::Continue | PdfHookResult::Found(_) => (),
            }
        }
        Ok(control)
    }

    fn match_pe_imports(&mut self, bytes: &[u8]) -> io::Result<bool> {
        let Some(index) = self.import_hashes.filter(|_| !self.allowed) else {
            return Ok(false);
        };
        let names = match pe_imports::canonical(bytes, self.check) {
            Ok(Some(names)) => names,
            Ok(None) => return Ok(false),
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                self.stopped = Some(Verdict::Incomplete);
                return Ok(true);
            }
            Err(error) => return Err(error),
        };
        let defer = !self.options.heuristic_scan_precedence;
        let deferred = &mut self.deferred_heuristic;
        if let Some(name) =
            index.match_bytes_with(&names, self.check, |name| !defer_pua(defer, deferred, name))?
        {
            self.stopped = Some(Verdict::Found(name));
            return Ok(true);
        }
        Ok(false)
    }

    fn run_pe_unpackers(&mut self, bytes: &[u8]) -> io::Result<bool> {
        let Some(hooks) = self.pe_hooks else {
            return Ok(false);
        };
        // PE_ALL sorted the matched prefilter IDs before the native unpacker phase.
        for (condition, program) in hooks.unpackers {
            if condition.is_some_and(|id| self.pe_hook_hits.binary_search(&id).is_err()) {
                continue;
            }
            let output = self.bytecode_output();
            let directory = self.temporary_directory;
            let session = std::cell::RefCell::new((&mut *self, None));
            let result = program.run_pe_unpacker(
                bytes,
                crate::bytecode::UnpackerInput {
                    output: &output,
                    directory,
                    extract: &|| {
                        let mut state = session.borrow_mut();
                        let (walk, first) = &mut *state;
                        walk.extract_bytecode(&output, first)
                    },
                },
                hooks.debug,
                hooks.timeout,
                || session.borrow_mut().0.check(),
            )?;
            let (_, extracted) = session.into_inner();
            let output = output.into_inner();
            if let Some(reason) = output.rejected {
                self.record_limit(reason);
            }
            if let Some(snapshot) = output.snapshot {
                self.bytecode_child(snapshot, output.size)?;
                if self.stopped.is_some() {
                    if let Some(first) = extracted {
                        self.stopped = Some(Verdict::Found(first));
                    }
                    return Ok(true);
                }
            }
            if let PdfHookResult::Found(name) = result
                && self.report_hook_detection(name)
            {
                return Ok(true);
            }
            if let Some(first) = extracted {
                self.stopped = Some(Verdict::Found(first));
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn ole_last_stream(&self) -> Option<usize> {
        self.stage_evidence.ole_last_stream()
    }

    fn continue_ole_replay(&mut self, id: usize, last: bool) -> bool {
        if !matches!(self.stopped, Some(Verdict::Found(_))) {
            return false;
        }
        if !last
            && self.stopped.as_ref() == self.replay_verdict
            && self.stage_evidence.record_office_agreement(id)
        {
            // The child keeps its stopped receipt. Only the replay continues.
            self.stopped = None;
            return true;
        }
        self.stage_evidence
            .ole_stream_stop(id, last, self.allow_replay.take());
        false
    }

    fn at_root(&self) -> bool {
        self.parents.len() == 1
    }

    fn can_enter_child(&mut self) -> bool {
        if let Some(reason) = self.child_limit() {
            self.record_limit(reason);
            return false;
        }
        true
    }
    fn autoit_child_stop(&mut self, size: u64) -> bool {
        let Some(limit) = self.size_limit(size).or_else(|| self.child_limit()) else {
            return false;
        };
        let (limit, allowed) = self.record_limit(limit);
        self.stopped = Some(if self.options.alert_exceeds_max && !allowed {
            Verdict::Found(limit.signature())
        } else {
            // The pinned daemon reports a finding without a signature name here.
            Verdict::Incomplete
        });
        true
    }

    fn child_limit(&self) -> Option<Limit> {
        if self.options.max_files != 0 && self.files_scanned >= self.options.max_files {
            Some(Limit::MaxFiles)
        } else if self.parents.len() + self.normalized_depth >= self.recursion_limit() {
            Some(Limit::MaxRecursion)
        } else {
            None
        }
    }

    fn match_generic_view(&mut self, bytes: &[u8]) -> io::Result<bool> {
        if !self.can_enter_child() || self.skip_declared_size(bytes.len() as u64) {
            return Ok(false);
        }
        self.check()?;
        let context = ObjectContext::typed(Target::Generic, bytes);
        let layer = Layer {
            normalized: false,
            file_type: "CL_TYPE_ANY",
            target: Target::Generic,
            name: None,
            size: bytes.len(),
        };
        self.match_view(bytes, layer.file_type, Some(&layer), |walk, step| {
            let object = Object {
                logical_step: step,
                bytes,
                context: &context,
                parents: &walk.parents,
                layer: &layer,
                normalized: false,
                body_only: false,
                logical_rescan: false,
                logical: LogicalObject {
                    parents: &walk.parents,
                    recursion_level: walk.parents.len() + walk.normalized_depth,
                    file_size: bytes.len(),
                    unmapped_script: false,
                    script_source: None,
                },
                handled_format: true,
                pe_hook_hits: None,
                pdf_hook_hits: None,
            };
            (walk.matcher)(object, walk.check)
        })?;
        Ok(self.stopped.is_some())
    }

    fn embedded_xdp(&mut self, bytes: &[u8]) -> io::Result<Handling> {
        let layer = self.parents.last_mut().expect("XDP has an owning object");
        if !xdp::can_retype(layer.file_type) {
            return Ok(Handling::Unrecognized);
        }
        layer.file_type = "CL_TYPE_XDP";
        self.record_type("CL_TYPE_XDP");
        let status = xdp::extract(bytes, self)?;
        self.record_handling("CL_TYPE_XDP", ReceiptStage::EmbeddedHandler, status);
        Ok(status)
    }

    fn cooked_iso(
        &mut self,
        bytes: &[u8],
        layout: iso::Layout,
        primary: bool,
    ) -> io::Result<Handling> {
        let layer = self.parents.last_mut().expect("ISO has an owning disk");
        // The separately scheduled descriptor already visited a plain or raw image.
        if primary && layer.file_type == "CL_TYPE_ISO9660" {
            return Ok(Handling::Unrecognized);
        }
        layer.file_type = "CL_TYPE_ISO9660";
        self.record_type("CL_TYPE_ISO9660");
        let status = iso::extract(bytes, layout, self)?;
        self.record_handling("CL_TYPE_ISO9660", ReceiptStage::EmbeddedHandler, status);
        Ok(status)
    }

    fn partition_bytes(&mut self, bytes: &[u8], name: Option<&[u8]>) -> io::Result<bool> {
        if self.skip_declared_size(bytes.len() as u64) || !self.can_enter_child() {
            return Ok(false);
        }
        self.visit(bytes, InputKind::Partition, name, false)?;
        Ok(self.stopped.is_some())
    }

    fn max_partitions(&self) -> usize {
        self.options.max_partitions
    }

    fn check_partition_intersections(&self) -> bool {
        self.options.alert_partition_intersection
    }

    fn heuristic_alerts(&self) -> bool {
        self.options.heuristic_alerts
    }

    fn report_heuristic(&mut self, name: &str) -> bool {
        if self.allowed {
            return false;
        }
        if self.options.heuristic_scan_precedence {
            self.stopped = Some(Verdict::Found(name.to_owned()));
            true
        } else {
            record_deferred(&mut self.deferred_heuristic, name);
            false
        }
    }

    fn embedded_archive(&mut self, kind: &'static str, bytes: &[u8]) -> io::Result<Handling> {
        let zip = kind == "CL_TYPE_ZIP";
        if zip && !self.options.scan_zip {
            self.record_native_stage(Stage::ZipEmbedded, StageOutcome::Unrecognized);
            return Ok(Handling::Unrecognized);
        }
        if self.skip_declared_size(bytes.len() as u64) || !self.can_enter_child() {
            if zip {
                self.record_native_stage(Stage::ZipEmbedded, StageOutcome::Incomplete);
            }
            return Ok(Handling::Complete);
        }
        // A suffix is another map of the same input. Stock checks its size
        // and pushes its type, then charges only the newly extracted children.
        let frame = self.stage_evidence.open(ReceiptKind::Embedded, Some(kind));
        self.record_type(kind);
        self.parents.push(Layer {
            normalized: false,
            file_type: kind,
            target: if kind == "CL_TYPE_MSEXE" {
                Target::Pe
            } else {
                Target::Generic
            },
            name: None,
            size: bytes.len(),
        });
        let result = self.with_map(bytes, |walk| embedded::contents(bytes, kind, walk));
        self.parents.pop();
        if let Ok(status) = result {
            self.record_handling(kind, ReceiptStage::EmbeddedHandler, status);
        }
        let terminal = match result {
            Ok(Handling::Incomplete) => ReceiptTerminal::Incomplete,
            Ok(Handling::Stopped) => ReceiptTerminal::Stopped.max(self.receipt_terminal(true)),
            _ => self.receipt_terminal(result.is_ok()),
        };
        self.stage_evidence.close(frame, terminal);
        // The ZIP dispatch belongs to the caller, outside the embedded receipt.
        if zip && let Ok(status) = result {
            self.record_native_handling(Stage::ZipEmbedded, status);
        }
        result
    }

    fn mailbox_letters(&mut self, letters: &mut text::SavedLetters) -> io::Result<Handling> {
        // For ordinary text, each admitted letter costs one map and its exact decoded size.
        // A separately mapped script checks one more file slot and at most its input size.
        let mapped = self.options.scan_html
            && self.options.scan_normalized_script
            && self.options.map_normalized_script
            && letters.largest_script != 0;
        let bytes = letters.total + if mapped { letters.largest_script } else { 0 };
        let slots = letters.count + usize::from(mapped);
        let scan_remaining =
            unlimited_if_zero(self.options.max_scan_size).saturating_sub(self.bytes_scanned);
        if bytes > scan_remaining
            || letters.largest > self.max_file_size()
            || self.options.max_files != 0
                && self.options.max_files.saturating_sub(self.files_scanned) < slots
        {
            return Ok(Handling::Incomplete);
        }
        let mut winner = None;
        for _ in 0..letters.count {
            let Some(body) = letters.read(self)? else {
                return Ok(Handling::Incomplete);
            };
            self.visit(body.as_ref(), InputKind::MailboxLetter, None, false)?;
            let verdict = self.take_stop().unwrap_or(Verdict::Miss);
            match verdict {
                Verdict::Miss => (),
                Verdict::Found(name) if winner.as_ref().is_none_or(|other| other == &name) => {
                    winner = Some(name)
                }
                _ => return Ok(Handling::Incomplete),
            }
        }
        Ok(if let Some(name) = winner {
            self.stopped = Some(Verdict::Found(name));
            Handling::Stopped
        } else {
            Handling::Complete
        })
    }

    fn read_child(&mut self, data: &mut dyn Read) -> io::Result<Option<Snapshot>> {
        if !self.can_enter_child() {
            return Ok(None);
        }
        let limit = self.remaining();
        let snapshot =
            Snapshot::read_bounded(data, self.temporary_directory, limit, &mut *self.check)?;
        if snapshot.is_none() {
            self.skip_declared_size(limit.saturating_add(1));
        }
        Ok(snapshot)
    }

    fn visit_snapshot(
        &mut self,
        snapshot: Snapshot,
        target: Option<Target>,
        name: Option<&[u8]>,
    ) -> io::Result<bool> {
        let kind = target.map_or(InputKind::File, InputKind::Normalized);
        snapshot.with_bytes(|bytes| self.visit(bytes, kind, name, target.is_some()))?;
        Ok(self.stopped.is_some())
    }

    fn normalized_file(&mut self, data: &mut dyn Read) -> io::Result<bool> {
        if let Some(snapshot) = self.read_child(data)? {
            snapshot.with_bytes(|bytes| self.visit(bytes, InputKind::File, None, true))?;
        }
        Ok(self.stopped.is_some())
    }

    fn utf16_html(&mut self, bytes: &[u8]) -> io::Result<Handling> {
        let size = (bytes.len() / 2) as u64;
        if self.skip_declared_size(size) || !self.can_enter_child() {
            return Ok(Handling::Complete);
        }
        let projection = if !self.allowed
            && self
                .allowlist
                .is_some_and(|table| table.may_match_size(size))
            && size <= self.options.max_html_normalize
        {
            // The decoded map can match an allowlist before HTML drops whitespace and NULs.
            let mut projection = Snapshot::new(self.temporary_directory);
            let mut decoded = [0u8; 8192];
            for block in bytes.chunks(decoded.len() * 2) {
                self.check()?;
                let pairs = block.as_chunks::<2>().0;
                for (out, &pair) in decoded.iter_mut().zip(pairs) {
                    *out = text::html_byte(pair);
                }
                projection.write_all(&decoded[..pairs.len()])?;
            }
            Some(projection)
        } else {
            None
        };
        // Stock counts this buffer for recursion but hides normalized parents from signatures.
        self.normalized_depth += 1;
        let result = match projection {
            Some(projection) => projection.with_bytes(|decoded| {
                self.with_map(decoded, |walk| text::unicode_html(bytes, true, walk))
            }),
            None => text::unicode_html(bytes, true, self),
        };
        self.normalized_depth -= 1;
        result
    }

    fn child_bytes(&mut self, bytes: &[u8], name: Option<&[u8]>) -> io::Result<bool> {
        if !self.can_enter_child() {
            return Ok(false);
        }
        self.check()?;
        let limit = self.remaining();
        if bytes.len() as u64 > limit {
            self.skip_declared_size(limit.saturating_add(1));
            return Ok(false);
        }
        self.visit(bytes, InputKind::File, name, false)?;
        Ok(self.stopped.is_some())
    }

    fn script_view(&mut self, source: &[u8]) -> io::Result<bool> {
        let mapped = self.options.map_normalized_script;
        if mapped {
            // Normalization can only contract the input. Stock checks the resulting
            // size before count and recursion, without charging a second file.
            let size_limit = if source.len() as u64 > self.remaining() {
                let size = text::NormalizedText::new(source).size(self.check)?;
                self.size_limit(size)
            } else {
                None
            };
            if let Some(limit) = size_limit.or_else(|| self.child_limit()) {
                let first = self.first_limit.is_none();
                self.record_limit(limit);
                self.record_native_stage(Stage::ScriptNormalization, StageOutcome::Incomplete);
                // A first limit alert stops the enclosing scan in precedence mode.
                return Ok(first
                    && self.options.alert_exceeds_max
                    && self.options.heuristic_scan_precedence
                    && self.report_heuristic(&limit.signature()));
            }
        }
        let view =
            text::NormalizedText::new(source).into_bytes(self.temporary_directory, self.check)?;
        let bytes = view.as_ref();
        let owner = self.parents.last().expect("view has an owning object");
        let context = ObjectContext::typed(Target::Ascii, bytes);
        let layer = Layer {
            normalized: true,
            target: Target::Ascii,
            file_type: "CL_TYPE_TEXT_ASCII",
            size: bytes.len(),
            name: owner.name.clone(),
        };
        self.match_view(
            bytes,
            layer.file_type,
            mapped.then_some(&layer),
            |walk, step| {
                let (owner, parents) = walk
                    .parents
                    .split_last()
                    .expect("view has an owning object");
                let object = Object {
                    logical_step: step,
                    bytes,
                    context: &context,
                    layer: &layer,
                    parents: if mapped { &walk.parents } else { parents },
                    normalized: true,
                    body_only: !mapped,
                    logical_rescan: false,
                    logical: LogicalObject {
                        parents: Layer::logical_parents(&walk.parents),
                        recursion_level: parents.len()
                            + walk.normalized_depth
                            + usize::from(mapped),
                        file_size: if mapped { bytes.len() } else { owner.size },
                        unmapped_script: !mapped,
                        script_source: Some(source),
                    },
                    handled_format: true,
                    pe_hook_hits: None,
                    pdf_hook_hits: None,
                };
                (walk.matcher)(object, walk.check)
            },
        )?;
        let stopped = self.stopped.is_some();
        self.record_native_handling(
            Stage::ScriptNormalization,
            if stopped {
                Handling::Stopped
            } else {
                Handling::Complete
            },
        );
        Ok(stopped)
    }

    fn check(&mut self) -> io::Result<()> {
        (self.check)()
    }

    fn remaining(&self) -> u64 {
        unlimited_if_zero(self.options.max_file_size)
            .min(unlimited_if_zero(self.options.max_scan_size).saturating_sub(self.bytes_scanned))
    }

    fn max_file_size(&self) -> u64 {
        unlimited_if_zero(self.options.max_file_size)
    }
    fn max_files(&self) -> usize {
        self.options.max_files
    }

    fn files_scanned(&self) -> usize {
        self.files_scanned
    }

    fn recorded_limit(&self) -> Option<Limit> {
        self.first_limit.map(|(limit, _)| limit)
    }

    fn record_gzip_recursion_denial(&mut self) {
        self.record_limit(Limit::MaxRecursion);
        self.gzip_recursion_only = self.normalized_depth == 0
            && self.parents.iter().enumerate().all(|(depth, layer)| {
                layer.file_type
                    == if depth % 2 == 0 {
                        "CL_TYPE_GZ"
                    } else {
                        "CL_TYPE_POSIX_TAR"
                    }
            });
        self.record_native_stage(Stage::GzipRecursionDenial, StageOutcome::Unrecognized);
    }

    fn gzip_recursion_only(&self) -> bool {
        self.gzip_recursion_only && !self.consumed_stop && self.deferred_heuristic.is_none()
    }

    fn record_file_limit(&mut self) {
        self.record_limit(Limit::MaxFiles);
    }

    fn record_handler_omission(&mut self) {
        self.handler_omission = true;
    }

    fn record_native_stage(&mut self, stage: Stage, outcome: StageOutcome) {
        let (layer_type, outcome) = self.native_observation(outcome);
        self.stage_evidence
            .record_native(layer_type, stage, outcome);
    }

    fn record_native_handling(&mut self, stage: Stage, handling: Handling) {
        let outcome = match handling {
            Handling::Complete => StageOutcome::Returned,
            Handling::Unrecognized => StageOutcome::Unrecognized,
            Handling::Incomplete => StageOutcome::Incomplete,
            Handling::Stopped => StageOutcome::Stopped,
        };
        self.record_native_stage(stage, outcome);
    }

    fn ole_directory_limit(&mut self, depth: usize, preceding_streams: usize) -> bool {
        let limit = if depth > self.recursion_limit() {
            Limit::MaxRecursion
        } else if self.options.max_files != 0
            && self.files_scanned.saturating_add(preceding_streams) > self.options.max_files
        {
            Limit::MaxFiles
        } else {
            return false;
        };
        self.record_limit(limit);
        true
    }
    fn size_limit(&self, size: u64) -> Option<Limit> {
        if size > unlimited_if_zero(self.options.max_scan_size).saturating_sub(self.bytes_scanned) {
            Some(Limit::MaxScanSize)
        } else if size > self.max_file_size() {
            Some(Limit::MaxFileSize)
        } else {
            None
        }
    }
    fn skip_declared_size(&mut self, size: u64) -> bool {
        if let Some(reason) = self.size_limit(size) {
            self.record_limit(reason);
            return true;
        }
        false
    }

    fn text_limits(&self) -> (u64, u64, u64) {
        (
            self.options.max_html_normalize,
            self.options.max_html_no_tags,
            self.options.max_script_normalize,
        )
    }
    fn temporary_directory(&self) -> &Path {
        self.temporary_directory
    }
}

#[cfg(test)]
mod tests;
