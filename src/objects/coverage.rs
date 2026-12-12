use std::collections::BTreeMap;

/// A common traversal call boundary, not an independent detector.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Stage {
    Classification,
    BeforeRawDispatch,
    RawSignatureEvaluation,
    RawTypeRecognition,
    AfterRawDispatch,
    EmbeddedHandler,
    PdfPrecedence,
    PdfInventory,
    PdfCrossReference,
    PdfPhysicalOrder,
    PdfEncryptedDirectory,
    PdfPackedDirectory,
    PdfPackedContents,
    PdfPackedMembers,
    PdfImage,
    PdfPhysicalObject,
    PdfSecurity,
    PdfStream,
    PdfText,
    PdfHookPre,
    PdfHookParsed,
    PdfHookPostDump,
    PdfHookEnd,
    ScriptNormalization,
    ChmMemberMinimumSize,
    HtmlProjectionMinimumSize,
    InstallShieldMemberMinimumSize,
    GzipRecursionDenial,
    TarSiblingFinding,
    ZipMembers,
    ZipDirectory,
    ZipMetadata,
    ZipCandidate,
    ZipEmbedded,
    ZipLocalHeader,
    ZipMember,
    OlePrecedence,
    OleInventory,
    OleStream,
    OleMso,
    OlePackageShortCopy,
    OleNativePayload,
    OleOfficeKind,
    OleVbaEligibility,
    OleVbaProject,
    OleWordBasic,
    OleVbaDirectory,
    OleTemporaryPass,
    OleWorkbookSurvey,
    OleTemporaryWorkbook,
    OleWorkbookReport,
    OleWorkbookImage,
    OleWorkbookPass,
    OlePowerPoint,
    Finalization,
}

// Keep the gate's object-stage inventory in sync with the receipt variants.
macro_rules! object_receipt_stages {
    ($($stage:ident),+ $(,)?) => {
        /// Receipt boundaries with separate stages for raw recognition.
        #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
        pub enum ReceiptStage {
            $($stage,)+
            Finalization,
        }

        impl ReceiptStage {
            pub const OBJECT_STAGES: &[Self] = &[$(Self::$stage),+];
        }
    };
}

object_receipt_stages! {
    Classification,
    BeforeRawDispatch,
    RawSignatureEvaluation,
    RawTypePrepare,
    RawTypeFinish,
    RawTypeDispatch,
    AfterRawDispatch,
    EmbeddedHandler,
    PdfPrecedence,
    PdfInventory,
    PdfCrossReference,
    PdfPhysicalOrder,
    PdfEncryptedDirectory,
    PdfPackedDirectory,
    PdfPackedContents,
    PdfPackedMembers,
    PdfImage,
    PdfPhysicalObject,
    PdfSecurity,
    PdfStream,
    PdfText,
    PdfHookPre,
    PdfHookParsed,
    PdfHookPostDump,
    PdfHookEnd,
    ScriptNormalization,
    ChmMemberMinimumSize,
    HtmlProjectionMinimumSize,
    InstallShieldMemberMinimumSize,
    GzipRecursionDenial,
    TarSiblingFinding,
    ZipMembers,
    ZipDirectory,
    ZipCentralMetadata,
    ZipLocalMetadata,
    ZipCandidate,
    ZipEmbedded,
    ZipLocalHeader,
    ZipMember,
    OlePrecedence,
    OleInventory,
    OleStream,
    OleMso,
    OlePackageShortCopy,
    OleNativePayload,
    OleOfficeKind,
    OleVbaEligibility,
    OleVbaProject,
    OleWordBasic,
    OleVbaDirectory,
    OleTemporaryPass,
    OleWorkbookSurvey,
    OleTemporaryWorkbook,
    OleWorkbookReport,
    OleWorkbookImage,
    OleWorkbookPass,
    OlePowerPoint,
}

impl ReceiptStage {
    fn aggregate(self) -> Stage {
        match self {
            Self::RawTypePrepare | Self::RawTypeFinish | Self::RawTypeDispatch => {
                Stage::RawTypeRecognition
            }
            Self::Classification => Stage::Classification,
            Self::BeforeRawDispatch => Stage::BeforeRawDispatch,
            Self::RawSignatureEvaluation => Stage::RawSignatureEvaluation,
            Self::AfterRawDispatch => Stage::AfterRawDispatch,
            Self::EmbeddedHandler => Stage::EmbeddedHandler,
            Self::PdfPrecedence => Stage::PdfPrecedence,
            Self::PdfInventory => Stage::PdfInventory,
            Self::PdfCrossReference => Stage::PdfCrossReference,
            Self::PdfPhysicalOrder => Stage::PdfPhysicalOrder,
            Self::PdfEncryptedDirectory => Stage::PdfEncryptedDirectory,
            Self::PdfPackedDirectory => Stage::PdfPackedDirectory,
            Self::PdfPackedContents => Stage::PdfPackedContents,
            Self::PdfPackedMembers => Stage::PdfPackedMembers,
            Self::PdfImage => Stage::PdfImage,
            Self::PdfPhysicalObject => Stage::PdfPhysicalObject,
            Self::PdfSecurity => Stage::PdfSecurity,
            Self::PdfStream => Stage::PdfStream,
            Self::PdfText => Stage::PdfText,
            Self::PdfHookPre => Stage::PdfHookPre,
            Self::PdfHookParsed => Stage::PdfHookParsed,
            Self::PdfHookPostDump => Stage::PdfHookPostDump,
            Self::PdfHookEnd => Stage::PdfHookEnd,
            Self::ScriptNormalization => Stage::ScriptNormalization,
            Self::ChmMemberMinimumSize => Stage::ChmMemberMinimumSize,
            Self::HtmlProjectionMinimumSize => Stage::HtmlProjectionMinimumSize,
            Self::InstallShieldMemberMinimumSize => Stage::InstallShieldMemberMinimumSize,
            Self::GzipRecursionDenial => Stage::GzipRecursionDenial,
            Self::TarSiblingFinding => Stage::TarSiblingFinding,
            Self::ZipMembers => Stage::ZipMembers,
            Self::ZipDirectory => Stage::ZipDirectory,
            Self::ZipCentralMetadata | Self::ZipLocalMetadata => Stage::ZipMetadata,
            Self::ZipCandidate => Stage::ZipCandidate,
            Self::ZipEmbedded => Stage::ZipEmbedded,
            Self::ZipLocalHeader => Stage::ZipLocalHeader,
            Self::ZipMember => Stage::ZipMember,
            Self::OlePrecedence => Stage::OlePrecedence,
            Self::OleInventory => Stage::OleInventory,
            Self::OleStream => Stage::OleStream,
            Self::OleMso => Stage::OleMso,
            Self::OlePackageShortCopy => Stage::OlePackageShortCopy,
            Self::OleNativePayload => Stage::OleNativePayload,
            Self::OleOfficeKind => Stage::OleOfficeKind,
            Self::OleVbaEligibility => Stage::OleVbaEligibility,
            Self::OleVbaProject => Stage::OleVbaProject,
            Self::OleWordBasic => Stage::OleWordBasic,
            Self::OleVbaDirectory => Stage::OleVbaDirectory,
            Self::OleTemporaryPass => Stage::OleTemporaryPass,
            Self::OleWorkbookSurvey => Stage::OleWorkbookSurvey,
            Self::OleTemporaryWorkbook => Stage::OleTemporaryWorkbook,
            Self::OleWorkbookReport => Stage::OleWorkbookReport,
            Self::OleWorkbookImage => Stage::OleWorkbookImage,
            Self::OleWorkbookPass => Stage::OleWorkbookPass,
            Self::OlePowerPoint => Stage::OlePowerPoint,
            Self::Finalization => Stage::Finalization,
        }
    }

    fn native(stage: Stage) -> Option<Self> {
        Some(match stage {
            Stage::PdfPrecedence => Self::PdfPrecedence,
            Stage::PdfInventory => Self::PdfInventory,
            Stage::PdfCrossReference => Self::PdfCrossReference,
            Stage::PdfPhysicalOrder => Self::PdfPhysicalOrder,
            Stage::PdfEncryptedDirectory => Self::PdfEncryptedDirectory,
            Stage::PdfPackedDirectory => Self::PdfPackedDirectory,
            Stage::PdfPackedContents => Self::PdfPackedContents,
            Stage::PdfPackedMembers => Self::PdfPackedMembers,
            Stage::PdfImage => Self::PdfImage,
            Stage::PdfPhysicalObject => Self::PdfPhysicalObject,
            Stage::PdfSecurity => Self::PdfSecurity,
            Stage::PdfStream => Self::PdfStream,
            Stage::PdfText => Self::PdfText,
            Stage::PdfHookPre => Self::PdfHookPre,
            Stage::PdfHookParsed => Self::PdfHookParsed,
            Stage::PdfHookPostDump => Self::PdfHookPostDump,
            Stage::PdfHookEnd => Self::PdfHookEnd,
            Stage::ScriptNormalization => Self::ScriptNormalization,
            Stage::ChmMemberMinimumSize => Self::ChmMemberMinimumSize,
            Stage::HtmlProjectionMinimumSize => Self::HtmlProjectionMinimumSize,
            Stage::InstallShieldMemberMinimumSize => Self::InstallShieldMemberMinimumSize,
            Stage::GzipRecursionDenial => Self::GzipRecursionDenial,
            Stage::TarSiblingFinding => Self::TarSiblingFinding,
            Stage::ZipMembers => Self::ZipMembers,
            Stage::ZipDirectory => Self::ZipDirectory,
            Stage::ZipCandidate => Self::ZipCandidate,
            Stage::ZipEmbedded => Self::ZipEmbedded,
            Stage::ZipLocalHeader => Self::ZipLocalHeader,
            Stage::ZipMember => Self::ZipMember,
            Stage::OlePrecedence => Self::OlePrecedence,
            Stage::OleInventory => Self::OleInventory,
            Stage::OleStream => Self::OleStream,
            Stage::OleMso => Self::OleMso,
            Stage::OlePackageShortCopy => Self::OlePackageShortCopy,
            Stage::OleNativePayload => Self::OleNativePayload,
            Stage::OleOfficeKind => Self::OleOfficeKind,
            Stage::OleVbaEligibility => Self::OleVbaEligibility,
            Stage::OleVbaProject => Self::OleVbaProject,
            Stage::OleWordBasic => Self::OleWordBasic,
            Stage::OleVbaDirectory => Self::OleVbaDirectory,
            Stage::OleTemporaryPass => Self::OleTemporaryPass,
            Stage::OleWorkbookSurvey => Self::OleWorkbookSurvey,
            Stage::OleTemporaryWorkbook => Self::OleTemporaryWorkbook,
            Stage::OleWorkbookReport => Self::OleWorkbookReport,
            Stage::OleWorkbookImage => Self::OleWorkbookImage,
            Stage::OleWorkbookPass => Self::OleWorkbookPass,
            Stage::OlePowerPoint => Self::OlePowerPoint,
            _ => return None,
        })
    }
}

/// Type names are static scanner classifications, never input names.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum StageScope {
    Object(&'static str),
    Scan,
}

/// Observed return from a common call. No entry means the call was not observed.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum StageOutcome {
    /// The call returned normally, without proving complete coverage.
    Returned,
    /// A dispatcher returned unrecognized, or a stage produced no scan-eligible output.
    Unrecognized,
    /// The call indicated a stop or left a pending traversal stop.
    Stopped,
    /// The call indicated incomplete or left a pending incomplete verdict.
    Incomplete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StageCount {
    pub scope: StageScope,
    pub stage: Stage,
    pub outcome: StageOutcome,
    pub count: u64,
}

impl StageCount {
    /// A stale PDF cross-reference still requires independent document order evidence.
    pub fn unresolved_for_finding(self, document: bool) -> bool {
        self.outcome == StageOutcome::Incomplete
            && !(document
                && self.scope == StageScope::Object("CL_TYPE_PDF")
                && self.stage == Stage::PdfCrossReference)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiptKind {
    Classified,
    Virtual,
    Embedded,
}

/// Observed termination or consumed stop of a map or view.
/// Returned is not proof of complete coverage.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ReceiptTerminal {
    Returned,
    Skipped,
    Stopped,
    Incomplete,
    Error,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiptObservation {
    pub scope: StageScope,
    pub stage: ReceiptStage,
    pub outcome: StageOutcome,
    pub count: u64,
}

/// Observations attributed to one object or view, not a full execution trace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptPattern {
    pub kind: ReceiptKind,
    pub root: bool,
    pub initial_type: &'static str,
    /// File input and carrier type allow raw recognition before applying profile options.
    pub raw_type_eligible: bool,
    pub encountered_types: Vec<&'static str>,
    pub observations: Vec<ReceiptObservation>,
    pub terminal: ReceiptTerminal,
}

#[derive(Debug, Eq, PartialEq)]
pub struct ReceiptCount {
    pub pattern: ReceiptPattern,
    pub count: u64,
}

/// Order within one map. Child indices refer to earlier entries in postorder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiptStep {
    Map {
        allowlisted: bool,
    },
    Call(ReceiptStage, StageOutcome),
    Child(u16),
    /// The same Office header can appear in the directory pass and a raw ZIP suffix.
    ZipHeader {
        offset: u32,
        descriptor: bool,
    },
}

/// A single occurrence of a grouped receipt, including its direct children.
#[derive(Debug)]
pub struct OrderedReceipt {
    /// This raw Office child stopped with the original name during replay.
    pub office_agreement: bool,
    pub pattern_index: u8,
    pub steps: Vec<ReceiptStep>,
}

// Keep a separate bound so a long scan can still use the aggregate evidence.
const MAX_ORDER_STEPS: usize = 16_384;

type Observations = BTreeMap<(StageScope, ReceiptStage, StageOutcome), u64>;

#[derive(Debug)]
struct Frame {
    id: u64,
    kind: ReceiptKind,
    root: bool,
    initial_type: Option<&'static str>,
    raw_type_eligible: bool,
    current_type: Option<&'static str>,
    encountered_types: Vec<&'static str>,
    observations: Observations,
    steps: Vec<ReceiptStep>,
    terminal: ReceiptTerminal,
}

impl Frame {
    fn encounter(&mut self, file_type: &'static str) {
        self.current_type = Some(file_type);
        if !self.encountered_types.contains(&file_type) {
            self.encountered_types.push(file_type);
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct FrameToken {
    id: u64,
    depth: usize,
}

const MAX_PATTERNS: usize = 256;
const MAX_ACTIVE_FRAMES: usize = 128;
const _: () = assert!(MAX_PATTERNS <= u8::MAX as usize + 1);
const _: () = assert!(MAX_ORDER_STEPS <= u16::MAX as usize);

// A map's opening ordinal precedes all its stream visits. Its directory
// inventory gives each stream a stable index independent of scratch order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct OfficeStream {
    frame: u64,
    index: usize,
    nested_digest: Option<[u8; 32]>,
}

/// Counts call returns and groups identical object receipts. No count proves parser coverage.
/// Raw type preparation, finishing, and dispatch retain one aggregate stage.
#[derive(Debug, Default)]
pub struct StageEvidence {
    office_target: Option<OfficeStream>,
    office_stop: Option<OfficeStream>,
    counts: BTreeMap<(StageScope, Stage, StageOutcome), u64>,
    frames: Vec<Frame>,
    receipts: Vec<ReceiptCount>,
    order: Vec<OrderedReceipt>,
    order_steps: usize,
    overflow_depth: usize,
    next_id: u64,
    invalid: bool,
}

fn increment(count: &mut u64, invalid: &mut bool) {
    match count.checked_add(1) {
        Some(next) => *count = next,
        None => *invalid = true,
    }
}
impl StageEvidence {
    pub(super) fn replay_office(target: OfficeStream) -> Self {
        Self {
            office_target: Some(target),
            ..Self::default()
        }
    }

    pub(super) fn ole_last_stream(&self) -> Option<usize> {
        let target = self.office_target?;
        (self.frames.last()?.id == target.frame).then_some(target.index)
    }

    // Bind agreement to the actual child occurrence, not a grouped receipt.
    pub(super) fn record_office_agreement(&mut self, index: usize) -> bool {
        use ReceiptStep::{Call, Child};
        let Some(target) = self.ole_last_stream() else {
            return false;
        };
        if target == index || self.invalid || self.order_steps >= MAX_ORDER_STEPS {
            return false;
        }
        let Some(parent) = self.frames.last() else {
            return false;
        };
        let [
            ..,
            Child(id),
            Call(ReceiptStage::OleStream, StageOutcome::Stopped),
        ] = parent.steps.as_slice()
        else {
            return false;
        };
        if parent.initial_type != Some("CL_TYPE_MSOLE2") || usize::from(*id) + 1 != self.order.len()
        {
            return false;
        }
        let child = &mut self.order[usize::from(*id)];
        let pattern = &self.receipts[usize::from(child.pattern_index)].pattern;
        if pattern.kind != ReceiptKind::Classified
            || !matches!(
                pattern.initial_type,
                "CL_TYPE_TEXT_ASCII" | "CL_TYPE_BINARY_DATA"
            )
            || pattern.terminal != ReceiptTerminal::Stopped
            || !matches!(
                child.steps.last(),
                Some(Call(
                    ReceiptStage::RawSignatureEvaluation,
                    StageOutcome::Stopped
                ))
            )
        {
            return false;
        }
        child.office_agreement = true;
        true
    }

    pub(super) fn ole_stream_stop(
        &mut self,
        index: usize,
        last: bool,
        allow_replay: Option<&mut dyn FnMut() -> bool>,
    ) {
        let Some(frame) = self.frames.last() else {
            return;
        };
        if frame.kind != ReceiptKind::Classified
            || frame.initial_type != Some("CL_TYPE_MSOLE2")
            || frame.current_type != frame.initial_type
        {
            return;
        }
        // Check the profile before retaining a candidate or hashing its map.
        if let Some(target) = self.office_target {
            if !last || target.frame != frame.id || target.index != index {
                return;
            }
        } else if last || !allow_replay.is_some_and(|allow| allow()) {
            return;
        }
        self.office_stop = Some(OfficeStream {
            frame: frame.id,
            index,
            nested_digest: None,
        });
    }

    // Both passes share the root slice. A nested map at the same ordinal
    // can come from another member, so bind the stop to its document bytes.
    pub(super) fn bind_office_map(
        &mut self,
        frame: FrameToken,
        bytes: &[u8],
        check: &mut dyn FnMut() -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        use sha2::{Digest, Sha256};
        if let Some(stop) = &mut self.office_stop
            && stop.frame != 0
            && stop.frame == frame.id
        {
            let mut digest = Sha256::new();
            for chunk in bytes.chunks(64 * 1024) {
                check()?;
                digest.update(chunk);
            }
            stop.nested_digest = Some(digest.finalize().into());
        }
        Ok(())
    }

    pub(super) fn early_office_stop(&self) -> Option<OfficeStream> {
        self.office_stop.filter(|stop| {
            self.office_target.is_none() && (stop.frame == 0 || stop.nested_digest.is_some())
        })
    }

    /// The verification pass visited the original winning stream last.
    pub fn office_order_verified(&self) -> bool {
        self.office_target.is_some() && self.office_target == self.office_stop
    }

    pub(super) fn open(
        &mut self,
        kind: ReceiptKind,
        initial_type: Option<&'static str>,
    ) -> FrameToken {
        let id = self.next_id;
        increment(&mut self.next_id, &mut self.invalid);
        if self.overflow_depth > 0 || self.frames.len() == MAX_ACTIVE_FRAMES {
            self.invalid = true;
            self.overflow_depth = self.overflow_depth.saturating_add(1);
        } else {
            let mut frame = Frame {
                id,
                kind,
                root: kind == ReceiptKind::Classified && self.frames.is_empty(),
                initial_type,
                raw_type_eligible: false,
                current_type: None,
                encountered_types: Vec::new(),
                observations: BTreeMap::new(),
                steps: Vec::new(),
                terminal: ReceiptTerminal::Returned,
            };
            if let Some(file_type) = initial_type {
                frame.encounter(file_type);
            }
            self.frames.push(frame);
        }
        FrameToken {
            id,
            depth: self.frames.len().saturating_add(self.overflow_depth),
        }
    }

    pub(super) fn identify(&mut self, file_type: &'static str, raw_type_eligible: bool) {
        if self.overflow_depth > 0 {
            return;
        }
        match self.frames.last_mut() {
            Some(frame)
                if frame.initial_type.is_none() && frame.kind == ReceiptKind::Classified =>
            {
                frame.initial_type = Some(file_type);
                frame.raw_type_eligible = raw_type_eligible;
                frame.encounter(file_type);
            }
            _ => self.invalid = true,
        }
    }

    pub(super) fn encounter(&mut self, file_type: &'static str) {
        if self.overflow_depth > 0 {
            return;
        }
        match self.frames.last_mut() {
            Some(frame) if frame.initial_type.is_some() => frame.encounter(file_type),
            _ => self.invalid = true,
        }
    }

    pub(super) fn mark_terminal(&mut self, terminal: ReceiptTerminal) {
        if self.overflow_depth > 0 {
            return;
        }
        match self.frames.last_mut() {
            Some(frame) => frame.terminal = frame.terminal.max(terminal),
            None => self.invalid = true,
        }
    }

    pub(super) fn close(&mut self, token: FrameToken, terminal: ReceiptTerminal) {
        let depth = self.frames.len().saturating_add(self.overflow_depth);
        if depth == 0 || depth != token.depth {
            self.invalid = true;
            return;
        }
        if self.overflow_depth > 0 {
            self.overflow_depth -= 1;
            return;
        }
        if !self.frames.last().is_some_and(|frame| frame.id == token.id) {
            self.invalid = true;
            return;
        }
        let frame = self.frames.pop().expect("checked frame depth");
        let Some(initial_type) = frame.initial_type else {
            self.invalid = true;
            return;
        };
        let pattern = ReceiptPattern {
            kind: frame.kind,
            root: frame.root,
            initial_type,
            raw_type_eligible: frame.raw_type_eligible,
            encountered_types: frame.encountered_types,
            observations: frame
                .observations
                .into_iter()
                .map(|((scope, stage, outcome), count)| ReceiptObservation {
                    scope,
                    stage,
                    outcome,
                    count,
                })
                .collect(),
            terminal: frame.terminal.max(terminal),
        };
        let index = if let Some(index) = self.receipts.iter().position(|r| r.pattern == pattern) {
            increment(&mut self.receipts[index].count, &mut self.invalid);
            index
        } else if self.receipts.len() == MAX_PATTERNS {
            self.invalid = true;
            return;
        } else {
            self.receipts.push(ReceiptCount { pattern, count: 1 });
            self.receipts.len() - 1
        };
        if self.order_steps < MAX_ORDER_STEPS {
            // Charge the receipt itself too, including a map with no call steps.
            self.order_steps += 1;
            let child = self.order.len() as u16;
            self.order.push(OrderedReceipt {
                office_agreement: false,
                pattern_index: index as u8,
                steps: frame.steps,
            });
            if !self.frames.is_empty() {
                self.step(ReceiptStep::Child(child));
            }
        }
    }

    fn step(&mut self, step: ReceiptStep) {
        if self.order_steps < MAX_ORDER_STEPS
            && let Some(frame) = self.frames.last_mut()
        {
            self.order_steps += 1;
            frame.steps.push(step);
        }
    }

    pub(super) fn zip_header(&mut self, offset: u32, descriptor: bool) {
        self.step(ReceiptStep::ZipHeader { offset, descriptor });
    }

    pub(super) fn map_policy(&mut self, allowlisted: bool) {
        self.step(ReceiptStep::Map { allowlisted });
    }

    /// The last receipt is the root. Reject an order that exceeded the scan budget.
    pub fn ordered_receipts(&self) -> Option<(&[ReceiptCount], &[OrderedReceipt])> {
        (self.order_steps < MAX_ORDER_STEPS && self.receipts_accounted())
            .then_some((&self.receipts, &self.order))
    }

    pub(super) fn record(&mut self, scope: StageScope, stage: ReceiptStage, outcome: StageOutcome) {
        increment(
            self.counts
                .entry((scope, stage.aggregate(), outcome))
                .or_default(),
            &mut self.invalid,
        );
        match scope {
            StageScope::Scan => {
                if stage != ReceiptStage::Finalization
                    || !self.frames.is_empty()
                    || self.overflow_depth > 0
                {
                    self.invalid = true;
                }
            }
            StageScope::Object(file_type) => {
                if self.overflow_depth > 0 {
                    return;
                }
                self.step(ReceiptStep::Call(stage, outcome));
                match self.frames.last_mut() {
                    Some(frame)
                        if stage != ReceiptStage::Finalization
                            && frame.encountered_types.contains(&file_type) =>
                    {
                        increment(
                            frame
                                .observations
                                .entry((scope, stage, outcome))
                                .or_default(),
                            &mut self.invalid,
                        );
                    }
                    _ => self.invalid = true,
                }
            }
        }
    }

    pub(super) fn record_native(
        &mut self,
        layer_type: Option<&'static str>,
        stage: Stage,
        outcome: StageOutcome,
    ) {
        self.record_native_receipt(layer_type, ReceiptStage::native(stage), outcome);
    }

    pub(super) fn record_native_receipt(
        &mut self,
        layer_type: Option<&'static str>,
        stage: Option<ReceiptStage>,
        outcome: StageOutcome,
    ) {
        let current = self.frames.last().and_then(|frame| frame.current_type);
        if self.overflow_depth > 0 {
            // The omitted frame has no reliable type identity.
            return;
        }
        match (stage, current, layer_type) {
            (Some(stage), Some(file_type), Some(layer_type)) if file_type == layer_type => {
                self.record(StageScope::Object(file_type), stage, outcome)
            }
            _ => self.invalid = true,
        }
    }

    pub fn count(&self, scope: StageScope, stage: Stage, outcome: StageOutcome) -> u64 {
        self.counts
            .get(&(scope, stage, outcome))
            .copied()
            .unwrap_or(0)
    }

    pub fn entries(&self) -> impl Iterator<Item = StageCount> + '_ {
        self.counts
            .iter()
            .map(|(&(scope, stage, outcome), &count)| StageCount {
                scope,
                stage,
                outcome,
                count,
            })
    }

    pub fn receipts(&self) -> impl Iterator<Item = &ReceiptCount> {
        self.receipts.iter()
    }

    /// Grouped receipt counts account for all observed object calls.
    /// This does not prove all applicable calls occurred or all objects were admitted.
    pub fn receipts_accounted(&self) -> bool {
        if self.invalid || !self.frames.is_empty() || self.overflow_depth != 0 {
            return false;
        }
        let mut attributed = BTreeMap::<_, u64>::new();
        for receipt in &self.receipts {
            for observation in &receipt.pattern.observations {
                let Some(weighted) = receipt.count.checked_mul(observation.count) else {
                    return false;
                };
                let entry = attributed
                    .entry((
                        observation.scope,
                        observation.stage.aggregate(),
                        observation.outcome,
                    ))
                    .or_default();
                let Some(total) = entry.checked_add(weighted) else {
                    return false;
                };
                *entry = total;
            }
        }
        self.counts
            .iter()
            .filter(|((scope, _, _), _)| matches!(scope, StageScope::Object(_)))
            .eq(attributed.iter())
    }
}

#[cfg(test)]
mod tests;
