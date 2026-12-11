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
    Finalization,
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
    /// A called dispatcher returned unrecognized or did not dispatch a handler.
    /// This does not prove that no nested handler ran.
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

/// Counts common call returns. Nested and repeated calls can share the same entry.
/// Raw type preparation, finishing, and dispatch each count as observed calls.
/// This is not a per-object trace or proof of parser coverage.
#[derive(Debug, Default)]
pub struct StageEvidence {
    counts: BTreeMap<(StageScope, Stage, StageOutcome), u64>,
}

impl StageEvidence {
    pub(super) fn record(&mut self, scope: StageScope, stage: Stage, outcome: StageOutcome) {
        // One entry per static type, stage, and outcome, regardless of object count.
        let count = self.counts.entry((scope, stage, outcome)).or_default();
        *count = count.saturating_add(1);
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
}
