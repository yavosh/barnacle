//! Ordered file-type pattern matches. The classifier owns result-type precedence.
use super::{Event, Progress, STOCK_WINDOW, SearchIndex, Window};
use crate::body::{ObjectContext, Offset, Pattern, Rule, Target, invalid, pattern::HISTORY_SLOTS};
use std::io;

pub(crate) struct FileTypePattern {
    rule: Rule,
    preserve_starts: bool,
}

impl FileTypePattern {
    pub(crate) fn compile(offset: &str, text: &str, is_msexe: bool) -> io::Result<Self> {
        let offset = Offset::parse(offset, Target::Generic)?;
        let pattern = Pattern::compile(text)?;
        if pattern
            .parts()
            .iter()
            .any(|part| part.max_span() >= STOCK_WINDOW)
        {
            return Err(invalid(
                "file type pattern exceeds the reference scan window",
            ));
        }
        Ok(Self {
            rule: Rule {
                name: "".into(),
                target: Target::Generic,
                offset,
                pattern,
                bm_prefix: None,
            },
            preserve_starts: is_msexe,
        })
    }
}

pub(crate) enum FileTypeEvent<'a> {
    Hit {
        rule_id: u32,
        /// Absolute first-part offsets in the reference matcher's slot order.
        starts: &'a [usize],
        /// Exclusive object offset of the AC prefix that triggered verification.
        trigger: usize,
        multipart: bool,
    },
    EndWindow,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum FileTypeDecision {
    /// Continue without consuming multipart evidence.
    Keep,
    /// A type won. Clear only this rule's multipart history.
    Clear,
    /// End this AC window immediately, retaining history for later windows.
    StopWindow,
}

pub(crate) struct FileTypePatternIndex {
    rules: Vec<Rule>,
    preserve_starts: Vec<bool>,
    search: SearchIndex,
}

pub(crate) struct FileTypePatternScan<'a> {
    index: &'a FileTypePatternIndex,
    input: &'a [u8],
    context: Option<&'a ObjectContext>,
    overlap: usize,
    base: Option<usize>,
    progress: Progress,
    events: Vec<Event>,
    version_info: std::cell::OnceCell<Vec<usize>>,
}

impl FileTypePatternIndex {
    pub(crate) fn build(patterns: Vec<FileTypePattern>) -> io::Result<Self> {
        u32::try_from(patterns.len()).map_err(|_| invalid("too many file type patterns"))?;
        let (rules, preserve_starts): (Vec<_>, Vec<_>) = patterns
            .into_iter()
            .map(|p| (p.rule, p.preserve_starts))
            .unzip();
        let search = SearchIndex::build(&rules)?;
        Ok(Self {
            rules,
            preserve_starts,
            search,
        })
    }

    /// An initial type probe supplies only its header bytes and no object context.
    /// Raw matching may also overlap windows to cover other signatures in the same root.
    pub(crate) fn scan(
        &self,
        input: &[u8],
        context: Option<&ObjectContext>,
        raw_min_overlap: usize,
        mut check: impl FnMut() -> io::Result<()>,
        mut emit: impl FnMut(FileTypeEvent<'_>) -> io::Result<FileTypeDecision>,
    ) -> io::Result<()> {
        let mut scan = self.start(input, context, raw_min_overlap)?;
        while scan.next_base().is_some() {
            scan.window(&mut check, &mut emit)?;
        }
        Ok(())
    }

    pub(crate) fn start<'a>(
        &'a self,
        input: &'a [u8],
        context: Option<&'a ObjectContext>,
        raw_min_overlap: usize,
    ) -> io::Result<FileTypePatternScan<'a>> {
        let overlap = self
            .search
            .0
            .first()
            .map_or(0, |root| root.max_span)
            .max(raw_min_overlap);
        if context.is_some() && overlap >= STOCK_WINDOW {
            return Err(invalid(
                "file type overlap exceeds the reference scan window",
            ));
        }
        Ok(FileTypePatternScan {
            index: self,
            input,
            context,
            overlap,
            base: (!input.is_empty() && !self.search.0.is_empty()).then_some(0),
            progress: Progress::default(),
            events: Vec::new(),
            version_info: std::cell::OnceCell::new(),
        })
    }
}

impl FileTypePatternScan<'_> {
    pub(crate) fn overlap(&self) -> usize {
        self.overlap
    }

    pub(crate) fn next_base(&self) -> Option<usize> {
        self.base
    }

    pub(crate) fn window(
        &mut self,
        mut check: &mut dyn FnMut() -> io::Result<()>,
        emit: &mut impl FnMut(FileTypeEvent<'_>) -> io::Result<FileTypeDecision>,
    ) -> io::Result<()> {
        let Some(base) = self.base else {
            return Ok(());
        };
        let root = &self.index.search.0[0];
        let initial = self.context.is_none();
        let generic = ObjectContext::typed(Target::Generic, &[]);
        let context = self.context.unwrap_or(&generic);
        let end = if initial {
            self.input.len()
        } else {
            base.saturating_add(STOCK_WINDOW).min(self.input.len())
        };
        let window = Window {
            initial,
            stop_ac_on_hit: false,
            logical: None,
            preserve_starts: &self.index.preserve_starts,
            rules: &self.index.rules,
            context,
            bytes: &self.input[base..end],
            input: self.input,
            base,
            previous: None,
            version_info: &self.version_info,
        };
        root.window(
            &window,
            &mut self.progress,
            &mut self.events,
            None,
            &mut check,
            &mut |hit, trigger, state| {
                let mut starts = [hit.start; HISTORY_SLOTS];
                let mut count = 1;
                if let Some(state) = state {
                    count = 0;
                    for start in state.first_starts() {
                        starts[count] = start;
                        count += 1;
                    }
                }
                emit(FileTypeEvent::Hit {
                    rule_id: hit.rule_id,
                    starts: &starts[..count],
                    trigger,
                    multipart: state.is_some(),
                })
            },
        )?;
        emit(FileTypeEvent::EndWindow)?;
        self.base = (!initial && end - base == STOCK_WINDOW)
            .then(|| end - self.overlap)
            .filter(|&next| next < self.input.len());
        Ok(())
    }
}

#[cfg(test)]
mod tests;
