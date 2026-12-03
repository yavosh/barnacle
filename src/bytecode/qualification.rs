//! Opt-in invocation counters for synchronous signed-feed qualification tests.
use super::PdfPhase;
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    fmt,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub logical: u32,
    pub pdf_pre: u32,
    pub pdf_parsed: u32,
    pub pdf_post_dump: u32,
    pub pdf_end: u32,
    pub pe_all: u32,
    pub pe_unpacker: u32,
}

/// Distinct interpreter entries per hook category. No identities leave this module.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DistinctCounts {
    pub logical: usize,
    pub pdf: usize,
    pub pe_all: usize,
    pub pe_unpacker: usize,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) struct ModuleIdentity([u8; 32]);

impl fmt::Debug for ModuleIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<opaque module>")
    }
}

impl ModuleIdentity {
    pub(super) fn new(contents: &[u8]) -> Self {
        Self(Sha256::digest(contents).into())
    }
}

#[derive(Default)]
struct Modules {
    logical: HashSet<ModuleIdentity>,
    pdf: HashSet<ModuleIdentity>,
    pe_all: HashSet<ModuleIdentity>,
    pe_unpacker: HashSet<ModuleIdentity>,
}

thread_local! {
    static COUNTS: Cell<Counts> = Cell::new(Counts::default());
    static MODULES: RefCell<Modules> = RefCell::new(Modules::default());
}

/// Return and reset this scan thread's counters.
pub fn take() -> Counts {
    COUNTS.take()
}

/// Return aggregate distinct module counts and reset this thread's coverage interval.
pub fn take_distinct() -> DistinctCounts {
    MODULES.with(|modules| {
        let modules = std::mem::take(&mut *modules.borrow_mut());
        DistinctCounts {
            logical: modules.logical.len(),
            pdf: modules.pdf.len(),
            pe_all: modules.pe_all.len(),
            pe_unpacker: modules.pe_unpacker.len(),
        }
    })
}

pub(super) fn record(
    module: ModuleIdentity,
    pdf: Option<PdfPhase>,
    pe_all: bool,
    pe_unpacker: bool,
) {
    COUNTS.with(|counters| {
        let mut value = counters.get();
        let count = match pdf {
            Some(PdfPhase::Pre) => &mut value.pdf_pre,
            Some(PdfPhase::Parsed) => &mut value.pdf_parsed,
            Some(PdfPhase::PostDump) => &mut value.pdf_post_dump,
            Some(PdfPhase::End) => &mut value.pdf_end,
            None if pe_all => &mut value.pe_all,
            None if pe_unpacker => &mut value.pe_unpacker,
            None => &mut value.logical,
        };
        *count = count.saturating_add(1);
        counters.set(value);
    });
    MODULES.with(|modules| {
        let mut modules = modules.borrow_mut();
        let set = match pdf {
            Some(_) => &mut modules.pdf,
            None if pe_all => &mut modules.pe_all,
            None if pe_unpacker => &mut modules.pe_unpacker,
            None => &mut modules.logical,
        };
        set.insert(module);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_counts_are_category_local_and_resettable() {
        take();
        take_distinct();
        // Counter mechanics only. These identities are not bytecode programs.
        let first = ModuleIdentity::new(b"ordinary synthetic counter A");
        let repeated = ModuleIdentity::new(b"ordinary synthetic counter A");
        let second = ModuleIdentity::new(b"ordinary synthetic counter B");
        assert_eq!(format!("{first:?}"), "<opaque module>");
        record(first, Some(PdfPhase::Pre), false, false);
        record(repeated, Some(PdfPhase::Parsed), false, false);
        record(second, Some(PdfPhase::End), false, false);
        record(first, None, false, false);
        record(repeated, None, true, false);
        record(first, None, false, true);
        assert_eq!(
            take(),
            Counts {
                logical: 1,
                pdf_pre: 1,
                pdf_parsed: 1,
                pdf_end: 1,
                pe_all: 1,
                pe_unpacker: 1,
                ..Counts::default()
            }
        );
        assert_eq!(take(), Counts::default());
        assert_eq!(
            take_distinct(),
            DistinctCounts {
                logical: 1,
                pdf: 2,
                pe_all: 1,
                pe_unpacker: 1,
            }
        );
        assert_eq!(take_distinct(), DistinctCounts::default());
    }
}
