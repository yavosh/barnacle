//! Opt-in invocation counters for synchronous signed-feed qualification tests.
use super::PdfPhase;
use std::cell::Cell;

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

thread_local! {
    static COUNTS: Cell<Counts> = Cell::new(Counts::default());
}

/// Return and reset this scan thread's counters.
pub fn take() -> Counts {
    COUNTS.take()
}

pub(super) fn record(pdf: Option<PdfPhase>, pe_all: bool, pe_unpacker: bool) {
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
}
