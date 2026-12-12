use super::{Destination, RawPatternOrder};
use crate::body::{
    FileTypeDecision, FileTypeEvent, FileTypePattern, FileTypePatternIndex, FileTypePatternScan,
    ObjectContext, STOCK_WINDOW,
};
use std::{cell::RefCell, io};

pub(super) const HEADER_SIZE: usize = 1024;
pub(super) const SFX_RANK: u16 = 562;

pub(super) struct Definition {
    pattern: FileTypePattern,
    kind: Kind,
}

#[derive(Clone, Copy)]
struct Kind {
    required: &'static str,
    destination: Destination,
    rank: u16,
}

pub(super) struct Patterns {
    index: FileTypePatternIndex,
    kinds: Box<[Kind]>,
}

pub(super) struct InitialMatch {
    pub destination: Destination,
    pub trigger: Option<usize>,
}

pub(in crate::objects) struct RawTypes {
    pub found: Option<&'static str>,
    pub offsets: Vec<RawType>,
    pub zip_collection_capped: bool,
    cutoffs: Vec<(usize, usize)>,
    last_window: usize,
    stride: usize,
}

impl RawTypes {
    /// A built-in AC part can be replayed when its bytes also fit a later window.
    pub(in crate::objects) fn permits(&self, start: usize, len: usize) -> bool {
        if self.cutoffs.is_empty() {
            return true;
        }
        let end = start.saturating_add(len);
        let trigger = start.saturating_add(len.min(3));
        let mut base = (start / self.stride * self.stride).min(self.last_window);
        while end <= base.saturating_add(STOCK_WINDOW) {
            if cutoff_at(&self.cutoffs, base).is_none_or(|cutoff| trigger <= cutoff) {
                return true;
            }
            let Some(previous) = base.checked_sub(self.stride) else {
                break;
            };
            base = previous;
        }
        false
    }
}

pub(in crate::objects) struct RawType {
    pub name: &'static str,
    pub offset: usize,
    pub trigger: usize,
}

pub(in crate::objects) struct RawTypeScan<'a> {
    kinds: &'a [Kind],
    required: &'static str,
    overlap: usize,
    max_files: usize,
    stops_generic_ac: bool,
    scan: RefCell<RawScanState<'a>>,
}

struct RawScanState<'a> {
    scanner: FileTypePatternScan<'a>,
    cutoffs: Vec<(usize, usize)>,
    winner: Option<Kind>,
    offsets: Vec<RawType>,
    zip_collection_capped: bool,
    last_window: usize,
}

impl Definition {
    pub(super) fn compile(
        required: &'static str,
        name: &'static str,
        offset: &str,
        text: &str,
    ) -> io::Result<Self> {
        let destination = Destination::new(name)?;
        let rank = rank(name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported pattern file type {name}"),
            )
        })?;
        let pattern = FileTypePattern::compile(offset, text, name == "CL_TYPE_MSEXE")?;
        Ok(Self {
            pattern,
            kind: Kind {
                required,
                destination,
                rank,
            },
        })
    }
}

impl Patterns {
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.kinds.len()
    }

    pub(super) fn build(definitions: Vec<Definition>) -> io::Result<Self> {
        let (patterns, kinds): (Vec<_>, Vec<_>) = definitions
            .into_iter()
            .map(|definition| (definition.pattern, definition.kind))
            .unzip();
        Ok(Self {
            index: FileTypePatternIndex::build(patterns)?,
            kinds: kinds.into(),
        })
    }

    pub(super) fn raw_scan<'a>(
        &'a self,
        bytes: &'a [u8],
        file_type: &'static str,
        context: &'a ObjectContext,
        overlap: usize,
        max_files: usize,
    ) -> io::Result<RawTypeScan<'a>> {
        let required = raw_required_type(file_type);
        let stops_generic_ac = self
            .kinds
            .iter()
            .any(|kind| kind.destination.name == "CL_TYPE_IGNORED" && kind.wins(required, 0));
        let scanner = self.index.start(bytes, Some(context), overlap)?;
        Ok(RawTypeScan {
            kinds: &self.kinds,
            required,
            overlap: scanner.overlap(),
            max_files,
            stops_generic_ac,
            scan: RefCell::new(RawScanState {
                scanner,
                cutoffs: Vec::new(),
                winner: None,
                offsets: Vec::new(),
                zip_collection_capped: false,
                last_window: 0,
            }),
        })
    }

    pub(super) fn initial(
        &self,
        bytes: &[u8],
        prior: &'static str,
        check: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<Option<InitialMatch>> {
        let head = &bytes[..bytes.len().min(HEADER_SIZE)];
        let direct = self.initial_match(head, prior, check)?;
        if direct
            .as_ref()
            .is_some_and(|hit| !deferred(hit.destination.name))
        {
            return Ok(direct);
        }
        let pairs = head.as_chunks::<2>().0;
        if !pairs.is_empty() {
            let mut buffer = [0; HEADER_SIZE / 2];
            let projected = &mut buffer[..pairs.len()];
            for (out, &pair) in projected.iter_mut().zip(pairs) {
                *out = super::text::html_byte(pair);
            }
            if self
                .initial_match(projected, "CL_TYPE_TEXT_ASCII", check)?
                .is_some_and(|hit| hit.destination.name == "CL_TYPE_HTML")
            {
                return Ok(Some(InitialMatch {
                    destination: Destination::new("CL_TYPE_HTML_UTF16")?,
                    trigger: None,
                }));
            }
        }
        Ok(direct)
    }

    fn initial_match(
        &self,
        bytes: &[u8],
        prior: &'static str,
        check: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<Option<InitialMatch>> {
        let mut selected = None::<(Kind, usize)>;
        self.index.scan(bytes, None, 0, check, |event| {
            let FileTypeEvent::Hit {
                rule_id, trigger, ..
            } = event
            else {
                return Ok(FileTypeDecision::Keep);
            };
            let kind = self.kinds[rule_id as usize];
            if !kind.wins(prior, selected.map_or(0, |(old, _)| old.rank)) {
                return Ok(FileTypeDecision::Keep);
            }
            selected = Some((kind, trigger));
            Ok(kind.decision())
        })?;
        Ok(selected.map(|(kind, trigger)| InitialMatch {
            destination: kind.destination,
            trigger: Some(trigger),
        }))
    }
}

fn raw_required_type(file_type: &'static str) -> &'static str {
    if file_type == "CL_TYPE_TEXT_ASCII" {
        "CL_TYPE_ANY"
    } else {
        file_type
    }
}

impl RawTypeScan<'_> {
    pub(in crate::objects) fn order(&self) -> Option<&dyn RawPatternOrder> {
        self.stops_generic_ac.then_some(self)
    }

    pub(in crate::objects) fn finish(
        &self,
        check: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<RawTypes> {
        let mut scan = self.scan.borrow_mut();
        while let Some(base) = scan.scanner.next_base() {
            self.window(&mut scan, base, check)?;
        }
        Ok(RawTypes {
            found: scan.winner.map(|kind| kind.destination.name),
            offsets: std::mem::take(&mut scan.offsets),
            zip_collection_capped: scan.zip_collection_capped,
            cutoffs: std::mem::take(&mut scan.cutoffs),
            last_window: scan.last_window,
            stride: STOCK_WINDOW - self.overlap,
        })
    }

    fn window(
        &self,
        scan: &mut RawScanState<'_>,
        base: usize,
        check: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        let mut selected = None::<Kind>;
        scan.scanner.window(check, &mut |event| {
            let FileTypeEvent::Hit {
                rule_id,
                starts,
                trigger,
                multipart,
            } = event
            else {
                return Ok(FileTypeDecision::Keep);
            };
            let kind = self.kinds[rule_id as usize];
            if !kind.wins(self.required, selected.map_or(0, |old| old.rank)) {
                return Ok(FileTypeDecision::Keep);
            }
            selected = Some(kind);
            let decision = kind.decision();
            if decision == FileTypeDecision::StopWindow {
                scan.cutoffs.push((base, trigger));
            } else if kind.queues(self.required, multipart) {
                let name = kind.destination.name;
                for (i, &offset) in starts.iter().enumerate() {
                    if !crate::objects::embedded::can_queue(
                        name,
                        scan.offsets.len(),
                        self.max_files,
                    ) {
                        if name == "CL_TYPE_ZIPSFX" && !scan.zip_collection_capped {
                            // Keep one witness for any number of discarded nonzero starts.
                            scan.zip_collection_capped =
                                starts[i..].iter().any(|&start| start != 0);
                        }
                        break;
                    }
                    scan.offsets.try_reserve(1).map_err(io::Error::other)?;
                    scan.offsets.push(RawType {
                        name,
                        offset,
                        trigger,
                    });
                }
            }
            Ok(decision)
        })?;
        if let Some(kind) = selected
            && scan.winner.is_none_or(|old| kind.rank > old.rank)
        {
            scan.winner = Some(kind);
        }
        scan.last_window = base;
        Ok(())
    }
}

impl RawPatternOrder for RawTypeScan<'_> {
    fn overlap(&self) -> usize {
        self.overlap
    }

    fn cutoff(
        &self,
        base: usize,
        check: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<Option<usize>> {
        let mut scan = self.scan.borrow_mut();
        while let Some(window) = scan.scanner.next_base().filter(|&next| next <= base) {
            self.window(&mut scan, window, check)?;
        }
        Ok(cutoff_at(&scan.cutoffs, base))
    }
}

fn cutoff_at(cutoffs: &[(usize, usize)], base: usize) -> Option<usize> {
    cutoffs
        .binary_search_by_key(&base, |&(window, _)| window)
        .ok()
        .map(|i| cutoffs[i].1)
}

impl Kind {
    fn wins(self, required: &str, current: u16) -> bool {
        (self.required == "CL_TYPE_ANY" || self.required == required)
            && (self.rank > current
                || self.rank >= SFX_RANK
                || self.destination.name == "CL_TYPE_MSEXE")
    }

    fn queues(self, carrier: &str, multipart: bool) -> bool {
        if self.destination.name == "CL_TYPE_IGNORED" {
            return false;
        }
        self.rank >= SFX_RANK
            || (!multipart && self.destination.name == "CL_TYPE_MBR")
            || (self.destination.name == "CL_TYPE_MSEXE"
                && matches!(carrier, "CL_TYPE_MSEXE" | "CL_TYPE_ZIP" | "CL_TYPE_MSOLE2"))
    }

    fn decision(self) -> FileTypeDecision {
        if self.destination.name == "CL_TYPE_IGNORED" {
            FileTypeDecision::StopWindow
        } else {
            FileTypeDecision::Clear
        }
    }
}

pub(super) fn provisional(name: &str) -> bool {
    matches!(rank(name), Some(500..=504))
}

pub(super) fn deferred(name: &str) -> bool {
    matches!(rank(name), Some(563..=568))
}

// Numeric type order from the pinned matcher. Include destinations supported
// by the traversal and the provisional types used in the initial match.
pub(super) fn rank(name: &str) -> Option<u16> {
    Some(match name {
        "CL_TYPE_TEXT_ASCII" => 500,
        "CL_TYPE_TEXT_UTF8" => 501,
        "CL_TYPE_TEXT_UTF16LE" => 502,
        "CL_TYPE_TEXT_UTF16BE" => 503,
        "CL_TYPE_BINARY_DATA" => 504,
        "CL_TYPE_MSEXE" => 506,
        "CL_TYPE_MACHO_UNIBIN" => 509,
        "CL_TYPE_POSIX_TAR" => 510,
        "CL_TYPE_OLD_TAR" => 511,
        "CL_TYPE_ZIP" => 517,
        "CL_TYPE_MSOLE2" => 522,
        "CL_TYPE_SIS" => 525,
        "CL_TYPE_GRAPHICS" => 527,
        "CL_TYPE_GIF" => 528,
        "CL_TYPE_PNG" => 529,
        "CL_TYPE_JPEG" => 530,
        "CL_TYPE_TIFF" => 531,
        "CL_TYPE_RIFF" => 532,
        "CL_TYPE_TNEF" => 534,
        "CL_TYPE_PDF" => 536,
        "CL_TYPE_UUENCODED" => 537,
        "CL_TYPE_SCRIPT" => 538,
        "CL_TYPE_HTML_UTF16" => 539,
        "CL_TYPE_RTF" => 540,
        "CL_TYPE_SWF" => 542,
        "CL_TYPE_JAVA" => 543,
        "CL_TYPE_OOXML_WORD" => 546,
        "CL_TYPE_OOXML_PPT" => 547,
        "CL_TYPE_OOXML_XL" => 548,
        "CL_TYPE_OOXML_HWP" => 551,
        "CL_TYPE_PYTHON_COMPILED" => 555,
        "CL_TYPE_LHA_LZH" => 556,
        "CL_TYPE_PART_ANY" => 557,
        "CL_TYPE_PART_HFSPLUS" => 558,
        "CL_TYPE_MBR" => 559,
        "CL_TYPE_HTML" => 560,
        "CL_TYPE_MAIL" => 561,
        "CL_TYPE_SFX" => SFX_RANK,
        "CL_TYPE_ZIPSFX" => 563,
        "CL_TYPE_RARSFX" => 564,
        "CL_TYPE_7ZSFX" => 565,
        "CL_TYPE_CABSFX" => 566,
        "CL_TYPE_ARJSFX" => 567,
        "CL_TYPE_EGGSFX" => 568,
        "CL_TYPE_NULSFT" => 569,
        "CL_TYPE_AUTOIT" => 570,
        "CL_TYPE_ISHIELD_MSI" => 571,
        "CL_TYPE_ISO9660" => 572,
        "CL_TYPE_DMG" => 573,
        "CL_TYPE_GPT" => 574,
        "CL_TYPE_APM" => 575,
        "CL_TYPE_XDP" => 576,
        "CL_TYPE_XML_WORD" => 577,
        "CL_TYPE_XML_XL" => 578,
        "CL_TYPE_XML_HWP" => 579,
        "CL_TYPE_MHTML" => 581,
        "CL_TYPE_UDF" => 583,
        "CL_TYPE_IGNORED" => 586,
        _ => return None,
    })
}
