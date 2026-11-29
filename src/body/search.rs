//! Find candidate parts using shared literal seeds, then verify their complete programs.
pub(super) mod file_type_pattern;
use super::pattern::{MatchState, Part};
use super::{BodyMatch, ObjectContext, Rule, Target, invalid};
use crate::objects::RawPatternOrder;
use aho_corasick::{AhoCorasick, AhoCorasickKind};
use file_type_pattern::FileTypeDecision;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::ops::Range;

pub(crate) const STOCK_WINDOW: usize = 131_072;
const SEED_BYTES: usize = 6;
const BLOCK: usize = 8192;
const EVENT_LIMIT: usize = 16_384;

// The seed need not begin at the stock AC trigger. A rare sequence can also index
// a long literal with a common prefix. Store its relative position to recover it.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Seed {
    bytes: [u8; SEED_BYTES],
    len: u8,
}

impl Seed {
    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

struct Site {
    rule: u32,
    part: u16,
    shift: u16,
    group: u32,
}

struct Group {
    head_part: usize,
    head_rule: u32,
    count: u32,
}

fn part_number(rule: &Rule, index: usize) -> usize {
    if rule.pattern.parts().len() == 1 {
        0
    } else {
        index + 1
    }
}

fn pair(bytes: &[u8]) -> usize {
    usize::from(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn seed(part: &Part, freq: &[u32]) -> (Seed, u16) {
    let bytes = part.anchor();
    let len = bytes.len().min(SEED_BYTES);
    // Adjacent-pair frequencies come from this target's own candidate literals.
    let mut best = 0;
    let mut score: u64 = bytes[..len]
        .windows(2)
        .map(|w| u64::from(freq[pair(w)]))
        .sum();
    // A pair can be rare in the database but repeat across a whole input.
    // Prefer a seed containing a byte change whenever the anchor permits one.
    let mut changes = bytes[..len].windows(2).filter(|w| w[0] != w[1]).count();
    let mut minimum = (changes == 0, score);
    for end in len..bytes.len() {
        let start = end + 1 - len;
        score -= u64::from(freq[pair(&bytes[start - 1..])]);
        score += u64::from(freq[pair(&bytes[end - 1..])]);
        changes -= usize::from(bytes[start - 1] != bytes[start]);
        changes += usize::from(bytes[end - 1] != bytes[end]);
        let rank = (changes == 0, score);
        if rank < minimum {
            best = start;
            minimum = rank;
        }
    }
    let mut key = Seed {
        bytes: [0; SEED_BYTES],
        len: len as u8,
    };
    key.bytes[..len].copy_from_slice(&bytes[best..best + len]);
    (key, best as u16)
}

// Stock checks windows in increasing order, then the applicable target root,
// then generic. Within a root it runs static patterns before AC patterns.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Order {
    ac: bool,
    trigger: usize,
    depth: Reverse<usize>,
    head_part: usize,
    group_size: Reverse<u32>,
    head_rule: u32,
    part: usize,
    member: u32,
}

#[derive(Clone, Copy)]
struct Event {
    site: usize,
    start: usize,
    end: usize,
    trigger: usize,
    order: Order,
}

struct Seeds {
    anchors: AhoCorasick,
    offsets: Vec<usize>,
    max_shift: usize,
}

impl Seeds {
    fn build(
        mut entries: Vec<(Seed, Site)>,
        sites: &mut Vec<Site>,
        nocase: bool,
    ) -> io::Result<Self> {
        if nocase {
            // One pattern ID serves all spellings. The automaton sends both
            // ASCII cases to the same state without duplicating whole seeds.
            for (key, _) in &mut entries {
                key.bytes.make_ascii_lowercase();
            }
        }
        entries.sort_unstable_by_key(|(key, _)| *key);
        let mut offsets = Vec::new();
        let mut keys = Vec::new();
        let mut max_shift = 0;
        for (key, site) in entries {
            if keys.last() != Some(&key) {
                offsets.push(sites.len());
                keys.push(key);
            }
            max_shift = max_shift.max(usize::from(site.shift));
            sites.push(site);
        }
        offsets.push(sites.len());
        // Keep dense root transitions. Sparse deeper states save over 50 MiB
        // on the pinned feed while preserving the same matching automaton.
        let anchors = AhoCorasick::builder()
            .dense_depth(1)
            .ascii_case_insensitive(nocase)
            .kind(Some(AhoCorasickKind::ContiguousNFA))
            .build(keys.iter().map(Seed::bytes))
            .map_err(io::Error::other)?;
        Ok(Self {
            anchors,
            offsets,
            max_shift,
        })
    }
}

#[derive(Default)]
struct Progress {
    multipart: HashMap<u32, MatchState>,
    deferred_active: bool,
}

struct Root {
    target: Target,
    primary: Seeds,
    secondary: Option<Seeds>,
    deferred: Option<Seeds>,
    deferred_rules: HashSet<u32>,
    groups: Vec<Group>,
    sites: Vec<Site>,
    max_span: usize,
}

impl Root {
    fn build(target: Target, ids: &[u32], rules: &[Rule]) -> io::Result<Self> {
        let mut freq = vec![0u32; 65536];
        for &id in ids {
            for part in rules[id as usize].pattern.parts() {
                for bytes in part.anchor().windows(2) {
                    freq[pair(bytes)] = freq[pair(bytes)].saturating_add(1);
                }
            }
        }
        let mut entries = Vec::new();
        let mut folded = Vec::new();
        let mut later = Vec::new();
        let mut fold_deferred = false;
        let mut deferred_rules = HashSet::new();
        let mut groups: Vec<Group> = Vec::new();
        let mut group_ids = HashMap::new();
        let mut max_span = 0;
        for &id in ids {
            let rule = &rules[id as usize];
            for (i, part) in rule.pattern.parts().iter().enumerate() {
                let (key, shift) = seed(part, &freq);
                max_span = max_span.max(part.max_span());
                let group = if rule.bm_prefix.is_some() {
                    0
                } else {
                    let partno = part_number(rule, i);
                    let group = *group_ids.entry(part.shape_key()).or_insert_with(|| {
                        let number = groups.len();
                        groups.push(Group {
                            head_part: partno,
                            head_rule: id,
                            count: 0,
                        });
                        number
                    });
                    let g = &mut groups[group];
                    if (partno, id) < (g.head_part, g.head_rule) {
                        g.head_rule = id;
                        g.head_part = partno;
                    }
                    g.count += 1;
                    u32::try_from(group).map_err(|_| invalid("too many AC groups"))?
                };
                // A run of identical bytes can report a candidate at every byte of
                // padding. A later part is irrelevant until a first part has matched.
                let needs_folding =
                    part.nocase() && key.bytes().iter().any(u8::is_ascii_alphabetic);
                let dest = if i != 0 && key.bytes().iter().all(|&b| b == key.bytes[0]) {
                    deferred_rules.insert(id);
                    fold_deferred |= needs_folding;
                    &mut later
                } else if needs_folding {
                    &mut folded
                } else {
                    &mut entries
                };
                dest.push((
                    key,
                    Site {
                        rule: id,
                        part: i as u16,
                        shift,
                        group,
                    },
                ));
            }
        }
        drop(group_ids);
        drop(freq);
        let mut sites = Vec::with_capacity(entries.len() + folded.len() + later.len());
        let (primary, secondary) = if entries.is_empty() {
            (Seeds::build(folded, &mut sites, true)?, None)
        } else {
            let primary = Seeds::build(entries, &mut sites, false)?;
            let secondary = if folded.is_empty() {
                None
            } else {
                Some(Seeds::build(folded, &mut sites, true)?)
            };
            (primary, secondary)
        };
        let deferred = if later.is_empty() {
            None
        } else {
            // Exact and insensitive repeated-byte candidates share the deferred pass.
            // Their complete programs still verify case against the original bytes.
            Some(Seeds::build(later, &mut sites, fold_deferred)?)
        };
        Ok(Self {
            target,
            primary,
            secondary,
            deferred,
            deferred_rules,
            groups,
            sites,
            max_span,
        })
    }

    // Collect events in a bounded interval of reference AC trigger positions. The
    // matcher may verify bytes on either side of the seed. It reads the same window
    // for every block to retain boundary and cross-block matches.
    fn collect(
        &self,
        seeds: &Seeds,
        block: Range<usize>,
        object: &Window<'_>,
        events: &mut Vec<Event>,
        check: &mut impl FnMut() -> io::Result<()>,
    ) -> io::Result<bool> {
        let before = block.start.saturating_sub(3);
        let after = (block.end + seeds.max_shift + SEED_BYTES).min(object.bytes.len());
        if before >= after {
            return Ok(true);
        }
        let preceding = object.preceding(object.base);
        let mut calls = 0;
        for hit in seeds
            .anchors
            .find_overlapping_iter(&object.bytes[before..after])
        {
            let key = hit.pattern().as_usize();
            for i in seeds.offsets[key]..seeds.offsets[key + 1] {
                calls += 1;
                if calls % 1024 == 0 {
                    check()?;
                }
                let site = &self.sites[i];
                let rule = &object.rules[site.rule as usize];
                let part = &rule.pattern.parts()[site.part as usize];
                let Some(anchor_start) =
                    (before + hit.start()).checked_sub(usize::from(site.shift))
                else {
                    continue;
                };
                let depth = part.stock_anchor_len();
                let trigger = anchor_start + depth;
                if !block.contains(&trigger) {
                    continue;
                }
                let Some(range) = object.range(rule, site.part, object.base, object.bytes.len())
                else {
                    continue;
                };
                let keys = object.version_keys(rule, check)?;
                if keys.is_some_and(<[usize]>::is_empty) {
                    continue;
                }
                part.hits_for_anchor(
                    object.bytes,
                    preceding,
                    anchor_start,
                    range,
                    |start, end| {
                        if keys.is_some_and(|v| v.binary_search(&(start + object.base)).is_err()) {
                            return;
                        }
                        let order = if let Some(prefix) = rule.bm_prefix {
                            // Equal static buckets in 1.4.3 insert a new record at the head.
                            Order {
                                ac: false,
                                trigger: start + usize::from(prefix) + 3,
                                depth: Reverse(0),
                                head_part: 0,
                                group_size: Reverse(0),
                                head_rule: u32::MAX - site.rule,
                                part: 0,
                                member: 0,
                            }
                        } else {
                            let g = &self.groups[site.group as usize];
                            Order {
                                ac: true,
                                trigger,
                                depth: Reverse(depth),
                                head_part: g.head_part,
                                group_size: Reverse(g.count),
                                head_rule: g.head_rule,
                                part: part_number(rule, site.part as usize),
                                member: site.rule,
                            }
                        };
                        events.push(Event {
                            site: i,
                            start: start + object.base,
                            end: end + object.base,
                            trigger: trigger + object.base,
                            order,
                        });
                    },
                )?;
                if events.len() >= EVENT_LIMIT && block.len() > 1 {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn window(
        &self,
        object: &Window<'_>,
        progress: &mut Progress,
        events: &mut Vec<Event>,
        raw_order: Option<&dyn RawPatternOrder>,
        check: &mut impl FnMut() -> io::Result<()>,
        emit: &mut impl FnMut(BodyMatch, usize, Option<&MatchState>) -> io::Result<FileTypeDecision>,
    ) -> io::Result<[Option<(Order, BodyMatch)>; 2]> {
        // BM and AC each return their first finding in a stock window.
        let mut best: [Option<(Order, BodyMatch)>; 2] = [None; 2];
        let mut cutoff = None;
        let mut prior_cutoff = None;
        let body_cutoff = object
            .logical
            .and_then(|(stops, _)| stops.get(object.base, self.target));
        let prior_body_cutoff = object.previous.and_then(|(base, _)| {
            object
                .logical
                .and_then(|(stops, _)| stops.get(base, self.target))
        });
        let mut start = 1;
        'window: while start <= object.bytes.len() {
            check()?;
            let mut stop = (start + BLOCK).min(object.bytes.len() + 1);
            loop {
                events.clear();
                let mut complete =
                    self.collect(&self.primary, start..stop, object, events, check)?;
                if complete && let Some(secondary) = &self.secondary {
                    complete = self.collect(secondary, start..stop, object, events, check)?;
                }
                if complete {
                    let Some(deferred) = &self.deferred else {
                        break;
                    };
                    let need_deferred = progress.deferred_active
                        || events.iter().any(|e| {
                            let site = &self.sites[e.site];
                            site.part == 0 && self.deferred_rules.contains(&site.rule)
                        });
                    if !need_deferred
                        || self.collect(deferred, start..stop, object, events, check)?
                    {
                        progress.deferred_active = need_deferred;
                        break;
                    }
                }
                // Always advance by at least one byte. For one trigger position the
                // event count is bounded by the number of parts in the database.
                stop = start + (stop - start).div_ceil(2);
            }
            // At a given position, stock evaluates a part before its dependent part.
            events.sort_unstable_by_key(|e| e.order);
            for e in events.iter() {
                let best = &mut best[usize::from(e.order.ac)];
                if object.stop_ac_on_hit && e.order.ac && best.is_some() {
                    continue;
                }
                let site = &self.sites[e.site];
                let rule = &object.rules[site.rule as usize];
                let mut seen = object.already_seen(rule, site.part, e.trigger)?;
                if seen && prior_body_cutoff.is_some_and(|stop| stop.compare(e).is_ge()) {
                    seen = false;
                }
                if let Some(order) =
                    raw_order.filter(|_| self.target == Target::Generic && e.order.ac)
                {
                    let stop = match cutoff {
                        Some(stop) => stop,
                        None => {
                            let stop = order.cutoff(object.base, check)?;
                            cutoff = Some(stop);
                            stop
                        }
                    };
                    if stop.is_some_and(|stop| e.trigger > stop) {
                        continue;
                    }
                    if seen && let Some((base, _)) = object.previous {
                        let stop = match prior_cutoff {
                            Some(stop) => stop,
                            None => {
                                let stop = order.cutoff(base, check)?;
                                prior_cutoff = Some(stop);
                                stop
                            }
                        };
                        seen = stop.is_none_or(|stop| e.trigger <= stop);
                    }
                }
                if seen {
                    continue;
                }
                if let Some(stop) = body_cutoff {
                    match stop.compare(e) {
                        std::cmp::Ordering::Greater => continue,
                        std::cmp::Ordering::Equal => {
                            if let Some((_, unknown)) = object.logical {
                                unknown.borrow_mut().insert(site.rule);
                            }
                            continue;
                        }
                        std::cmp::Ordering::Less => (),
                    }
                }
                let mut state = if rule.pattern.parts().len() == 1 {
                    None
                } else if site.part == 0 {
                    Some(progress.multipart.entry(site.rule).or_default())
                } else if let Some(state) = progress.multipart.get_mut(&site.rule) {
                    Some(state)
                } else {
                    continue;
                };
                let interval = match state.as_deref_mut() {
                    Some(state) => state.advance(
                        &rule.pattern,
                        site.part as usize,
                        e.start,
                        e.end,
                        object
                            .preserve_starts
                            .get(site.rule as usize)
                            .copied()
                            .unwrap_or(false),
                    ),
                    None => Some((e.start, e.end)),
                };
                if let Some((start, end)) = interval {
                    let hit = BodyMatch {
                        rule_id: site.rule,
                        start,
                        end,
                    };
                    match emit(hit, e.trigger, state.as_deref())? {
                        FileTypeDecision::Keep => (),
                        FileTypeDecision::Clear => {
                            if let Some(state) = state {
                                state.clear();
                            }
                        }
                        FileTypeDecision::StopWindow => break 'window,
                    }
                    if best.is_none_or(|(prior, _)| e.order < prior) {
                        *best = Some((e.order, hit));
                    }
                }
            }
            start = stop;
        }
        Ok(best)
    }
}

struct Window<'a> {
    initial: bool,
    stop_ac_on_hit: bool,
    logical: Option<(&'a BodyWindowStops, &'a std::cell::RefCell<HashSet<u32>>)>,
    preserve_starts: &'a [bool],
    version_info: &'a std::cell::OnceCell<Vec<usize>>,
    rules: &'a [Rule],
    context: &'a ObjectContext,
    bytes: &'a [u8],
    input: &'a [u8],
    base: usize,
    previous: Option<(usize, &'a [u8])>,
}

impl Window<'_> {
    fn version_keys(
        &self,
        rule: &Rule,
        check: &mut impl FnMut() -> io::Result<()>,
    ) -> io::Result<Option<&[usize]>> {
        if !rule.offset.is_version_info() {
            return Ok(None);
        }
        if self.version_info.get().is_none() {
            let keys = self.context.version_keys(self.input, check)?;
            self.version_info.set(keys).expect("first VI lookup");
        }
        Ok(self.version_info.get().map(Vec::as_slice))
    }

    fn preceding(&self, base: usize) -> &[u8] {
        &self.input[base.saturating_sub(2)..base]
    }

    fn range(
        &self,
        rule: &Rule,
        part: u16,
        base: usize,
        len: usize,
    ) -> Option<std::ops::RangeInclusive<usize>> {
        if part == 0 && self.initial && rule.offset.is_relative() {
            return None;
        }
        if part != 0 || rule.offset.is_version_info() {
            return Some(0..=len);
        }
        let range = self.context.offset_range(&rule.offset, self.input.len())?;
        Some(range.start().saturating_sub(base)..=range.end().checked_sub(base)?.min(len))
    }

    // Recheck only successful candidates in the overlap. This bounds memory even
    // when thousands of rules produce many occurrences at the same position.
    fn already_seen(&self, rule: &Rule, index: u16, trigger: usize) -> io::Result<bool> {
        let Some((base, bytes)) = self.previous else {
            return Ok(false);
        };
        if trigger > base + bytes.len() {
            return Ok(false);
        }
        let part = &rule.pattern.parts()[index as usize];
        let anchor = trigger - part.stock_anchor_len() - base;
        let Some(range) = self.range(rule, index, base, bytes.len()) else {
            return Ok(false);
        };
        let mut seen = false;
        part.hits_for_anchor(bytes, self.preceding(base), anchor, range, |start, _| {
            seen |= !rule.offset.is_version_info()
                || self
                    .version_info
                    .get()
                    .is_some_and(|keys| keys.binary_search(&(start + base)).is_ok());
        })?;
        Ok(seen)
    }
}

pub(super) enum SearchEvent<'a> {
    Match(BodyMatch),
    EndWindow {
        target: Target,
        bytes: &'a [u8],
        check: &'a mut dyn FnMut() -> io::Result<()>,
    },
}

pub(super) struct SearchIndex(Vec<Root>);

// Stock's single AC trie visits longer anchors first. Equal-depth ties on the same
// byte also depend on both databases' shared groups and allocation order.
#[derive(Clone, Copy)]
struct AcStop {
    base: usize,
    target: Target,
    trigger: usize,
    depth: Reverse<usize>,
}

impl AcStop {
    fn compare(self, event: &Event) -> std::cmp::Ordering {
        (event.trigger, event.order.depth).cmp(&(self.trigger, self.depth))
    }
}

/// Ordinary AC hits that stopped logical evidence collection on an object.
#[derive(Default)]
pub struct BodyWindowStops {
    overlap: usize,
    stops: Vec<AcStop>,
}

impl BodyWindowStops {
    pub fn new(
        body: &super::BodyIndex,
        logical: &super::LogicalIndex,
        context: &ObjectContext,
    ) -> Self {
        if !body.has_pua_ac {
            return Self::default();
        }
        let overlap = body
            .window_overlaps()
            .chain(logical.window_overlaps())
            .filter_map(|(target, size)| context.accepts(target).then_some(size))
            .max()
            .unwrap_or(0);
        Self {
            overlap,
            stops: Vec::new(),
        }
    }

    fn get(&self, base: usize, target: Target) -> Option<AcStop> {
        let i = self.stops.partition_point(|stop| stop.base < base);
        self.stops[i..]
            .iter()
            .take_while(|stop| stop.base == base)
            .find(|stop| stop.target == target)
            .copied()
    }
}

pub(super) struct SearchControl<'a> {
    pub(super) mode: MatchMode<'a>,
    pub(super) raw_order: Option<&'a dyn RawPatternOrder>,
}

pub(super) enum MatchMode<'a> {
    All,
    First,
    DeferPua(&'a mut BodyWindowStops, &'a mut dyn FnMut(&str) -> bool),
    Logical(&'a BodyWindowStops, &'a std::cell::RefCell<HashSet<u32>>),
}

impl SearchIndex {
    pub(super) fn window_overlaps(&self) -> impl Iterator<Item = (Target, usize)> + '_ {
        self.0.iter().map(|root| (root.target, root.max_span))
    }

    pub(super) fn build(rules: &[Rule]) -> io::Result<Self> {
        let mut by_target: BTreeMap<Target, Vec<u32>> = BTreeMap::new();
        for (i, r) in rules.iter().enumerate() {
            by_target.entry(r.target).or_default().push(i as u32);
        }
        let mut roots = Vec::with_capacity(by_target.len());
        for (target, ids) in by_target.into_iter().rev() {
            roots.push(Root::build(target, &ids, rules)?);
        }
        Ok(Self(roots))
    }

    pub(super) fn run(
        &self,
        rules: &[Rule],
        input: &[u8],
        context: &ObjectContext,
        first: bool,
        check: impl FnMut() -> io::Result<()>,
        emit: &mut impl FnMut(BodyMatch),
    ) -> io::Result<Option<BodyMatch>> {
        self.run_events(rules, input, context, first, check, &mut |event| {
            if let SearchEvent::Match(hit) = event {
                emit(hit);
            }
            Ok(())
        })
    }

    pub(super) fn run_events(
        &self,
        rules: &[Rule],
        input: &[u8],
        context: &ObjectContext,
        first: bool,
        check: impl FnMut() -> io::Result<()>,
        emit: &mut impl FnMut(SearchEvent<'_>) -> io::Result<()>,
    ) -> io::Result<Option<BodyMatch>> {
        self.run_ordered(
            rules,
            input,
            context,
            SearchControl {
                mode: if first {
                    MatchMode::First
                } else {
                    MatchMode::All
                },
                raw_order: None,
            },
            check,
            emit,
        )
    }

    pub(super) fn run_ordered(
        &self,
        rules: &[Rule],
        input: &[u8],
        context: &ObjectContext,
        mut control: SearchControl<'_>,
        mut check: impl FnMut() -> io::Result<()>,
        emit: &mut impl FnMut(SearchEvent<'_>) -> io::Result<()>,
    ) -> io::Result<Option<BodyMatch>> {
        let mut roots: Vec<_> = self
            .0
            .iter()
            .filter(|r| context.accepts(r.target))
            .map(|r| (r, Progress::default()))
            .collect();
        let Some(overlap) = roots.iter().map(|(r, _)| r.max_span).max() else {
            return Ok(None);
        };
        let overlap = overlap.max(match &control.mode {
            MatchMode::DeferPua(stops, _) => stops.overlap,
            MatchMode::Logical(stops, _) => stops.overlap,
            _ => 0,
        });
        let overlap = control
            .raw_order
            .map_or(overlap, |order| overlap.max(order.overlap()));
        let mut previous = None;
        let mut deferred = false;
        let mut events = Vec::new();
        let version_info = std::cell::OnceCell::new();
        let mut base: usize = 0;
        loop {
            let end = base.saturating_add(STOCK_WINDOW).min(input.len());
            let window = Window {
                initial: false,
                stop_ac_on_hit: matches!(control.mode, MatchMode::DeferPua(..)),
                logical: match control.mode {
                    MatchMode::Logical(stops, unknown) => Some((stops, unknown)),
                    _ => None,
                },
                preserve_starts: &[],
                rules,
                context,
                bytes: &input[base..end],
                input,
                base,
                // A deferred hit can hide another finding in the previous window's overlap.
                previous: if deferred { None } else { previous },
                version_info: &version_info,
            };
            for (root, progress) in &mut roots {
                let hits = root.window(
                    &window,
                    progress,
                    &mut events,
                    control.raw_order,
                    &mut check,
                    &mut |hit, _, _| {
                        emit(SearchEvent::Match(hit))?;
                        Ok(FileTypeDecision::Keep)
                    },
                )?;
                emit(SearchEvent::EndWindow {
                    target: root.target,
                    bytes: window.bytes,
                    check: &mut check,
                })?;
                match &mut control.mode {
                    MatchMode::All | MatchMode::Logical(..) => (),
                    MatchMode::First => {
                        if let Some((_, hit)) = hits.into_iter().flatten().next() {
                            return Ok(Some(hit));
                        }
                    }
                    MatchMode::DeferPua(stops, defer) => {
                        for (order, hit) in hits.into_iter().flatten() {
                            if !defer(&rules[hit.rule_id as usize].name) {
                                return Ok(Some(hit));
                            }
                            if order.ac {
                                stops.stops.push(AcStop {
                                    base,
                                    target: root.target,
                                    trigger: order.trigger + base,
                                    depth: order.depth,
                                });
                            }
                            deferred = true;
                        }
                    }
                }
            }
            let replay_tail = end - base == STOCK_WINDOW
                && (control.raw_order.is_some()
                    || deferred
                    || matches!(&control.mode, MatchMode::Logical(stops, _) if !stops.stops.is_empty()));
            if end == input.len() && !replay_tail {
                return Ok(None);
            }
            previous = Some((base, &input[base..end]));
            base = end - overlap;
        }
    }
}

#[cfg(test)]
mod tests;
