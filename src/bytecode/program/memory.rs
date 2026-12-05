//! Checked local storage and file operations for a single CBC invocation.
use super::{Cursor, Global, Type, Value, Width, field, invalid, unsupported, user_type};
use std::{io, ops::Range, sync::Arc};

#[derive(Debug, Clone, Copy)]
pub(super) struct Slot {
    pub(super) ty: u64,
    pub(super) width: Option<Width>,
    start: usize,
    size: usize,
    pub(super) addressable: bool,
}

impl Slot {
    pub(super) fn new(
        ty: u64,
        addressable: bool,
        start: usize,
        types: &[Type],
    ) -> io::Result<Self> {
        let width = Width::new(ty).ok();
        let (size, alignment) = match (width, user_type(types, ty)) {
            (Some(w), _) => (w.bytes(), w.bytes()),
            (_, Some(Type::Bytes(n))) if addressable => (*n, 1),
            (_, Some(Type::Array { len, element })) if addressable => {
                scalar_array_layout(*len, *element)?
            }
            // Preserve the qualified host disassembly record.
            (_, Some(Type::Struct { .. }))
                if addressable && start == 0 && super::host::disasm_record_type(ty, types) =>
            {
                (64, 1)
            }
            (_, Some(Type::Struct { fields, .. })) if addressable => {
                (scalar_record_size(fields, types)?, 8)
            }
            (_, _)
                if ty == super::BYTE_POINTER
                    || pointer_element(types, ty).is_some() && !addressable =>
            {
                (8, 8)
            }
            _ => return Err(unsupported("frame local type or storage")),
        };
        let start = start.next_multiple_of(alignment);
        Ok(Self {
            ty,
            width,
            start,
            size,
            addressable,
        })
    }

    pub(super) fn end(&self) -> usize {
        self.start + self.size
    }

    pub(super) fn padded_i32_cell(&self, next: Option<&Slot>) -> bool {
        // Stock aligns the constant table to 8 after its last local.
        let end = next.map_or_else(|| self.end().next_multiple_of(8), |s| s.start);
        self.width == Some(Width::WORD) && self.start.is_multiple_of(8) && end >= self.start + 8
    }

    fn object(&self) -> Range<usize> {
        self.start..self.end()
    }
}

// The pinned interpreter uses the scalar element's size for array alignment.
fn scalar_array_layout(len: usize, element: u64) -> io::Result<(usize, usize)> {
    let stride = match element {
        16 | 32 | 64 => element as usize / 8,
        _ => return Err(unsupported("scalar array element type")),
    };
    let size = len
        .checked_mul(stride)
        .filter(|&n| n != 0 && n <= super::MAX_MEMBER_BYTES as usize)
        .ok_or_else(|| unsupported("scalar array byte limit"))?;
    Ok((size, stride))
}

const SCALAR_RECORD_DEPTH_LIMIT: usize = 8;
const SCALAR_RECORD_FIELD_LIMIT: usize = 64;

// Stock aligns both structure kinds to eight in the frame, but sums the
// primitive field widths recursively without padding inside a record.
fn scalar_record_size(fields: &[u64], types: &[Type]) -> io::Result<usize> {
    fn size(
        fields: &[u64],
        types: &[Type],
        depth: usize,
        remaining: &mut usize,
    ) -> io::Result<usize> {
        if fields.is_empty() || depth > SCALAR_RECORD_DEPTH_LIMIT {
            return Err(unsupported("scalar record depth or empty record"));
        }
        *remaining = remaining
            .checked_sub(fields.len())
            .ok_or_else(|| unsupported("scalar record field limit"))?;
        fields.iter().try_fold(0usize, |total, &ty| {
            let field_size = match ty {
                8 | 16 | 32 | 64 => ty as usize / 8,
                _ => match user_type(types, ty) {
                    Some(Type::Struct { fields, .. }) => size(fields, types, depth + 1, remaining)?,
                    _ => return Err(unsupported("non-scalar record field")),
                },
            };
            total
                .checked_add(field_size)
                .ok_or_else(|| unsupported("scalar record size"))
        })
    }
    let mut remaining = SCALAR_RECORD_FIELD_LIMIT;
    size(fields, types, 1, &mut remaining)
}

pub(super) fn pointer_element(types: &[Type], ty: u64) -> Option<u64> {
    match ty {
        65..=68 => Some(8 << (ty - 65)),
        _ => match user_type(types, ty)? {
            Type::Pointer(id) => Some(*id),
            _ => None,
        },
    }
}

pub(super) fn helper_pointer_supported(types: &[Type], ty: u64) -> bool {
    match pointer_element(types, ty) {
        Some(8 | 16 | 32 | 64) => true,
        Some(element) => match user_type(types, element) {
            Some(Type::Struct { fields, .. }) => scalar_record_size(fields, types).is_ok(),
            _ => false,
        },
        None => false,
    }
}

impl Width {
    fn bytes(self) -> usize {
        self.0.div_ceil(8) as usize
    }
}

fn read_int(bytes: &[u8]) -> u64 {
    match *bytes {
        [a] => u64::from(a),
        [a, b] => u64::from(u16::from_ne_bytes([a, b])),
        [a, b, c, d] => u64::from(u32::from_ne_bytes([a, b, c, d])),
        [a, b, c, d, e, f, g, h] => u64::from_ne_bytes([a, b, c, d, e, f, g, h]),
        _ => unreachable!("validated integer width"),
    }
}

fn write_int(bytes: &mut [u8], n: u64) {
    match bytes.len() {
        1 => bytes[0] = n as u8,
        2 => bytes.copy_from_slice(&(n as u16).to_ne_bytes()),
        4 => bytes.copy_from_slice(&(n as u32).to_ne_bytes()),
        8 => bytes.copy_from_slice(&n.to_ne_bytes()),
        _ => unreachable!("validated integer width"),
    }
}

#[derive(Clone, Copy)]
struct Registration {
    base: u32,
    identity: u32,
}

struct Storage<'a> {
    registration: Registration,
    prior: Vec<Registration>,
    formed_pointer: bool,
    slots: &'a [Slot],
    registers: Option<Vec<u64>>,
    bytes: Vec<u8>,
    // Allocated only for frames containing a partial copy of cli_environment.
    unknown_environment: Option<Box<[bool]>>,
}

impl<'a> Storage<'a> {
    fn new(slots: &'a [Slot], registration: Registration) -> Self {
        let addressable = slots.iter().any(|slot| slot.addressable);
        Self {
            registration,
            prior: Vec::new(),
            formed_pointer: false,
            slots,
            registers: (!addressable).then(|| vec![0; slots.len()]),
            unknown_environment: None,
            bytes: if addressable {
                vec![0; slots.last().map_or(0, Slot::end)]
            } else {
                Vec::new()
            },
        }
    }

    fn registered_slot(&self, id: u32) -> Option<(Slot, Registration)> {
        if self.registers.is_some() {
            return None;
        }
        let registration = if id >= self.registration.base {
            self.registration
        } else {
            let index = self
                .prior
                .partition_point(|r| r.base <= id)
                .checked_sub(1)?;
            self.prior[index]
        };
        let slot = self.slots.get((id - registration.base) as usize)?;
        slot.addressable.then_some((*slot, registration))
    }

    fn slot(&self, id: u32) -> Option<Slot> {
        self.registered_slot(id).map(|(slot, _)| slot)
    }

    fn mark_known(&mut self, range: Range<usize>) {
        if let Some(mask) = &mut self.unknown_environment {
            mask[range].fill(false);
        }
    }

    // The compiler emits scalar reads and writes only for integer or pointer slots.
    pub(super) fn get(&self, i: usize) -> u64 {
        if let Some(registers) = &self.registers {
            return registers[i];
        }
        let slot = self.slots[i];
        let value = read_int(&self.bytes[slot.object()]);
        if slot.ty == 1 { value & 1 } else { value }
    }

    pub(super) fn set(&mut self, i: usize, value: u64) {
        if let Some(registers) = &mut self.registers {
            // Scalar operations already restrict results to the destination width.
            registers[i] = value;
        } else {
            write_int(&mut self.bytes[self.slots[i].object()], value);
        }
    }
}

const HEAP_TAG: u32 = 1 << 31;
const MODULE_TAG: u32 = 1 << 30;
// Stock FLEVEL 213 reserves IDs 1..=6 for host globals and ID 7 for module data.
const FIRST_HEAP_ID: u32 = 8;
const HEAP_OBJECT_LIMIT: usize = 4096;
// At most this many retained registrations across all live frames.
const LIVE_FRAME_ALIAS_LIMIT: usize = 4096;

pub(super) fn module_pointer(base: usize, offset: usize) -> io::Result<u64> {
    let index = u32::try_from(base)
        .ok()
        .filter(|&i| i < MODULE_TAG)
        .ok_or_else(|| unsupported("module object identity budget"))?;
    let offset = u32::try_from(offset).map_err(|_| unsupported("module pointer offset"))?;
    Ok((u64::from(MODULE_TAG | index) << 32) | u64::from(offset))
}

struct Allocation {
    bytes: Vec<u8>,
    initialized: Vec<bool>,
}

pub(super) struct Frame<'a> {
    pub(super) module_globals: &'a [Global],
    current: Storage<'a>,
    parents: Vec<Storage<'a>>,
    registration_id: u32,
    next_object: u32,
    heap: Vec<Allocation>,
    heap_bytes: usize,
    pub(super) cursor: usize,
}

impl<'a> Frame<'a> {
    pub(super) fn new(slots: &'a [Slot]) -> Self {
        Self {
            module_globals: &[],
            current: Storage::new(
                slots,
                Registration {
                    base: 1,
                    identity: u32::MAX,
                },
            ),
            parents: Vec::new(),
            registration_id: u32::MAX,
            next_object: 1 + slots.len() as u32,
            heap: Vec::new(),
            heap_bytes: 0,
            cursor: 0,
        }
    }

    pub(super) fn get(&self, i: usize) -> u64 {
        self.current.get(i)
    }
    pub(super) fn set(&mut self, i: usize, n: u64) {
        self.current.set(i, n)
    }

    fn register(&mut self, slots: usize) -> io::Result<Registration> {
        let base = self.next_object;
        // Retired objects never reuse their handle during the invocation.
        self.next_object = base
            .checked_add(slots as u32)
            .filter(|&next| next < MODULE_TAG)
            .ok_or_else(|| unsupported("frame object identity budget"))?;
        // Stock assigns negative synthetic IDs on entry and return.
        self.registration_id = self
            .registration_id
            .checked_sub(1)
            .filter(|&id| id >= HEAP_TAG)
            .ok_or_else(|| unsupported("frame registration identity budget"))?;
        Ok(Registration {
            base,
            identity: self.registration_id,
        })
    }

    pub(super) fn enter(&mut self, slots: &'a [Slot], args: &[Value]) -> io::Result<()> {
        let registration = self.register(slots.len())?;
        let mut child = Storage::new(slots, registration);
        for (i, arg) in args.iter().enumerate() {
            child.set(i, arg.get(self));
        }
        self.parents
            .push(std::mem::replace(&mut self.current, child));
        Ok(())
    }

    pub(super) fn leave(&mut self) -> io::Result<()> {
        let parent = self.parents.last().expect("paired direct call frame");
        let retain = parent.formed_pointer;
        if retain
            && self.parents.iter().map(|f| f.prior.len()).sum::<usize>() >= LIVE_FRAME_ALIAS_LIMIT
        {
            return Err(unsupported("live frame registration budget"));
        }
        let mut registration = self.register(if retain { parent.slots.len() } else { 0 })?;
        self.current = self.parents.pop().expect("paired direct call frame");
        if retain {
            // Previous handles still refer to the same live slots, but new
            // pointers use the resumed frame's new synthetic registration.
            self.current.prior.push(self.current.registration);
        } else {
            // No persistent pointer was formed under this registration.
            // Reuse the same live object's handle range, not a retired range.
            registration.base = self.current.registration.base;
        }
        self.current.registration = registration;
        self.current.formed_pointer = false;
        Ok(())
    }

    pub(super) fn allocate(&mut self, size: usize) -> io::Result<u64> {
        if size == 0 {
            return Ok(0);
        }
        let total = self
            .heap_bytes
            .checked_add(size)
            .filter(|&n| n <= super::MAX_MEMBER_BYTES as usize)
            .ok_or_else(|| unsupported("scan heap byte limit"))?;
        if self.heap.len() >= HEAP_OBJECT_LIMIT {
            return Err(unsupported("scan heap allocation count"));
        }
        let id = HEAP_TAG | self.heap.len() as u32;
        self.heap.push(Allocation {
            bytes: vec![0; size],
            initialized: vec![false; size],
        });
        self.heap_bytes = total;
        Ok(u64::from(id) << 32)
    }

    pub(super) fn pointer_integer(&self, slot: usize) -> io::Result<u64> {
        let encoded = self.get(slot);
        if encoded == 0 {
            return Ok(0);
        }
        let id = (encoded >> 32) as u32;
        if id & MODULE_TAG != 0 {
            let (bytes, base) = self
                .module_object(id)
                .map_err(|_| unsupported("unknown module pointer"))?;
            let offset = encoded as u32 as usize;
            if offset > bytes.len() {
                return Err(unsupported(
                    "integer conversion outside a module byte array",
                ));
            }
            // Stock registers all private module data under object ID seven.
            return Ok((7u64 << 32) | (base + offset) as u64);
        }
        if id & HEAP_TAG == 0 {
            let (target, registration) = std::iter::once(&self.current)
                .chain(self.parents.iter().rev())
                .find_map(|f| f.registered_slot(id))
                .ok_or_else(|| unsupported("integer conversion of an unknown frame address"))?;
            let offset = encoded as u32 as usize;
            if offset >= target.size {
                return Err(unsupported("integer conversion outside a frame local"));
            }
            let absolute = target
                .start
                .checked_add(offset)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| unsupported("frame pointer offset"))?;
            return Ok((u64::from(registration.identity) << 32) | u64::from(absolute));
        }
        let allocation = id ^ HEAP_TAG;
        if self.heap.get(allocation as usize).is_none() {
            return Err(unsupported("integer conversion of an unknown heap address"));
        }
        Ok((u64::from(FIRST_HEAP_ID + allocation) << 32) | u64::from(encoded as u32))
    }

    fn stack_object(&self, id: u32) -> Result<(&Storage<'a>, Slot), MemoryFault> {
        std::iter::once(&self.current)
            .chain(self.parents.iter().rev())
            .find_map(|f| f.slot(id).map(|s| (f, s)))
            .ok_or(MemoryFault::Bounds)
    }

    fn same_object(&self, a: u32, b: u32) -> bool {
        a == b
            || (a < MODULE_TAG
                && b < MODULE_TAG
                && std::iter::once(&self.current)
                    .chain(self.parents.iter().rev())
                    .any(|f| match (f.registered_slot(a), f.registered_slot(b)) {
                        (Some((_, x)), Some((_, y))) => a - x.base == b - y.base,
                        _ => false,
                    }))
    }

    fn module_object(&self, id: u32) -> Result<(&[u8], usize), MemoryFault> {
        match self.module_globals.get((id ^ MODULE_TAG) as usize) {
            Some(Global::Bytes(bytes, base)) => Ok((bytes, *base)),
            _ => Err(MemoryFault::Bounds),
        }
    }

    fn object_len(&self, id: u32) -> Result<usize, MemoryFault> {
        if id & MODULE_TAG != 0 {
            return Ok(self.module_object(id)?.0.len());
        }
        if id & HEAP_TAG != 0 {
            return self
                .heap
                .get((id ^ HEAP_TAG) as usize)
                .map(|h| h.bytes.len())
                .ok_or(MemoryFault::Bounds);
        }
        Ok(self.stack_object(id)?.1.size)
    }

    fn read(&self, id: u32, range: Range<usize>) -> Result<&[u8], MemoryFault> {
        if id & MODULE_TAG != 0 {
            return self
                .module_object(id)?
                .0
                .get(range)
                .ok_or(MemoryFault::Bounds);
        }
        if id & HEAP_TAG != 0 {
            let h = self
                .heap
                .get((id ^ HEAP_TAG) as usize)
                .ok_or(MemoryFault::Bounds)?;
            if !h.initialized[range.clone()].iter().all(|&v| v) {
                return Err(MemoryFault::Uninitialized);
            }
            return Ok(&h.bytes[range]);
        }
        let (storage, slot) = self.stack_object(id)?;
        let range = slot.start + range.start..slot.start + range.end;
        if storage
            .unknown_environment
            .as_ref()
            .is_some_and(|mask| mask[range.clone()].contains(&true))
        {
            return Err(MemoryFault::Environment);
        }
        Ok(&storage.bytes[range])
    }

    fn transfer(
        &mut self,
        src: u32,
        from: Range<usize>,
        dest: u32,
        to: Range<usize>,
    ) -> Result<(), MemoryFault> {
        // Validate all source bytes before modifying the destination.
        self.read(src, from.clone())?;
        if dest & MODULE_TAG != 0 {
            return Err(MemoryFault::Immutable);
        }
        if src == dest && src & HEAP_TAG != 0 {
            let h = &mut self.heap[(src ^ HEAP_TAG) as usize];
            h.bytes.copy_within(from, to.start);
            h.initialized[to].fill(true);
            return Ok(());
        }
        for storage in std::iter::once(&mut self.current).chain(self.parents.iter_mut().rev()) {
            if let (Some(s), Some(d)) = (storage.slot(src), storage.slot(dest)) {
                storage.mark_known(d.start + to.start..d.start + to.end);
                storage
                    .bytes
                    .copy_within(s.start + from.start..s.start + from.end, d.start + to.start);
                return Ok(());
            }
        }
        // Different backing buffers cannot overlap.
        let mut buffer = [0u8; 4096];
        for offset in (0..from.len()).step_by(buffer.len()) {
            let n = buffer.len().min(from.len() - offset);
            let at = from.start + offset;
            buffer[..n].copy_from_slice(self.read(src, at..at + n)?);
            let at = to.start + offset;
            self.writable(dest, at..at + n)?
                .copy_from_slice(&buffer[..n]);
        }
        Ok(())
    }

    fn writable(&mut self, id: u32, range: Range<usize>) -> Result<&mut [u8], MemoryFault> {
        if id & MODULE_TAG != 0 {
            return Err(MemoryFault::Immutable);
        }
        if id & HEAP_TAG != 0 {
            let h = self
                .heap
                .get_mut((id ^ HEAP_TAG) as usize)
                .ok_or(MemoryFault::Bounds)?;
            h.initialized[range.clone()].fill(true);
            return Ok(&mut h.bytes[range]);
        }
        std::iter::once(&mut self.current)
            .chain(self.parents.iter_mut().rev())
            .find_map(|f| {
                let slot = f.slot(id)?;
                let range = slot.start + range.start..slot.start + range.end;
                f.mark_known(range.clone());
                Some(&mut f.bytes[range])
            })
            .ok_or(MemoryFault::Bounds)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum MemoryFault {
    Null,
    Immutable,
    Bounds,
    OverlappingCopy,
    Uninitialized,
    Environment,
    EnvironmentDestination,
}

pub(super) fn outcome<T>(result: Result<T, MemoryFault>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(MemoryFault::Null) => Ok(None),
        Err(MemoryFault::Immutable) => Err(unsupported("write to module byte array")),
        Err(MemoryFault::OverlappingCopy) => Err(unsupported("overlapping MEMCPY ranges")),
        Err(MemoryFault::Uninitialized) => Err(unsupported("read from unwritten heap storage")),
        Err(MemoryFault::Environment) => Err(unsupported("read of an unmodeled environment field")),
        Err(MemoryFault::EnvironmentDestination) => Err(unsupported(
            "environment destination outside a stack aggregate",
        )),
        Err(MemoryFault::Bounds) => Err(unsupported("memory span outside its modeled object")),
    }
}

#[derive(Debug)]
pub(super) enum Address {
    Null,
    Object(usize),
    Pointer(usize),
    Constant(Arc<[u8]>, usize),
}

impl Address {
    pub(super) fn decode(
        line: &mut Cursor<'_>,
        slots: &[Slot],
        globals: &[Global],
        writable: bool,
    ) -> io::Result<Self> {
        if matches!(line.first(), Some(b'@'..=b'P')) {
            if writable {
                return Err(unsupported("write to global bytes"));
            }
            let Global::Pointer {
                base,
                offset,
                source_at_zero,
            } = line.global(globals)?
            else {
                return Err(unsupported("non-byte global memory operand"));
            };
            if *source_at_zero {
                return Ok(Self::Null);
            }
            let Some(Global::Bytes(bytes, _)) = globals.get(*base) else {
                return Err(invalid("invalid CBC byte pointer"));
            };
            return Ok(Self::Constant(Arc::clone(bytes), *offset));
        }
        let i = usize::try_from(field(line.number())?)
            .map_err(|_| invalid("invalid CBC address index"))?;
        let slot = field(slots.get(i))?;
        if slot.addressable {
            if slot.ty == super::BYTE_POINTER {
                return Err(unsupported("byte access to a pointer cell"));
            }
            Ok(Self::Object(i))
        } else if slot.width.is_none() {
            Ok(Self::Pointer(i))
        } else {
            Err(unsupported("address of a register"))
        }
    }

    fn local_pointer(&self, frame: &Frame<'_>) -> Result<(u32, i32), MemoryFault> {
        match *self {
            Self::Null => Err(MemoryFault::Null),
            Self::Object(i) => Ok((frame.current.registration.base + i as u32, 0)),
            Self::Pointer(i) => {
                let encoded = frame.get(i);
                let id = (encoded >> 32) as u32;
                if id == 0 {
                    return Err(MemoryFault::Null);
                }
                Ok((id, encoded as i32))
            }
            Self::Constant(_, _) => Err(MemoryFault::Bounds),
        }
    }

    fn formed_pointer(&self, frame: &mut Frame<'_>, object: u32, offset: u32) -> u64 {
        // Direct object accesses are transient. Only field and element address
        // formation creates a persistent pointer under the current registration.
        if matches!(self, Self::Object(_)) {
            frame.current.formed_pointer = true;
        }
        (u64::from(object) << 32) | u64::from(offset)
    }

    fn span(&self, frame: &Frame<'_>, len: usize) -> Result<(u32, Range<usize>), MemoryFault> {
        let (id, off) = self.local_pointer(frame)?;
        let start = usize::try_from(off).map_err(|_| MemoryFault::Bounds)?;
        let end = start.checked_add(len).ok_or(MemoryFault::Bounds)?;
        if end > frame.object_len(id)? {
            return Err(MemoryFault::Bounds);
        }
        Ok((id, start..end))
    }

    /// The host call requires a pointer inside the object, even for empty buffers.
    pub(super) fn check_host_span(&self, frame: &Frame<'_>, len: usize) -> Result<(), MemoryFault> {
        let len = len.max(1);
        match self {
            Self::Constant(bytes, off) => bytes
                .get(*off..)
                .and_then(|bytes| bytes.get(..len))
                .map(|_| ())
                .ok_or(MemoryFault::Bounds),
            _ => self.span(frame, len).map(|_| ()),
        }
    }

    pub(super) fn remaining<'a>(&'a self, frame: &'a Frame<'_>) -> Result<&'a [u8], MemoryFault> {
        match self {
            Self::Constant(bytes, off) => bytes.get(*off..).ok_or(MemoryFault::Bounds),
            _ => {
                let (id, start) = self.span(frame, 0)?;
                if id & MODULE_TAG != 0 {
                    return Ok(&frame.module_object(id)?.0[start.start..]);
                }
                if id & HEAP_TAG != 0 {
                    let heap = &frame.heap[(id ^ HEAP_TAG) as usize];
                    let available = heap.initialized[start.start..]
                        .iter()
                        .take_while(|&&v| v)
                        .count();
                    return Ok(&heap.bytes[start.start..start.start + available]);
                }
                let (storage, slot) = frame.stack_object(id)?;
                let range = slot.start + start.start..slot.end();
                let bytes = &storage.bytes[range.clone()];
                let end = storage
                    .unknown_environment
                    .as_ref()
                    .and_then(|mask| mask[range].iter().position(|&unknown| unknown))
                    .unwrap_or(bytes.len());
                Ok(&bytes[..end])
            }
        }
    }

    pub(super) fn read<'a>(
        &'a self,
        frame: &'a Frame<'_>,
        len: usize,
    ) -> Result<&'a [u8], MemoryFault> {
        match self {
            Self::Constant(bytes, off) => bytes
                .get(*off..off.checked_add(len).ok_or(MemoryFault::Bounds)?)
                .ok_or(MemoryFault::Bounds),
            _ => {
                let (id, range) = self.span(frame, len)?;
                frame.read(id, range)
            }
        }
    }

    pub(super) fn write(&self, frame: &mut Frame<'_>, bytes: &[u8]) -> Result<(), MemoryFault> {
        self.write_at(frame, 0, bytes)
    }

    pub(super) fn mark_environment(
        &self,
        frame: &mut Frame<'_>,
        len: usize,
    ) -> Result<(), MemoryFault> {
        let (id, range) = self.span(frame, len)?;
        for storage in std::iter::once(&mut frame.current).chain(frame.parents.iter_mut().rev()) {
            if let Some(slot) = storage.slot(id) {
                // Scalar locals also have direct register reads which bypass byte access.
                if slot.width.is_some() {
                    break;
                }
                let mask = storage
                    .unknown_environment
                    .get_or_insert_with(|| vec![false; storage.bytes.len()].into_boxed_slice());
                mask[slot.start + range.start..slot.start + range.end].fill(true);
                return Ok(());
            }
        }
        Err(MemoryFault::EnvironmentDestination)
    }

    pub(super) fn write_at(
        &self,
        frame: &mut Frame<'_>,
        offset: usize,
        bytes: &[u8],
    ) -> Result<(), MemoryFault> {
        let len = offset.checked_add(bytes.len()).ok_or(MemoryFault::Bounds)?;
        let (id, range) = self.span(frame, len)?;
        frame
            .writable(id, range.start + offset..range.end)?
            .copy_from_slice(bytes);
        Ok(())
    }
}

#[derive(Debug)]
pub(super) enum MemoryOp {
    Gep(Address, Value, i32),
    RecordField {
        base: Address,
        offset: usize,
        record_size: usize,
    },
    ArrayElement {
        base: Address,
        byte_offset: Value,
        array_size: usize,
        stride: usize,
    },
    Load(Address, Width),
    Store(Address, Value, Width),
    Compare(Address, Address, Value),
    Transfer {
        dest: Address,
        source: Address,
        len: Value,
        overlapping: bool,
    },
    Fill(Address, Value, Value),
    Read(Address, Value),
    Seek(Value, Value),
}

impl MemoryOp {
    pub(super) fn eval(&self, frame: &mut Frame<'_>, input: &[u8]) -> Result<u64, MemoryFault> {
        match self {
            Self::Gep(base, index, stride) => {
                let (object, offset) = base.local_pointer(frame)?;
                let index = index.get(frame) as i32;
                let offset = index
                    .checked_mul(*stride)
                    .and_then(|n| n.checked_add(offset))
                    .ok_or(MemoryFault::Bounds)?;
                if object & MODULE_TAG != 0
                    && (offset < 0 || offset as usize > frame.object_len(object)?)
                {
                    return Err(MemoryFault::Bounds);
                }
                // A negative heap offset changes the stock object ID through a borrow.
                if object & HEAP_TAG != 0 && offset < 0 {
                    return Err(MemoryFault::Bounds);
                }
                Ok(base.formed_pointer(frame, object, offset as u32))
            }
            Self::RecordField {
                base,
                offset,
                record_size,
            } => {
                let (object, range) = base.span(frame, *record_size)?;
                if object >= MODULE_TAG {
                    return Err(MemoryFault::Bounds);
                }
                let offset = range
                    .start
                    .checked_add(*offset)
                    .filter(|&n| n < range.end)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(MemoryFault::Bounds)?;
                Ok(base.formed_pointer(frame, object, offset))
            }
            Self::ArrayElement {
                base,
                byte_offset,
                array_size,
                stride,
            } => {
                let displacement =
                    usize::try_from(byte_offset.get(frame)).map_err(|_| MemoryFault::Bounds)?;
                if !displacement.is_multiple_of(*stride)
                    || displacement
                        .checked_add(*stride)
                        .is_none_or(|end| end > *array_size)
                {
                    return Err(MemoryFault::Bounds);
                }
                let (object, range) = base.span(frame, *array_size)?;
                if object >= MODULE_TAG {
                    return Err(MemoryFault::Bounds);
                }
                let offset = range
                    .start
                    .checked_add(displacement)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(MemoryFault::Bounds)?;
                Ok(base.formed_pointer(frame, object, offset))
            }
            Self::Load(source, width) => {
                Ok(read_int(source.read(frame, width.bytes())?) & width.mask())
            }
            Self::Store(dest, value, width) => {
                let value = value.get(frame);
                let (id, range) = dest.span(frame, width.bytes())?;
                write_int(frame.writable(id, range)?, value);
                Ok(0)
            }
            Self::Compare(left, right, len) => {
                let len = len.get(frame) as usize;
                let a = left.read(frame, len)?;
                let b = right.read(frame, len)?;
                let diff = a
                    .iter()
                    .zip(b)
                    .find(|(a, b)| a != b)
                    .map_or(0, |(&a, &b)| i32::from(a) - i32::from(b));
                Ok(u64::from(diff as u32))
            }
            Self::Transfer {
                dest,
                source,
                len,
                overlapping,
            } => {
                let len = len.get(frame) as u32 as usize;
                let (id, to) = dest.span(frame, len)?;
                if let Address::Constant(bytes, off) = source {
                    let data = bytes
                        .get(*off..off.checked_add(len).ok_or(MemoryFault::Bounds)?)
                        .ok_or(MemoryFault::Bounds)?;
                    frame.writable(id, to)?.copy_from_slice(data);
                } else {
                    let (from_id, from) = source.span(frame, len)?;
                    if !overlapping
                        && from.start < to.end
                        && to.start < from.end
                        && frame.same_object(from_id, id)
                    {
                        return Err(MemoryFault::OverlappingCopy);
                    }
                    frame.transfer(from_id, from, id, to)?;
                }
                Ok(0)
            }
            Self::Fill(dest, value, len) => {
                let (id, range) = dest.span(frame, len.get(frame) as u32 as usize)?;
                let byte = value.get(frame) as u8;
                frame.writable(id, range)?.fill(byte);
                Ok(0)
            }
            Self::Read(dest, len) => {
                let size = len.get(frame) as usize;
                dest.span(frame, size)?;
                let tail = &input[frame.cursor..];
                let n = size.min(tail.len());
                dest.write(frame, &tail[..n])?;
                frame.cursor += n;
                Ok(n as u64)
            }
            Self::Seek(pos, whence) => {
                let base = match whence.get(frame) {
                    0 => 0,
                    1 => frame.cursor,
                    2 => input.len(),
                    _ => return Ok(u32::MAX.into()),
                };
                let position = base.checked_add_signed(pos.get(frame) as i32 as isize);
                match position.filter(|&n| n <= input.len()) {
                    Some(n) => {
                        frame.cursor = n;
                        Ok(n as u32 as u64)
                    }
                    None => Ok(u32::MAX.into()),
                }
            }
        }
    }
}

pub(super) fn gep(
    line: &mut Cursor<'_>,
    opcode: u64,
    output_type: u64,
    slots: &[Slot],
    types: &[Type],
    globals: &[Global],
) -> io::Result<MemoryOp> {
    let ty = field(line.number())?;
    let element = pointer_element(types, ty).ok_or_else(|| unsupported("GEP base type"))?;
    let base = Address::decode(line, slots, globals, true)?;
    if opcode == 36
        && let Some(Type::Struct { fields, .. }) = user_type(types, element)
    {
        match &base {
            Address::Object(local) if slots[*local].ty == element => {}
            Address::Pointer(local) if slots[*local].ty == ty => {}
            _ => return Err(invalid("CBC scalar record GEPZ base type mismatch")),
        }
        let record_size = scalar_record_size(fields, types)?;
        let Value::Constant(index) = line.scalar(slots, Width::WORD)? else {
            return Err(unsupported("nonconstant scalar record field index"));
        };
        let index =
            usize::try_from(index).map_err(|_| invalid("invalid CBC record field index"))?;
        let field = fields
            .get(index)
            .ok_or_else(|| invalid("invalid CBC record field index"))?;
        if pointer_element(types, output_type) != Some(*field) {
            return Err(invalid("CBC scalar record GEPZ field type mismatch"));
        }
        let offset = if index == 0 {
            0
        } else {
            scalar_record_size(&fields[..index], types)?
        };
        // Require the complete typed parent record to be inside live storage.
        // The field address keeps the original allocated object's bounds.
        return Ok(MemoryOp::RecordField {
            base,
            offset,
            record_size,
        });
    }
    if opcode == 36
        && let Some(Type::Array {
            len,
            element: scalar,
        }) = user_type(types, element)
    {
        if !matches!(&base, Address::Object(local) if slots[*local].ty == element) {
            return Err(unsupported(
                "scalar array GEPZ requires an addressable array local",
            ));
        }
        let (array_size, stride) = scalar_array_layout(*len, *scalar)?;
        if pointer_element(types, output_type) != Some(*scalar) {
            return Err(invalid("CBC scalar array GEPZ element type mismatch"));
        }
        // Stock GEPZ consumes a byte displacement for arrays, not an element index.
        return Ok(MemoryOp::ArrayElement {
            base,
            byte_offset: line.scalar(slots, Width::WORD)?,
            array_size,
            stride,
        });
    }
    let stride = if opcode == 36 {
        if pointer_element(types, output_type) != Some(8)
            || !matches!(user_type(types, element), Some(Type::Bytes(_)))
        {
            return Err(unsupported("GEPZ element type"));
        }
        if let Address::Object(i) = base
            && slots[i].ty != element
        {
            return Err(invalid("CBC GEPZ base type mismatch"));
        }
        1
    } else {
        if pointer_element(types, output_type) != Some(element)
            || !matches!(base, Address::Pointer(_))
        {
            return Err(unsupported("GEP1 base storage"));
        }
        Width::new(element)?.bytes() as i32
    };
    let index = line.scalar(slots, Width::WORD)?;
    Ok(MemoryOp::Gep(base, index, stride))
}

#[cfg(test)]
mod tests;
