mod cabinet;

use super::{ChildSink, Copied, Handling, ISHIELD_MAGIC, Snapshot, copy, is_ishield, le32};
use crate::objects::{Stage, StageOutcome};
use flate2::{Decompress, FlushDecompress, Status};
use std::io::{self, BufRead, BufReader, Read, Write};

struct Resource<'a> {
    bytes: &'a [u8],
    name: &'a [u8],
    index: usize,
}

impl Read for Resource<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let size = out.len().min(self.bytes.len());
        let (part, rest) = self.bytes.split_at(size);
        for (out, &encoded) in out.iter_mut().zip(part) {
            let index = self.index % self.name.len();
            let key = self.name[index] ^ [0xec, 0xca, 0x79, 0xf8][index % 4];
            *out = encoded.rotate_right(4) ^ key;
            self.index = (self.index + 1) % 1024;
        }
        self.bytes = rest;
        Ok(size)
    }
}

fn decode_member(
    resource: Resource<'_>,
    output: &mut Snapshot,
    sink: &mut dyn ChildSink,
) -> io::Result<Copied> {
    let mut input = BufReader::new(resource);
    let mut decoder = Decompress::new(true);
    let limit = sink.remaining();
    let mut block = [0; 8192];
    loop {
        sink.check()?;
        let before = decoder.total_in();
        let size = decoder.total_out();
        let available = (limit - size).saturating_add(1).min(block.len() as u64) as usize;
        let status = decoder.decompress(
            input.fill_buf()?,
            &mut block[..available],
            FlushDecompress::None,
        );
        let consumed = (decoder.total_in() - before) as usize;
        input.consume(consumed);
        let written = (decoder.total_out() - size) as usize;
        if decoder.total_out() > limit {
            return Ok(Copied::Limit);
        }
        output.write_all(&block[..written])?;
        match status {
            Ok(Status::StreamEnd) => return Ok(Copied::Complete(decoder.total_out())),
            Ok(_) if consumed != 0 || written != 0 => {}
            _ => return Ok(Copied::Invalid),
        }
    }
}

pub(super) fn extract(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    if !is_ishield(bytes) {
        return Ok(Handling::Unrecognized);
    }
    let head = &bytes[ISHIELD_MAGIC.len()..];
    if head[8..32].iter().any(|&byte| byte != 0) {
        return Ok(Handling::Incomplete);
    }
    let mut records = &head[32..];
    for _ in 0..le32(head).expect("validated header") {
        sink.check()?;
        let Some((record, tail)) = records.split_at_checked(312) else {
            return Ok(Handling::Incomplete);
        };
        let name = &record[..259];
        let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
        if name.is_empty() {
            return Ok(Handling::Incomplete);
        }
        let length = u64::from_le_bytes(record[268..276].try_into().expect("fixed record"));
        let Ok(length) = usize::try_from(length) else {
            return Ok(Handling::Incomplete);
        };
        let Some((encoded, rest)) = tail.split_at_checked(length) else {
            return Ok(Handling::Incomplete);
        };
        records = rest;
        if length as u64 > sink.max_file_size() {
            continue;
        }
        let input = Resource {
            bytes: encoded,
            name,
            index: 0,
        };
        let mut decoded = Snapshot::new(sink.temporary_directory());
        let limit = sink.remaining();
        match decode_member(input, &mut decoded, sink)? {
            Copied::Complete(0..=5) => {
                if sink.can_enter_child() {
                    sink.record_native_stage(
                        Stage::InstallShieldMemberMinimumSize,
                        StageOutcome::Unrecognized,
                    );
                }
            }
            Copied::Complete(_) => {
                if decoded.with_bytes(|bytes| sink.child_bytes(bytes, Some(name)))? {
                    return Ok(Handling::Stopped);
                }
            }
            Copied::Invalid => return Ok(Handling::Incomplete),
            Copied::Limit => {
                sink.skip_declared_size(limit.saturating_add(1));
            }
        }
    }
    Ok(Handling::Complete)
}

fn text_field<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let end = bytes
        .get(..bytes.len().min(2048))?
        .iter()
        .position(|&b| b == 0)?;
    let (value, tail) = bytes.split_at(end);
    *bytes = &tail[1..];
    Some(value)
}

fn record(bytes: &[u8]) -> Option<(&[u8], &[u8], usize)> {
    let mut tail = bytes;
    let name = text_field(&mut tail)?;
    text_field(&mut tail)?;
    text_field(&mut tail)?;
    let length = std::str::from_utf8(text_field(&mut tail)?)
        .ok()?
        .parse::<usize>()
        .ok()?;
    // This resource format leaves a terminator after the last file.
    if name.is_empty() || length >= tail.len() {
        return None;
    }
    Some((name, tail, length))
}

fn cabinet_number(name: &[u8]) -> Option<u16> {
    if name.len() < 9
        || !name[..4].eq_ignore_ascii_case(b"data")
        || !name[name.len() - 4..].eq_ignore_ascii_case(b".cab")
    {
        return None;
    }
    let number: u16 = std::str::from_utf8(&name[4..name.len() - 4])
        .ok()?
        .parse()
        .ok()?;
    (number != 0).then_some(number)
}

pub(in crate::objects) fn legacy(
    mut bytes: &[u8],
    sink: &mut dyn ChildSink,
) -> io::Result<Handling> {
    let mut header = None;
    let mut cabinets = Vec::new();
    let mut numbers = std::collections::HashMap::new();
    let mut found = false;
    while let Some((name, payload, length)) = record(bytes) {
        let (data, next) = payload.split_at(length);
        sink.check()?;
        found = true;
        bytes = next;
        if name.eq_ignore_ascii_case(b"data1.hdr") && header.is_none() {
            header = Some((data, payload));
        } else if let Some(number) = cabinet_number(name)
            && let std::collections::hash_map::Entry::Vacant(slot) = numbers.entry(number)
        {
            slot.insert(cabinets.len());
            cabinets.push(data);
        } else if sink.child_bytes(data, None)? {
            return Ok(Handling::Stopped);
        }
    }
    if !found {
        return Ok(Handling::Unrecognized);
    }
    if let Some((_, map)) = header.filter(|(data, _)| data.starts_with(b"ISc("))
        && !cabinets.is_empty()
    {
        let status = cabinet::scan(map, &cabinets, &numbers, sink)?;
        if status != Handling::Unrecognized {
            return Ok(status);
        }
    }
    for data in header.map(|(data, _)| data).into_iter().chain(cabinets) {
        if !data.is_empty() && sink.child_bytes(data, None)? {
            return Ok(Handling::Stopped);
        }
    }
    Ok(Handling::Complete)
}
