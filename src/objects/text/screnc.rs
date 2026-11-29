//! The standalone Microsoft Script Encoder object produces one HTML child.
use crate::objects::{ChildSink, Handling, Limit, Snapshot};
use std::io::{self, Write};

pub(in crate::objects) const MAGIC: &[u8] = b"#@~^";
const OPEN: &[u8] = b"<script>";
const CLOSE: &[u8] = b"</script>";
const CHUNK: usize = 8191;

// Observed by scanning repeated inert bytes with Debian ClamAV 1.4.3.
const PHASE: [usize; 64] = [
    0, 1, 2, 0, 1, 2, 1, 2, 2, 1, 2, 1, 0, 2, 1, 2, 0, 2, 1, 2, 0, 0, 1, 2, 2, 1, 0, 2, 1, 2, 2, 1,
    0, 0, 2, 1, 2, 1, 2, 0, 2, 0, 0, 1, 2, 0, 2, 1, 0, 2, 1, 2, 0, 0, 1, 2, 2, 0, 0, 1, 2, 0, 2, 1,
];
const PRINTABLE: [&[u8; 96]; 3] = [
    b".GzVBj/&IA42[vrC89pEhqO\tbD#u<~>^\xffwJa]\"KoN;LPg*}tT+-,0nkf5%!dMRc?{x)(sY3\x7fmUS|:_eFX1ilZH'\\=$y7`Q 6",
    b"-uR`q^I\\b})6 |z\x7fkc3+hQfv1dTC<:>~\xffE,*t'7DyY/o&rj9{?8wgSG4x]0#Z[lHUpi.L!$NP\tVs5aKX;W\"mM%(FJ2A=_OBe",
    b"20!)[83=X:5e9\\VsfNEkbYx^}Jmq<`>S\xffB'Hru17MR\"TjGd- \x7f.L]~loytC&v%$+(#A4\t*D?w;UiacPgQIOFh|6pnz/_KZ,W",
];
const TAB: [u8; 3] = *b"Wn{";

pub(in crate::objects) fn extract(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let mut input = Chunks { bytes, at: 0 };
    let mut chunk = Vec::with_capacity(CHUNK);
    let header_end = loop {
        if !input.next(&mut chunk, sink)? {
            return Ok(Handling::Complete);
        }
        if let Some(index) = memchr::memmem::find(&chunk, MAGIC) {
            break index + MAGIC.len();
        }
    };
    let mut header = [0u8; 8];
    let mut filled = 0;
    let mut start = header_end;
    while filled < header.len() {
        let count = (header.len() - filled).min(chunk.len() - start);
        header[filled..filled + count].copy_from_slice(&chunk[start..start + count]);
        filled += count;
        start += count;
        if filled != header.len() {
            if !input.next(&mut chunk, sink)? {
                return Ok(Handling::Complete);
            }
            start = 0;
        }
    }

    let mut size = (OPEN.len() + CLOSE.len()) as u64;
    // Stock checks the actual decoded size before the file and recursion limits.
    let mut snapshot = (sink.size_limit(size).is_none() && sink.child_limit().is_none())
        .then(|| Snapshot::new(sink.temporary_directory()));
    if let Some(snapshot) = &mut snapshot {
        snapshot.write_all(OPEN)?;
    }
    let mut decoder = Decoder {
        remaining: length(header),
        phase: 0,
    };
    let mut decoded = Vec::with_capacity(CHUNK);
    while decoder.remaining != 0 {
        decoder.decode(&chunk[start..], &mut decoded);
        size += decoded.len() as u64;
        match sink.size_limit(size) {
            Some(Limit::MaxScanSize) => break,
            // A later block can make MaxScanSize take precedence over MaxFileSize.
            Some(_) => snapshot = None,
            None => {
                if let Some(snapshot) = &mut snapshot {
                    snapshot.write_all(&decoded)?;
                }
            }
        }
        if decoder.remaining == 0 || !input.next(&mut chunk, sink)? {
            break;
        }
        start = 0;
    }
    if sink.skip_declared_size(size) || !sink.can_enter_child() {
        return Ok(Handling::Complete);
    }
    if let Some(mut snapshot) = snapshot {
        snapshot.write_all(CLOSE)?;
        if sink.visit_snapshot(snapshot, None, Some(b"screnc.html"))? {
            return Ok(Handling::Stopped);
        }
    }
    Ok(Handling::Complete)
}

struct Chunks<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Chunks<'_> {
    fn next(&mut self, out: &mut Vec<u8>, sink: &mut dyn ChildSink) -> io::Result<bool> {
        out.clear();
        if self.at == self.bytes.len() {
            return Ok(false);
        }
        'fill: for block in self.bytes[self.at..].chunks(CHUNK) {
            sink.check()?;
            for &byte in block {
                self.at += 1;
                if byte != 0 {
                    out.push(byte);
                    if out.len() == CHUNK {
                        break 'fill;
                    }
                }
            }
        }
        // At a full chunk boundary, the reference rewinds to a whitespace byte.
        if self
            .bytes
            .get(self.at)
            .is_some_and(|&byte| !whitespace(byte))
            && let Some(space) = out.iter().rposition(|&byte| whitespace(byte))
            && space > 0
        {
            self.at -= out.len() - space - 1;
            out.truncate(space + 1);
        }
        Ok(true)
    }
}

fn whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r')
}

struct Decoder {
    remaining: u32,
    phase: usize,
}

impl Decoder {
    fn decode(&mut self, mut input: &[u8], out: &mut Vec<u8>) {
        out.clear();
        while self.remaining != 0 {
            let Some((&byte, rest)) = input.split_first() else {
                break;
            };
            input = rest;
            match byte {
                b'\r' | b'\n' => continue,
                0x80..=0xff => {
                    out.push(byte);
                    let Some((&next, rest)) = input.split_first() else {
                        break;
                    };
                    out.push(next);
                    input = rest;
                }
                byte => {
                    let table = PHASE[self.phase];
                    self.phase = (self.phase + 1) % PHASE.len();
                    let decoded = match byte {
                        b'@' => {
                            self.remaining -= 1;
                            match input.split_first() {
                                Some((&escape, rest)) => {
                                    input = rest;
                                    match escape {
                                        b'!' => b'<',
                                        b'#' => b'\r',
                                        b'$' => b'@',
                                        b'&' => b'\n',
                                        b'*' => b'>',
                                        _ => 0xff,
                                    }
                                }
                                None => 0xff,
                            }
                        }
                        b'\t' => TAB[table],
                        b' '..=0x7f => PRINTABLE[table][usize::from(byte - b' ')],
                        _ => byte,
                    };
                    out.push(decoded);
                }
            }
            self.remaining = self.remaining.wrapping_sub(1);
        }
        if self.remaining == 0 {
            // The eight-byte checksum and four-byte terminator are advisory.
            out.extend_from_slice(input.get(12..).unwrap_or(input));
        }
    }
}

fn length([a, b, c, d, e, f, _, _]: [u8; 8]) -> u32 {
    let [a, b, c, d, e, f] = [a, b, c, d, e, f].map(sextet);
    // The byte lanes come from standard base64. Preserve the reference's
    // signed contribution for the second digit of a malformed header.
    let low = (a.max(0) << 2) + (b >> 4);
    let middle = ((b & 15) << 4) + (c.max(0) >> 2);
    let high = ((c & 3) << 6) + d.max(0);
    let top = (e.max(0) << 2) + (f.max(0) >> 4);
    (low + (middle << 8) + (high << 16) + (top << 24)) as u32
}

fn sextet(byte: u8) -> i64 {
    match byte {
        b'A'..=b'Z' => (byte - b'A').into(),
        b'a'..=b'z' => (byte - b'a' + 26).into(),
        b'0'..=b'9' => (byte - b'0' + 52).into(),
        b'+' => 62,
        b'/' => 63,
        _ => -1,
    }
}
