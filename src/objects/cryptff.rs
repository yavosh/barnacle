use super::{ChildSink, Handling};
use std::io::{self, Read};

pub(super) const MAGIC: &[u8] = b"\xb6\xb9\xac\xae\xfe\xff\xff\xff";

pub(super) fn extract(bytes: &[u8], sink: &mut dyn ChildSink) -> io::Result<Handling> {
    let Some(payload) = bytes.get(16..).filter(|payload| payload.len() > 5) else {
        return Ok(Handling::Complete);
    };
    if sink.skip_declared_size(payload.len() as u64) {
        return Ok(Handling::Complete);
    }
    if sink.child(&mut Complement(payload), None, None)? {
        return Ok(Handling::Stopped);
    }
    Ok(Handling::Complete)
}

struct Complement<'a>(&'a [u8]);

impl Read for Complement<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = output.len().min(self.0.len());
        let (input, rest) = self.0.split_at(count);
        self.0 = rest;
        for (dest, byte) in output.iter_mut().zip(input) {
            *dest = !byte;
        }
        Ok(count)
    }
}
