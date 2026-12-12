use super::ChildSink;
use std::io;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Yc,
    Spin,
}

pub(super) fn transform(
    data: &mut [u8],
    program: &[u8],
    mode: Mode,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    let mut counter = data.len() as u8;
    for (i, byte) in data.iter_mut().enumerate() {
        if i % 1024 == 0 {
            sink.check()?;
        }
        let mut pc = 0;
        let mut value = *byte;
        while pc < program.len() {
            let code = &program[pc..];
            let (len, result) = match code {
                [0x90 | 0xf8 | 0xf9, ..] => (1, value),
                [0xeb, 1, _, ..] if mode == Mode::Spin => (3, value),
                [0x0a, 0xc0, ..] if mode == Mode::Spin => (2, value),
                [0xfe, 0xc0, ..] if mode == Mode::Spin => (2, value.wrapping_add(1)),
                [0xeb, d, ..] if mode == Mode::Yc => (2 + usize::from(*d), value),
                [0xfe, 0xc8, ..] => (2, value.wrapping_sub(1)),
                [0x2a, 0xc1, ..] => (2, value.wrapping_sub(counter)),
                [0x02, 0xc1, ..] => (2, value.wrapping_add(counter)),
                [0x32, 0xc1, ..] => (2, value ^ counter),
                [0x04, n, ..] => (2, value.wrapping_add(*n)),
                [0x34, n, ..] => (2, value ^ n),
                [0x2c, n, ..] => (2, value.wrapping_sub(*n)),
                [0xc0, 0xc0, n, ..] => (3, value.rotate_left((*n).into())),
                [0xc0, 0xc8, n, ..] => (3, value.rotate_right((*n).into())),
                [0xd2, 0xc0, ..] if mode == Mode::Yc => (2, value.rotate_left(counter.into())),
                [0xd2, 0xc8, _, ..] if mode == Mode::Yc => (3, value.rotate_right(counter.into())),
                _ => return Ok(false),
            };
            pc += len;
            value = result;
        }
        if mode == Mode::Spin && pc != program.len() {
            return Ok(false);
        }
        *byte = value;
        counter = counter.wrapping_sub(1);
    }
    Ok(true)
}
