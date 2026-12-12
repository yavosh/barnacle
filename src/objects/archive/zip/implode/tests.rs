use super::*;
use std::io::Read;

// Emit bits in wire order. All test trees assign equal code lengths to their symbols.
fn append(bits: &mut Vec<bool>, value: u16, width: u8) {
    for shift in 0..width {
        bits.push(value & (1 << shift) != 0);
    }
}

fn symbol(bits: &mut Vec<bool>, value: u8, width: u8) {
    append(
        bits,
        (!u16::from(value)).reverse_bits() >> (16 - width),
        width,
    );
}

fn member(flags: u16, bits: &[bool]) -> Vec<u8> {
    let mut bytes = vec![];
    if flags & 4 != 0 {
        bytes.push(15);
        bytes.extend([0xf7; 16]);
    }
    bytes.extend([3, 0xf5, 0xf5, 0xf5, 0xf5].repeat(2));
    for chunk in bits.chunks(8) {
        bytes.push(
            chunk
                .iter()
                .enumerate()
                .fold(0, |v, (i, &b)| v | (u8::from(b) << i)),
        );
    }
    bytes
}

#[test]
fn dictionary_and_literal_modes_decode_extended_and_overlapping_matches() -> io::Result<()> {
    for flags in [0, 2, 4, 6] {
        let coded = flags & 4 != 0;
        let low = if flags & 2 == 0 { 6 } else { 7 };
        let mut bits = vec![false];
        append(&mut bits, 1, low);
        symbol(&mut bits, 63, 6);
        symbol(&mut bits, 0, 6);
        bits.push(true);
        if coded {
            symbol(&mut bits, b'A', 8);
        } else {
            append(&mut bits, u16::from(b'A'), 8);
        }
        bits.push(false);
        append(&mut bits, 0, low);
        symbol(&mut bits, 0, 6);
        symbol(&mut bits, 63, 6);
        append(&mut bits, 7, 8);
        let mut expected = vec![0; if coded { 3 } else { 2 }];
        expected.extend(vec![b'A'; 73 + usize::from(coded)]);
        let input = member(flags, &bits);
        let mut reader = Implode::new(&input, flags, expected.len() as u32).unwrap();
        let mut observed = vec![];
        let mut block = [0; 7];
        loop {
            let count = reader.read(&mut block)?;
            if count == 0 {
                break;
            }
            observed.extend_from_slice(&block[..count]);
        }
        assert_eq!(observed, expected);
    }
    Ok(())
}

#[test]
fn rejects_truncated_streams_invalid_trees_and_inconsistent_lengths() {
    let mut bits = vec![true];
    append(&mut bits, u16::from(b'A'), 8);
    let valid = member(0, &bits);
    for length in 0..10 {
        assert!(Implode::new(&valid[..length], 0, 1).is_none());
    }
    for desc in [0xf4, 0xf6, 0xe5] {
        let mut broken = valid.clone();
        broken[1] = desc;
        assert!(Implode::new(&broken, 0, 1).is_none());
    }
    for (input, size) in [(&valid[..11], 1), (&valid, 2), (&valid, 0)] {
        let mut reader = Implode::new(input, 0, size).unwrap();
        assert!(reader.read_to_end(&mut vec![]).is_err());
    }
}

#[test]
fn decoding_yields_to_cancellation_between_output_blocks() -> io::Result<()> {
    let mut bits = vec![];
    for _ in 0..100 {
        bits.push(false);
        append(&mut bits, 0, 6);
        symbol(&mut bits, 0, 6);
        symbol(&mut bits, 63, 6);
        append(&mut bits, 255, 8);
    }
    let bytes = member(0, &bits);
    let mut reader = Implode::new(&bytes, 0, 32000).unwrap();
    let dir = tempfile::tempdir()?;
    let mut calls = 0;
    let result = crate::objects::Snapshot::read_bounded(&mut reader, dir.path(), 32000, || {
        calls += 1;
        if calls == 2 {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(())
        }
    });
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::TimedOut));
    assert_eq!(reader.remaining, 32000 - 8192);
    Ok(())
}
