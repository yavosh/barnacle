use super::{
    CentralRecord, ChecksumFields, DESCRIPTOR, Entry, LOCAL, ZipOutput, inflate_deflate64,
};
use bzip2::{read::BzDecoder, write::BzEncoder};
use deflate64::InflaterManaged;
use flate2::{Crc, read::DeflateDecoder, write::DeflateEncoder};
use std::io::{Read, Write};

fn deflate(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn bzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = BzEncoder::new(Vec::new(), bzip2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn checksum(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}

#[test]
fn zip_output_requires_all_compressed_input() {
    let first = b"First plain-text stream.";
    let second = b"Second plain-text stream.";
    let mut deflated = deflate(first);
    let mut bzipped = bzip(first);
    let crc = checksum(first);
    let deflated_first = deflated.len();
    let bzipped_first = bzipped.len();
    deflated.extend(deflate(second));
    bzipped.extend(bzip(second));

    // Both the partial batch and full batch paths should observe decoder EOF.
    for limit in [100, 8192] {
        for (deflated_len, bzipped_len, complete) in [
            (deflated_first, bzipped_first, true),
            (deflated_first + 1, bzipped_first + 1, false),
            (deflated.len(), bzipped.len(), false),
        ] {
            let mut reader = ZipOutput::new(DeflateDecoder::new(&deflated[..deflated_len]), limit);
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, first);
            assert!(reader.reached_end);
            assert_eq!(
                reader.verified_stream(deflated_len, Some(crc), DeflateDecoder::total_in),
                complete
            );
            assert!(!reader.verified_stream(deflated_len, Some(crc ^ 1), DeflateDecoder::total_in));

            let mut reader = ZipOutput::new(BzDecoder::new(&bzipped[..bzipped_len]), limit);
            bytes.clear();
            reader.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, first);
            assert!(reader.reached_end);
            assert_eq!(
                reader.verified_stream(bzipped_len, Some(crc), BzDecoder::total_in),
                complete
            );
            assert!(!reader.verified_stream(bzipped_len, Some(crc ^ 1), BzDecoder::total_in));
        }
    }
}

#[test]
fn zip_output_checksums_retained_bytes() {
    let mut bytes = vec![b'a'; 8192];
    bytes.extend(b"End of the text.");
    let compressed = deflate(&bytes);
    let mut reader = ZipOutput::new(DeflateDecoder::new(compressed.as_slice()), 8192 + 5);
    let mut output = Vec::new();
    reader.read_to_end(&mut output).unwrap();
    assert_eq!(output, bytes[..8192]);
    assert_eq!(reader.crc.sum(), checksum(&output));
    assert!(!reader.verified_stream(
        compressed.len(),
        Some(checksum(&bytes)),
        DeflateDecoder::total_in
    ));
}

#[test]
fn classic_descriptor_matches_its_central_declaration() {
    let name = b"member.txt";
    let contents = b"Ordinary stored text.";
    let size = contents.len() as u32;
    let crc = checksum(contents);
    let declaration = ChecksumFields {
        flags: 8,
        method: 0,
        crc,
    };
    let central = CentralRecord {
        key: (0, (size, size)),
        checksum: Some(declaration),
    };
    for marked in [false, true] {
        let mut local = vec![0; 30];
        local[..4].copy_from_slice(LOCAL);
        local[4..6].copy_from_slice(&20u16.to_le_bytes());
        local[6..8].copy_from_slice(&declaration.flags.to_le_bytes());
        local[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend(name);
        local.extend(contents);
        if marked {
            local.extend(DESCRIPTOR);
        }
        for field in [crc, size, size] {
            local.extend(field.to_le_bytes());
        }
        let entry = Entry::parse(&local, Some(central)).unwrap();
        assert_eq!(entry.expected_crc, Some(crc));
        assert_eq!(entry.compressed, contents);
        assert_eq!(entry.consumed, local.len());

        let inconsistent = CentralRecord {
            checksum: Some(ChecksumFields {
                crc: crc ^ 1,
                ..declaration
            }),
            ..central
        };
        let entry = Entry::parse(&local, Some(inconsistent)).unwrap();
        assert_eq!(entry.expected_crc, None);
        assert_eq!(entry.compressed, contents);
        assert_eq!(entry.consumed, local.len());
    }
}

#[test]
fn deflate64_checks_whether_the_last_byte_is_needed() {
    let first = b"First plain-text stream.";
    let mut compressed = deflate(first);
    let stream_len = compressed.len();
    compressed.push(deflate(b"Second plain-text stream.")[0]);

    let mut decoder = Box::new(InflaterManaged::new());
    let mut output = [0; 128];
    let step = inflate_deflate64(&mut decoder, &compressed, &mut output, false);
    assert!(decoder.finished());
    assert_eq!(&output[..step.bytes_written], first);
    assert_eq!(step.bytes_consumed, compressed.len());

    for (input_len, remaining) in [(stream_len, 0), (compressed.len(), 1)] {
        let mut decoder = Box::new(InflaterManaged::new());
        let mut input = &compressed[..input_len];
        let mut written = 0;
        while !decoder.finished() {
            let step = inflate_deflate64(&mut decoder, input, &mut output[written..], true);
            assert!(!step.data_error);
            assert!(step.bytes_consumed != 0 || step.bytes_written != 0 || decoder.finished());
            input = &input[step.bytes_consumed..];
            written += step.bytes_written;
        }
        assert_eq!(&output[..written], first);
        assert_eq!(input.len(), remaining);
    }
}
