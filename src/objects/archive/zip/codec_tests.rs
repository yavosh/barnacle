use super::{ZipOutput, inflate_deflate64};
use bzip2::{read::BzDecoder, write::BzEncoder};
use deflate64::InflaterManaged;
use flate2::{read::DeflateDecoder, write::DeflateEncoder};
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

#[test]
fn zip_output_requires_all_compressed_input() {
    let first = b"First plain-text stream.";
    let second = b"Second plain-text stream.";
    let mut deflated = deflate(first);
    let mut bzipped = bzip(first);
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
                reader.consumed_stream(deflated_len, DeflateDecoder::total_in),
                complete
            );

            let mut reader = ZipOutput::new(BzDecoder::new(&bzipped[..bzipped_len]), limit);
            bytes.clear();
            reader.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, first);
            assert!(reader.reached_end);
            assert_eq!(
                reader.consumed_stream(bzipped_len, BzDecoder::total_in),
                complete
            );
        }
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
