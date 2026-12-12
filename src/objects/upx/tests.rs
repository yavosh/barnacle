use super::{CHECK_BLOCK, Method, Packed, copy_match, decode, ends};
use crate::objects::{Options, Verdict};
use std::io;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/upx/");
const METHODS: [Method; 3] = [Method::Nrv2b, Method::Nrv2d, Method::Nrv2e];

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}{name}")).unwrap()
}

fn md5(bytes: &[u8]) -> String {
    crate::hash_reader(bytes).unwrap().md5_hex()
}

fn packed() -> [(Vec<u8>, Method); 3] {
    [
        (fixture("ledger-nrv2b.exe"), Method::Nrv2b),
        (fixture("ledger-nrv2d.exe"), Method::Nrv2d),
        (fixture("ledger-nrv2e.exe"), Method::Nrv2e),
    ]
}

#[test]
fn decoders_read_each_method() -> io::Result<()> {
    for (bytes, method) in packed() {
        let packed = Packed::recognize(&bytes).unwrap();
        assert_eq!(packed.method, method);
        assert_eq!((packed.unpacked, packed.buffer), (0x10701, 0x12000));
        for other in METHODS {
            let data = decode(other, packed.stream, packed.unpacked, 0, &mut || Ok(()))?;
            if other == method {
                let data = data.unwrap();
                assert_eq!(data.len(), 0x10701);
                assert_eq!(md5(&data), "1e23fddba97e6c7501185cbcd57913b0");
            } else {
                assert!(data.is_none(), "{method:?} stream decoded as {other:?}");
            }
        }
    }
    Ok(())
}

#[test]
fn rebuild_matches_stock() -> io::Result<()> {
    for (bytes, _) in packed() {
        let packed = Packed::recognize(&bytes).unwrap();
        let image = packed.unpack(u64::MAX, &mut || Ok(()))?.unwrap();
        assert_eq!(image.len(), 0x11000);
        assert_eq!(md5(&image), "52bd7b6f5b3a2c728c73c46d48c1ac51");
        assert!(packed.unpack(0x10fff, &mut || Ok(()))?.is_none());
    }
    Ok(())
}

#[test]
fn upx_424_stream_at_section_start() -> io::Result<()> {
    for (mut bytes, method) in packed() {
        // Leave the section table intact. Move UPX1 to the next file boundary
        // and place the ledger stream at its start, as in the upstream fixtures.
        let entry = super::le32(&bytes, 0xa8).unwrap();
        let stub = 0x400 + (entry - 0xd000) as usize;
        bytes.splice(0x1f0..0x1f0, [0; 0x200]);
        bytes.copy_within(0x3f0..stub, 0x3db);
        bytes[stub - 0x15..stub].fill(0);
        // Adjust the raw pointers for UPX1 and UPX2, then the stub's source and displacement.
        for (at, delta) in [
            (0x1b4, 0x200),
            (0x1dc, 0x200),
            (stub + 2, -0x15),
            (stub + 8, 0x15),
        ] {
            let value = super::le32(&bytes, at).unwrap().wrapping_add_signed(delta);
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        let packed = Packed::recognize(&bytes).unwrap();
        assert_eq!(packed.method, method);
        let image = packed.unpack(u64::MAX, &mut || Ok(()))?.unwrap();
        assert_eq!(md5(&image), "52bd7b6f5b3a2c728c73c46d48c1ac51");

        for label in [b"3.96\0", b"5.31\0"] {
            bytes[0x3db..0x3e0].copy_from_slice(label);
            let other = Packed::recognize(&bytes).unwrap();
            assert!(other.unpack(u64::MAX, &mut || Ok(()))?.is_none());
        }
    }
    Ok(())
}

#[test]
fn other_layouts_stay_unrecognized() {
    for name in [
        "ledger.exe",
        "ledger-lzma.exe",
        "ledger-dll-nrv2b.dll",
        "ledger64-nrv2b.exe",
    ] {
        assert!(Packed::recognize(&fixture(name)).is_none(), "{name}");
    }
    let bytes = fixture("ledger-nrv2b.exe");
    assert!(Packed::recognize(&unaligned(&bytes)).is_none());
    let mut patched = bytes;
    patched[0xbc..0xc0].copy_from_slice(&0x400u32.to_le_bytes());
    assert!(Packed::recognize(&patched).is_none());
}

#[test]
fn corrupt_streams_fail_without_panic() -> io::Result<()> {
    for (bytes, method) in packed() {
        let packed = Packed::recognize(&bytes).unwrap();
        let stream = packed.stream;
        for cut in [0, 1, 4, 5, stream.len() / 2, stream.len() - 1] {
            let data = decode(method, &stream[..cut], packed.unpacked, 0, &mut || Ok(()))?;
            assert!(data.is_none(), "{method:?} cut at {cut}");
        }
        let mut longer = stream.to_vec();
        longer.push(0);
        assert!(decode(method, &longer, packed.unpacked, 0, &mut || Ok(()))?.is_none());
        let short = packed.unpacked - 1;
        assert!(decode(method, stream, short, 0, &mut || Ok(()))?.is_none());
        for at in (0..stream.len()).step_by(61) {
            let mut corrupt = stream.to_vec();
            corrupt[at] ^= 0xa5;
            for other in METHODS {
                let _ = decode(other, &corrupt, packed.unpacked, 0, &mut || Ok(()))?;
            }
        }
    }
    let mut state = 0x2545_f491_u32;
    let noise: Vec<u8> = (0..4096)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect();
    for method in METHODS {
        for size in [0, 1, 0x10000] {
            assert!(decode(method, &noise, size, 0, &mut || Ok(()))?.is_none());
        }
        assert!(decode(method, &[0xff; 64], 0x10000, 0, &mut || Ok(()))?.is_none());
        assert!(decode(method, &[0; 64], 0x10000, 0, &mut || Ok(()))?.is_none());
    }
    Ok(())
}

#[test]
fn overlapping_copy_stops_at_the_output_checkpoint() {
    let seed = b"abc";
    let mut out = seed.to_vec();
    let mut next_check = CHECK_BLOCK;
    let mut checks = 0;
    let error = copy_match(
        &mut out,
        seed.len(),
        3 * CHECK_BLOCK,
        &mut next_check,
        &mut || {
            checks += 1;
            if checks == 2 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(checks, 2);
    assert_eq!(out.len(), 2 * CHECK_BLOCK);
    assert!(out.iter().zip(seed.iter().cycle()).all(|(a, b)| a == b));
}

#[test]
fn decoding_stops_when_the_scan_is_cancelled() {
    let bytes = fixture("ledger-nrv2b.exe");
    let packed = Packed::recognize(&bytes).unwrap();
    let error = packed
        .unpack(u64::MAX, &mut || Err(io::ErrorKind::TimedOut.into()))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn buffer_rounds_each_section_size() {
    let bytes = fixture("ledger-nrv2b.exe");
    // UPX0's VirtualSize is at 0x180 and UPX1's is at 0x1a8.
    for (at, size, buffer) in [(0x180, 0xc001u32, 0x13000), (0x1a8, 0x5401, 0x12000)] {
        let mut patched = bytes.clone();
        patched[at..at + 4].copy_from_slice(&size.to_le_bytes());
        assert_eq!(Packed::recognize(&patched).unwrap().buffer, buffer);
    }
    let mut patched = bytes;
    patched[0xb8..0xbc].copy_from_slice(&0x2000u32.to_le_bytes());
    assert!(Packed::recognize(&patched).is_none());
}

// NRV2B control bits fill little-endian words from the most significant bit.
#[derive(Default)]
struct Writer {
    out: Vec<u8>,
    word: usize,
    count: u32,
}

impl Writer {
    fn bit(&mut self, bit: bool) {
        if self.count == 0 {
            self.word = self.out.len();
            self.out.extend([0; 4]);
            self.count = 32;
        }
        self.count -= 1;
        if bit {
            self.out[self.word + self.count as usize / 8] |= 1 << (self.count % 8);
        }
    }
}

/// Encode every byte as an NRV2B literal, then the end marker.
fn literal_stream(data: &[u8]) -> Vec<u8> {
    let mut writer = Writer::default();
    for &byte in data {
        writer.bit(true);
        writer.out.push(byte);
    }
    // The end marker is a match with offset 0xffffffff: gamma 0x1000002, then 0xff.
    writer.bit(false);
    for shift in (0..24).rev() {
        writer.bit((0x100_0002 >> shift) & 1 == 1);
        writer.bit(shift == 0);
    }
    writer.out.push(0xff);
    writer.out
}

/// Replace the stream in ledger-nrv2b.exe and move the entry code after it.
fn repack(data: &[u8]) -> Vec<u8> {
    let mut bytes = fixture("ledger-nrv2b.exe");
    let stream = literal_stream(data);
    let code = bytes[0x52f0..0x52fc].to_vec();
    bytes.truncate(0x215);
    bytes[0x205..0x209].copy_from_slice(&(data.len() as u32).to_le_bytes());
    bytes[0x209..0x20d].copy_from_slice(&(stream.len() as u32).to_le_bytes());
    let entry = 0xd015 + stream.len() as u32;
    bytes.extend(stream);
    bytes.extend(code);
    let raw_size = bytes.len() as u32 - 0x200;
    bytes[0xa8..0xac].copy_from_slice(&entry.to_le_bytes());
    bytes[0x1b0..0x1b4].copy_from_slice(&raw_size.to_le_bytes());
    bytes
}

/// Move the pack header and stream of ledger-nrv2b.exe one byte later.
fn skewed() -> Vec<u8> {
    let mut bytes = fixture("ledger-nrv2b.exe");
    bytes.insert(0x1f0, 0);
    // Move the entry point, the stub's esi, and its edi displacement.
    for (at, delta) in [(0xa8, 1), (0x52f3, 1), (0x52f9, -1)] {
        let value = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let value = value.wrapping_add_signed(delta);
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

/// Insert one byte before UPX1 and move the UPX1 and UPX2 raw pointers with it.
fn unaligned(bytes: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes.insert(0x1f0, 0);
    for at in [0x1b4, 0x1dc] {
        let value = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        bytes[at..at + 4].copy_from_slice(&(value + 1).to_le_bytes());
    }
    bytes
}

/// Scan a file and return the verdict with the size and MD5 of each child.
fn scan_children(bytes: &[u8]) -> io::Result<(Verdict, Vec<(usize, String)>)> {
    let dir = tempfile::tempdir()?;
    let mut children = Vec::new();
    let verdict = crate::objects::scan(
        bytes,
        &Options::default(),
        dir.path(),
        |object, _| {
            if !object.parents.is_empty() {
                children.push((object.bytes.len(), md5(object.bytes)));
            }
            Ok(Verdict::Miss)
        },
        || Ok(()),
    )?;
    Ok((verdict, children))
}

#[test]
fn unverified_layouts_are_incomplete() -> io::Result<()> {
    let bytes = fixture("ledger-nrv2b.exe");
    let packed = Packed::recognize(&bytes).unwrap();
    let data = decode(
        Method::Nrv2b,
        packed.stream,
        packed.unpacked,
        0,
        &mut || Ok(()),
    )?;
    let data = data.unwrap();
    let (verdict, children) = scan_children(&repack(&data))?;
    assert_eq!(verdict, Verdict::Miss);
    let unpacked = (0x11000, "52bd7b6f5b3a2c728c73c46d48c1ac51".to_string());
    assert!(children.contains(&unpacked));

    let header = memchr::memmem::rfind(&data, b"PE\0\0").unwrap();
    let table = header + 24 + 0xe0;
    let count = u16::from_le_bytes([data[header + 6], data[header + 7]]) as usize;
    let copy = data[header..table + 40 * count].to_vec();
    let set = |at: usize, value: u32| {
        let mut data = data.clone();
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
        data
    };
    let later = |at: usize, value: u16| {
        let mut data = data.clone();
        let mut copy = copy.clone();
        copy[at..at + 2].copy_from_slice(&value.to_le_bytes());
        data.extend(copy);
        data
    };
    let mut inside = data.clone();
    inside[0x8000..0x8000 + copy.len()].copy_from_slice(&copy);
    let mut moved = inside.clone();
    moved[header] = b'X';
    let mut garbage = data.clone();
    garbage.extend(b"PE\0\0garbage");
    let mut swapped = data.clone();
    swapped[table + 40..table + 120].rotate_left(40);
    let rva = u32::from_le_bytes(data[table + 52..table + 56].try_into().unwrap());
    for (name, data) in [
        ("gap after a section", set(table + 128, 0x500)),
        ("overlapping section", set(table + 48, 0x2000)),
        ("sections out of order", swapped),
        ("small first section", set(table + 8, 0x100)),
        ("empty section", set(table + 48, 0)),
        (
            "section past the image",
            set(table + 40 * count - 28, 0x20000),
        ),
        ("unaligned section", set(table + 52, rva + 0x10)),
        ("unaligned image size", set(header + 80, 0x11010)),
        ("small image size", set(header + 80, 0x10000)),
        ("header inside the image", moved),
        ("later PE32+ header", later(24, 0x20b)),
        ("later AMD64 header", later(4, 0x8664)),
        ("later garbage", garbage),
    ] {
        assert_eq!(
            scan_children(&repack(&data))?.0,
            Verdict::Incomplete,
            "{name}"
        );
    }
    // Move UPX0 to RVA 0x2000 and the stored sections and image size with it.
    let mut later = data.clone();
    for at in (0..count).map(|i| table + 40 * i + 12).chain([header + 80]) {
        let value = u32::from_le_bytes(later[at..at + 4].try_into().unwrap()) + 0x1000;
        later[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    let mut upx0 = repack(&later);
    upx0[0x184..0x188].copy_from_slice(&0x2000u32.to_le_bytes());
    // The stub's edi displacement is the last word of the repacked file.
    let disp = upx0.len() - 4;
    let value = u32::from_le_bytes(upx0[disp..].try_into().unwrap()) + 0x1000;
    upx0[disp..].copy_from_slice(&value.to_le_bytes());
    for (name, bytes) in [("UPX0 at RVA 0x2000", upx0), ("stream at 0x16", skewed())] {
        assert_eq!(scan_children(&bytes)?.0, Verdict::Incomplete, "{name}");
    }
    // An earlier valid header, such as an embedded PE, does not change the choice.
    let (verdict, children) = scan_children(&repack(&inside))?;
    assert_eq!(verdict, Verdict::Miss);
    assert!(children.iter().any(|&(size, _)| size == 0x11000));
    Ok(())
}

#[test]
fn allocation_failure_does_not_abort() -> io::Result<()> {
    let bytes = fixture("ledger-nrv2b.exe");
    let packed = Packed::recognize(&bytes).unwrap();
    let result = decode(Method::Nrv2b, packed.stream, usize::MAX, 0, &mut || Ok(()))?;
    assert!(result.is_none());
    Ok(())
}

#[test]
fn other_decoders_read_past_the_declared_sizes() -> io::Result<()> {
    for (bytes, method) in packed() {
        let packed = Packed::recognize(&bytes).unwrap();
        let buffer = packed.buffer as usize;
        for other in METHODS {
            let reached = ends(other, packed.rest, buffer, &mut || Ok(()))?;
            assert_eq!(reached, other == method, "{method:?} read as {other:?}");
        }
        // The declared decoder reaches its end marker only when the output fits.
        let size = packed.unpacked;
        assert!(ends(method, packed.rest, size, &mut || Ok(()))?);
        assert!(!ends(method, packed.rest, size - 1, &mut || Ok(()))?);
    }
    // NRV2B reads this NRV2D stream to its declared end without an end marker.
    // It reaches an end marker in the bytes after it.
    let bytes = fixture("ledger-nrv2d-steered.exe");
    let packed = Packed::recognize(&bytes).unwrap();
    assert_eq!(packed.method, Method::Nrv2d);
    let strict = decode(
        Method::Nrv2b,
        packed.stream,
        packed.unpacked,
        0,
        &mut || Ok(()),
    )?;
    assert!(strict.is_none());
    let buffer = packed.buffer as usize;
    assert!(ends(Method::Nrv2b, packed.rest, buffer, &mut || Ok(()))?);
    assert!(packed.unpack(u64::MAX, &mut || Ok(()))?.is_none());
    Ok(())
}
