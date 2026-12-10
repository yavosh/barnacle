//! Measure root read, digest, and snapshot preparation on a fixed input.
use barnacle::{FileHashes, hash_reader, objects::Snapshot};
use std::{
    fs::File,
    hint::black_box,
    io::{self, Read, Write},
    path::Path,
    time::{Duration, Instant},
};

struct RootRead(File);

impl Read for RootRead {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

struct Capture {
    input: File,
    snapshot: Snapshot,
}

impl Read for Capture {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(buffer)?;
        self.snapshot.write_all(&buffer[..n])?;
        Ok(n)
    }
}

fn run(mode: &str, path: &Path, temp: &Path) -> io::Result<()> {
    match mode {
        "read" => {
            black_box(io::copy(&mut RootRead(File::open(path)?), &mut io::sink())?);
        }
        "capture" => {
            let mut capture = Capture {
                input: File::open(path)?,
                snapshot: Snapshot::new(temp),
            };
            black_box(hash_reader(&mut capture)?);
            capture.snapshot.with_bytes(|bytes| {
                black_box(bytes.len());
                Ok(())
            })?;
        }
        "upload-hash" => {
            let mut file = File::open(path)?;
            let mut snapshot = Snapshot::new(temp);
            io::copy(&mut file, &mut snapshot)?;
            snapshot.with_bytes(|bytes| {
                black_box(FileHashes::from_bytes_checked(bytes, &mut || Ok(()))?);
                Ok(())
            })?;
        }
        "upload" => {
            let mut file = File::open(path)?;
            let mut snapshot = Snapshot::new(temp);
            io::copy(&mut file, &mut snapshot)?;
            snapshot.with_bytes(|bytes| {
                black_box(bytes.len());
                Ok(())
            })?;
        }
        _ => {
            return Err(io::Error::other(
                "expected read, capture, upload, or upload-hash",
            ));
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [mode, file, count] = args.as_slice() else {
        return Err(io::Error::other(
            "usage: root_capture_bench MODE FILE ITERATIONS",
        ));
    };
    let count: usize = count.parse().map_err(io::Error::other)?;
    if count < 2 {
        return Err(io::Error::other("at least two iterations required"));
    }
    let path = Path::new(file);
    let size = path.metadata()?.len();
    let temp = tempfile::tempdir()?;
    let mut samples = Vec::with_capacity(count);
    for _ in 0..count {
        let start = Instant::now();
        run(mode, path, temp.path())?;
        samples.push(start.elapsed());
    }
    let first = samples[0];
    let warm = &mut samples[1..];
    warm.sort_unstable();
    let median = warm[warm.len() / 2];
    let p95 = warm[(warm.len() * 95).div_ceil(100) - 1];
    let micros = |d: Duration| d.as_secs_f64() * 1_000_000.0;
    println!(
        "{mode}\t{size}\t{count}\t{:.1}\t{:.1}\t{:.1}",
        micros(first),
        micros(median),
        micros(p95)
    );
    Ok(())
}
