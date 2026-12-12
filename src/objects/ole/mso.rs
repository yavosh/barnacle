//! Decode compressed streams encountered by the ordinary OLE file handler.
use super::{ChildSink, Input, Stage, StageOutcome};
use crate::objects::Snapshot;
use flate2::{Decompress, FlushDecompress, Status};
use std::io::{self, Read, Seek, SeekFrom, Write};

const BLOCK_SIZE: usize = 8192;

pub(super) fn probe(stream: &mut Input<'_>) -> io::Result<Option<u64>> {
    let mut header = [0; 6];
    if stream.len() < header.len() as u64 {
        return Ok(None);
    }
    stream.read_exact(&mut header)?;
    if header[4..] == [0x78, 0x9c] {
        stream.seek(SeekFrom::Start(4))?;
        let declared_size = u32::from_le_bytes(header[..4].try_into().unwrap());
        Ok(Some(u64::from(declared_size)))
    } else {
        stream.rewind()?;
        Ok(None)
    }
}

pub(super) fn scan(
    mut stream: Input<'_>,
    expected_input_size: u64,
    declared_size: u64,
    sink: &mut dyn ChildSink,
) -> io::Result<bool> {
    let compressed_size = stream.len().saturating_sub(4);
    let max_files = sink.max_files();
    let mut remaining = compressed_size;
    let mut decoder = Decompress::new(true);
    let mut snapshot = Snapshot::new(sink.temporary_directory());
    let mut input = [0; BLOCK_SIZE];
    let mut output = [0; BLOCK_SIZE];
    let mut consumed = 0;
    let mut available = 0;
    let mut size = 0;
    let complete = loop {
        sink.check()?;
        if consumed == available {
            if remaining == 0 {
                break false;
            }
            available = remaining.min(BLOCK_SIZE as u64) as usize;
            stream.read_exact(&mut input[..available])?;
            remaining -= available as u64;
            consumed = 0;
        }
        let before_input = decoder.total_in();
        let before_output = decoder.total_out();
        let status = decoder.decompress(
            &input[consumed..available],
            &mut output,
            FlushDecompress::Sync,
        );
        consumed += (decoder.total_in() - before_input) as usize;
        let written = (decoder.total_out() - before_output) as usize;
        if written != 0 {
            let next_size = size + written as u64;
            // Stock retains earlier blocks when the next block exceeds a size limit.
            if sink.skip_declared_size(next_size) {
                break false;
            }
            // Stock checks the file count after size checks and before writing the block.
            if max_files != 0 && sink.files_scanned() >= max_files {
                sink.record_file_limit();
                break false;
            }
            snapshot.write_all(&output[..written])?;
            size = next_size;
        }
        if matches!(status, Ok(Status::StreamEnd)) {
            break size == declared_size
                && decoder.total_in() == compressed_size
                && expected_input_size == stream.len();
        }
        if !matches!(status, Ok(Status::Ok)) || (written == 0 && decoder.total_in() == before_input)
        {
            break false;
        }
    };

    if !complete {
        // Retained output still reaches matching when the wrapper proof fails.
        sink.record_handler_omission();
    }
    let before = sink.files_scanned();
    let stopped =
        size > 5 && sink.can_enter_child() && sink.visit_snapshot(snapshot, None, None)?;
    let outcome = if !complete {
        StageOutcome::Incomplete
    } else if stopped {
        StageOutcome::Stopped
    } else if size <= 5 {
        StageOutcome::Unrecognized
    } else if sink.files_scanned() > before {
        StageOutcome::Returned
    } else {
        StageOutcome::Incomplete
    };
    sink.record_native_stage(Stage::OleMso, outcome);
    Ok(stopped)
}
