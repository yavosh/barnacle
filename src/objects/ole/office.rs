//! Identify ordinary records that can proceed directly to the reference raw-stream pass.
use super::{ChildSink, Document, Input, Inventory, Stage, StageOutcome, Stream};
use std::io::{self, Read, Seek, SeekFrom};

pub(super) enum Kind {
    Ordinary,
    Pictures,
    Unsupported,
}

pub(super) fn is_workbook(entry: &Stream) -> bool {
    entry.name.eq_ignore_ascii_case("book") || entry.name.eq_ignore_ascii_case("workbook")
}

pub(super) fn kind(
    doc: &mut Document,
    directory: &Inventory,
    entry: &Stream,
    sink: &mut dyn ChildSink,
) -> io::Result<Kind> {
    if is_workbook(entry) {
        let survey = Input::open(doc, directory, entry)
            .and_then(|input| survey_workbook(input, entry.size, sink));
        sink.record_native_stage(
            Stage::OleWorkbookSurvey,
            if matches!(&survey, Ok((_, true))) {
                StageOutcome::Returned
            } else {
                StageOutcome::Incomplete
            },
        );
        return survey.map(|(kind, _)| kind);
    }
    if entry.name.eq_ignore_ascii_case("worddocument") {
        let mut data = Input::open(doc, directory, entry)?;
        // The WordBasic macro region length in the file information block is zero for ordinary text.
        if data.len() < 0x120 {
            return Ok(Kind::Ordinary);
        }
        data.seek(SeekFrom::Start(0x11c))?;
        let mut len = [0; 4];
        data.read_exact(&mut len)?;
        return Ok(if u32::from_le_bytes(len) == 0 {
            Kind::Ordinary
        } else {
            Kind::Unsupported
        });
    }
    Ok(Kind::Ordinary)
}

fn survey_workbook(
    mut data: Input<'_>,
    declared_size: u64,
    sink: &mut dyn ChildSink,
) -> io::Result<(Kind, bool)> {
    let mut pictures = false;
    let mut complete = data.len() == declared_size;
    let mut pos = 0u64;
    while data.len().saturating_sub(pos) >= 4 {
        sink.check()?;
        let mut buf = [0; 4];
        data.read_exact(&mut buf)?;
        let kind = u16::from_le_bytes([buf[0], buf[1]]);
        let len = u16::from_le_bytes([buf[2], buf[3]]);
        if kind == 0x00eb && len > 0 {
            pictures = true;
        }
        if kind == 0x002f {
            return Ok((Kind::Unsupported, false)); // FILEPASS marks an encrypted workbook.
        }
        if kind == 0x0085 {
            if len >= 6 && data.len().saturating_sub(pos + 4) >= 6 {
                let mut sheet = [0; 6];
                data.read_exact(&mut sheet)?;
                if sheet[5] == 1 {
                    return Ok((Kind::Unsupported, false));
                } // BOUNDSHEET marks an Excel 4 macro sheet.
            } else {
                complete = false;
            }
        }
        pos += 4 + u64::from(len);
        if pos >= data.len() {
            break;
        }
        data.seek(SeekFrom::Start(pos))?;
    }
    let kind = if pictures {
        Kind::Pictures
    } else {
        Kind::Ordinary
    };
    // The survey reads record headers and the sheet-type prefix. It only bounds other bodies.
    Ok((kind, complete && pos == data.len()))
}
