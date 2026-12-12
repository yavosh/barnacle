//! Ordinary PDF object streams and the signed database overlays that exercise them.
use super::pdf_page;
use flate2::{Compression, write::ZlibEncoder};
use md5::{Digest, Md5};
use std::io::{self, Write};

pub const PAGE: &[u8] = b"[(Quarterly REPORT)] TJ\n";
pub const ATTACHMENT: &[u8] = b"Quarterly statement from accounting.";
pub const PAGE_DICT: &str =
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Resources << >> /Contents ";

pub fn stream(dict: &str, data: &[u8]) -> Vec<u8> {
    let mut body = format!("<< {dict} /Length {}>>\nstream\n", data.len()).into_bytes();
    body.extend(data);
    body.extend(b"\nendstream");
    body
}
pub fn zlib(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
    z.write_all(data)?;
    z.finish()
}
pub struct Sample {
    pub file: Vec<u8>,
    pub directory: Vec<u8>,
    #[allow(dead_code)] // Only the daemon tests compare the encoded stream.
    pub encoded: Vec<u8>,
    pub page_dict: Vec<u8>,
    pub xref: Vec<u8>,
}

pub fn sample(
    compact: bool,
    compressed: bool,
    contents: &str,
    physical: [usize; 3],
) -> io::Result<Sample> {
    with_member(
        compact,
        compressed,
        contents,
        physical,
        b"<< /Title (Quarterly report) >>\n",
        false,
        false,
    )
}

pub fn single_space_sample() -> io::Result<Sample> {
    let mut doc = sample(true, false, "6 0 R", [8, 6, 7])?;
    // Remove the unused filter and dictionary spaces in the two stored headers.
    for _ in 0..2 {
        let at = memchr::memmem::find(&doc.file, b"  /Length ").unwrap();
        doc.file.remove(at);
    }
    let rows = memchr::memmem::find(&doc.file, &doc.xref).unwrap();
    let offset = |id| memchr::memmem::find(&doc.file, format!("{id} 0 obj\n").as_bytes()).unwrap();
    for (id, row) in doc.xref.as_chunks_mut::<7>().0.iter_mut().enumerate() {
        if row[0] == 1 {
            row[1..5].copy_from_slice(&(offset(id) as u32).to_be_bytes());
        }
    }
    let start = offset(9);
    doc.file[rows..rows + doc.xref.len()].copy_from_slice(&doc.xref);
    doc.file
        .truncate(memchr::memmem::rfind(&doc.file, b"startxref\n").unwrap());
    write!(doc.file, "startxref\n{start}\n%%EOF\n")?;
    Ok(doc)
}

pub fn with_member(
    compact: bool,
    compressed: bool,
    contents: &str,
    physical: [usize; 3],
    extra: &[u8],
    earlier: bool,
    indirect_length: bool,
) -> io::Result<Sample> {
    let page_dict = format!("{PAGE_DICT}{contents} >>\n").into_bytes();
    let members = [
        b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(notes.txt) 4 0 R] >> >> >>\n".as_slice(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>\n",
        &page_dict,
        b"<< /Type /Filespec /F (notes.txt) /EF << /F 7 0 R >> >>\n",
        extra,
    ];
    let order = if earlier {
        [1, 2, 5, 3, 4]
    } else {
        [1, 2, 3, 4, 5]
    };
    pack(
        compact,
        compressed,
        physical,
        indirect_length,
        members,
        order,
    )
}

pub fn pack(
    compact: bool,
    compressed: bool,
    physical: [usize; 3],
    indirect_length: bool,
    members: [&[u8]; 5],
    order: [usize; 5],
) -> io::Result<Sample> {
    let mut header = String::new();
    let mut body = Vec::new();
    for &id in &order {
        header.push_str(&format!("{id} {} ", body.len()));
        body.extend_from_slice(members[id - 1]);
    }
    let first = header.len();
    let mut directory = header.into_bytes();
    directory.extend(body);
    let encoded = if compressed {
        zlib(&directory)?
    } else {
        directory.clone()
    };
    let tag = if compact {
        "/Type/ObjStm"
    } else {
        "/Type /ObjStm"
    };
    let filter = if compressed {
        "/Filter /FlateDecode"
    } else {
        ""
    };
    let dictionary = format!("{tag} /First {first} /N {} {filter}", members.len());
    let page = if indirect_length {
        [
            b"<< /Length 5 0 R >>\nstream\n".as_slice(),
            PAGE,
            b"\nendstream",
        ]
        .concat()
    } else {
        stream("", PAGE)
    };
    let streams = [
        page,
        stream("/Type /EmbeddedFile", ATTACHMENT),
        stream(&dictionary, &encoded),
    ];
    let mut pdf = b"%PDF-1.5\n%\xa9\xb3\xda\xbc\n".to_vec();
    let mut xref = vec![0u8; 10 * 7];
    xref[5..7].copy_from_slice(&65535u16.to_be_bytes());
    for (i, &id) in order.iter().enumerate() {
        let r = &mut xref[id * 7..(id + 1) * 7];
        r[0] = 2;
        r[1..5].copy_from_slice(&8u32.to_be_bytes());
        r[5..].copy_from_slice(&(i as u16).to_be_bytes());
    }
    for id in physical {
        let r = &mut xref[id * 7..(id + 1) * 7];
        r[0] = 1;
        r[1..5].copy_from_slice(&(pdf.len() as u32).to_be_bytes());
        writeln!(pdf, "{id} 0 obj")?;
        pdf.extend(&streams[id - 6]);
        pdf.extend(b"\nendobj\n");
    }
    let start = pdf.len();
    xref[9 * 7] = 1;
    xref[9 * 7 + 1..9 * 7 + 5].copy_from_slice(&(start as u32).to_be_bytes());
    pdf.extend(b"9 0 obj\n");
    let info = if members[4].starts_with(b"<<") {
        " /Info 5 0 R"
    } else {
        ""
    };
    pdf.extend(stream(
        &format!("/Type /XRef /Size 10 /Root 1 0 R{info} /W [1 4 2]"),
        &xref,
    ));
    write!(pdf, "\nendobj\nstartxref\n{start}\n%%EOF\n")?;
    Ok(Sample {
        file: pdf,
        directory,
        encoded,
        page_dict: members[2].to_vec(),
        xref,
    })
}

fn xref_entry(kind: u8, value: u32) -> [u8; 7] {
    let mut entry = [0; 7];
    entry[0] = kind;
    entry[1..5].copy_from_slice(&value.to_be_bytes());
    entry
}

/// Append an ordinary incremental revision whose xref selects the new definition.
fn revise_pdf(base: &[u8], definition: &[u8], packed: bool) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let marker = b"startxref\n";
    let trailer = base
        .windows(marker.len())
        .rposition(|w| w == marker)
        .unwrap()
        + marker.len();
    let prior = base[trailer..].split(|&b| b == b'\n').next().unwrap();
    let prior = std::str::from_utf8(prior).map_err(io::Error::other)?;
    let mut file = base.to_vec();
    file.push(b'\n');
    let object_offset = u32::try_from(file.len()).map_err(io::Error::other)?;
    let (xref_id, mut entries, decoded) = if packed {
        let decoded = [b"5 0 ", definition].concat();
        writeln!(file, "10 0 obj")?;
        file.extend(stream(
            "/Type/ObjStm /First 4 /N 1 /Filter /FlateDecode",
            &zlib(&decoded)?,
        ));
        (
            11,
            vec![xref_entry(2, 10), xref_entry(1, object_offset)],
            decoded,
        )
    } else {
        writeln!(file, "5 0 obj")?;
        file.extend_from_slice(definition);
        (10, vec![xref_entry(1, object_offset)], Vec::new())
    };
    writeln!(file, "\nendobj")?;
    let xref_offset = u32::try_from(file.len()).map_err(io::Error::other)?;
    entries.push(xref_entry(1, xref_offset));
    let dictionary = format!(
        "/Type /XRef /Size {} /Root 1 0 R /W [1 4 2] /Prev {prior} /Index [5 1 10 {}]",
        xref_id + 1,
        entries.len() - 1,
    );
    writeln!(file, "{xref_id} 0 obj")?;
    file.extend(stream(&dictionary, entries.as_flattened()));
    writeln!(file, "\nendobj\nstartxref\n{xref_offset}\n%%EOF")?;
    Ok((file, decoded))
}

pub struct RevisedPdfs {
    pub original: Sample,
    pub repacked_info: Vec<u8>,
    pub physical_info: Vec<u8>,
    pub repacked_font: Vec<u8>,
    pub info_carrier: Vec<u8>,
    pub font_carrier: Vec<u8>,
}

pub fn revised_pdfs() -> io::Result<RevisedPdfs> {
    let original = sample(true, true, "6 0 R", [8, 6, 7])?;
    let info = b"<< /Title (Revised quarterly report) >>\n";
    let (repacked_info, info_carrier) = revise_pdf(&original.file, info, true)?;
    let (physical_info, _) = revise_pdf(&original.file, info, false)?;
    let plain = pdf_page::flate_page(pdf_page::ORDINARY_PAGE_CONTENT)?;
    let (repacked_font, font_carrier) = revise_pdf(
        &plain,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\n",
        true,
    )?;
    Ok(RevisedPdfs {
        original,
        repacked_info,
        physical_info,
        repacked_font,
        info_carrier,
        font_carrier,
    })
}

pub fn hash(bytes: &[u8], name: &str) -> String {
    let hex: String = Md5::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{hex}:{}:PdfStreams.{name}\n", bytes.len())
}

pub const FILE_LIMIT: &str = "Heuristics.Limits.Exceeded.MaxFiles";

pub struct Overlay {
    pub database: &'static str,
    pub bytecode: bool,
    pub profiles: [Profile; 4],
}

pub struct Profile {
    pub label: &'static str,
    pub rules: String,
    pub max_files: Option<usize>,
    pub cases: Vec<(&'static str, Vec<u8>, Option<&'static str>)>,
}

pub fn packed_pages() -> io::Result<Overlay> {
    let compact = sample(true, true, "[]", [8, 6, 7])?;
    let spaced = sample(false, true, "[]", [8, 6, 7])?;
    let stored = sample(true, false, "[]", [8, 6, 7])?;
    let resolved = sample(true, true, "6 0 R", [8, 6, 7])?;
    let rule = hash(&compact.page_dict, "DeferredPage");
    let page = Some("PdfStreams.DeferredPage.UNOFFICIAL");
    let xref = Some("PdfStreams.PhysicalXref.UNOFFICIAL");
    Ok(Overlay {
        database: "packed-page.hdb",
        bytecode: true,
        profiles: [
            Profile {
                label: "deferred page",
                rules: rule.clone(),
                max_files: None,
                cases: vec![
                    ("compact Flate", compact.file.clone(), page),
                    ("compact stored", stored.file, page),
                    ("spaced", spaced.file, None),
                    ("resolved page", resolved.file, None),
                ],
            },
            Profile {
                label: "competing physical xref",
                rules: rule.clone() + &hash(&compact.xref, "PhysicalXref"),
                max_files: None,
                cases: vec![("compact Flate", compact.file.clone(), xref)],
            },
            Profile {
                label: "exact deferred file count",
                rules: rule.clone(),
                max_files: Some(6),
                cases: vec![("compact Flate", compact.file.clone(), page)],
            },
            Profile {
                label: "one fewer file slot",
                rules: rule,
                max_files: Some(5),
                cases: vec![("compact Flate", compact.file, Some(FILE_LIMIT))],
            },
        ],
    })
}

pub fn revisions() -> io::Result<Overlay> {
    let pdfs = revised_pdfs()?;
    let rules = hash(&pdfs.info_carrier, "RevisedInfo") + &hash(&pdfs.font_carrier, "RevisedFont");
    let competing = rules.clone()
        + &hash(&pdfs.original.directory, "OriginalInfo")
        + &hash(pdf_page::ORDINARY_PAGE_TEXT, "OriginalText");
    let info = Some("PdfStreams.RevisedInfo.UNOFFICIAL");
    let font = Some("PdfStreams.RevisedFont.UNOFFICIAL");
    let earlier = Some("PdfStreams.OriginalInfo.UNOFFICIAL");
    let text = Some("PdfStreams.OriginalText.UNOFFICIAL");
    Ok(Overlay {
        database: "pdf-revision.hdb",
        bytecode: false,
        profiles: [
            Profile {
                label: "incremental revisions",
                rules: rules.clone(),
                max_files: None,
                cases: vec![
                    ("packed info", pdfs.repacked_info.clone(), info),
                    ("physical info", pdfs.physical_info, None),
                    ("packed font", pdfs.repacked_font.clone(), font),
                ],
            },
            Profile {
                label: "competing carrier",
                rules: competing,
                max_files: None,
                cases: vec![
                    ("packed info", pdfs.repacked_info, earlier),
                    ("packed font", pdfs.repacked_font.clone(), text),
                ],
            },
            Profile {
                label: "exact file count",
                rules: rules.clone(),
                max_files: Some(4),
                cases: vec![("packed font", pdfs.repacked_font.clone(), font)],
            },
            Profile {
                label: "one fewer slot",
                rules,
                max_files: Some(3),
                cases: vec![("packed font", pdfs.repacked_font, Some(FILE_LIMIT))],
            },
        ],
    })
}
