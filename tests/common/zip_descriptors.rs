use super::zip;

use std::io;

pub const NOTE: &[u8] = b"The stationery order includes twelve blue folders.\n";

pub fn receipt_archive(descriptor: bool) -> io::Result<Vec<u8>> {
    zip::zip(&[("receipt.txt", NOTE)], true, descriptor, false)
}

pub fn receipt_archive_without_marker() -> io::Result<Vec<u8>> {
    let mut archive = receipt_archive(true)?;
    let end = archive.len() - 22;
    let directory = u32::from_le_bytes(archive[end + 16..end + 20].try_into().unwrap());
    // The marker is optional. Remove it from this one-entry archive and move the directory.
    let marker = directory as usize - 16;
    assert_eq!(&archive[marker..marker + 4], b"PK\x07\x08");
    archive.drain(marker..marker + 4);
    let offset_field = end - 4 + 16;
    archive[offset_field..offset_field + 4].copy_from_slice(&(directory - 4).to_le_bytes());
    Ok(archive)
}

pub fn with_attachment(archive: &[u8]) -> Vec<u8> {
    let mut report = b"Office report with an appended ZIP attachment.\n".to_vec();
    report.resize(2048, b' ');
    report.extend_from_slice(archive);
    report
}

pub fn streaming_word_package() -> io::Result<Vec<u8>> {
    let types = br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
    let relationships = br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
    let document =
        br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>Stockroom inventory is complete.</w:t></w:r></w:p></w:body>
</w:document>"#;
    zip::zip(
        &[
            ("[Content_Types].xml", types),
            ("_rels/.rels", relationships),
            ("word/document.xml", document),
        ],
        true,
        true,
        false,
    )
}
