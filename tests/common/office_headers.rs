pub const DOCX: &[u8] = include_bytes!("../fixtures/ooxml/report.docx");
pub const XLSX: &[u8] = include_bytes!("../fixtures/ooxml/report.xlsx");
pub const PPTX: &[u8] = include_bytes!("../fixtures/ooxml/report.pptx");
pub const CORE: &str = "^docProps/core[.]xml$";

// Whole-file hashes of the ordinary XML members used by the document-stage controls.
pub const MEMBER_RULES: &str = concat!(
    "6f8e0cdd2d9acee8886fe702cf9d6a81:2666:CoverageGate.OfficeHeader.WordMember\n",
    "1c614885aaa8b0a9b2d1e53a8b3a7faf:599:CoverageGate.OfficeHeader.SheetMember\n",
    "7a96fd2466d74ee0c38efce77a99865e:1698:CoverageGate.OfficeHeader.SlideMember\n",
);

pub fn header_rule(name: &str, file_type: &str, pattern: &str) -> String {
    format!("CoverageGate.OfficeHeader.{name}:{file_type}:*:{pattern}:*:*:0:*:*:*\n")
}

pub fn typed_headers() -> String {
    let word = header_rule("WordFirst", "CL_TYPE_OOXML_WORD", CORE);
    word + &header_rule("Sheet", "CL_TYPE_OOXML_XL", CORE)
        + &header_rule("Slide", "CL_TYPE_OOXML_PPT", CORE)
        + &header_rule("WordLast", "CL_TYPE_OOXML_WORD", CORE)
}

pub fn envelopes() -> std::io::Result<String> {
    let mut envelopes = String::new();
    for package in [DOCX, XLSX, PPTX] {
        envelopes.push_str(&format!(
            "{}:{}:CoverageGate.OfficeHeader.Envelope\n",
            barnacle::hash_reader(package)?.md5_hex(),
            package.len()
        ));
    }
    Ok(envelopes)
}
