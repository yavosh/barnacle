use std::io;

use super::{
    Check, Envelope, HashAlgorithm, OCTET_STRING, OID, ParseError, Parsed, Reader, SEQUENCE, SET,
    SPC_INDIRECT_DATA, SPC_PE_IMAGE_DATA, algorithm_oid, digest_algorithm, optional, require,
};
use crate::Algorithm;

const UTC_TIME: u8 = 0x17;
const CATALOG_LIST: &[u8] = b"\x2b\x06\x01\x04\x01\x82\x37\x0c\x01\x01";
const MEMBER_LIST: &[u8] = b"\x2b\x06\x01\x04\x01\x82\x37\x0c\x01\x02";
const MEMBER_LIST_V2: &[u8] = b"\x2b\x06\x01\x04\x01\x82\x37\x0c\x01\x03";
const SPC_CAB_DATA: &[u8] = b"\x2b\x06\x01\x04\x01\x82\x37\x02\x01\x19";

impl Envelope<'_> {
    /// Visit entries from content whose catalog signature the caller has verified.
    pub fn visit_catalog_digests(
        &self,
        check: &mut Check<'_>,
        insert: impl FnMut(Algorithm, u32, [u8; 32]),
    ) -> io::Result<()> {
        // Stock stops at malformed members and preserves already imported hashes.
        optional(visit_members(Reader(self.content), check, insert))?;
        Ok(())
    }
}

fn visit_members(
    mut content: Reader<'_>,
    check: &mut Check<'_>,
    mut insert: impl FnMut(Algorithm, u32, [u8; 32]),
) -> Parsed<()> {
    let object = content.expect(SEQUENCE)?.reader().only(OID)?;
    require(object.bytes == CATALOG_LIST)?;
    content.expect(OCTET_STRING)?;
    content.expect(UTC_TIME)?;
    require(matches!(
        algorithm_oid(&mut content)?,
        MEMBER_LIST | MEMBER_LIST_V2
    ))?;
    let mut members = content.expect(SEQUENCE)?.reader();
    // Stock ignores descriptive fields after the member sequence.
    while !members.is_empty() {
        check()?;
        let mut member = members.expect(SEQUENCE)?.reader();
        member.expect(OCTET_STRING)?;
        let mut attributes = member.only(SET)?.reader();
        while !attributes.is_empty() {
            check()?;
            let mut attribute = attributes.expect(SEQUENCE)?.reader();
            if attribute.expect(OID)?.bytes != SPC_INDIRECT_DATA {
                continue;
            }
            let mut value = attribute.only(SET)?.reader().only(SEQUENCE)?.reader();
            let mut kind = value.expect(SEQUENCE)?.reader();
            // These sizes distinguish catalog digests from ordinary file hashes.
            let size = match kind.expect(OID)?.bytes {
                SPC_CAB_DATA => 1,
                SPC_PE_IMAGE_DATA => 2,
                _ => return Err(ParseError::Invalid),
            };
            let mut digest = value.only(SEQUENCE)?.reader();
            let algorithm = match digest_algorithm(&mut digest)? {
                HashAlgorithm::Sha1 => Algorithm::Sha1,
                HashAlgorithm::Sha256 => Algorithm::Sha256,
                _ => return Err(ParseError::Invalid),
            };
            let bytes = digest.only(OCTET_STRING)?.bytes;
            require(bytes.len() == algorithm.digest_len())?;
            let mut key = [0u8; 32];
            key[..bytes.len()].copy_from_slice(bytes);
            insert(algorithm, size, key);
        }
    }
    Ok(())
}
