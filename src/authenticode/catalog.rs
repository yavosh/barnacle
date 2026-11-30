use std::io;

use super::{CertificateRules, der::Envelope};
use crate::FileAllowlist;

impl CertificateRules {
    /// Load digests from a catalog only after its signer authenticates the content.
    pub fn load_catalog(&mut self, bytes: &[u8], allowlist: &mut FileAllowlist) -> io::Result<()> {
        let mut check = || Ok(());
        if let Some(envelope) = Envelope::parse_catalog(bytes, &mut check)?
            && self.verify_catalog(&envelope, &mut check)?
        {
            envelope.visit_catalog_digests(&mut check, |algorithm, size, digest| {
                allowlist.insert_digest(algorithm, Some(size), digest);
            })?;
        }
        Ok(())
    }
}
