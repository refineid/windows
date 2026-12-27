// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Offline public CA directory shared by the Windows agent and PKCS#11.
//! Only Core links candidates to a session leaf. The file grants no trust.

use base64ct::{Base64, Encoding as _};
use refineid_card_ops::document::SessionCertificate;
use refineid_cms::x509::{DateTime, OwnedCert};
use std::io::Read as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Same batch limit as `WinUI`. Bound work before decoding untrusted input.
const MAX_AUTHORITIES: usize = 32;
const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;
const MAX_DIRECTORY_BYTES: u64 = 768 * 1024;

fn candidates(contents: &str) -> Option<Vec<OwnedCert>> {
    let mut authorities = Vec::new();
    for (index, line) in contents.lines().enumerate() {
        if index >= MAX_AUTHORITIES {
            return None;
        }
        let der = Base64::decode_vec(line).ok()?;
        if der.len() > MAX_CERTIFICATE_BYTES {
            return None;
        }
        // A public directory may contain a CA with an unsupported key.
        // Admit each issuer independently, within the same input limit.
        if let Ok(candidate) = OwnedCert::from_der(&der)
            && candidate.issuer_constraints().is_some()
        {
            authorities.push(candidate);
        }
    }
    (!authorities.is_empty()).then_some(authorities)
}

struct Observation {
    written: SystemTime,
    length: u64,
    observed: DateTime,
    next_start: Option<DateTime>,
    session: SessionCertificate,
}

/// One consumer's current observation. Drop it on withdrawal.
#[derive(Default)]
pub struct PhoneIssuers(Option<Observation>);

impl PhoneIssuers {
    /// Resolve the current leaf against the latest complete public snapshot.
    /// No synchronous network access, including for missing or stale data.
    pub fn resolve(&mut self, leaf: OwnedCert) -> SessionCertificate {
        let path = crate::pairing::profile_directory()
            .ok()
            .filter(|directory| directory.is_absolute())
            .map(|directory| directory.join("dvv-cas.base64"));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| DateTime::from_unix_duration(elapsed).ok());
        if let (Some(path), Some(now)) = (path, now)
            && let Some(linked) = self.at(&leaf, &path, now)
        {
            return linked;
        }
        self.0 = None;
        SessionCertificate::from_certificate(leaf)
    }

    fn at(&mut self, leaf: &OwnedCert, path: &Path, now: DateTime) -> Option<SessionCertificate> {
        let file = std::fs::File::open(path).ok()?;
        let info = file.metadata().ok()?;
        if !info.is_file() || info.len() > MAX_DIRECTORY_BYTES {
            return None;
        }
        let written = info.modified().ok()?;
        if let Some(previous) = &self.0
            && previous.written == written
            && previous.length == info.len()
            && previous.observed <= now
            && previous.next_start.is_none_or(|start| now < start)
            && previous.session.certificate() == leaf
            && (previous.session.bundle().path().certificates().is_empty()
                || previous.session.issuers_current_at(now))
        {
            return Some(previous.session.clone());
        }
        let mut contents = String::new();
        if file
            .take(MAX_DIRECTORY_BYTES + 1)
            .read_to_string(&mut contents)
            .ok()? as u64
            > MAX_DIRECTORY_BYTES
        {
            return None;
        }
        let issuers = candidates(&contents)?;
        let session =
            SessionCertificate::from_certificate(leaf.clone()).with_issuers(&issuers, now);
        self.0 = Some(Observation {
            written,
            length: info.len(),
            observed: now,
            next_start: issuers
                .iter()
                .map(|ca| ca.view().not_before)
                .filter(|start| *start > now)
                .min(),
            session: session.clone(),
        });
        Some(session)
    }
}

impl std::fmt::Debug for PhoneIssuers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhoneIssuers").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use refineid_doc_sign::testkit::{
        CertificateSpec, TestCurve, TestKey, ca_extensions, certificate, day,
    };

    #[test]
    fn only_supported_issuers_survive_and_malformed_framing_fails_closed() {
        let key = TestKey::derive(TestCurve::P256, b"public-directory");
        let fixture_day = day(1);
        let entry = |extensions| {
            let spec = CertificateSpec {
                serial: 1,
                subject: "Fixture",
                issuer: "Fixture",
                not_before: fixture_day,
                not_after: fixture_day,
                extensions,
            };
            Base64::encode_string(&certificate(&spec, &key, &key))
        };
        let ca = entry(ca_extensions());
        let holder = entry(Vec::new());
        assert_eq!(candidates(&ca).expect("one CA").len(), 1);
        assert!(candidates(&holder).is_none());
        assert_eq!(candidates(&format!("{ca}\r\n{holder}")), candidates(&ca));
        assert!(candidates(&format!("{ca}\n!")).is_none());
        assert!(candidates(&format!("{ca}\n").repeat(MAX_AUTHORITIES + 1)).is_none());
    }
}
