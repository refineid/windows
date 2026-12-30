// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! One authentication identity boundary for the Windows RAPP clients.
//! The wire digest identifies a reported card. Only the matching leaf
//! learned from that pairing can become a browser offer.

use crate::engine::{OperationOutcome, Requester, Session};
use crate::operations::{CardOperation, CardOperationResult, CertificateKind};
use crate::store::{PairingStore, fingerprint_offer_stands};
use crate::transport::FrameTransport;
use refineid_cms::x509::{OwnedCert, extract_key_usage};
use refineid_rapp::{CardPresence, CardStatusMessage, CertificateFingerprint, PairId};
use std::time::{Duration, Instant};

/// One window for the status sent immediately after session.ready (§8.4).
const FIRST_CARD_REPORT_WAIT: Duration = Duration::from_secs(5);

/// A decoded certificate and the protocol fingerprint of its wire image.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentifiedCertificate {
    certificate: OwnedCert,
    fingerprint: CertificateFingerprint,
}

impl core::fmt::Debug for IdentifiedCertificate {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str("IdentifiedCertificate")
    }
}

impl IdentifiedCertificate {
    /// Refine at the wire boundary. An issuer cannot identify a card.
    #[must_use]
    pub fn parse(der: &[u8]) -> Option<Self> {
        let certificate = OwnedCert::from_der(der).ok()?;
        if certificate.declares_ca() {
            return None;
        }
        Some(Self {
            certificate,
            fingerprint: CertificateFingerprint::of_certificate(der),
        })
    }

    /// An explicit identity read can supply a name for display even if a
    /// tap has ended. Usage alone never creates a confirmed browser offer.
    pub fn for_display(
        status: Option<CardStatusMessage>,
        certificates: impl IntoIterator<Item = impl AsRef<[u8]>>,
    ) -> Option<Self> {
        let mut leaves = certificates
            .into_iter()
            .filter_map(|der| Self::parse(der.as_ref()));
        match status.map(|report| report.card) {
            Some(CardPresence::Present(expected, ..)) => {
                leaves.find(|leaf| leaf.fingerprint == expected)
            }
            Some(CardPresence::Absent) | None => leaves.find(|leaf| {
                leaf.certificate
                    .view()
                    .extensions_der()
                    .as_deref()
                    .and_then(extract_key_usage)
                    .is_some_and(|usage| usage.digital_signature && !usage.non_repudiation)
            }),
        }
    }

    /// The structured authentication certificate.
    #[must_use]
    pub const fn certificate(&self) -> &OwnedCert {
        &self.certificate
    }

    /// The fingerprint carried in card.status.
    #[must_use]
    pub const fn fingerprint(&self) -> CertificateFingerprint {
        self.fingerprint
    }

    /// Move the structured certificate into the consuming adapter.
    #[must_use]
    pub fn into_certificate(self) -> OwnedCert {
        self.certificate
    }
}

/// Identity of a particular card reported by a particular paired phone.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReportedCard {
    pair: PairId,
    card: CertificateFingerprint,
}

impl core::fmt::Debug for ReportedCard {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str("ReportedCard")
    }
}

impl ReportedCard {
    /// The current session is the only authority for a live operation.
    #[must_use]
    pub fn current(session: &Session<impl FrameTransport>) -> Option<Self> {
        if session.end().is_some() {
            return None;
        }
        let CardPresence::Present(card, ..) = session.card_status()?.card else {
            return None;
        };
        Some(Self {
            pair: session.pair_id(),
            card,
        })
    }

    /// The paired phone.
    #[must_use]
    pub const fn pair(self) -> PairId {
        self.pair
    }

    /// The authentication certificate requested by this selection.
    #[must_use]
    pub const fn fingerprint(self) -> CertificateFingerprint {
        self.card
    }

    /// Whether this report still has a matching, unexpired browser sighting.
    #[must_use]
    pub fn stands(self, store: &impl PairingStore, now_ms: u64) -> bool {
        fingerprint_offer_stands(store, self.pair, self.card, now_ms)
    }

    fn confirm(
        self,
        current: Option<Self>,
        leaf: IdentifiedCertificate,
    ) -> Option<ConfirmedIdentity> {
        (current == Some(self) && self.card == leaf.fingerprint()).then_some(ConfirmedIdentity {
            report: self,
            certificate: leaf.into_certificate(),
        })
    }
}

/// A typed leaf confirmed across a read on one session. Grace permits
/// enumeration only. Signing checks a new live report separately.
#[derive(Clone)]
pub struct ConfirmedIdentity {
    report: ReportedCard,
    certificate: OwnedCert,
}

impl core::fmt::Debug for ConfirmedIdentity {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str("ConfirmedIdentity")
    }
}

impl ConfirmedIdentity {
    /// The pairing and card that supplied this leaf.
    #[must_use]
    pub const fn report(&self) -> ReportedCard {
        self.report
    }

    /// The certificate as validated at the protocol boundary.
    #[must_use]
    pub const fn certificate(&self) -> &OwnedCert {
        &self.certificate
    }

    /// Whether this leaf remains eligible for display to a browser.
    #[must_use]
    pub fn stands(&self, store: &impl PairingStore, now_ms: u64) -> bool {
        self.report.stands(store, now_ms)
    }
}

impl<S: PairingStore> Requester<S> {
    /// Consume the first status, including a scanner with no authentication
    /// identity. No wait is added if the status is already available.
    pub fn await_card_report(
        &mut self,
        session: &mut Session<impl FrameTransport>,
    ) -> Option<CardStatusMessage> {
        let start = Instant::now();
        while session.card_status().is_none() {
            if session.end().is_some()
                || self.withdrawn()
                || start.elapsed() >= FIRST_CARD_REPORT_WAIT
            {
                return None;
            }
            self.keep_alive(session).ok()?;
        }
        if self.withdrawn() || session.end().is_some() {
            return None;
        }
        session.card_status()
    }

    /// Read only the authentication leaf, bound to the same live card before
    /// and after the operation. Never read a qualified certificate here.
    pub fn confirm_authentication(
        &mut self,
        session: &mut Session<impl FrameTransport>,
        lifetime_ms: u64,
    ) -> Option<ConfirmedIdentity> {
        let reported = ReportedCard::current(session)?;
        let selection = session.observation()?;
        let operation = CardOperation::ReadCertificate {
            kind: CertificateKind::Authentication,
        };
        let OperationOutcome::Completed(CardOperationResult::Certificate(der)) = self
            .execute_selected(session, selection, &operation, lifetime_ms, &mut |_| {})
            .ok()?
        else {
            return None;
        };
        if self.withdrawn() {
            return None;
        }
        reported.confirm(
            ReportedCard::current(session),
            IdentifiedCertificate::parse(&der)?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const DER: &[u8] = include_bytes!("../../refineid-rapp-cli/src/mock_cert.der");

    #[test]
    fn only_a_matching_report_across_the_read_confirms_the_leaf() {
        let leaf = IdentifiedCertificate::parse(DER).expect("fixture");
        let first = ReportedCard {
            pair: PairId::from_array(*b"synthetic pair 1"),
            card: leaf.fingerprint(),
        };
        let other_pair = ReportedCard {
            pair: PairId::from_array(*b"synthetic pair 2"),
            ..first
        };
        let other_card = ReportedCard {
            card: CertificateFingerprint::of_certificate(b"other"),
            ..first
        };
        for stale in [None, Some(other_pair), Some(other_card)] {
            assert!(first.confirm(stale, leaf.clone()).is_none());
        }
        assert!(other_card.confirm(Some(other_card), leaf.clone()).is_none());
        assert!(first.confirm(Some(first), leaf).is_some());
        assert!(IdentifiedCertificate::parse(b"invalid").is_none());
    }
}
