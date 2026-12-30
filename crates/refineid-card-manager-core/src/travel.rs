// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! A foreground read of the selected Finnish identity card. The registry
//! owns insertion continuity. Core owns PACE, LDS parsing and DG integrity.

use refineid_atr::fineid::FineidCardModel;
use refineid_auth::PinReferenceScheme;
pub use refineid_card_ops::ChipSerial;
use refineid_card_ops::{
    document::{DocumentKind, DocumentRegistry, TravelAccess},
    inspect::{CardSnapshot, ContactlessSnapshot},
    pin::ensure_serial,
};
use refineid_emrtd::{MrzFormat, TravelDocument, TravelSelection, read_travel_document};
use refineid_pace::{Can, SmTransport, read_card_access, run_pace};
use refineid_pcsc::{PcscBackend, ReaderAccessCap, ReaderBackend as _, ReaderId};
use refineid_pkcs15::Pkcs15Ops as _;

fn eligible(kind: DocumentKind) -> bool {
    let capabilities = kind.capabilities();
    capabilities.can_authenticate()
        && matches!(capabilities.travel_access(), Some(TravelAccess::NfcWithCan))
}

/// Capture the selected reader generation only for a recognized citizen card.
#[must_use]
pub fn contact_events(card: &CardSnapshot) -> Option<u32> {
    let kind = match card.model? {
        FineidCardModel::ThalesMultiAppV5_0 => DocumentKind::FinnishCitizenV40,
        FineidCardModel::GemaltoMultiAppV4_2 => DocumentKind::FinnishCitizenV31,
        _ => return None,
    };
    events(&card.reader, card.numbering, kind)
}

/// Same eligibility for a card inspected inside contactless PACE.
#[must_use]
pub fn contactless_events(card: &ContactlessSnapshot) -> Option<u32> {
    events(
        &card.reader,
        card.numbering,
        DocumentKind::from_atr(&card.lookup_atr),
    )
}

fn events(reader: &str, numbering: PinReferenceScheme, kind: DocumentKind) -> Option<u32> {
    if numbering != PinReferenceScheme::Citizen || !eligible(kind) {
        return None;
    }
    event_count(reader)
}

/// Compare the event counts on both sides of the inspection. A card
/// inserted during the read cannot inherit the earlier display name.
#[must_use]
pub fn event_count(reader: &str) -> Option<u32> {
    PcscBackend
        .card_events(&ReaderId::new(reader.to_owned()))
        .ok()
}

/// Snapshot token for the selected slot. Checking the counter alone never
/// authorizes publication. The selected serial must also match inside PACE.
#[derive(Debug)]
pub struct LocalTravel {
    reader: ReaderId,
    events: u32,
}

impl LocalTravel {
    /// Reconstruct the exact displayed slot, without a reader-name search.
    #[must_use]
    pub const fn new(reader: String, events: u32) -> Self {
        Self {
            reader: ReaderId::new(reader),
            events,
        }
    }

    /// Check for removal or replacement without opening the card.
    #[must_use]
    pub fn current(&self) -> bool {
        PcscBackend
            .card_events(&self.reader)
            .is_ok_and(|n| n == self.events)
    }

    /// Read all selected files in one transaction. End with a reset to
    /// close secure messaging, including on cancellation or a failed read.
    ///
    /// # Errors
    /// Refuses a stale slot, a refused CAN or an incomplete travel document.
    pub fn read(
        &self,
        expected: &ChipSerial,
        can: &Can,
        live: impl Fn() -> bool,
    ) -> Result<TravelDocument, Failure> {
        let mut registry = DocumentRegistry::default();
        let slots = PcscBackend.enumerate().map_err(|_| Failure::Changed)?;
        if !slots
            .iter()
            .any(|slot| slot.id == self.reader && slot.card_events == self.events)
        {
            return Err(Failure::Changed);
        }
        let _ = registry.observe(&slots);
        let insertion = registry.insertion(&self.reader).ok_or(Failure::Changed)?;
        let current = || live() && matches!(insertion.events_unchanged(&PcscBackend), Ok(true));
        if !current() {
            return Err(Failure::Changed);
        }
        let card = PcscBackend
            .open_session(insertion.reader(), ReaderAccessCap::PinSequence)
            .map_err(|_| Failure::Changed)?;
        let kind = DocumentKind::from_atr(&card.atr().map_err(|_| Failure::Changed)?);
        if !eligible(kind) {
            return Err(Failure::Changed);
        }
        let document = card
            .pin_sequence(|mut tx| {
                if !current() {
                    return Err(Failure::Changed);
                }
                tx.select_mf().map_err(|_| Failure::Access)?;
                let access = read_card_access(&mut tx).map_err(|_| Failure::Access)?;
                if !current() {
                    return Err(Failure::Changed);
                }
                let pace = run_pace(&mut tx, &access, can).map_err(|_| Failure::Pace)?;
                let mut secure = SmTransport::new(tx, pace);
                secure
                    .select_pkcs15_application()
                    .map_err(|_| Failure::Changed)?;
                let serial = secure
                    .read_selected_token_serial()
                    .map_err(|_| Failure::Changed)?
                    .rendered();
                ensure_serial(expected, &serial).map_err(|_| Failure::Changed)?;
                if !current() {
                    return Err(Failure::Changed);
                }
                let selection = TravelSelection {
                    portrait: true,
                    signature: true,
                };
                read_travel_document(&mut secure, selection, |_| live()).map_err(|_| Failure::Read)
            })
            .map_err(|_| Failure::Read)??;
        if !current() {
            return Err(Failure::Changed);
        }
        let mrz = document.mrz();
        if mrz.format() != MrzFormat::Td1
            || !mrz.document_type().starts_with('I')
            || mrz.display_issuing_country() != Some("FIN")
        {
            return Err(Failure::Read);
        }
        Ok(document)
    }
}

/// No transport diagnostics or holder data cross the error boundary.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Failure {
    /// The selection is no longer live.
    Changed,
    /// This interface does not expose the access file.
    Access,
    /// The protected channel did not open.
    Pace,
    /// Invalid or incomplete travel files.
    Read,
}

#[test]
fn travel_requires_a_citizen_card_not_just_a_can_or_an_eid() {
    use DocumentKind as Kind;
    for kind in [Kind::FinnishCitizenV31, Kind::FinnishCitizenV40] {
        assert!(eligible(kind));
    }
    for kind in [
        Kind::FinnishOrganizationV50,
        Kind::EstonianId2018,
        Kind::EstonianId2025,
        Kind::FinnishPassport,
        Kind::IcaoPassport,
        Kind::Unrecognized,
    ] {
        assert!(!eligible(kind));
    }
}
