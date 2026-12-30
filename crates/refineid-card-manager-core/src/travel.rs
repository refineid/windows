// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! A foreground read of the selected Finnish identity card. The registry
//! owns insertion continuity. Core owns PACE, LDS parsing and DG integrity.

use refineid_atr::fineid::FineidCardModel;
use refineid_auth::PinReferenceScheme;
pub use refineid_card_ops::ChipSerial;
pub use refineid_card_ops::document::travel::{Failure, LocalTravel, LocalTravelCache};
use refineid_card_ops::{
    document::{DocumentKind, travel::eligible},
    inspect::{CardSnapshot, ContactlessSnapshot},
};
use refineid_pcsc::{PcscBackend, ReaderBackend as _, ReaderId};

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
