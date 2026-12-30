// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Bind each Windows request to a fresh Core operation. The existing settings
//! ABI supplies the reader name and chip serial shown by the UI.

use crate::card_pin::{
    ActivateOptions, ActivateReport, CardPinError, ChangePinOptions, ChangePinReport,
    UnblockPinOptions, UnblockPinReport,
};
use refineid_atr::Atr;
pub use refineid_card_ops::inspect::ReaderInventory;
pub use refineid_card_ops::inspect::{CardSnapshot, ContactlessSnapshot};
use refineid_card_ops::{
    ChipSerial,
    document::{DocumentRegistry, LocalDocumentReader},
    inspect as cards, pin,
};
use refineid_pace::Can;
pub use refineid_pcsc::{ReaderFilter, ReaderInfo};

/// Observe every physical slot and return just the desktop picker entries.
///
/// # Errors
/// Returns inventory failures from PC/SC.
pub fn picker_slots() -> Result<Vec<ReaderInfo>, PcscError> {
    LocalDocumentReader::with_workstation(LocalDocumentReader::picker_slots)
}

/// Take one inventory before filtering out empty slots.
///
/// # Errors
/// Returns inventory failures from PC/SC.
pub fn local_slots() -> Result<Vec<ReaderInfo>, PcscError> {
    LocalDocumentReader::with_workstation(LocalDocumentReader::inventory)
}
use refineid_pcsc::{PcscBackend, PcscError, ReaderId, ReaderPickError};

/// Return the current card readers for the picker.
///
/// # Errors
/// Returns inventory failures from PC/SC.
pub fn present_readers() -> Result<Vec<String>, PcscError> {
    Ok(ReaderInventory::from_slots(picker_slots()?).into_occupied())
}

/// Inspect a contact card for display.
///
/// # Errors
/// Returns Core selection and inspection failures.
pub fn inspect(reader_filter: Option<&ReaderFilter>) -> Result<CardSnapshot, CardPinError> {
    let inspect = || {
        LocalDocumentReader::with_workstation(|reader| {
            reader.operate(|registry, backend| registry.inspect_contact(backend, reader_filter))
        })
    };
    let result = inspect();
    if let Err(CardPinError::ReaderPick(ReaderPickError::CardMute { .. })) = &result
        && let Some(filter) = reader_filter
        && let Ok(slots) = local_slots()
        && let Some(slot) = slots.iter().find(|s| s.id.as_str() == filter.as_str())
        && PcscBackend.wake_mute_for_inspection(slot).unwrap_or(false)
    {
        // A successful power-up is not evidence of identity.
        return inspect();
    }
    result
        .inspect_err(|error| refineid_dev_errors::report!(CardService, "inspection failed", error))
}

/// A failed contact probe and EF.CardAccess alone do not identify NFC.
#[must_use]
pub fn contactless_after_inspection(filter: &ReaderFilter, failure: &CardPinError) -> Option<Atr> {
    let CardPinError::ReaderPick(miss) = failure else {
        return None;
    };
    if !contact_absent(miss) {
        return None;
    }
    contactless_lookup_atr(Some(filter)).ok()?
}

const fn contact_absent(error: &ReaderPickError) -> bool {
    matches!(
        error,
        ReaderPickError::NoFineidCard { .. } | ReaderPickError::NoMatchingReader { .. }
    )
}

/// Resolve the contactless ATR for a local Credential Manager lookup.
///
/// # Errors
/// Returns Core selection and card transport failures.
pub fn contactless_lookup_atr(
    reader_filter: Option<&ReaderFilter>,
) -> Result<Option<Atr>, CardPinError> {
    cards::contactless_lookup_atr(&PcscBackend, reader_filter)
        .map(|response| response.filter(personal_nfc))
}

fn personal_nfc(atr: &Atr) -> bool {
    refineid_atr::fineid::CitizenNfc::from_atr(atr).is_some()
}

/// Inspect a contactless card over a local PACE channel.
///
/// # Errors
/// Returns Core selection, PACE and inspection failures.
pub fn inspect_contactless(
    reader: &str,
    events: u32,
    can: &Can,
) -> Result<ContactlessSnapshot, CardPinError> {
    DocumentRegistry::inspect_citizen_at(
        &PcscBackend,
        &ReaderId::new(reader.to_owned()),
        events,
        can,
    )
    .inspect_err(|error| {
        refineid_dev_errors::report!(CardService, "contactless inspection failed", error);
    })
}

/// Capture the reader generation before copying credentials or queuing work.
///
/// # Errors
/// A competing mutation is in progress or the prompt lock is unavailable.
pub fn begin_maintenance(
    entry: pin::MaintenanceEntry,
    reader: String,
) -> Result<pin::DisplayedMaintenance, CardPinError> {
    LocalDocumentReader::with_workstation(|local| {
        local.operate(|registry, backend| {
            registry.capture_maintenance(backend, entry, &ReaderId::new(reader))
        })
    })
}

fn selected(
    expected: &ChipSerial,
    prompt: pin::DisplayedMaintenance,
) -> Result<pin::BoundCardSession, CardPinError> {
    LocalDocumentReader::with_workstation(|reader| {
        reader.operate(|registry, backend| {
            registry.open_displayed_maintenance(backend, prompt, expected)
        })
    })
}

/// Set up the pending PINs on the displayed card.
///
/// # Errors
/// Returns selection, policy and activation errors including partial completion.
pub fn activate(
    expected: &ChipSerial,
    prompt: pin::DisplayedMaintenance,
    options: ActivateOptions,
) -> Result<ActivateReport, CardPinError> {
    let session = selected(expected, prompt)?;
    pin::activate(&PcscBackend, session.into_activation_context(), options)
        .inspect_err(|error| refineid_dev_errors::report!(CardService, "activation failed", error))
}

/// Change a local PIN on the displayed card.
///
/// # Errors
/// Returns selection, policy and card errors.
pub fn change_pin(
    expected: &ChipSerial,
    options: ChangePinOptions,
) -> Result<ChangePinReport, CardPinError> {
    let session = selected(expected, options.prompt)?;
    pin::change_pin(
        &PcscBackend,
        session.into_pin_management_context(),
        options.credentials,
    )
    .inspect_err(|error| refineid_dev_errors::report!(CardService, "PIN change failed", error))
}

/// Recover a local PIN on the displayed card.
///
/// # Errors
/// Returns selection, policy and card errors.
pub fn unblock_pin(
    expected: &ChipSerial,
    options: UnblockPinOptions,
) -> Result<UnblockPinReport, CardPinError> {
    let session = selected(expected, options.prompt)?;
    pin::unblock_pin(
        &PcscBackend,
        session.into_pin_management_context(),
        options.puk,
        options.new_pin,
    )
    .inspect_err(|error| refineid_dev_errors::report!(CardService, "PIN unblock failed", error))
}

/// Build a reader filter for inspection.
#[must_use]
pub fn reader_filter(reader: String) -> ReaderFilter {
    ReaderFilter::new(reader)
}

#[cfg(test)]
mod tests {
    use super::{ReaderPickError, contact_absent, personal_nfc};
    use refineid_atr::fineid::FineidCardModel;

    #[test]
    fn card_access_on_a_contact_card_is_not_evidence_of_nfc() {
        for model in FineidCardModel::all_known() {
            for atr in model.contact_atrs() {
                assert!(!personal_nfc(&atr));
            }
        }
        let contactless = FineidCardModel::FinnishPassport.contactless_atrs();
        assert!(!contactless.is_empty());
        assert!(!contactless.iter().any(personal_nfc));
        for profile in refineid_atr::fineid::CitizenNfc::ALL {
            let atr = super::Atr::new(profile.pcsc_atr()).expect("known citizen pad");
            assert!(personal_nfc(&atr));
        }
    }

    #[test]
    fn only_a_missing_contact_identity_permits_contactless_discovery() {
        assert!(contact_absent(&ReaderPickError::NoFineidCard {
            available: vec!["test slot".into()],
        }));
        assert!(contact_absent(&ReaderPickError::NoMatchingReader {
            filter: "test slot".into(),
            available: vec!["other slot".into()],
        }));
        for error in [
            ReaderPickError::ReadFailed {
                reader: super::ReaderId::new("contact slot".into()),
            },
            ReaderPickError::NoReaders,
            ReaderPickError::NoCardPresent,
            ReaderPickError::CardMute { available: vec![] },
            ReaderPickError::MultipleReadersNoFilter { available: vec![] },
            ReaderPickError::AmbiguousFilter {
                filter: "slot".into(),
                matched: vec!["slot A".into(), "slot B".into()],
            },
        ] {
            assert!(!contact_absent(&error));
        }
    }
}
