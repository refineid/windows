// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Bind each Windows request to a fresh Core operation. The existing settings
//! ABI supplies the reader name and chip serial shown by the UI.

use crate::card_pin::{
    ActivateOptions, ActivateReport, CardPinError, ChangePinOptions, ChangePinReport,
    UnblockPinOptions, UnblockPinReport,
};
use refineid_atr::Atr;
pub use refineid_card_ops::inspect::{CardSnapshot, ContactlessSnapshot};
use refineid_card_ops::{ChipSerial, document::DocumentRegistry, inspect as cards, pin};
use refineid_pace::Can;
pub use refineid_pcsc::ReaderFilter;
use refineid_pcsc::{PcscBackend, PcscError, ReaderId};

/// Return the current card readers for the picker.
///
/// # Errors
/// Returns inventory failures from PC/SC.
pub fn present_readers() -> Result<Vec<String>, PcscError> {
    cards::present_readers(&PcscBackend)
}

/// Inspect a contact card for display.
///
/// # Errors
/// Returns Core selection and inspection failures.
pub fn inspect(reader_filter: Option<&ReaderFilter>) -> Result<CardSnapshot, CardPinError> {
    cards::inspect(&PcscBackend, reader_filter)
        .inspect_err(|error| refineid_dev_errors::report!(CardService, "inspection failed", error))
}

/// Resolve the contactless ATR for a local Credential Manager lookup.
///
/// # Errors
/// Returns Core selection and card transport failures.
pub fn contactless_lookup_atr(
    reader_filter: Option<&ReaderFilter>,
) -> Result<Option<Atr>, CardPinError> {
    cards::contactless_lookup_atr(&PcscBackend, reader_filter)
}

/// Inspect a contactless card over a local PACE channel.
///
/// # Errors
/// Returns Core selection, PACE and inspection failures.
pub fn inspect_contactless(
    reader_filter: Option<&ReaderFilter>,
    can: &Can,
) -> Result<ContactlessSnapshot, CardPinError> {
    cards::inspect_contactless(&PcscBackend, reader_filter, can).inspect_err(|error| {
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
    pin::DisplayedMaintenance::capture(&PcscBackend, entry, &ReaderId::new(reader))
}

fn selected(
    expected: &ChipSerial,
    prompt: pin::DisplayedMaintenance,
) -> Result<pin::BoundCardSession, CardPinError> {
    DocumentRegistry::default().open_displayed_maintenance(&PcscBackend, prompt, expected)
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
