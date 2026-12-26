// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Windows form inputs. Core owns credential validation and card policy.

use refineid_auth::Puk;
pub use refineid_card_ops::pin::{
    ActivateOptions, ActivatePreflightOutcome, ActivateReport, ActivationEvidence, ActivationInput,
    ActivationMode, CardPinError, ChangePinCredentials, ChangePinReport, PIN2_CHANGE_NOTICE,
    PinActivation, PinManageSlot, UnblockPinReport, UnblockPinTarget,
};
pub use refineid_card_ops::pin::{DisplayedMaintenance, MaintenanceEntry};

/// Change the selected PIN on the displayed reader.
#[derive(Debug)]
pub struct ChangePinOptions {
    /// Current and replacement PIN for the same role.
    pub credentials: ChangePinCredentials,
    /// Reader generation captured before handling any credential.
    pub prompt: DisplayedMaintenance,
}

/// Recover one PIN on the displayed reader.
#[derive(Debug)]
pub struct UnblockPinOptions {
    /// Local recovery credential.
    pub puk: Puk,
    /// Replacement PIN and role.
    pub new_pin: UnblockPinTarget,
    /// Reader generation captured before handling any credential.
    pub prompt: DisplayedMaintenance,
}
