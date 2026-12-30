// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Deliver Core's origin-bound login over the paired phone's live session.
//! A TLS certificate operation cannot carry a Web eID relying party.

use crate::browser;
use refineid_agent_pipe::{REACH_WINDOW, identity::computer_name};
use refineid_card_ops::document::{RemoteOffer, RemoteSlotId, RemoteSource, SessionCertificate};
use refineid_rapp_ble::phone;
use refineid_rapp_core::{
    clock::{continuous_ms, unix_time_ms},
    engine::{OperationOutcome, Requester, RequesterConfig},
    identity::ReportedCard,
    message::{CloseReason, ResultError},
    operations::{CardOperation, CardOperationResult},
    stream::DialCause,
};
use refineid_remote::DisplayText;
use refineid_web_eid_host::Failure;
use refineid_windows_credential_store::{
    ProtectedPairingStore, offered_phone_certificate,
    routing::{check_session, phone_window},
};

pub fn current() -> Option<RemoteOffer> {
    let store = ProtectedPairingStore::load().ok()?;
    let pair = store.usable_pairing()?.pair_id();
    let leaf = offered_phone_certificate(&store, pair, unix_time_ms())?;
    Some(RemoteOffer::new(
        RemoteSlotId::from_array(*pair.as_bytes()),
        "RefineID".into(),
        DisplayText::new(computer_name()).ok()?,
        Some(SessionCertificate::from_certificate(leaf)),
    ))
}

pub fn sign(
    source: &RemoteSource,
    operation: &CardOperation,
    deadline: u64,
    output: &mut [u8],
) -> Result<(), Failure> {
    let CardOperation::WebEidAuthenticate {
        certificate_fingerprint,
        ..
    } = operation
    else {
        return Err(Failure::Invalid);
    };
    let store = ProtectedPairingStore::load().map_err(|_| Failure::Unavailable)?;
    let pair = store
        .usable_pairing()
        .ok_or(Failure::Unavailable)?
        .pair_id();
    if RemoteSlotId::from_array(*pair.as_bytes()) != *source.pairing() {
        return Err(Failure::Unavailable);
    }
    let access = phone_window(move || !browser::connected() || continuous_ms() >= deadline);
    if access.is_raised() {
        return Err(Failure::Cancelled);
    }
    let mut requester = Requester::new(RequesterConfig::this_computer(), store).following(access);
    let mut session = phone::connect(
        &mut requester,
        pair,
        REACH_WINDOW,
        DialCause::ConsumerRequest,
    )
    .map_err(|_| Failure::Unavailable)?;
    let _ = requester.await_card_report(&mut session);
    check_session(&mut requester, &mut session).map_err(|_| Failure::Unavailable)?;
    let live = ReportedCard::current(&session);
    let remaining = deadline.saturating_sub(continuous_ms());
    let Some(selected) = session.observation().filter(|_| {
        remaining != 0
            && live.is_some_and(|card| {
                card.pair() == pair && card.fingerprint() == *certificate_fingerprint
            })
    }) else {
        requester.disconnect(&mut session, CloseReason::UserDisconnect);
        return Err(Failure::Unavailable);
    };
    let outcome =
        requester.execute_selected(&mut session, selected, operation, remaining, &mut |_| {});
    check_session(&mut requester, &mut session).map_err(|_| Failure::Unavailable)?;
    let unchanged = ReportedCard::current(&session) == live;
    requester.disconnect(&mut session, CloseReason::UserDisconnect);
    if !unchanged {
        return Err(Failure::Unavailable);
    }
    match outcome.map_err(|_| Failure::Unavailable)? {
        OperationOutcome::Completed(CardOperationResult::Signature(signature))
            if signature.len() == output.len() =>
        {
            output.copy_from_slice(&signature);
            Ok(())
        }
        OperationOutcome::Rejected(ResultError::UserCancelled) | OperationOutcome::Cancelled(_) => {
            Err(Failure::Cancelled)
        }
        _ => Err(Failure::Unavailable),
    }
}
