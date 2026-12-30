// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The paired phone as the module's token source.
//!
//! The offer is the store's usable pairing and the certificate a session
//! heard present within the grace (RAPP v26.11.2 section 8.4 items 2 and 3),
//! read at every reading of the module: the certificate the agent offers in
//! this user's personal store, or the one a dial of this module read, held
//! in memory only. The pairing store is loaded once and followed after,
//! reading the protected set again only when it changed. A reading granted
//! a wait that finds no certificate dials the phone, as a request with no
//! session open does (section 8.3), and waits at most that wait for a
//! session to confirm the card and read its certificate; a reading granted
//! none dials nothing. A signature dials the phone, runs one
//! `browser_authenticate` and closes the session: this computer only dials,
//! and the phone takes PIN 1 on its own screen. `C_Finalize` ends a dial
//! under way and drops what the module held.

use core::time::Duration;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use refineid_agent_pipe::identity::{calling_program, computer_name, interface_language};
use refineid_agent_pipe::{OPERATION_LIFETIME, RemoteKey, in_process_operation};
use refineid_cms::x509::{EcCurve, OwnedCert, PublicKeyAlgorithm};
use refineid_pkcs11::remote::{
    RemoteOffer, RemoteSignError, RemoteTokenSource, SessionCertificate,
};
use refineid_pkcs11::slot_kind::RemoteSlotId;
use refineid_rapp_core::clock::unix_time_ms;
use refineid_rapp_core::engine::{
    OperationOutcome, Requester, RequesterConfig, SessionError, Withdrawal,
};
use refineid_rapp_core::identity::ReportedCard;
use refineid_rapp_core::ids::PairId;
use refineid_rapp_core::message::{CertificateFingerprint, CloseReason, ResultError};
use refineid_rapp_core::operations::{CardKeyProfile, CardOperationResult, SignatureAlgorithm};
use refineid_rapp_core::store::{PairingRecord, PairingStore as _, offer_stands};
use refineid_rapp_core::stream::{DialCause, dial_session_until};
use refineid_remote::{
    DigestLength, DisplayText, RemoteKeyProfile, RsaPkcs1Hash, Sha2Alg, SignatureRequest,
    SignatureScheme,
};
use refineid_windows_credential_store::routing::{check_session, phone_window};
use refineid_windows_credential_store::{ProtectedPairingStore, offered_phone_certificate};

use crate::wake::Wake;
use refineid_windows_credential_store::phone_issuers::PhoneIssuers;

/// The token label of the phone's slot: the PIN it asks for is the phone's.
const TOKEN_LABEL: &str = "Phone Basic PIN 1";

/// How long one DNS-SD browse listens for the paired phone's session record.
const BROWSE_WINDOW: Duration = Duration::from_secs(2);

/// The context when this computer has no name: the product's.
const FALLBACK_CONTEXT: &str = "RefineID";

/// The operation lifetime sent on the wire, in milliseconds.
const OPERATION_LIFETIME_MS: u64 = OPERATION_LIFETIME.as_secs() * 1_000;

/// RSA-2048 modulus length in bits.
const RSA_2048_BITS: usize = 2_048;

/// RSA-3072 modulus length in bits.
const RSA_3072_BITS: usize = 3_072;

/// The paired phone: the pairing store, loaded at the first reading and
/// followed after, and the dials for its card.
pub struct PhoneSource {
    store: Mutex<Option<ProtectedPairingStore>>,
    issuers: Mutex<PhoneIssuers>,
    wake: Arc<Wake<PairId, OwnedCert>>,
    /// Raised by `C_Finalize`, which ends a dial under way.
    withdrawal: Mutex<Withdrawal>,
}

impl core::fmt::Debug for PhoneSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PhoneSource").finish_non_exhaustive()
    }
}

impl PhoneSource {
    /// A source that reads nothing until its first reading.
    pub fn new() -> Self {
        Self {
            store: Mutex::new(None),
            issuers: Mutex::default(),
            wake: Arc::new(Wake::new()),
            withdrawal: Mutex::new(Withdrawal::new()),
        }
    }

    /// The pairing the store serves and the certificate its phone is
    /// offered on now: the one a dial of this module read, while its offer
    /// stands, or else the one the agent offers in the personal store.
    fn standing(&self) -> Option<(PairId, Option<OwnedCert>)> {
        let mut held = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        match held.as_mut() {
            Some(store) => {
                // A set that cannot be read now leaves the records held here
                // as they were.
                if let Err(error) = store.follow() {
                    refineid_dev_errors::report!(Pkcs11, "pairing store not followed", error);
                    self.wake.forget();
                    return None;
                }
            }
            None => match ProtectedPairingStore::load() {
                Ok(store) => *held = Some(store),
                Err(error) => {
                    refineid_dev_errors::report!(Pkcs11, "pairing store not loaded", error);
                    return None;
                }
            },
        }
        let store = held.as_ref()?;
        let pair_id = store.usable_pairing()?.pair_id();
        let now_ms = unix_time_ms();
        let learned = self.wake.learned(pair_id);
        let standing =
            learned.filter(|certificate| offer_stands(store, pair_id, certificate, now_ms));
        if standing.is_none() {
            self.wake.forget();
        }
        let certificate = standing.or_else(|| offered_phone_certificate(store, pair_id, now_ms));
        drop(held);
        Some((pair_id, certificate))
    }

    /// The withdrawal of the current run.
    fn withdrawal(&self) -> Withdrawal {
        self.withdrawal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl RemoteTokenSource for PhoneSource {
    fn offered(&self, wait: Duration) -> Option<RemoteOffer> {
        let asked = Instant::now();
        let mut standing = self.standing();
        if let Some((pair_id, None)) = standing
            && !wait.is_zero()
        {
            let withdrawal = self.withdrawal();
            self.wake
                .ask(pair_id, wait.saturating_sub(asked.elapsed()), move || {
                    confirmed_certificate(pair_id, &withdrawal)
                });
            standing = self.standing();
        }
        let mut issuers = self.issuers.lock().unwrap_or_else(PoisonError::into_inner);
        let (pair_id, linked) = match standing {
            Some((pair_id, Some(leaf))) => (pair_id, Some(issuers.resolve(leaf))),
            other => {
                *issuers = PhoneIssuers::default();
                (other?.0, None)
            }
        };
        drop(issuers);
        Some(phone_offer(pair_id, linked, computer_context()?))
    }

    fn sign(
        &self,
        pair_id: &RemoteSlotId,
        request: &SignatureRequest,
        context: &DisplayText,
        deadline: Duration,
    ) -> Result<Vec<u8>, RemoteSignError> {
        let certificate =
            selected_certificate(pair_id, self.standing()).ok_or(RemoteSignError::Withdrawn)?;
        let answer = run_signature(pair_id, &certificate, request, context, deadline);
        if let Err(error) = &answer {
            refineid_dev_errors::report!(Pkcs11, "remote signature refused", error);
        }
        answer
    }

    /// The host finalizes the module: a dial under way ends, and what the
    /// module held of the store and the card goes before the host may
    /// unload it.
    fn stop(&self) {
        self.withdrawal().raise();
        self.wake.finish();
        self.wake.forget();
        *self.issuers.lock().unwrap_or_else(PoisonError::into_inner) = PhoneIssuers::default();
        *self.store.lock().unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .withdrawal
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Withdrawal::new();
    }
}

/// Dials the phone of `pair_id` as a local consumer's request (RAPP
/// v26.11.2 section 8.3), and has the session confirm the card the phone
/// reports: its authentication certificate, read on the session, is the
/// one whose fingerprint the phone reported (section 8.4 item 2). `None`
/// when no session confirmed a card. The session is closed after.
fn confirmed_certificate(pair_id: PairId, withdrawal: &Withdrawal) -> Option<OwnedCert> {
    let store = ProtectedPairingStore::load().ok()?;
    let keys = store
        .usable_pairing()
        .filter(|record| record.pair_id() == pair_id)
        .and_then(PairingRecord::serving_record)?;
    let stopped = withdrawal.clone();
    let access = phone_window(move || stopped.is_raised());
    if access.is_raised() {
        return None;
    }
    let transport = dial_session_until(
        keys,
        &[],
        BROWSE_WINDOW,
        DialCause::ConsumerRequest,
        &|| access.is_raised(),
    )
    .ok()?;
    let mut requester = Requester::new(RequesterConfig::this_computer(), store).following(access);
    let mut session = requester.connect(pair_id, transport).ok()?;
    check_session(&mut requester, &mut session).ok()?;
    let certificate = requester
        .await_card_report(&mut session)
        .and_then(|_| requester.confirm_authentication(&mut session, OPERATION_LIFETIME_MS))
        .map(|identity| identity.certificate().clone());
    // A session the phone already closed is not closed again (section 4.6
    // item 4).
    check_session(&mut requester, &mut session).ok()?;
    requester.disconnect(&mut session, CloseReason::UserDisconnect);
    certificate
}

/// The pairing already has the RAPP wire width. Keep that identity
/// throughout discovery, selection and the final store lookup.
const fn slot_id(pair_id: PairId) -> RemoteSlotId {
    RemoteSlotId::from_array(*pair_id.as_bytes())
}

fn phone_offer(
    pair_id: PairId,
    certificate: Option<SessionCertificate>,
    context: DisplayText,
) -> RemoteOffer {
    RemoteOffer::new(
        slot_id(pair_id),
        TOKEN_LABEL.to_owned(),
        context,
        certificate,
    )
}

fn selected_certificate(
    slot: &RemoteSlotId,
    standing: Option<(PairId, Option<OwnedCert>)>,
) -> Option<OwnedCert> {
    let (pair, certificate) = standing?;
    if slot_id(pair) != *slot {
        return None;
    }
    certificate
}

/// The computer's name as the phone's consent shows it.
fn computer_context() -> Option<DisplayText> {
    DisplayText::new(computer_name())
        .or_else(|_| DisplayText::new(FALLBACK_CONTEXT.to_owned()))
        .ok()
}

/// One signature on a session of its own.
fn run_signature(
    slot: &RemoteSlotId,
    certificate: &OwnedCert,
    request: &SignatureRequest,
    context: &DisplayText,
    deadline: Duration,
) -> Result<Vec<u8>, RemoteSignError> {
    let store = ProtectedPairingStore::load().map_err(|_| RemoteSignError::Unreachable)?;
    let record = store
        .usable_pairing()
        .filter(|record| slot_id(record.pair_id()) == *slot)
        .ok_or(RemoteSignError::Withdrawn)?;
    let pair_id = record.pair_id();
    let keys = store
        .get(pair_id)
        .ok()
        .and_then(PairingRecord::serving_record)
        .ok_or(RemoteSignError::Withdrawn)?;
    let profile = key_profile_of_certificate(certificate).ok_or(RemoteSignError::Unsupported)?;
    if !request.scheme().supports_key_profile(profile) {
        return Err(RemoteSignError::Unsupported);
    }
    let algorithm = signature_algorithm(request.scheme());
    let program = calling_program().ok_or(RemoteSignError::Unsupported)?;
    let operation = in_process_operation(
        RemoteKey::Authentication,
        &program,
        context.as_str(),
        interface_language(),
        key_profile(profile),
        algorithm,
        request.digest().to_vec(),
    )
    .ok_or(RemoteSignError::Unsupported)?;
    let access = phone_window(|| false);
    if access.is_raised() {
        return Err(RemoteSignError::Withdrawn);
    }
    let transport = dial_session_until(
        keys,
        &[],
        BROWSE_WINDOW,
        DialCause::ConsumerRequest,
        &|| access.is_raised(),
    )
    .map_err(|_| RemoteSignError::Unreachable)?;
    let mut requester = Requester::new(RequesterConfig::this_computer(), store).following(access);
    let mut session = match requester.connect(pair_id, transport) {
        Ok(session) => session,
        Err(SessionError::ClosedByPeer(CloseReason::PairingRevoked)) => {
            return Err(RemoteSignError::Withdrawn);
        }
        Err(_) => return Err(RemoteSignError::Unreachable),
    };
    let _ = requester.await_card_report(&mut session);
    check_session(&mut requester, &mut session).map_err(|_| RemoteSignError::Withdrawn)?;
    let live = ReportedCard::current(&session);
    if !live.is_some_and(|card| {
        card.pair() == pair_id
            && card.fingerprint() == CertificateFingerprint::of_certificate(&certificate.to_der())
    }) {
        requester.disconnect(&mut session, CloseReason::UserDisconnect);
        return Err(RemoteSignError::Withdrawn);
    }
    let lifetime = u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX);
    let selected = session.observation().ok_or(RemoteSignError::Withdrawn)?;
    let outcome =
        requester.execute_selected(&mut session, selected, &operation, lifetime, &mut |_| {});
    check_session(&mut requester, &mut session).map_err(|_| RemoteSignError::Withdrawn)?;
    if ReportedCard::current(&session) != live {
        requester.disconnect(&mut session, CloseReason::ServiceWithdrawn);
        return Err(RemoteSignError::Withdrawn);
    }
    // item 4).
    requester.disconnect(&mut session, CloseReason::UserDisconnect);
    match outcome.map_err(|_| RemoteSignError::Ambiguous)? {
        OperationOutcome::Completed(CardOperationResult::Signature(signature)) => Ok(signature),
        other => Err(outcome_error(&other)),
    }
}

fn key_profile_of_certificate(cert: &OwnedCert) -> Option<RemoteKeyProfile> {
    match cert.view().spki.algorithm() {
        PublicKeyAlgorithm::Ec(EcCurve::Secp256r1) => Some(RemoteKeyProfile::EcdsaP256),
        PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => Some(RemoteKeyProfile::EcdsaP384),
        PublicKeyAlgorithm::Rsa {
            modulus_bits: RSA_2048_BITS,
        } => Some(RemoteKeyProfile::Rsa2048),
        PublicKeyAlgorithm::Rsa {
            modulus_bits: RSA_3072_BITS,
        } => Some(RemoteKeyProfile::Rsa3072),
        PublicKeyAlgorithm::Rsa { .. } | PublicKeyAlgorithm::Ec(_) | PublicKeyAlgorithm::Other => {
            None
        }
    }
}

const fn key_profile(profile: RemoteKeyProfile) -> CardKeyProfile {
    match profile {
        RemoteKeyProfile::EcdsaP256 => CardKeyProfile::EcdsaP256,
        RemoteKeyProfile::EcdsaP384 => CardKeyProfile::EcdsaP384,
        RemoteKeyProfile::Rsa2048 => CardKeyProfile::Rsa2048,
        RemoteKeyProfile::Rsa3072 => CardKeyProfile::Rsa3072,
    }
}

const fn signature_algorithm(scheme: SignatureScheme) -> SignatureAlgorithm {
    match scheme {
        SignatureScheme::RsaPkcs1(RsaPkcs1Hash::Sha256) => SignatureAlgorithm::RsaPkcs1Sha256,
        SignatureScheme::RsaPkcs1(RsaPkcs1Hash::Sha384) => SignatureAlgorithm::RsaPkcs1Sha384,
        SignatureScheme::RsaPkcs1(RsaPkcs1Hash::Sha512) => SignatureAlgorithm::RsaPkcs1Sha512,
        SignatureScheme::RsaPssSha256 => SignatureAlgorithm::RsaPssSha256,
        SignatureScheme::EcdsaHashed(Sha2Alg::Sha224)
        | SignatureScheme::EcdsaRaw(DigestLength::Bytes28) => SignatureAlgorithm::EcdsaSha224,
        SignatureScheme::EcdsaHashed(Sha2Alg::Sha256)
        | SignatureScheme::EcdsaRaw(DigestLength::Bytes32) => SignatureAlgorithm::EcdsaSha256,
        SignatureScheme::EcdsaHashed(Sha2Alg::Sha384)
        | SignatureScheme::EcdsaRaw(DigestLength::Bytes48) => SignatureAlgorithm::EcdsaSha384,
        SignatureScheme::EcdsaHashed(Sha2Alg::Sha512)
        | SignatureScheme::EcdsaRaw(DigestLength::Bytes64) => SignatureAlgorithm::EcdsaSha512,
    }
}

/// The module's view of an operation that did not sign.
const fn outcome_error(outcome: &OperationOutcome) -> RemoteSignError {
    match outcome {
        OperationOutcome::Rejected(error) | OperationOutcome::Cancelled(error) => {
            result_error(*error)
        }
        // The session ended with the operation live: whether the card signed
        // is not known here (section 8.1 item 3).
        OperationOutcome::Lost => RemoteSignError::Ambiguous,
        OperationOutcome::Refused(_) | OperationOutcome::Completed(_) => {
            RemoteSignError::Unsupported
        }
    }
}

/// A section 10.3 error name the phone gave, as the module reports it.
const fn result_error(error: ResultError) -> RemoteSignError {
    match error {
        ResultError::UserCancelled => RemoteSignError::Cancelled,
        ResultError::OperationExpired => RemoteSignError::Expired,
        ResultError::RetryFloor => RemoteSignError::CredentialLocked,
        ResultError::InvalidLifetime
        | ResultError::Unauthorized
        | ResultError::UnsupportedParameter => RemoteSignError::Unsupported,
        ResultError::CardError
        | ResultError::Busy
        | ResultError::DuplicateOperation
        | ResultError::OperationFailed => RemoteSignError::Ambiguous,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A byte of a synthetic pair identifier.
    const SYNTHETIC_BYTE: u8 = 7;

    #[test]
    fn every_phone_refusal_maps_to_what_the_module_reports() {
        let cases = [
            (ResultError::UserCancelled, RemoteSignError::Cancelled),
            (ResultError::OperationExpired, RemoteSignError::Expired),
            (ResultError::RetryFloor, RemoteSignError::CredentialLocked),
            (ResultError::Unauthorized, RemoteSignError::Unsupported),
            (ResultError::CardError, RemoteSignError::Ambiguous),
        ];
        for (refusal, reported) in cases {
            assert_eq!(result_error(refusal), reported);
            assert_eq!(
                outcome_error(&OperationOutcome::Rejected(refusal)),
                reported
            );
        }
        assert_eq!(
            outcome_error(&OperationOutcome::Lost),
            RemoteSignError::Ambiguous
        );
    }

    #[test]
    fn a_pair_id_names_a_slot() {
        let pair = PairId::from_array(core::array::from_fn(|_| SYNTHETIC_BYTE));
        assert_eq!(slot_id(pair).as_bytes(), pair.as_bytes());
    }

    #[test]
    fn only_a_standing_certificate_from_the_selected_pair_is_usable() {
        let pair = PairId::from_array(core::array::from_fn(|_| SYNTHETIC_BYTE));
        let other = PairId::from_array(core::array::from_fn(|_| SYNTHETIC_BYTE + 1));
        let certificate = OwnedCert::from_der(include_bytes!(
            "../../../core/crates/pkcs11/test-certs/fineid-intermediate-01-citizen-g4e.der"
        ))
        .expect("fixture");
        let context = DisplayText::new("desk".to_owned()).expect("context");
        let offer = phone_offer(
            pair,
            Some(SessionCertificate::from_certificate(certificate.clone())),
            context.clone(),
        );
        assert_eq!(
            offer.certificate().expect("offered").certificate(),
            &certificate
        );
        assert!(phone_offer(pair, None, context).certificate().is_none());
        let slot = offer.pair_id();
        assert!(selected_certificate(slot, None).is_none());
        assert!(selected_certificate(slot, Some((pair, None))).is_none());
        assert!(selected_certificate(slot, Some((other, Some(certificate.clone())))).is_none());
        assert_eq!(
            selected_certificate(slot, Some((pair, Some(certificate.clone())))),
            Some(certificate)
        );
    }
}
