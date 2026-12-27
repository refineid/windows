// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local FINEID signing for one SCS exchange. The registry selects the
//! insertion. No PC/SC lock is held while the holder considers the request.

use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use refineid_apdu::{CardTransport, PinRetries};
use refineid_auth::{
    AuthError, Pin1, Pin2, PinOps as _, RetryFloorRefusal, UnvalidatedSecret, VerifyOutcome,
};
use refineid_card_ops::document::{
    AuthenticationFile, DocumentKind, IssuerPath, LeafSlot, LocalAuthentication,
    LocalDocumentReader, PublishedSource,
};
use refineid_cms::x509::{EcCurve, OwnedCert, PublicKeyAlgorithm, UnvalidatedSignature};
use refineid_digest::Digest;
use refineid_pcsc::{CardInsertion, PcscBackend, ReaderAccessCap, ReaderBackend as _};
use refineid_pkcs15::Pkcs15Ops as _;
use refineid_scs::{
    BackendFailure, SignOperation, SignPurpose, SignRequest, SigningBackend, TransactionManager,
    VerifiedReply, http,
};
use refineid_sign::dispatch::{Padding, PrehashedRequest, SigningKeyProfile};
use refineid_sign::{QualifiedUnlockError, SignOps as _, SignScheme};

/// Local feedback only. Never return retry counters to the HTTP caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinFailure {
    /// PIN syntax rejected before contacting the card.
    Invalid,
    /// Card rejected the credential and reported attempts left.
    Wrong(PinRetries),
    /// Card reported a blocked or exhausted credential.
    Blocked,
    /// Core protected the last attempt without submitting a PIN.
    Protected(PinRetries),
    /// Verification status is unknown. Never retry automatically.
    Unavailable,
}

impl PinFailure {
    fn card(outcome: VerifyOutcome) -> Self {
        match outcome {
            VerifyOutcome::WrongPin { retries_left } if !retries_left.is_exhausted() => {
                Self::Wrong(retries_left)
            }
            VerifyOutcome::WrongPin { .. } | VerifyOutcome::Locked => Self::Blocked,
            _ => Self::Unavailable,
        }
    }

    fn verification<E>(error: AuthError<E>) -> Self {
        match error {
            AuthError::RetryFloor(RetryFloorRefusal::TriesBelowFloor { remaining, .. }) => {
                Self::Protected(remaining)
            }
            _ => Self::Unavailable,
        }
    }
}

/// Only the selected insertion can supply either key. The authentication
/// leaf identifies the document even on a qualified signing request.
struct Selection {
    insertion: CardInsertion,
    source: PublishedSource,
    identity: OwnedCert,
    purpose: SignPurpose,
    leaf: OwnedCert,
}

impl Selection {
    fn discover(
        reader: &mut LocalDocumentReader<PcscBackend>,
        purpose: SignPurpose,
    ) -> Option<(Self, IssuerPath)> {
        let registry = reader.refresh().ok()?;
        let [document] = registry.documents() else {
            return None;
        };
        if !matches!(document.sources(), [_])
            || !matches!(
                document.kind(),
                DocumentKind::FinnishCitizenV31
                    | DocumentKind::FinnishCitizenV40
                    | DocumentKind::FinnishOrganizationV50
            )
        {
            return None;
        }
        let source = registry.authenticate(document)?.publication();
        let insertion = source.insertion()?;
        let identity = registry.eligible_authentication(insertion)?;
        let mut card = PcscBackend
            .open_session(insertion.reader(), ReaderAccessCap::Read)
            .ok()?;
        let (leaf, slot) = read_leaf(&mut card, identity, purpose)?;
        let issuers = IssuerPath::discover(&mut card, &leaf, slot, &[]).ok()?;
        if !insertion.events_unchanged(&PcscBackend).ok()? {
            return None;
        }
        Some((
            Self {
                insertion: insertion.clone(),
                source,
                identity: identity.clone(),
                purpose,
                leaf,
            },
            issuers,
        ))
    }

    fn current(&self) -> bool {
        matches!(self.insertion.events_unchanged(&PcscBackend), Ok(true))
    }
}

fn read_leaf<T: CardTransport>(
    card: &mut T,
    identity: &OwnedCert,
    purpose: SignPurpose,
) -> Option<(OwnedCert, LeafSlot)> {
    card.select_pkcs15_application().ok()?;
    let live = LocalAuthentication::read(card, AuthenticationFile::Primary).ok()?;
    if live.offer()?.certificate() != identity {
        return None;
    }
    match purpose {
        SignPurpose::Authentication => Some((identity.clone(), LeafSlot::Authentication)),
        SignPurpose::Qualified => Some((live.read_qualified(card).ok()??, LeafSlot::Signature)),
    }
}

fn unavailable() -> BackendFailure {
    BackendFailure::SigningUnavailable("Local card unavailable".into())
}

fn refused() -> BackendFailure {
    BackendFailure::CredentialRefused("Request declined".into())
}

fn operation(request: &SignRequest<'_>) -> Option<PrehashedRequest> {
    let key = match request.expected_leaf().view().spki.algorithm() {
        PublicKeyAlgorithm::Rsa { .. } => SigningKeyProfile::Rsa { allow_pss: false },
        PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => SigningKeyProfile::EcP384,
        _ => return None,
    };
    // For CMS the card signs the attributes, which bind the document digest.
    let digest = match request.hash().digest(request.message().as_bytes()) {
        Digest::Sha256(hash) => hash.into(),
        Digest::Sha384(hash) => hash.into(),
        Digest::Sha512(hash) => hash.into(),
        Digest::Sha1(_) => return None,
    };
    PrehashedRequest::select(key, Padding::Default, digest)
}

/// Core serializes signing flights. Keep the same registry across the two
/// halves of a JWT transaction so reinsertion cannot renew consent.
pub struct LocalService {
    transactions: TransactionManager,
    reader: Mutex<LocalDocumentReader<PcscBackend>>,
    pending: Mutex<Option<(PublishedSource, OwnedCert)>>,
}

impl core::fmt::Debug for LocalService {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("LocalService").finish_non_exhaustive()
    }
}

impl Default for LocalService {
    fn default() -> Self {
        Self {
            transactions: TransactionManager::default(),
            reader: Mutex::new(LocalDocumentReader::new(PcscBackend)),
            pending: Mutex::default(),
        }
    }
}

impl LocalService {
    /// Serve one exchange. A JSON signature stands alone. In the transaction
    /// flow only a signed handshake can establish the physical insertion.
    pub fn dispatch(
        &self,
        exchange: &http::Exchange,
        prompt: impl Fn(&SignRequest<'_>) -> Option<UnvalidatedSecret> + Send + Sync,
        active: impl Fn() -> bool + Send + Sync,
    ) -> (Vec<u8>, Option<PinFailure>) {
        let direct = exchange
            .request
            .content_type
            .as_deref()
            .and_then(|value| value.split(';').next())
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"));
        let backend = LocalSigner {
            service: self,
            direct,
            selected: OnceLock::new(),
            failure: OnceLock::new(),
            prompt,
            active,
        };
        let response = refineid_scs::dispatch(
            &exchange.request,
            &exchange.body,
            SystemTime::now(),
            &backend,
            &self.transactions,
        );
        (response, backend.failure.into_inner())
    }

    fn resume(&self, selected: &Selection) -> bool {
        let Some((source, identity)) = take_pending(&self.pending) else {
            return false;
        };
        source.insertion() == Some(&selected.insertion)
            && self.reader.lock().is_ok_and(|reader| {
                reader
                    .registry()
                    .authenticate_published(&source, &identity)
                    .is_some()
            })
    }

    fn recheck(&self, selected: &Selection) -> bool {
        self.reader.lock().is_ok_and(|mut reader| {
            let Ok(registry) = reader.refresh() else {
                return false;
            };
            matches!(registry.documents(), [document] if matches!(document.sources(), [_]))
                && registry
                    .authenticate_published(&selected.source, &selected.identity)
                    .is_some()
        })
    }
}

fn take_pending<T>(slot: &Mutex<Option<T>>) -> Option<T> {
    slot.lock().ok()?.take()
}

struct LocalSigner<'s, P, C> {
    service: &'s LocalService,
    direct: bool,
    selected: OnceLock<Selection>,
    failure: OnceLock<PinFailure>,
    prompt: P,
    active: C,
}

impl<P, C> SigningBackend for LocalSigner<'_, P, C>
where
    P: Fn(&SignRequest<'_>) -> Option<UnvalidatedSecret> + Send + Sync,
    C: Fn() -> bool + Send + Sync,
{
    fn certificate_chain(&self, purpose: SignPurpose) -> Vec<OwnedCert> {
        if !(self.active)() {
            return Vec::new();
        }
        let Some((selected, issuers)) = self
            .service
            .reader
            .lock()
            .ok()
            .and_then(|mut reader| Selection::discover(&mut reader, purpose))
        else {
            return Vec::new();
        };
        let mut chain = vec![selected.leaf.clone()];
        chain.extend_from_slice(issuers.intermediates());
        if self.selected.set(selected).is_err() {
            return Vec::new();
        }
        chain
    }

    fn sign<'a>(&self, request: &'a SignRequest<'a>) -> Result<VerifiedReply<'a>, BackendFailure> {
        let selected = self.selected.get().ok_or_else(unavailable)?;
        if selected.purpose != request.purpose()
            || request.expected_leaf() != &selected.leaf
            || !selected.current()
            || !(self.active)()
        {
            return Err(unavailable());
        }
        let begin = request.operation() == SignOperation::BeginHandshake;
        if !begin && !self.direct && !self.service.resume(selected) {
            return Err(unavailable());
        }
        let operation = operation(request).ok_or_else(unavailable)?;
        let secret = (self.prompt)(request).ok_or_else(refused)?;
        if !(self.active)() || !selected.current() || !self.service.recheck(selected) {
            return Err(refused());
        }
        let card = PcscBackend
            .open_session(selected.insertion.reader(), ReaderAccessCap::PinSequence)
            .map_err(|_| unavailable())?;
        let signature = card
            .pin_sequence(|mut tx| {
                let (live, _) = read_leaf(&mut tx, &selected.identity, selected.purpose)
                    .ok_or_else(unavailable)?;
                if &live != request.expected_leaf() || !selected.current() {
                    return Err(unavailable());
                }
                tx.select_pkcs15_application().map_err(|_| unavailable())?;
                let (scheme, _) = tx.pin1_status_and_scheme().map_err(|_| unavailable())?;
                let profile = SignScheme::from(scheme);
                if !(self.active)() {
                    return Err(refused());
                }
                let decline = |reason| {
                    let _ = self.failure.set(reason);
                    refused()
                };
                let key = match selected.purpose {
                    SignPurpose::Authentication => {
                        let pin =
                            Pin1::reconstruct(secret).map_err(|_| decline(PinFailure::Invalid))?;
                        match tx.verify_pin1_with_scheme(scheme, pin) {
                            Ok(VerifyOutcome::Ok) => {}
                            Ok(other) => return Err(decline(PinFailure::card(other))),
                            Err(error) => return Err(decline(PinFailure::verification(error))),
                        }
                        tx.authentication_key(profile)
                    }
                    SignPurpose::Qualified => {
                        let pin =
                            Pin2::reconstruct(secret).map_err(|_| decline(PinFailure::Invalid))?;
                        tx.unlock_qualified_key(profile, pin).map_err(|error| {
                            decline(match error {
                                QualifiedUnlockError::PinRefused(outcome) => {
                                    PinFailure::card(outcome)
                                }
                                QualifiedUnlockError::Verify(error) => {
                                    PinFailure::verification(error)
                                }
                                _ => PinFailure::Unavailable,
                            })
                        })?
                    }
                };
                if !(self.active)() {
                    return Err(refused());
                }
                operation.execute(key).map_err(|_| unavailable())
            })
            .map_err(|_| unavailable())??;
        if !(self.active)() || !selected.current() {
            return Err(unavailable());
        }
        let reply = request.verify(UnvalidatedSignature::new(&signature.into_bytes()))?;
        if begin {
            *self.service.pending.lock().map_err(|_| unavailable())? =
                Some((selected.source.clone(), selected.identity.clone()));
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::{PinFailure, take_pending};
    use refineid_apdu::PinRetries;
    use refineid_auth::VerifyOutcome;
    use refineid_pcsc::{ReaderId, ReaderInfo, SmartCardAdapter};
    use std::sync::Mutex;

    #[test]
    fn rejected_pin_and_blocked_pin_are_distinct() -> Result<(), &'static str> {
        for value in 0..=PinRetries::MAX {
            let retries_left = PinRetries::from_nibble(value).ok_or("retry count")?;
            let expected = if value == 0 {
                PinFailure::Blocked
            } else {
                PinFailure::Wrong(retries_left)
            };
            assert_eq!(
                PinFailure::card(VerifyOutcome::WrongPin { retries_left }),
                expected
            );
        }
        assert_eq!(PinFailure::card(VerifyOutcome::Locked), PinFailure::Blocked);
        Ok(())
    }

    #[test]
    fn pending_selection_is_single_use_and_reinsertion_changes_identity() -> Result<(), &'static str>
    {
        let pending = Mutex::new(None);
        let mut slots = SmartCardAdapter::default();
        let card = ReaderInfo {
            id: ReaderId::new("Contact".into()),
            card_present: true,
            card_mute: false,
            card_events: 1,
        };
        slots.observe(core::slice::from_ref(&card));
        let before = slots
            .insertion(&card.id)
            .ok_or("missing insertion")?
            .clone();
        let begin = || -> Result<(), &'static str> {
            *pending.lock().map_err(|_| "poisoned")? = Some(before.clone());
            Ok(())
        };
        begin()?;
        assert_eq!(take_pending(&pending).as_ref(), Some(&before));
        assert!(take_pending(&pending).is_none());
        begin()?;
        slots.observe(&[]);
        slots.observe(core::slice::from_ref(&card));
        assert_ne!(take_pending(&pending).as_ref(), slots.insertion(&card.id));
        Ok(())
    }
}
