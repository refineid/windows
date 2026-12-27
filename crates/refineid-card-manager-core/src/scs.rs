// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local FINEID signing for one SCS exchange. The registry selects the
//! insertion. No PC/SC lock is held while the holder considers the request.

use std::sync::OnceLock;

use refineid_apdu::CardTransport;
use refineid_auth::{Pin1, Pin2, PinOps as _, UnvalidatedSecret, VerifyOutcome};
use refineid_card_ops::document::{
    AuthenticationFile, DocumentKind, IssuerPath, LeafSlot, LocalAuthentication,
    LocalDocumentReader,
};
use refineid_cms::x509::{EcCurve, OwnedCert, PublicKeyAlgorithm, UnvalidatedSignature};
use refineid_digest::Digest;
use refineid_pcsc::{CardInsertion, PcscBackend, ReaderAccessCap, ReaderBackend as _};
use refineid_pkcs15::Pkcs15Ops as _;
use refineid_scs::{BackendFailure, SignPurpose, SignRequest, SigningBackend, VerifiedReply};
use refineid_sign::dispatch::{Padding, PrehashedRequest, SigningKeyProfile};
use refineid_sign::{SignOps as _, SignScheme};

/// Only the selected insertion can supply either key. The authentication
/// leaf identifies the document even on a qualified signing request.
struct Selection {
    insertion: CardInsertion,
    identity: OwnedCert,
    purpose: SignPurpose,
    leaf: OwnedCert,
}

impl Selection {
    fn discover(purpose: SignPurpose) -> Option<(Self, IssuerPath)> {
        let mut reader = LocalDocumentReader::new(PcscBackend);
        let registry = reader.refresh().ok()?;
        let [document] = registry.documents() else {
            return None;
        };
        if !matches!(
            document.kind(),
            DocumentKind::FinnishCitizenV31
                | DocumentKind::FinnishCitizenV40
                | DocumentKind::FinnishOrganizationV50
        ) {
            return None;
        }
        let insertion = registry.authenticate(document)?.bind(Some, |_| None)?;
        let identity = registry.eligible_authentication(&insertion)?;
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
                insertion,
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
    // For CMS, consent shows the document digest but the card signs the attributes.
    let digest = match request.hash().digest(request.message().as_bytes()) {
        Digest::Sha256(hash) => hash.into(),
        Digest::Sha384(hash) => hash.into(),
        Digest::Sha512(hash) => hash.into(),
        Digest::Sha1(_) => return None,
    };
    PrehashedRequest::select(key, Padding::Default, digest)
}

/// A per-request backend. No PIN, transaction or card selection is cached across calls.
pub struct LocalSigner<P, C> {
    selected: OnceLock<Selection>,
    prompt: P,
    active: C,
}

impl<P, C> core::fmt::Debug for LocalSigner<P, C> {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("LocalSigner").finish_non_exhaustive()
    }
}

impl<P, C> LocalSigner<P, C> {
    /// The prompt must return only the PIN entered for this exact request.
    pub const fn new(prompt: P, active: C) -> Self {
        Self {
            selected: OnceLock::new(),
            prompt,
            active,
        }
    }
}

impl<P, C> SigningBackend for LocalSigner<P, C>
where
    P: Fn(&SignRequest<'_>) -> Option<UnvalidatedSecret> + Send + Sync,
    C: Fn() -> bool + Send + Sync,
{
    fn certificate_chain(&self, purpose: SignPurpose) -> Vec<OwnedCert> {
        if !(self.active)() {
            return Vec::new();
        }
        let Some((selected, issuers)) = Selection::discover(purpose) else {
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
        let operation = operation(request).ok_or_else(unavailable)?;
        let secret = (self.prompt)(request).ok_or_else(refused)?;
        if !(self.active)() || !selected.current() {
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
                let key = match selected.purpose {
                    SignPurpose::Authentication => {
                        let pin = Pin1::reconstruct(secret).map_err(|_| refused())?;
                        if !matches!(
                            tx.verify_pin1_with_scheme(scheme, pin),
                            Ok(VerifyOutcome::Ok)
                        ) {
                            return Err(refused());
                        }
                        tx.authentication_key(profile)
                    }
                    SignPurpose::Qualified => {
                        let pin = Pin2::reconstruct(secret).map_err(|_| refused())?;
                        tx.unlock_qualified_key(profile, pin)
                            .map_err(|_| refused())?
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
        request.verify(UnvalidatedSignature::new(&signature.into_bytes()))
    }
}
