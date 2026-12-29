// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The current user's personal certificate store, for browser login through
//! the phone.
//!
//! Edge, Chrome, and Schannel pick a client certificate from
//! `Cert:\CurrentUser\My` and reach its private key through the key storage
//! provider named in the certificate's key provider information. For a paired
//! phone that provider is the `RefineID` key storage provider exported by the
//! minidriver DLL, and the key name carries the pair identifier, so the
//! provider can find the pairing and sign through RAPP. This module writes
//! and removes those certificates; it never touches a private key, because
//! there is none on this computer.
//!
//! The per-user agent is the single publisher. Pairing readers and UI
//! sessions cannot withdraw a rival provider or publish a stale result.

use refineid_card_ops::document::RemoteSlotId;
use refineid_cms::x509::OwnedCert;
use refineid_rapp_core::ids::PairId;

#[cfg(windows)]
use crate::CredentialStoreError;
#[cfg(windows)]
use crate::win_store::{CertStore, KeyLink, Publication};
#[cfg(windows)]
use refineid_rapp_core::store::{PairingStore, offer_stands};

/// Key storage provider implemented by the Windows adapter.
pub const KEY_STORAGE_PROVIDER: &str = "RefineID Key Storage Provider";
/// Prefix used in CNG key names for a paired phone.
pub const BROWSER_KEY_PREFIX: &str = "rapp:";

/// Encode a pairing only at the Windows key-name boundary.
#[must_use]
pub fn browser_key_name(pair_id: PairId) -> String {
    let slot = RemoteSlotId::from_array(*pair_id.as_bytes());
    format!("{BROWSER_KEY_PREFIX}{}", slot.to_hex())
}

/// Parse exactly one remote slot identifier.
#[must_use]
pub fn browser_key_pair_id(name: &str) -> Option<PairId> {
    let slot = RemoteSlotId::parse(name.strip_prefix(BROWSER_KEY_PREFIX)?).ok()?;
    Some(PairId::from_array(*slot.as_bytes()))
}

/// An authentication certificate linked to a recognized phone key.
/// This identifies a candidate, never proof of current presence.
#[derive(Clone, PartialEq, Eq)]
pub struct BrowserEntry {
    pair_id: PairId,
    certificate: OwnedCert,
}

impl core::fmt::Debug for BrowserEntry {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str("BrowserEntry")
    }
}

impl BrowserEntry {
    /// Transfer the validated certificate directly to the CNG adapter.
    #[must_use]
    pub fn into_parts(self) -> (PairId, OwnedCert) {
        (self.pair_id, self.certificate)
    }
}

/// A conflicting certificate remains entirely under its owner's control.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum BrowserLink {
    /// The exact certificate is linked to the requested phone.
    Linked,
    /// Another key, pairing or publisher occupies this certificate slot.
    Occupied,
}

/// Publish a confirmed phone certificate without replacing a Windows link.
///
/// # Errors
///
/// Returns an error if Windows cannot create or bind the entry.
#[cfg(windows)]
pub fn install_browser_certificate(
    certificate: &OwnedCert,
    pair_id: PairId,
) -> Result<BrowserLink, CredentialStoreError> {
    publish(&CertStore::open_personal()?, certificate, pair_id)
}

#[cfg(windows)]
fn publish(
    store: &CertStore,
    certificate: &OwnedCert,
    pair_id: PairId,
) -> Result<BrowserLink, CredentialStoreError> {
    let key = KeyLink {
        provider: KEY_STORAGE_PROVIDER,
        container: &browser_key_name(pair_id),
        friendly_name: Some("RefineID (phone)"),
    };
    Ok(match store.add_linked(certificate, &key, &mut || true)? {
        Publication::Added | Publication::AlreadyLinked => BrowserLink::Linked,
        Publication::Occupied | Publication::Interrupted => BrowserLink::Occupied,
    })
}

/// Remove only entries with both our KSP and a valid phone key.
///
/// # Errors
///
/// Returns the store error if an entry cannot be removed.
#[cfg(windows)]
pub fn remove_browser_certificates() -> Result<usize, CredentialStoreError> {
    withdraw(&CertStore::open_personal()?)
}

#[cfg(windows)]
fn owner(context: crate::win_store::CertContext<'_>) -> Option<PairId> {
    let (provider, name) = context.key_provider_info()?;
    if provider != KEY_STORAGE_PROVIDER {
        return None;
    }
    browser_key_pair_id(&name)
}

#[cfg(windows)]
fn withdraw(store: &CertStore) -> Result<usize, CredentialStoreError> {
    let mut removed = 0;
    store.try_for_each(|context| {
        if owner(context).is_some() {
            context.delete_duplicated()?;
            removed += 1;
        }
        Ok::<(), CredentialStoreError>(())
    })?;
    Ok(removed)
}

#[cfg(windows)]
fn listed(store: &CertStore) -> Vec<BrowserEntry> {
    let mut entries = Vec::new();
    store.for_each(|ctx| {
        if let Some(pair_id) = owner(ctx)
            && let Ok(certificate) = OwnedCert::from_der(ctx.encoded_der())
            && !certificate.declares_ca()
        {
            entries.push(BrowserEntry {
                pair_id,
                certificate,
            });
        }
    });
    entries
}

/// Phone entries for CNG enumeration. No entry grants permission to sign.
#[cfg(windows)]
#[must_use]
pub fn browser_entries() -> Vec<BrowserEntry> {
    match CertStore::open_personal() {
        Ok(store) => listed(&store),
        Err(error) => {
            refineid_dev_errors::report!(Rapp, "offered certificates not listed", error);
            Vec::new()
        }
    }
}

/// Return only a pairing's still-live offered certificate.
#[cfg(windows)]
#[must_use]
pub fn offered_phone_certificate<S: PairingStore + ?Sized>(
    store: &S,
    pair_id: PairId,
    now_ms: u64,
) -> Option<OwnedCert> {
    browser_entries()
        .into_iter()
        .find(|entry| {
            entry.pair_id == pair_id && offer_stands(store, pair_id, &entry.certificate, now_ms)
        })
        .map(|entry| entry.certificate)
}

/// No Windows certificate store on this target.
#[cfg(not(windows))]
#[must_use]
pub const fn browser_entries() -> Vec<BrowserEntry> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::test_records::PAIR;

    #[test]
    fn only_a_complete_remote_slot_is_a_phone_key() {
        let name = browser_key_name(PAIR);
        assert!(name.starts_with("rapp:"));
        assert_eq!(browser_key_pair_id(&name), Some(PAIR));
        for other in [
            "card:0001",
            "rapp:zz",
            "rapp:0001",
            "rapp:004433221100ffeeaa0011223344555z",
            "rapp:€",
        ] {
            assert_eq!(browser_key_pair_id(other), None);
        }
    }

    #[cfg(windows)]
    #[test]
    fn the_same_certificate_cannot_be_taken_from_the_local_provider() {
        use crate::card_certificates::{FINEID_AUTHENTICATION_CONTAINER, KSP, sample_leaf};
        let store = CertStore::open_memory().expect("private store");
        let leaf = sample_leaf("auth");
        let key = KeyLink {
            provider: KSP,
            container: FINEID_AUTHENTICATION_CONTAINER,
            friendly_name: None,
        };
        assert_eq!(
            store.add_linked(&leaf, &key, &mut || true).expect("add"),
            Publication::Added
        );
        assert_eq!(
            publish(&store, &leaf, PAIR).expect("occupied"),
            BrowserLink::Occupied
        );
        assert!(listed(&store).is_empty());
        assert_eq!(withdraw(&store).expect("withdraw"), 0);
        assert_eq!(
            store
                .add_linked(&leaf, &key, &mut || true)
                .expect("unchanged"),
            Publication::AlreadyLinked
        );
        assert!(store.close_checked());
    }

    #[cfg(windows)]
    #[test]
    fn phone_publication_is_idempotent_and_bound_to_its_pairing() {
        let leaf = crate::card_certificates::sample_leaf("auth");
        let store = CertStore::open_memory().expect("private store");
        let other = PairId::from_array(*b"synthetic pair 2");
        assert_eq!(
            publish(&store, &leaf, PAIR).expect("publish"),
            BrowserLink::Linked
        );
        assert_eq!(
            publish(&store, &leaf, PAIR).expect("repeat"),
            BrowserLink::Linked
        );
        assert_eq!(
            publish(&store, &leaf, other).expect("occupied"),
            BrowserLink::Occupied
        );
        let mut entries = listed(&store);
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries.pop().expect("entry").into_parts(),
            (PAIR, leaf.clone())
        );
        assert_eq!(withdraw(&store).expect("remove ours"), 1);
        assert_eq!(
            publish(&store, &leaf, other).expect("new pairing"),
            BrowserLink::Linked
        );
        assert!(store.close_checked());
    }

    #[cfg(windows)]
    #[test]
    fn interrupted_publication_rolls_back_only_its_own_link() {
        let store = CertStore::open_memory().expect("private store");
        let leaf = crate::card_certificates::sample_leaf("auth");
        let key = KeyLink {
            provider: KEY_STORAGE_PROVIDER,
            container: &browser_key_name(PAIR),
            friendly_name: None,
        };
        let mut current = true;
        assert_eq!(
            store
                .add_linked(&leaf, &key, &mut || core::mem::take(&mut current))
                .expect("lost source"),
            Publication::Interrupted
        );
        assert!(listed(&store).is_empty());
        assert_eq!(
            publish(&store, &leaf, PAIR).expect("retry"),
            BrowserLink::Linked
        );
        assert!(store.close_checked());
    }
}
