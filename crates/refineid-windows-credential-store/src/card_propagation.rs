// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Recover a missing Personal authentication entry from the Microsoft Smart Card KSP.
//! Copy only a provider-linked authentication leaf, never a CA, key material or trust.
//! Windows wins races: `CERT_STORE_ADD_NEW` cannot replace an existing entry.

use crate::card_certificates::{
    CardCertificate, FINEID_AUTHENTICATION_CONTAINER, KSP, PropagationGap, is_fineid_entry,
};
use crate::card_reading::authentication;
use crate::win_store::{CertStore, delete_duplicated_context, encode_wide};
use refineid_card_ops::document::CertBundle;
use refineid_dev_errors::insertion::{Stage, mark};
use windows_sys::Win32::Foundation::{
    CRYPT_E_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, GetLastError,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_KEY_PROV_INFO_PROP_ID, CRYPT_KEY_PROV_INFO, CertCreateCertificateContext,
    CertSetCertificateContextProperty, X509_ASN_ENCODING,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_STORE_ADD_NEW, CertAddCertificateContextToStore, CertDeleteCertificateFromStore,
    CertFreeCertificateContext,
};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::System::Services::{
    SERVICE_CONTINUE_PENDING, SERVICE_RUNNING, SERVICE_START_PENDING,
};
use windows_sys::core::w;

/// Windows SmartCard.admx. An absent value follows the enabled default.
/// Unknown values, wrong types and access failures never enable recovery.
const DWORD_SIZE: u32 = u32::BITS / u8::BITS;

const fn policy_allows(status: u32, enabled: u32, size: u32) -> bool {
    status == ERROR_FILE_NOT_FOUND
        || (status == ERROR_SUCCESS && size == DWORD_SIZE && enabled == 1)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Propagation {
    Blocked,
    Starting,
    Running,
}

const fn service_state(state: u32) -> Propagation {
    match state {
        SERVICE_RUNNING => Propagation::Running,
        SERVICE_START_PENDING | SERVICE_CONTINUE_PENDING => Propagation::Starting,
        _ => Propagation::Blocked,
    }
}

fn propagation() -> Propagation {
    service().0
}

fn service() -> (Propagation, u32) {
    let mut enabled = 0u32;
    let mut size = DWORD_SIZE;
    // SAFETY: static, terminated names and an output DWORD of the requested type.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\Policies\\Microsoft\\Windows\\CertProp"),
            w!("CertPropEnabled"),
            RRF_RT_REG_DWORD,
            core::ptr::null_mut(),
            (&raw mut enabled).cast(),
            &raw mut size,
        )
    };
    if !policy_allows(status, enabled, size) {
        return (Propagation::Blocked, 0);
    }
    crate::card_service::propagation_status().map_or((Propagation::Blocked, 0), |state| {
        (service_state(state.dwCurrentState), state.dwProcessId)
    })
}

/// One public provider binding learned from a linked Core authentication bundle.
pub struct ReturningCard {
    reader: crate::card_certificates::ReaderName,
    atr: crate::card_certificates::AnswerToReset,
    authentication: CardCertificate,
    id: crate::card_certificates::CardId,
    issuers: refineid_card_ops::document::IssuerPath,
}

impl core::fmt::Debug for ReturningCard {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str("ReturningCard")
    }
}

impl ReturningCard {
    /// Learn only from the same complete, ready Core path and key association.
    #[must_use]
    pub fn learn(
        reading: &crate::card_certificates::ReaderReading,
        bundle: &CertBundle,
    ) -> Option<Self> {
        bundle.path().complete()?;
        let leaf = bundle.certificate();
        if reading.card_events == 0
            || leaf.declares_ca()
            || link(&CertStore::open_personal().ok()?, leaf) == Link::Unconfirmed
        {
            return None;
        }
        Some(Self {
            reader: reading.name.clone(),
            atr: reading.card.clone()?,
            authentication: leaf.clone(),
            id: crate::card_certificates::CardId::of_authentication_certificate(&leaf.to_der()),
            issuers: bundle.path().clone(),
        })
    }

    /// A successful arrival allows a short pause, bounded by the current
    /// leaf and issuer lifetimes. Failure falls through to reconciliation.
    #[must_use]
    pub fn arrive(
        &self,
        slot: &crate::card_certificates::ReaderReading,
        mut stable: impl FnMut() -> bool,
    ) -> Option<std::time::Duration> {
        use crate::card_cas::{CardCas, present_card_cas};
        use crate::card_reading::served_by_card_module;
        let (Propagation::Running, pid) = service() else {
            return None;
        };
        if slot.name != self.reader || slot.card.as_ref() != Some(&self.atr) {
            return None;
        }
        let listener =
            crate::card_arrival::Listener::open(self.reader.as_str()?, slot.card_events, pid)?;
        if !listener.wait(self.id) {
            return None;
        }
        mark(Stage::Confirmed);
        let mut current = || {
            stable()
                && service() == (Propagation::Running, pid)
                && served_by_card_module(&self.atr) == Some(true)
        };
        let (cas, expires) = CardCas::revalidate(&self.authentication, &self.issuers)?;
        let store = CertStore::open_personal().ok()?;
        // A failed pass returns to full inventory. Only that reconciliation
        // knows which issuers the other readers still need.
        if !current() || present_card_cas(&[cas]).is_err() || !current() {
            return None;
        }
        mark(Stage::Quick);
        if !add_authentication(&store, &self.authentication, &mut current) {
            return None;
        }
        // A late propagation from the preceding card needs a prompt full
        // pass. Only normal inventory reconciliation may remove an entry.
        if link(&store, &self.authentication) != Link::AuthenticationOnly {
            return None;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        Some(expires.saturating_sub(now))
    }
}

/// A confirmed authentication link is enough to learn or skip recovery.
/// Only an inventory without an unresolved signer can postpone cleanup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Link {
    Unconfirmed,
    AuthenticationOnly,
    CheckSigner,
}

fn link(store: &CertStore, leaf: &CardCertificate) -> Link {
    let mut signer = false;
    let mut linked = false;
    let mut unexpected = false;
    store.for_each(|ctx| {
        let Some((provider, container)) = ctx.key_provider_info() else {
            return;
        };
        if !is_fineid_entry(&provider, &container, ctx.encoded_der()) {
            return;
        }
        if !container.eq_ignore_ascii_case(FINEID_AUTHENTICATION_CONTAINER) {
            signer = true;
            return;
        }
        let Ok(candidate) = CardCertificate::from_der(ctx.encoded_der()) else {
            unexpected = true;
            return;
        };
        linked |= provider == KSP && &candidate == leaf;
        unexpected |= &candidate != leaf;
    });
    if !linked || unexpected {
        Link::Unconfirmed
    } else if signer {
        Link::CheckSigner
    } else {
        Link::AuthenticationOnly
    }
}

impl PropagationGap {
    /// Recover on the first stable pass, only for the same reader and
    /// eligible Core document. False requests a
    /// fresh inventory. Service policy is never changed.
    #[must_use]
    pub fn recover(&self, bundle: &CertBundle, mut unchanged: impl FnMut() -> bool) -> bool {
        let leaf = bundle.certificate();
        mark(Stage::Recovery);
        match propagation() {
            Propagation::Blocked => return true,
            Propagation::Starting => return false,
            Propagation::Running => {}
        }
        if &self.authentication != leaf || !unchanged() {
            return false;
        }
        let Ok(destination) = CertStore::open_personal() else {
            return false;
        };
        let mut current = || propagation() == Propagation::Running && unchanged();
        if link(&destination, leaf) != Link::Unconfirmed {
            return current();
        }
        let Some(link) = authentication(&self.reader.name) else {
            return false;
        };
        publish(&destination, leaf, &link, &mut current)
    }
}

/// A reader-qualified KSP query must resolve the same eligible Core leaf.
pub fn publish(
    store: &CertStore,
    leaf: &CardCertificate,
    observed: &CardCertificate,
    unchanged: &mut impl FnMut() -> bool,
) -> bool {
    leaf == observed && add_authentication(store, leaf, unchanged)
}

fn add_authentication(
    store: &CertStore,
    certificate: &CardCertificate,
    unchanged: &mut impl FnMut() -> bool,
) -> bool {
    if certificate.declares_ca() {
        return false;
    }
    // Copy no provider parameters, handles or auxiliary properties.
    let der = certificate.to_der();
    let Ok(size) = u32::try_from(der.len()) else {
        return false;
    };
    let mut name = encode_wide(FINEID_AUTHENTICATION_CONTAINER);
    let mut provider = encode_wide(KSP);
    let info = CRYPT_KEY_PROV_INFO {
        pwszContainerName: name.as_mut_ptr(),
        pwszProvName: provider.as_mut_ptr(),
        ..Default::default()
    };
    let mut added = core::ptr::null_mut();
    // SAFETY: DER and both terminated names live through the calls.
    // Windows copies the property. Release the temporary reference once.
    let (inserted, error) = unsafe {
        let context = CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), size);
        if context.is_null() {
            return false;
        }
        if CertSetCertificateContextProperty(
            context,
            CERT_KEY_PROV_INFO_PROP_ID,
            0,
            (&raw const info).cast(),
        ) == 0
            || !unchanged()
        {
            CertFreeCertificateContext(context);
            return false;
        }
        let inserted = CertAddCertificateContextToStore(
            store.as_raw(),
            context,
            CERT_STORE_ADD_NEW,
            &raw mut added,
        );
        let error = GetLastError();
        CertFreeCertificateContext(context);
        (inserted, error)
    };
    if inserted == 0 {
        return error == CRYPT_E_EXISTS.cast_unsigned() && unchanged();
    }
    let Some(added) = core::ptr::NonNull::new(added) else {
        return false;
    };
    mark(Stage::AuthAdded);
    let keep = unchanged();
    // SAFETY: release exactly our ADD_NEW reference. On a changed
    // insertion or policy roll back that context, never a racing writer.
    unsafe {
        if keep || delete_duplicated_context(added.as_ptr()).is_ok() {
            CertFreeCertificateContext(added.as_ptr());
        } else {
            CertDeleteCertificateFromStore(added.as_ptr());
        }
    }
    keep
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

    #[test]
    #[ignore = "requires a Windows contact reader with an activated FINEID card"]
    fn recover_inserted_card_into_isolated_store() {
        use crate::card_certificates::ReaderName;
        let reader = ReaderName::try_from(std::env::var("REFINEID_TEST_READER").expect("reader"))
            .expect("reader name");
        let leaf = authentication(&reader).expect("reader authentication container");
        let store = CertStore::open_memory().expect("private store");
        assert!(add_authentication(&store, &leaf, &mut || true));
        assert!(add_authentication(&store, &leaf, &mut || true));
        assert_eq!(link(&store, &leaf), Link::AuthenticationOnly);
        let mut count = 0;
        store.for_each(|ctx| {
            let (provider, container) = ctx.key_provider_info().expect("key link");
            assert_eq!(provider, KSP);
            assert_eq!(container, FINEID_AUTHENTICATION_CONTAINER);
            count += 1;
        });
        assert_eq!(count, 1);
        assert!(store.close_checked());
    }

    #[test]
    fn a_late_signer_requires_cleanup_but_never_an_authentication_query() {
        use crate::card_certificates::{FINEID_QUALIFIED_CONTAINER, add_test_entry, sample_leaf};
        let store = CertStore::open_memory().expect("private store");
        let leaf = sample_leaf("auth");
        assert!(add_authentication(&store, &leaf, &mut || true));
        add_test_entry(
            &store,
            &sample_leaf("departed").to_der(),
            FINEID_QUALIFIED_CONTAINER,
        );
        assert_eq!(link(&store, &leaf), Link::CheckSigner);
    }

    #[test]
    fn only_a_matching_authentication_link_permits_the_browser_pause() {
        use crate::card_certificates::sample_leaf;
        let store = CertStore::open_memory().expect("private store");
        let leaf = sample_leaf("auth");
        assert_eq!(link(&store, &leaf), Link::Unconfirmed);
        assert!(add_authentication(&store, &leaf, &mut || true));
        assert_eq!(link(&store, &leaf), Link::AuthenticationOnly);
        assert!(add_authentication(
            &store,
            &sample_leaf("absent"),
            &mut || true
        ));
        assert_eq!(link(&store, &leaf), Link::Unconfirmed);
    }

    #[test]
    fn starting_service_defers_the_first_scan_while_stopped_service_blocks_writes() {
        use windows_sys::Win32::System::Services::SERVICE_STOPPED;
        assert_eq!(service_state(SERVICE_START_PENDING), Propagation::Starting);
        assert_eq!(
            service_state(SERVICE_CONTINUE_PENDING),
            Propagation::Starting
        );
        assert_eq!(service_state(SERVICE_STOPPED), Propagation::Blocked);
        assert_eq!(service_state(SERVICE_RUNNING), Propagation::Running);
    }

    #[test]
    fn only_enabled_or_unconfigured_policy_allows_recovery() {
        const UNKNOWN_POLICY: u32 = 2;
        assert!(policy_allows(ERROR_FILE_NOT_FOUND, 0, DWORD_SIZE));
        assert!(policy_allows(ERROR_SUCCESS, 1, DWORD_SIZE));
        assert!(!policy_allows(ERROR_SUCCESS, 1, DWORD_SIZE - 1));
        assert!(!policy_allows(ERROR_SUCCESS, 0, DWORD_SIZE));
        assert!(!policy_allows(ERROR_SUCCESS, UNKNOWN_POLICY, DWORD_SIZE));
        assert!(!policy_allows(ERROR_ACCESS_DENIED, 1, DWORD_SIZE));
    }
}
