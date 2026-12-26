// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Recover missing Personal entries from the Microsoft Smart Card KSP.
//! Copy only provider-linked leaves, never a CA, key material or trust.
//! Windows wins races: `CERT_STORE_ADD_NEW` cannot replace an existing entry.

use crate::card_certificates::{
    CardCertificate, FINEID_AUTHENTICATION_CONTAINER, FINEID_QUALIFIED_CONTAINER, PropagationGap,
    ProviderPair, is_fineid_entry,
};
use crate::card_reading::provider_store;
use crate::win_store::{CertStore, delete_duplicated_context, encode_wide};
use refineid_card_ops::document::CertBundle;
use refineid_dev_errors::insertion::{Stage, mark};
use windows_sys::Win32::Foundation::{
    CRYPT_E_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, GetLastError,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_STORE_ADD_NEW, CertAddCertificateContextToStore,
    CertDeleteCertificateFromStore, CertFreeCertificateContext,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_KEY_PROV_INFO_PROP_ID, CRYPT_KEY_PROV_INFO, CertCreateCertificateContext,
    CertSetCertificateContextProperty, X509_ASN_ENCODING,
};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_CONTINUE_PENDING, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS_PROCESS,
};
use windows_sys::core::w;

const KSP: &str = "Microsoft Smart Card Key Storage Provider";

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
    // SAFETY: query only. Each successful open has one close and status
    // remains writable through the call. Never start or restart the service.
    unsafe {
        let manager = OpenSCManagerW(core::ptr::null(), core::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return (Propagation::Blocked, 0);
        }
        let service = OpenServiceW(manager, w!("CertPropSvc"), SERVICE_QUERY_STATUS);
        CloseServiceHandle(manager);
        if service.is_null() {
            return (Propagation::Blocked, 0);
        }
        let mut state = SERVICE_STATUS_PROCESS::default();
        let size = u32::try_from(size_of_val(&state)).unwrap_or_default();
        let mut needed = 0;
        let ok = QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            (&raw mut state).cast(),
            size,
            &raw mut needed,
        );
        CloseServiceHandle(service);
        if ok == 0 {
            (Propagation::Blocked, 0)
        } else {
            (service_state(state.dwCurrentState), state.dwProcessId)
        }
    }
}

/// One public provider binding learned from a live pair and Core bundle.
pub struct ReturningCard {
    reader: crate::card_certificates::ReaderName,
    atr: crate::card_certificates::AnswerToReset,
    pair: ProviderPair,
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
        pair: &ProviderPair,
        bundle: &CertBundle,
    ) -> Option<Self> {
        bundle.path().complete()?;
        if reading.card_events == 0 || &pair.authentication != bundle.certificate() {
            return None;
        }
        Some(Self {
            reader: reading.name.clone(),
            atr: reading.card.clone()?,
            pair: pair.clone(),
            id: crate::card_certificates::CardId::of_authentication_certificate(
                &pair.authentication.to_der(),
            ),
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
        let (cas, expires) = CardCas::revalidate(&self.pair.authentication, &self.issuers)?;
        let store = CertStore::open_personal().ok()?;
        // A failed pass returns to full inventory. Only that reconciliation
        // knows which issuers the other readers still need.
        if !current() || present_card_cas(&[cas]).is_err() || !current() {
            return None;
        }
        mark(Stage::Quick);
        let mut batch = Publication {
            store: &store,
            added: Vec::new(),
        };
        if !batch.add_new(
            &self.pair.authentication,
            FINEID_AUTHENTICATION_CONTAINER,
            &mut current,
        ) || !current()
        {
            return None;
        }
        batch.commit();
        // A late propagation from the preceding card needs a prompt full
        // pass. Only normal inventory reconciliation may remove an entry.
        if !can_pause(&store, &self.pair) {
            return None;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        Some(expires.saturating_sub(now))
    }
}

/// A racing writer owns its entry. Never repair it in place or extend
/// the browser grace period for an unrelated or unlinked entry.
fn can_pause(store: &CertStore, pair: &ProviderPair) -> bool {
    let mut linked = false;
    let mut unexpected = false;
    store.for_each(|ctx| {
        let Some((provider, container)) = ctx.key_provider_info() else {
            return;
        };
        if !is_fineid_entry(&provider, &container, ctx.encoded_der()) {
            return;
        }
        let Ok(candidate) = CardCertificate::from_der(ctx.encoded_der()) else {
            unexpected = true;
            return;
        };
        if container.eq_ignore_ascii_case(FINEID_AUTHENTICATION_CONTAINER) {
            linked |= provider == KSP && candidate == pair.authentication;
            unexpected |= candidate != pair.authentication;
        } else {
            unexpected |= candidate != pair.signing;
        }
    });
    linked && !unexpected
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
        if !unchanged() {
            return false;
        }
        let Ok(destination) = CertStore::open_personal() else {
            return false;
        };
        let mut current = || propagation() == Propagation::Running && unchanged();
        if let Some(pair) = &self.pair {
            return pair.publish(&destination, leaf, &self.missing, &mut current);
        }
        let Some(source) = provider_store(&self.reader.name) else {
            return false;
        };
        copy_missing(&source, &destination, leaf, &self.missing, &mut current)
    }
}

/// Keep only references returned by successful `ADD_NEW` calls. Abort a
/// partial batch on a changed insertion or policy, never delete by name.
struct Publication<'a> {
    store: &'a CertStore,
    added: Vec<core::ptr::NonNull<CERT_CONTEXT>>,
}

impl Publication<'_> {
    fn add_new(
        &mut self,
        certificate: &CardCertificate,
        container: &str,
        unchanged: &mut impl FnMut() -> bool,
    ) -> bool {
        // Copy no provider parameters, handles or auxiliary properties.
        let der = certificate.to_der();
        let Ok(size) = u32::try_from(der.len()) else {
            return false;
        };
        let mut name = encode_wide(container);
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
                self.store.as_raw(),
                context,
                CERT_STORE_ADD_NEW,
                &raw mut added,
            );
            let error = GetLastError();
            CertFreeCertificateContext(context);
            (inserted, error)
        };
        if inserted == 0 {
            return error == CRYPT_E_EXISTS.cast_unsigned();
        }
        let Some(added) = core::ptr::NonNull::new(added) else {
            return false;
        };
        mark(if container == FINEID_AUTHENTICATION_CONTAINER {
            Stage::AuthAdded
        } else {
            Stage::SigningAdded
        });
        self.added.push(added);
        true
    }

    fn commit(mut self) {
        for context in self.added.drain(..) {
            // SAFETY: release our reference, retaining the store's copy.
            unsafe {
                CertFreeCertificateContext(context.as_ptr());
            }
        }
    }
}

impl Drop for Publication<'_> {
    fn drop(&mut self) {
        for context in self.added.drain(..) {
            // SAFETY: first try a duplicate, retaining the exact original for
            // one retry on failure. Never look up a replacement by identity.
            unsafe {
                if delete_duplicated_context(context.as_ptr()).is_ok() {
                    CertFreeCertificateContext(context.as_ptr());
                } else {
                    CertDeleteCertificateFromStore(context.as_ptr());
                }
            }
        }
    }
}

pub fn copy_missing(
    source: &CertStore,
    destination: &CertStore,
    leaf: &CardCertificate,
    missing: &[CardCertificate],
    unchanged: &mut impl FnMut() -> bool,
) -> bool {
    let Ok(signing) = matching_signing(source, leaf) else {
        return false;
    };
    publish(destination, leaf, signing.as_ref(), missing, unchanged)
}

impl ProviderPair {
    pub(crate) fn matching(source: &CertStore, leaf: &CardCertificate) -> Option<Self> {
        let signing = matching_signing(source, leaf).ok()??;
        Some(Self {
            authentication: leaf.clone(),
            signing,
        })
    }

    pub(crate) fn publish(
        &self,
        destination: &CertStore,
        leaf: &CardCertificate,
        missing: &[CardCertificate],
        unchanged: &mut impl FnMut() -> bool,
    ) -> bool {
        &self.authentication == leaf
            && publish(destination, leaf, Some(&self.signing), missing, unchanged)
    }
}

/// Even when only signing is missing, require a unique authentication
/// certificate matching the ready identity on the same insertion.
fn matching_signing(
    source: &CertStore,
    leaf: &CardCertificate,
) -> Result<Option<CardCertificate>, ()> {
    let mut auth = None;
    let mut signing = None;
    let result = source.try_for_each(|ctx| {
        let Some((provider, container)) = ctx.key_provider_info() else {
            return Ok(());
        };
        if provider != KSP || !is_fineid_entry(&provider, &container, ctx.encoded_der()) {
            return Ok(());
        }
        let cert = CardCertificate::from_der(ctx.encoded_der()).map_err(|_| ())?;
        let slot = if container.eq_ignore_ascii_case(FINEID_AUTHENTICATION_CONTAINER) {
            &mut auth
        } else {
            &mut signing
        };
        if cert.declares_ca() || slot.replace(cert).is_some() {
            return Err(());
        }
        Ok(())
    });
    result?;
    if auth.as_ref() != Some(leaf) || signing.as_ref() == Some(leaf) {
        return Err(());
    }
    Ok(signing)
}

fn publish(
    destination: &CertStore,
    leaf: &CardCertificate,
    signing: Option<&CardCertificate>,
    missing: &[CardCertificate],
    unchanged: &mut impl FnMut() -> bool,
) -> bool {
    if missing
        .iter()
        .any(|cert| cert != leaf && Some(cert) != signing)
    {
        return false;
    }

    let mut publication = Publication {
        store: destination,
        added: Vec::new(),
    };
    for cert in missing {
        let container = if cert == leaf {
            FINEID_AUTHENTICATION_CONTAINER
        } else {
            FINEID_QUALIFIED_CONTAINER
        };
        if !publication.add_new(cert, container, unchanged) || !unchanged() {
            return false;
        }
    }
    if !unchanged() {
        return false;
    }
    publication.commit();
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

    #[test]
    #[ignore = "requires a Windows contact reader with an activated FINEID card"]
    fn recover_inserted_card_into_isolated_store() {
        use crate::card_certificates::ReaderName;
        const AUTH_AND_SIGNING: usize = 2;
        const IDEMPOTENCE_PASSES: usize = 2;
        let reader = ReaderName::try_from(std::env::var("REFINEID_TEST_READER").expect("reader"))
            .expect("reader name");
        assert_eq!(
            propagation(),
            Propagation::Running,
            "Windows propagation must be active"
        );
        let from_card = provider_store(&reader).expect("reader-scoped provider store");
        let mut leaves = Vec::new();
        let mut auth = None;
        from_card.for_each(|ctx| {
            let Some((provider, container)) = ctx.key_provider_info() else {
                return;
            };
            if !is_fineid_entry(&provider, &container, ctx.encoded_der()) {
                return;
            }
            let cert =
                CardCertificate::from_der(ctx.encoded_der()).expect("valid card certificate");
            if container.eq_ignore_ascii_case(FINEID_AUTHENTICATION_CONTAINER) {
                auth = Some(cert.clone());
            } else {
                assert!(container.eq_ignore_ascii_case(FINEID_QUALIFIED_CONTAINER));
            }
            leaves.push(cert);
        });
        let leaf = auth.expect("authentication certificate");
        assert_eq!(leaves.len(), AUTH_AND_SIGNING);
        let empty = CertStore::open_memory().expect("private store");
        let pair = ProviderPair::matching(&from_card, &leaf).expect("ready pair");
        drop(from_card);
        for _ in 0..IDEMPOTENCE_PASSES {
            assert!(pair.publish(&empty, &leaf, &leaves, &mut || true));
        }
        let mut found = 0;
        empty.for_each(|ctx| {
            let (provider, container) = ctx.key_provider_info().expect("copied key link");
            let cert = CardCertificate::from_der(ctx.encoded_der()).expect("valid copy");
            assert!(leaves.contains(&cert));
            assert!(is_fineid_entry(&provider, &container, ctx.encoded_der()));
            assert_eq!(
                cert == leaf,
                container.eq_ignore_ascii_case(FINEID_AUTHENTICATION_CONTAINER)
            );
            found += 1;
        });
        assert_eq!(found, leaves.len());
        assert!(empty.close_checked());
    }

    #[test]
    fn only_a_matching_authentication_link_permits_the_browser_pause() {
        use crate::card_certificates::sample_leaf;
        let store = CertStore::open_memory().expect("private store");
        let leaf = sample_leaf("auth");
        let other = sample_leaf("other");
        let pair = ProviderPair {
            authentication: leaf.clone(),
            signing: other.clone(),
        };
        assert!(!can_pause(&store, &pair));
        let mut batch = Publication {
            store: &store,
            added: Vec::new(),
        };
        assert!(batch.add_new(&leaf, FINEID_AUTHENTICATION_CONTAINER, &mut || true));
        assert!(batch.add_new(&other, FINEID_QUALIFIED_CONTAINER, &mut || true));
        assert!(can_pause(&store, &pair));
        assert!(batch.add_new(
            &sample_leaf("absent"),
            FINEID_AUTHENTICATION_CONTAINER,
            &mut || true
        ));
        assert!(!can_pause(&store, &pair));
        drop(batch);
        assert!(!can_pause(&store, &pair));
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
