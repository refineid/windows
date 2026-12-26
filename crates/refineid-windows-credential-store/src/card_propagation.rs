// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Recover missing Personal entries from the Microsoft Smart Card KSP.
//! Copy only provider-linked leaves, never a CA, key material or trust.
//! Windows wins races: `CERT_STORE_ADD_NEW` cannot replace an existing entry.

use crate::card_certificates::{
    CardCertificate, FINEID_AUTHENTICATION_CONTAINER, PropagationGap, is_fineid_entry,
};
use crate::card_reading::provider_store;
use crate::win_store::{CertStore, delete_duplicated_context, encode_wide};
use refineid_card_ops::document::CertBundle;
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
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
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

fn propagation_running() -> bool {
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
        return false;
    }
    // SAFETY: query only. Each successful open has one close and status
    // remains writable through the call. Never start or restart the service.
    unsafe {
        let manager = OpenSCManagerW(core::ptr::null(), core::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return false;
        }
        let service = OpenServiceW(manager, w!("CertPropSvc"), SERVICE_QUERY_STATUS);
        CloseServiceHandle(manager);
        if service.is_null() {
            return false;
        }
        let mut state = SERVICE_STATUS::default();
        let ok = QueryServiceStatus(service, &raw mut state);
        CloseServiceHandle(service);
        ok != 0 && state.dwCurrentState == SERVICE_RUNNING
    }
}

impl PropagationGap {
    /// Recover only from the same reader and active Core document that
    /// survived the watcher's propagation grace period. False requests a
    /// fresh inventory. Service policy is never changed.
    #[must_use]
    pub fn recover(&self, bundle: &CertBundle, mut unchanged: impl FnMut() -> bool) -> bool {
        if !propagation_running() {
            return true;
        }
        if !unchanged() {
            return false;
        }
        let Some(source) = provider_store(&self.reader.name) else {
            return false;
        };
        let Ok(destination) = CertStore::open_personal() else {
            return false;
        };
        copy_missing(
            &source,
            &destination,
            bundle.certificate(),
            &self.missing,
            &mut || propagation_running() && unchanged(),
        )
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
    // Even when only a signing entry is missing, bind the provider's
    // snapshot to Core's ready authentication identity for this insertion.
    use crate::card_certificates::FINEID_QUALIFIED_CONTAINER;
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
    if result.is_err()
        || auth.as_ref() != Some(leaf)
        || signing.as_ref() == Some(leaf)
        || missing
            .iter()
            .any(|cert| cert != leaf && Some(cert) != signing.as_ref())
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
        use crate::card_certificates::{FINEID_QUALIFIED_CONTAINER, ReaderName};
        const AUTH_AND_SIGNING: usize = 2;
        const IDEMPOTENCE_PASSES: usize = 2;
        let reader = ReaderName::new(std::env::var("REFINEID_TEST_READER").expect("reader"));
        assert!(propagation_running(), "Windows propagation must be active");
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
        let fresh = provider_store(&reader).expect("second read");
        for _ in 0..IDEMPOTENCE_PASSES {
            assert!(copy_missing(&fresh, &empty, &leaf, &leaves, &mut || true));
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
