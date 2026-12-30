// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Windows card registration and recovery of a missing authentication link.
//!
//! The watcher discovers documents through Core. Only a gap needs a silent,
//! reader-qualified KSP query. Never enumerate the provider's certificate
//! store here, since that also requests the qualified signing container.

#[cfg(windows)]
use crate::card_certificates::{CardCertificate, ReaderName};

/// The Card Module's file name, as a card's registration names it
/// (`refineid-minidriver` `card_registrations`).
const CARD_MODULE_FILE: &str = "refineid_minidriver.dll";
/// The separator of a registration's path.
const PATH_SEPARATOR: char = '\\';

/// Whether a registration's card module value `value` names the Card
/// Module: its file name, bare or at the end of a path, in any case.
#[must_use]
pub fn names_card_module(value: &str) -> bool {
    value
        .rsplit(PATH_SEPARATOR)
        .next()
        .is_some_and(|file| file.trim().eq_ignore_ascii_case(CARD_MODULE_FILE))
}

/// The name the Smart Card Key Storage Provider opens a key container on a
/// reader by: `\\.\<reader>\<container>` (Microsoft, "Smart Card Key
/// Storage Provider", fully qualified container names).
fn qualified_container(reader: &str, container: &str) -> String {
    format!(r"\\.\{reader}\{container}")
}

#[cfg(windows)]
pub use crate::card_propagation::ReturningCard;
#[cfg(windows)]
pub(crate) use windows_reading::authentication;
#[cfg(windows)]
pub use windows_reading::{AuthenticationKey, KeyOpenError, uses_windows_key};
#[cfg(windows)]
mod windows_reading {
    use refineid_pcsc::{CardInsertion, PcscBackend};
    use windows_sys::Win32::Foundation::S_OK;
    use windows_sys::Win32::Security::Cryptography::{
        MS_SMART_CARD_KEY_STORAGE_PROVIDER, NCRYPT_CERTIFICATE_PROPERTY, NCRYPT_HANDLE,
        NCRYPT_READER_PROPERTY, NCRYPT_SILENT_FLAG, NCryptFreeObject, NCryptGetProperty,
        NCryptOpenKey, NCryptOpenStorageProvider,
    };

    use super::{CardCertificate, ReaderName, qualified_container};
    use crate::card_certificates::{FINEID_AUTHENTICATION_CONTAINER, KSP, is_fineid_entry};
    use crate::win_store::CertStore;

    /// No legacy key specification: the provider finds the key by its name.
    const NO_LEGACY_KEY_SPEC: u32 = 0;
    const NO_FLAGS: u32 = 0;

    // Microsoft Smart Card KSP retains the silent context on the key.
    // Even NCryptSignHash without NCRYPT_SILENT_FLAG then fails with
    // NTE_SILENT_CONTEXT. Never reuse a discovery key for authentication.
    #[derive(Clone, Copy)]
    enum KeyUse {
        Discovery,
        Authentication,
    }

    impl KeyUse {
        const fn open_flags(self) -> u32 {
            match self {
                Self::Discovery => NCRYPT_SILENT_FLAG,
                Self::Authentication => NO_FLAGS,
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn only_a_signing_request_may_open_an_interactive_key() {
        assert_eq!(KeyUse::Discovery.open_flags(), NCRYPT_SILENT_FLAG);
        assert_eq!(KeyUse::Authentication.open_flags(), NO_FLAGS);
    }

    pub fn authentication(reader: &ReaderName) -> Option<CardCertificate> {
        use refineid_dev_errors::insertion::{Stage, mark};
        let name = qualified_container(reader.as_str()?, FINEID_AUTHENTICATION_CONTAINER);
        mark(Stage::Provider);
        let provider = Handle::provider()?;
        let encoded = provider
            .open(&name, KeyUse::Discovery)
            .ok()?
            .property(NCRYPT_CERTIFICATE_PROPERTY)
            .ok()?;
        if !is_fineid_entry(KSP, FINEID_AUTHENTICATION_CONTAINER, &encoded) {
            return None;
        }
        leaf(&encoded)
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(core::iter::once(0)).collect()
    }

    /// A key storage provider object, freed on drop.
    struct Handle(NCRYPT_HANDLE);

    impl Handle {
        /// The Microsoft Smart Card Key Storage Provider.
        fn provider() -> Option<Self> {
            let mut handle = 0;
            // SAFETY: the provider name is a static NUL-terminated string and
            // `handle` receives the provider.
            let status = unsafe {
                NCryptOpenStorageProvider(
                    &raw mut handle,
                    MS_SMART_CARD_KEY_STORAGE_PROVIDER,
                    NO_FLAGS,
                )
            };
            (status == S_OK).then_some(Self(handle))
        }

        fn open(&self, name: &str, purpose: KeyUse) -> Result<Self, KeyOpenError> {
            let name = wide(name);
            let mut key = 0;
            // SAFETY: the provider is open, `name` is NUL-terminated for the
            // call and `key` receives the key.
            let status = unsafe {
                NCryptOpenKey(
                    self.0,
                    &raw mut key,
                    name.as_ptr(),
                    NO_LEGACY_KEY_SPEC,
                    purpose.open_flags(),
                )
            };
            if status != S_OK {
                return Err(KeyOpenError::Native(status));
            }
            Ok(Self(key))
        }

        fn property(&self, property: windows_sys::core::PCWSTR) -> Result<Vec<u8>, KeyOpenError> {
            let mut size = 0u32;
            // SAFETY: a size query on the open key with no output buffer.
            let status = unsafe {
                NCryptGetProperty(
                    self.0,
                    property,
                    core::ptr::null_mut(),
                    0,
                    &raw mut size,
                    NCRYPT_SILENT_FLAG,
                )
            };
            if status != S_OK {
                return Err(KeyOpenError::Native(status));
            }
            if size == 0 {
                return Err(KeyOpenError::Unavailable);
            }
            let mut value = Vec::new();
            value
                .try_reserve_exact(size as usize)
                .map_err(|_| KeyOpenError::Unavailable)?;
            value.resize(size as usize, 0u8);
            // SAFETY: `value` holds `size` bytes.
            let status = unsafe {
                NCryptGetProperty(
                    self.0,
                    property,
                    value.as_mut_ptr(),
                    size,
                    &raw mut size,
                    NCRYPT_SILENT_FLAG,
                )
            };
            if status != S_OK {
                return Err(KeyOpenError::Native(status));
            }
            if size as usize != value.len() {
                return Err(KeyOpenError::Unavailable);
            }
            Ok(value)
        }
    }

    fn leaf(der: &[u8]) -> Option<CardCertificate> {
        let leaf = CardCertificate::from_der(der).ok()?;
        (!leaf.declares_ca()).then_some(leaf)
    }

    // A component must survive both C string termination and KSP path parsing.
    const WIDE_TERMINATOR: char = '\0';

    fn component(name: &str) -> bool {
        !name.is_empty() && !name.contains(['\\', WIDE_TERMINATOR])
    }

    fn matches_reader(actual: &[u8], reader: &str) -> bool {
        let (units, remainder) = actual.as_chunks::<{ size_of::<u16>() }>();
        remainder.is_empty()
            && component(reader)
            && units
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .eq(reader.encode_utf16().chain([0]))
    }

    #[cfg(test)]
    #[test]
    fn only_a_complete_reader_component_matches() {
        let name = "Reader Å";
        let mut bytes: Vec<_> = wide(name).into_iter().flat_map(u16::to_le_bytes).collect();
        assert!(matches_reader(&bytes, name));
        assert!(!matches_reader(&bytes, "Reader"));
        assert!(!matches_reader(
            &bytes,
            &format!("{name}{WIDE_TERMINATOR}other")
        ));
        assert!(!component("Reader\\Other"));
        assert!(!component(""));
        bytes.pop();
        assert!(!matches_reader(&bytes, name));
    }

    /// A key for a user-requested signature. Drop the key before its provider.
    pub struct AuthenticationKey {
        key: Handle,
        _provider: Handle,
    }

    impl std::fmt::Debug for AuthenticationKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("AuthenticationKey")
        }
    }

    enum ContainerLink {
        Unlinked,
        Unavailable,
        Windows(String),
    }

    /// Keep a failed store lookup from switching authentication to a browser PIN.
    #[must_use]
    pub fn uses_windows_key(expected: &CardCertificate) -> bool {
        !matches!(linked_container(expected), ContainerLink::Unlinked)
    }

    fn on_reader<'a>(reader: &str, name: &'a str) -> Option<&'a str> {
        let container = if let Some(path) = name.strip_prefix(r"\\.\") {
            let (slot, container) = path.split_once('\\')?;
            if slot != reader {
                return None;
            }
            container
        } else {
            name
        };
        component(container).then_some(container)
    }

    #[cfg(test)]
    #[test]
    fn qualified_link_cannot_select_another_reader() {
        assert_eq!(on_reader("A", r"\\.\A\key"), Some("key"));
        assert_eq!(on_reader("A", "key"), Some("key"));
        assert_eq!(on_reader("B", r"\\.\A\key"), None);
        assert_eq!(on_reader("A", r"\\.\A\key\other"), None);
        assert_eq!(on_reader("A", ""), None);
    }

    fn linked_container(expected: &CardCertificate) -> ContainerLink {
        let Ok(store) = CertStore::open_current_user("MY") else {
            return ContainerLink::Unavailable;
        };
        store
            .try_for_each(|context| {
                if let Some((provider, name)) = context.key_provider_info()
                    && provider == KSP
                    && CardCertificate::from_der(context.encoded_der())
                        .is_ok_and(|candidate| candidate == *expected)
                {
                    return Err(name);
                }
                Ok(())
            })
            .map_or_else(ContainerLink::Windows, |()| ContainerLink::Unlinked)
    }

    /// Failure opening or using a selected native authentication key.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum KeyOpenError {
        /// The selected card, key or reader changed.
        Changed,
        /// Provider or key metadata unavailable.
        Unavailable,
        /// Preserve cancellation and other KSP outcomes.
        Native(windows_sys::core::HRESULT),
    }

    impl AuthenticationKey {
        /// Select the fixed FINEID authentication container on this reader.
        ///
        /// # Errors
        /// Requires a live insertion and the selected certificate on both opens.
        pub fn fineid(
            source: &CardInsertion,
            expected: &CardCertificate,
        ) -> Result<Self, KeyOpenError> {
            Self::open(source, FINEID_AUTHENTICATION_CONTAINER, expected)
        }

        /// Resolve the selected directory identity through its Windows link.
        ///
        /// # Errors
        /// Reject a missing link, provider error or mismatched selection.
        pub fn directory(
            source: &CardInsertion,
            expected: &CardCertificate,
        ) -> Result<Self, KeyOpenError> {
            let ContainerLink::Windows(name) = linked_container(expected) else {
                return Err(KeyOpenError::Unavailable);
            };
            let container =
                on_reader(source.reader().as_str(), &name).ok_or(KeyOpenError::Changed)?;
            Self::open(source, container, expected)
        }

        fn open(
            source: &CardInsertion,
            container: &str,
            expected: &CardCertificate,
        ) -> Result<Self, KeyOpenError> {
            let reader = source.reader().as_str();
            if !component(reader) {
                return Err(KeyOpenError::Changed);
            }
            let provider = Handle::provider().ok_or(KeyOpenError::Unavailable)?;
            let name = qualified_container(reader, container);
            let verified = |purpose| {
                let key = provider.open(&name, purpose)?;
                let actual = key.property(NCRYPT_READER_PROPERTY)?;
                let certificate = key.property(NCRYPT_CERTIFICATE_PROPERTY)?;
                if !matches_reader(&actual, reader) || leaf(&certificate).as_ref() != Some(expected)
                {
                    return Err(KeyOpenError::Changed);
                }
                Ok(key)
            };
            // Closing the discovery key can itself change reader state.
            // Check both sides of the interactive open, even on provider error.
            let ensure_current = || match source.events_unchanged(&PcscBackend) {
                Ok(true) => Ok(()),
                _ => Err(KeyOpenError::Changed),
            };
            drop(verified(KeyUse::Discovery)?);
            ensure_current()?;
            let opened = verified(KeyUse::Authentication);
            ensure_current()?;
            let key = opened?;
            Ok(Self {
                key,
                _provider: provider,
            })
        }

        /// Borrow the native key for one synchronous CNG operation.
        /// The caller must neither close the handle nor retain it after drop.
        #[must_use]
        pub(crate) const fn handle(&self) -> NCRYPT_HANDLE {
            self.key.0
        }
    }

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful open and is freed
            // once.
            let _ = unsafe { NCryptFreeObject(self.0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::card_certificates::{FINEID_AUTHENTICATION_CONTAINER, FINEID_QUALIFIED_CONTAINER};

    #[test]
    fn the_module_is_named_bare_or_at_the_end_of_a_path_in_any_case() {
        assert!(names_card_module("refineid_minidriver.dll"));
        assert!(names_card_module("REFINEID_MINIDRIVER.DLL"));
        assert!(names_card_module(
            r"C:\Windows\System32\refineid_minidriver.dll"
        ));
        assert!(!names_card_module("othervendor_minidriver.dll"));
        assert!(!names_card_module(r"C:\refineid_minidriver.dll\other.dll"));
    }

    #[test]
    fn a_container_is_opened_on_its_reader() {
        let reader = "Synthetic Reader 0";
        assert_eq!(
            qualified_container(reader, FINEID_QUALIFIED_CONTAINER),
            format!(r"\\.\Synthetic Reader 0\{FINEID_QUALIFIED_CONTAINER}")
        );
        assert!(
            qualified_container(reader, FINEID_AUTHENTICATION_CONTAINER)
                .ends_with(FINEID_AUTHENTICATION_CONTAINER)
        );
    }
}
