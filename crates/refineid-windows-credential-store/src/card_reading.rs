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
pub use windows_reading::served_by_card_module;

// A card can stay in its reader while MSI removes and rewrites Calais
// registrations. Confirm a FINEID miss across an idle installer before
// withdrawing certificates. Other cards must not stall removal in another slot.
fn binding(
    atr: &refineid_atr::Atr,
    mut lookup: impl FnMut() -> Option<bool>,
    mut idle: impl FnMut() -> bool,
) -> Option<bool> {
    use refineid_atr::fineid::{CardType, FineidCardModel};

    if lookup()? {
        return Some(true);
    }
    if !FineidCardModel::from_atr(atr)
        .is_ok_and(|model| model.card_type() != CardType::TravelDocument)
    {
        return Some(false);
    }
    if !idle() {
        return None;
    }
    let confirmed = lookup()?;
    idle().then_some(confirmed)
}

#[cfg(windows)]
mod windows_reading {
    use windows_sys::Win32::Foundation::S_OK;
    use windows_sys::Win32::Security::Credentials::{
        SCardGetCardTypeProviderNameW, SCardListCardsW,
    };
    use windows_sys::Win32::Security::Cryptography::{
        MS_SMART_CARD_KEY_STORAGE_PROVIDER, NCRYPT_CERTIFICATE_PROPERTY, NCRYPT_HANDLE,
        NCRYPT_SILENT_FLAG, NCryptFreeObject, NCryptGetProperty, NCryptOpenKey,
        NCryptOpenStorageProvider,
    };

    use super::{CardCertificate, ReaderName, names_card_module, qualified_container};
    use crate::card_certificates::{
        AnswerToReset, FINEID_AUTHENTICATION_CONTAINER, KSP, is_fineid_entry,
    };
    use crate::card_service::installer_idle;

    /// `SCARD_S_SUCCESS` (`winscard.h`): a smart card call succeeded.
    const SCARD_S_SUCCESS: i32 = 0;
    /// `SCARD_PROVIDER_CARD_MODULE` (`winscard.h`): the provider kind of a
    /// card's registration that names its card module, the `80000001`
    /// value.
    const SCARD_PROVIDER_CARD_MODULE: u32 = 0x8000_0001;
    /// Room for a card module's path, in UTF-16 units with its NUL.
    const PROVIDER_NAME_UNITS: usize = windows_sys::Win32::Foundation::MAX_PATH as usize;
    /// No legacy key specification: the provider finds the key by its name.
    const NO_LEGACY_KEY_SPEC: u32 = 0;
    const NO_FLAGS: u32 = 0;

    pub fn authentication(reader: &ReaderName) -> Option<CardCertificate> {
        use refineid_dev_errors::insertion::{Stage, mark};
        let name = qualified_container(reader.as_str()?, FINEID_AUTHENTICATION_CONTAINER);
        mark(Stage::Provider);
        Handle::provider()?.certificate(&name)
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(core::iter::once(0)).collect()
    }

    /// Whether Windows' card database gives a card with `card` as its
    /// answer to reset to the Card Module; `None` for an inconclusive lookup.
    #[must_use]
    pub fn served_by_card_module(card: &AnswerToReset) -> Option<bool> {
        let response = match card {
            AnswerToReset::Reported(response) => response,
            AnswerToReset::Missing => return Some(false),
            AnswerToReset::Malformed => return None,
        };
        super::binding(response, || lookup(response), installer_idle)
    }

    fn lookup(response: &refineid_atr::Atr) -> Option<bool> {
        let atr = response.to_wire_bytes();
        let mut units = 0u32;
        // SAFETY: a size query with no context, a readable answer to reset
        // and no output buffer.
        let status = unsafe {
            SCardListCardsW(
                0,
                atr.as_ptr(),
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
                &raw mut units,
            )
        };
        if status != SCARD_S_SUCCESS {
            return None;
        }
        let mut names = vec![0u16; units as usize];
        // SAFETY: `names` holds `units` UTF-16 units.
        let status = unsafe {
            SCardListCardsW(
                0,
                atr.as_ptr(),
                core::ptr::null(),
                0,
                names.as_mut_ptr(),
                &raw mut units,
            )
        };
        if status != SCARD_S_SUCCESS {
            return None;
        }
        let listed = names.get(..units as usize)?;
        // A later matching registration can still prove ownership. A
        // failed provider query can never prove that ownership ended.
        let mut missing = Some(false);
        for name in listed
            .split(|&unit| unit == 0)
            .filter(|name| !name.is_empty())
        {
            let name: Vec<u16> = name.iter().copied().chain(core::iter::once(0)).collect();
            let mut provider = [0u16; PROVIDER_NAME_UNITS];
            let mut length = u32::try_from(provider.len()).ok()?;
            // SAFETY: `name` is NUL-terminated and `provider` holds `length`
            // units.
            let status = unsafe {
                SCardGetCardTypeProviderNameW(
                    0,
                    name.as_ptr(),
                    SCARD_PROVIDER_CARD_MODULE,
                    provider.as_mut_ptr(),
                    &raw mut length,
                )
            };
            if status != SCARD_S_SUCCESS {
                missing = None;
                continue;
            }
            let value = provider.get(..length as usize)?;
            let value = value.strip_suffix(&[0]).unwrap_or(value);
            let Ok(path) = String::from_utf16(value) else {
                missing = None;
                continue;
            };
            if value.is_empty() || value.contains(&0) {
                missing = None;
            } else if names_card_module(&path) {
                return Some(true);
            }
        }
        missing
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

        /// The certificate of the key container this provider opens as
        /// `name`, read silently.
        fn certificate(&self, name: &str) -> Option<CardCertificate> {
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
                    NCRYPT_SILENT_FLAG,
                )
            };
            if status != S_OK {
                return None;
            }
            let key = Self(key);
            let mut size = 0u32;
            // SAFETY: a size query on the open key with no output buffer.
            let status = unsafe {
                NCryptGetProperty(
                    key.0,
                    NCRYPT_CERTIFICATE_PROPERTY,
                    core::ptr::null_mut(),
                    0,
                    &raw mut size,
                    NCRYPT_SILENT_FLAG,
                )
            };
            if status != S_OK {
                return None;
            }
            let mut certificate = vec![0u8; size as usize];
            // SAFETY: `certificate` holds `size` bytes.
            let status = unsafe {
                NCryptGetProperty(
                    key.0,
                    NCRYPT_CERTIFICATE_PROPERTY,
                    certificate.as_mut_ptr(),
                    size,
                    &raw mut size,
                    NCRYPT_SILENT_FLAG,
                )
            };
            if status != S_OK {
                return None;
            }
            let der = certificate.get(..size as usize)?;
            if !is_fineid_entry(KSP, FINEID_AUTHENTICATION_CONTAINER, der) {
                return None;
            }
            let leaf = CardCertificate::from_der(der).ok()?;
            (!leaf.declares_ca()).then_some(leaf)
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
    fn only_a_confirmed_miss_can_withdraw_a_fineid_registration() {
        use refineid_atr::fineid::FineidCardModel;

        let atr = &FineidCardModel::IdemiaCosmoX.contact_atrs()[0];
        for observations in [[false, true], [true, false], [false, false]] {
            let mut idle = observations.into_iter();
            assert_eq!(
                binding(
                    atr,
                    || Some(false),
                    || idle.next().expect("installer observation")
                ),
                None
            );
        }
        let mut results = [false, true].into_iter();
        assert_eq!(binding(atr, || results.next(), || true), Some(true));
        assert_eq!(binding(atr, || None, || true), None);
        let mut interrupted = [Some(false), None].into_iter();
        assert_eq!(binding(atr, || interrupted.next().flatten(), || true), None);
        assert_eq!(binding(atr, || Some(false), || true), Some(false));
        assert_eq!(binding(atr, || Some(true), || false), Some(true));
        let other = refineid_atr::Atr::new(refineid_atr::MINIMAL_DIRECT_ATR).expect("other card");
        assert_eq!(binding(&other, || Some(false), || false), Some(false));
    }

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
