// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Read the same Calais card-module binding as the certificate watcher.
//! A card type name alone says nothing about which vendor serves it.
#![expect(unsafe_code, reason = "Read-only Win32 registry calls")]

use core::ptr::{null, null_mut};
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};

use refineid_atr::Atr;
use refineid_windows_credential_store::card_reading::names_card_module;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FALSE, MAX_PATH, TRUE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Credentials::SCARD_ATR_LENGTH;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
    REG_NOTIFY_THREAD_AGNOSTIC, RRF_RT_REG_BINARY, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW,
    RegGetValueW, RegNotifyChangeKeyValue, RegOpenKeyExW,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows_sys::core::w;

use super::Registration;

// Microsoft, Registry Element Size Limits: 255 UTF-16 units plus the NUL.
const KEY_NAME_UNITS: usize = 256;

#[derive(Debug)]
struct Calais(HKEY);

impl Drop for Calais {
    fn drop(&mut self) {
        // SAFETY: constructed only after a successful open and closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

/// A one-shot record of changes to the card database. Drop the key before
/// the event so Windows ends the subscription while both handles are live.
#[derive(Debug)]
pub struct RegistrationWatch {
    calais: Calais,
    changes: OwnedHandle,
}

impl RegistrationWatch {
    /// Subscribe before taking a reader snapshot. No thread or callback.
    #[must_use]
    pub fn observe() -> Option<Self> {
        Self::open().ok()
    }

    fn open() -> Result<Self, Registration> {
        let changes = change_event().ok_or(Registration::Unknown)?;
        let path = w!(r"SOFTWARE\Microsoft\Cryptography\Calais\SmartCards");
        let mut key = null_mut();
        // SAFETY: static NUL-terminated key path and live output storage.
        match unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &raw mut key) } {
            ERROR_FILE_NOT_FOUND => return Err(Registration::Missing),
            ERROR_SUCCESS => {}
            _ => return Err(Registration::Unknown),
        }
        let calais = Calais(key);
        let filter =
            REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_THREAD_AGNOSTIC;
        // SAFETY: both handles remain live until the watch is dropped.
        let armed = unsafe {
            RegNotifyChangeKeyValue(calais.0, TRUE, filter, changes.as_raw_handle(), TRUE)
        };
        if armed != ERROR_SUCCESS {
            return Err(Registration::Unknown);
        }
        Ok(Self { calais, changes })
    }

    /// A change stays visible for the rest of the snapshot's lifetime.
    #[must_use]
    pub fn unchanged(&self) -> bool {
        // SAFETY: poll the live manual-reset event. A failed poll is inconclusive.
        unsafe { WaitForSingleObject(self.changes.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }
}

pub fn registration(card: Option<&Atr>) -> Registration {
    let response = card.map(Atr::to_wire_bytes);
    match RegistrationWatch::open() {
        Ok(watch) => stable_scan(
            |index| watch.calais.entry(index, response.as_deref()),
            || watch.unchanged(),
        ),
        Err(status) => status,
    }
}

fn change_event() -> Option<OwnedHandle> {
    // SAFETY: unnamed event with default security, initially unsignalled.
    let event = unsafe { CreateEventW(null(), TRUE, FALSE, null()) };
    if event.is_null() {
        return None;
    }
    // SAFETY: CreateEventW transferred one valid handle to this owner.
    Some(unsafe { OwnedHandle::from_raw_handle(event) })
}

// An MSI can remove a subkey, moving an unread registration behind the
// enumeration cursor. Only report a result from an unchanged inventory.
fn stable_scan(entry: impl FnMut(u32) -> Entry, unchanged: impl FnOnce() -> bool) -> Registration {
    let result = scan(entry);
    if unchanged() {
        result
    } else {
        Registration::Unknown
    }
}

#[derive(Clone, Copy)]
enum Entry {
    RefineId,
    Other,
    Unreadable,
    End,
    Failed,
}

fn scan(mut entry: impl FnMut(u32) -> Entry) -> Registration {
    let mut absent = Registration::Missing;
    for index in 0..=u32::MAX {
        match entry(index) {
            Entry::RefineId => return Registration::Installed,
            Entry::Other => {}
            Entry::Unreadable => absent = Registration::Unknown,
            Entry::End => return absent,
            Entry::Failed => return Registration::Unknown,
        }
    }
    Registration::Unknown
}

impl Calais {
    fn entry(&self, index: u32, response: Option<&[u8]>) -> Entry {
        let mut name = [0u16; KEY_NAME_UNITS];
        let Ok(mut length) = u32::try_from(name.len()) else {
            return Entry::Failed;
        };
        // SAFETY: live key, length in UTF-16 units, no optional outputs.
        let status = unsafe {
            RegEnumKeyExW(
                self.0,
                index,
                name.as_mut_ptr(),
                &raw mut length,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        match status {
            ERROR_NO_MORE_ITEMS => return Entry::End,
            ERROR_SUCCESS if length > 0 && name.get(length as usize) == Some(&0) => {}
            _ => return Entry::Failed,
        }

        // SCARD_PROVIDER_CARD_MODULE, as authored by refineid-msi.
        let provider = w!("80000001");
        let mut path = [0u16; MAX_PATH as usize];
        let Ok(mut bytes) = u32::try_from(size_of_val(&path)) else {
            return Entry::Unreadable;
        };
        // SAFETY: the enumerated subkey and value name are NUL-terminated.
        // The output capacity is in bytes. RegGetValueW terminates REG_SZ.
        let status = unsafe {
            RegGetValueW(
                self.0,
                name.as_ptr(),
                provider,
                RRF_RT_REG_SZ,
                null_mut(),
                path.as_mut_ptr().cast(),
                &raw mut bytes,
            )
        };
        match status {
            ERROR_FILE_NOT_FOUND => return Entry::Other,
            ERROR_SUCCESS => {}
            _ => return Entry::Unreadable,
        }
        let provider = module(&path, bytes as usize);
        response.map_or(provider, |card| {
            for_card(provider, || self.matches(&name, card))
        })
    }

    fn matches(&self, name: &[u16; KEY_NAME_UNITS], card: &[u8]) -> Option<bool> {
        let mut atr = [0; SCARD_ATR_LENGTH as usize];
        let mut mask = [0; SCARD_ATR_LENGTH as usize];
        let atr = self.binary(name, PatternField::Atr, &mut atr)?;
        let mask = self.binary(name, PatternField::Mask, &mut mask)?;
        Some(AtrPattern::new(atr, mask)?.matches(card))
    }

    fn binary<'a>(
        &self,
        name: &[u16; KEY_NAME_UNITS],
        field: PatternField,
        buffer: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        let mut bytes = u32::try_from(buffer.len()).ok()?;
        let value = match field {
            PatternField::Atr => w!("ATR"),
            PatternField::Mask => w!("ATRMask"),
        };
        // SAFETY: the subkey came from RegEnumKeyExW. Both value names
        // are static and terminated. The output slice is live.
        let status = unsafe {
            RegGetValueW(
                self.0,
                name.as_ptr(),
                value,
                RRF_RT_REG_BINARY,
                null_mut(),
                buffer.as_mut_ptr().cast(),
                &raw mut bytes,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        buffer.get(..bytes as usize)
    }
}

#[derive(Clone, Copy)]
enum PatternField {
    Atr,
    Mask,
}

// An unreadable provider is relevant only when this card could match.
// Registrations for other modules need not even have an ATR pattern.
fn for_card(provider: Entry, matches: impl FnOnce() -> Option<bool>) -> Entry {
    if matches!(provider, Entry::Other) {
        return Entry::Other;
    }
    match matches() {
        Some(true) => provider,
        Some(false) => Entry::Other,
        None => Entry::Unreadable,
    }
}

// Calais stores a pattern, not necessarily a parseable ATR. Only the
// reader observation is a Core Atr. Keep binary matching at this boundary.
struct AtrPattern<'a> {
    expected: &'a [u8],
    mask: &'a [u8],
}

impl<'a> AtrPattern<'a> {
    fn new(expected: &'a [u8], mask: &'a [u8]) -> Option<Self> {
        (expected.len() == mask.len()
            && mask.iter().any(|bits| *bits != 0)
            && expected
                .iter()
                .zip(mask)
                .all(|(byte, bits)| byte & !bits == 0))
        .then_some(Self { expected, mask })
    }

    fn matches(&self, card: &[u8]) -> bool {
        card.len() == self.expected.len()
            && card
                .iter()
                .zip(self.mask)
                .zip(self.expected)
                .all(|((byte, bits), registered)| byte & bits == *registered)
    }
}

fn module(path: &[u16], bytes: usize) -> Entry {
    if !bytes.is_multiple_of(size_of::<u16>()) {
        return Entry::Unreadable;
    }
    let Some([text @ .., 0]) = path.get(..bytes / size_of::<u16>()) else {
        return Entry::Unreadable;
    };
    if text.contains(&0) {
        return Entry::Unreadable;
    }
    match String::from_utf16(text) {
        Ok(value) if value.trim().is_empty() => Entry::Unreadable,
        Ok(value) if names_card_module(&value) => Entry::RefineId,
        Ok(_) => Entry::Other,
        Err(_) => Entry::Unreadable,
    }
}

#[cfg(test)]
mod tests {
    use super::{Entry, Registration, module, scan, stable_scan};

    #[test]
    fn only_a_complete_masked_match_binds_the_card() {
        use super::AtrPattern;
        use refineid_atr::fineid::FineidCardModel;
        let atr = FineidCardModel::IdemiaCosmoX.contact_atrs().remove(0);
        let wire = atr.to_wire_bytes();
        let (last, prefix) = wire.split_last().expect("nonempty ATR");
        let mut mask = vec![u8::MAX; prefix.len()];
        mask.push(0);
        let mut expected = prefix.to_vec();
        expected.push(0);
        let pattern = AtrPattern::new(&expected, &mask).expect("pattern");
        assert!(pattern.matches(&wire));
        assert!(!pattern.matches(prefix));
        let mut changed = wire.clone();
        changed[0] ^= 1;
        assert!(!pattern.matches(&changed));
        assert!(AtrPattern::new(&expected, &mask[..prefix.len()]).is_none());
        assert!(AtrPattern::new(&[], &[]).is_none());
        assert!(AtrPattern::new(&[0], &[0]).is_none());
        // Bits outside the mask cannot be part of a canonical pattern.
        let ignored_bit = 1;
        let partial_mask = [!ignored_bit];
        assert!(AtrPattern::new(&[ignored_bit], &partial_mask).is_none());
        let partial = AtrPattern::new(&[0], &partial_mask).expect("partial mask");
        assert!(partial.matches(&[ignored_bit]));
        let mut extended = wire.clone();
        extended.push(*last);
        assert!(!pattern.matches(&extended));
    }

    #[test]
    fn unrelated_provider_errors_do_not_hide_absence() {
        use super::for_card;
        assert!(matches!(
            for_card(Entry::Unreadable, || Some(false)),
            Entry::Other
        ));
        assert!(matches!(
            for_card(Entry::Unreadable, || Some(true)),
            Entry::Unreadable
        ));
        assert!(matches!(
            for_card(Entry::RefineId, || None),
            Entry::Unreadable
        ));
    }

    #[test]
    fn stops_at_the_first_terminal_result() {
        for (last, expected) in [
            (Entry::End, Registration::Missing),
            (Entry::Failed, Registration::Unknown),
            (Entry::RefineId, Registration::Installed),
        ] {
            let entries = [Entry::Other, last];
            assert_eq!(scan(|index| entries[index as usize]), expected);
        }
    }

    #[test]
    fn a_deletion_shifting_an_unread_registration_cannot_prove_absence() {
        let mut entries = vec![Entry::Other, Entry::RefineId];
        let result = stable_scan(
            |index| {
                let item = entries.get(index as usize).copied().unwrap_or(Entry::End);
                if index == 0 {
                    entries.remove(0);
                }
                item
            },
            || false,
        );
        assert_eq!(result, Registration::Unknown);
        assert_eq!(
            stable_scan(|_| Entry::RefineId, || true),
            Registration::Installed
        );
    }

    #[test]
    fn an_unreadable_value_cannot_prove_absence_or_hide_a_later_match() {
        for (last, expected) in [
            (Entry::End, Registration::Unknown),
            (Entry::RefineId, Registration::Installed),
        ] {
            let entries = [Entry::Unreadable, last];
            assert_eq!(scan(|index| entries[index as usize]), expected);
        }
    }

    #[test]
    fn checks_the_bound_file_and_rejects_malformed_values() {
        let terminated = |value: &str| value.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut embedded = terminated("refineid_minidriver.dll");
        embedded.extend(terminated(".bak"));
        for (path, expected) in [
            (terminated(""), Registration::Unknown),
            (terminated("FINEID-other.dll"), Registration::Missing),
            (
                terminated(r"C:\Windows\System32\RefineID_Minidriver.DLL"),
                Registration::Installed,
            ),
            (embedded, Registration::Unknown),
            (
                "refineid_minidriver.dll".encode_utf16().collect(),
                Registration::Unknown,
            ),
        ] {
            let entries = [module(&path, size_of_val(path.as_slice())), Entry::End];
            assert_eq!(scan(|index| entries[index as usize]), expected);
        }
    }
}
