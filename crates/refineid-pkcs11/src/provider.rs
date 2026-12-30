// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local Windows authentication. Never acquire a software key or a RAPP key.
//! The selected card, leaf and mechanism come from Core's registry.

use refineid_atr::{
    Atr,
    fineid::{CitizenNfc, FineidCardModel},
};
use refineid_cms::x509::OwnedCert;
use refineid_pace::Can;
use refineid_pkcs11::platform::{
    PlatformCard, PlatformDigest, PlatformKey, PlatformProvider, ProviderError,
};
use refineid_windows_credential_store::{
    card_reading::{AuthenticationKey, KeyOpenError, uses_windows_key},
    card_signing::ProviderDigest,
    read_can,
};
use windows_sys::Win32::Foundation::{
    NTE_USER_CANCELLED, SCARD_E_CANCELLED, SCARD_E_NO_SMARTCARD, SCARD_W_CANCELLED_BY_USER,
    SCARD_W_CHV_BLOCKED, SCARD_W_REMOVED_CARD, SCARD_W_WRONG_CHV,
};

struct SmartCard;

pub fn install() {
    refineid_pkcs11::platform::install(&SmartCard);
}

impl PlatformProvider for SmartCard {
    fn handles(&self, atr: &Atr, card: PlatformCard, leaf: &OwnedCert) -> bool {
        match card {
            PlatformCard::CitizenNfc => true,
            PlatformCard::Fineid => matches!(
                FineidCardModel::from_atr(atr),
                Ok(FineidCardModel::GemaltoMultiAppV4_2
                    | FineidCardModel::ThalesMultiAppV5_0
                    | FineidCardModel::IdemiaCosmoX)
            ),
            PlatformCard::Directory => uses_windows_key(leaf),
        }
    }

    fn access_number(&self, profile: CitizenNfc) -> Option<Can> {
        read_can(&profile.pcsc_atr()).ok().flatten()
    }

    fn sign(
        &self,
        selected: &PlatformKey,
        input: &PlatformDigest,
        output: &mut [u8],
    ) -> Result<(), ProviderError> {
        let insertion = selected.insertion();
        let key = match selected.card() {
            PlatformCard::Fineid | PlatformCard::CitizenNfc => {
                AuthenticationKey::fineid(insertion, selected.certificate())
            }
            PlatformCard::Directory => {
                AuthenticationKey::directory(insertion, selected.certificate())
            }
        }
        .map_err(key_error)?;
        let digest = match input {
            PlatformDigest::RsaSha256(hash) => ProviderDigest::RsaSha256(hash),
            PlatformDigest::RsaPssSha256(hash) => ProviderDigest::RsaPssSha256(hash),
            PlatformDigest::EcdsaP384(hash) => ProviderDigest::P384(hash.as_bytes()),
        };
        key.sign_once(digest, output).map_err(key_error)
    }
}

const fn key_error(error: KeyOpenError) -> ProviderError {
    match error {
        KeyOpenError::Changed => ProviderError::Removed,
        KeyOpenError::Native(status) => native_error(status),
        KeyOpenError::Unavailable => ProviderError::Failed,
    }
}

const fn native_error(status: i32) -> ProviderError {
    match status {
        SCARD_E_CANCELLED | SCARD_W_CANCELLED_BY_USER | NTE_USER_CANCELLED => {
            ProviderError::Cancelled
        }
        SCARD_W_WRONG_CHV => ProviderError::Incorrect,
        SCARD_W_CHV_BLOCKED => ProviderError::Locked,
        SCARD_W_REMOVED_CARD | SCARD_E_NO_SMARTCARD => ProviderError::Removed,
        _ => ProviderError::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        NTE_USER_CANCELLED, ProviderError, SCARD_W_CANCELLED_BY_USER, SCARD_W_CHV_BLOCKED,
        SCARD_W_REMOVED_CARD, SCARD_W_WRONG_CHV, native_error,
    };
    #[test]
    fn native_failures_remain_distinct() {
        for (code, reason) in [
            (NTE_USER_CANCELLED, ProviderError::Cancelled),
            (SCARD_W_CANCELLED_BY_USER, ProviderError::Cancelled),
            (SCARD_W_REMOVED_CARD, ProviderError::Removed),
            (SCARD_W_WRONG_CHV, ProviderError::Incorrect),
            (SCARD_W_CHV_BLOCKED, ProviderError::Locked),
        ] {
            assert_eq!(native_error(code), reason);
        }
    }
}
