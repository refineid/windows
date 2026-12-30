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
    read_can,
};
use windows_sys::Win32::{
    Foundation::{
        NTE_USER_CANCELLED, S_OK, SCARD_E_CANCELLED, SCARD_E_NO_SMARTCARD,
        SCARD_W_CANCELLED_BY_USER, SCARD_W_CHV_BLOCKED, SCARD_W_REMOVED_CARD, SCARD_W_WRONG_CHV,
    },
    Security::Cryptography::{
        BCRYPT_PKCS1_PADDING_INFO, BCRYPT_PSS_PADDING_INFO, BCRYPT_SHA256_ALGORITHM,
        NCRYPT_PAD_PKCS1_FLAG, NCRYPT_PAD_PSS_FLAG, NCryptSignHash,
    },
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
        .map_err(|error| match error {
            KeyOpenError::Changed => ProviderError::Removed,
            KeyOpenError::Native(status) => native_error(status),
            KeyOpenError::Unavailable => ProviderError::Failed,
        })?;
        sign_once(&key, input, output)
    }
}

const fn completed(status: i32, expected: u32, written: u32) -> Result<(), ProviderError> {
    if status == S_OK && expected == written {
        Ok(())
    } else {
        Err(native_error(status))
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

/// One interactive call. The PKCS#11 length query never reaches this boundary.
/// CNG returns big-endian RSA or raw P-384 r || s in PKCS#11 order.
#[allow(
    unsafe_code,
    reason = "bounded call to the Microsoft NCryptSignHash ABI"
)]
fn sign_once(
    key: &AuthenticationKey,
    input: &PlatformDigest,
    output: &mut [u8],
) -> Result<(), ProviderError> {
    const NO_PADDING_FLAGS: u32 = 0;
    let pkcs1 = BCRYPT_PKCS1_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
    };
    let pss = BCRYPT_PSS_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
        cbSalt: u32::try_from(refineid_digest::SHA256_LEN).map_err(|_| ProviderError::Failed)?,
    };
    let (digest, padding, flags) = match input {
        PlatformDigest::RsaSha256(hash) => (
            hash.as_bytes().as_slice(),
            std::ptr::from_ref(&pkcs1).cast(),
            NCRYPT_PAD_PKCS1_FLAG,
        ),
        PlatformDigest::RsaPssSha256(hash) => (
            hash.as_bytes().as_slice(),
            std::ptr::from_ref(&pss).cast(),
            NCRYPT_PAD_PSS_FLAG,
        ),
        PlatformDigest::EcdsaP384(hash) => (
            hash.as_bytes().as_slice(),
            std::ptr::null(),
            NO_PADDING_FLAGS,
        ),
    };
    let digest_len = u32::try_from(digest.len()).map_err(|_| ProviderError::Failed)?;
    let size = u32::try_from(output.len()).map_err(|_| ProviderError::Failed)?;
    let mut used = 0;
    // SAFETY: the live verified key, selected padding record and both buffers
    // outlive this synchronous call. The supplied sizes are exact.
    let status = unsafe {
        NCryptSignHash(
            key.handle(),
            padding,
            digest.as_ptr(),
            digest_len,
            output.as_mut_ptr(),
            size,
            &raw mut used,
            flags,
        )
    };
    completed(status, size, used)
}

#[cfg(test)]
mod tests {
    use super::{
        NTE_USER_CANCELLED, ProviderError, S_OK, SCARD_W_CANCELLED_BY_USER, SCARD_W_CHV_BLOCKED,
        SCARD_W_REMOVED_CARD, SCARD_W_WRONG_CHV, completed,
    };
    #[test]
    fn only_a_complete_native_signature_succeeds() {
        const WIDTH: u32 = 96;
        assert_eq!(completed(S_OK, WIDTH, WIDTH), Ok(()));
        assert_eq!(
            completed(S_OK, WIDTH, WIDTH - 1),
            Err(ProviderError::Failed)
        );
        for (code, reason) in [
            (NTE_USER_CANCELLED, ProviderError::Cancelled),
            (SCARD_W_CANCELLED_BY_USER, ProviderError::Cancelled),
            (SCARD_W_REMOVED_CARD, ProviderError::Removed),
            (SCARD_W_WRONG_CHV, ProviderError::Incorrect),
            (SCARD_W_CHV_BLOCKED, ProviderError::Locked),
        ] {
            assert_eq!(completed(code, WIDTH, 0), Err(reason));
        }
    }
}
