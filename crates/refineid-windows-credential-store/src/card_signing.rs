// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! One native authentication call for an already selected smart-card key.

use super::card_reading::{AuthenticationKey, KeyOpenError};
use refineid_digest::{SHA384_LEN, Sha256};
use refineid_web_eid::Origin;
use windows_sys::Win32::{
    Foundation::S_OK,
    Security::Cryptography::{
        BCRYPT_PKCS1_PADDING_INFO, BCRYPT_PSS_PADDING_INFO, BCRYPT_SHA256_ALGORITHM,
        NCRYPT_PAD_PKCS1_FLAG, NCRYPT_PAD_PSS_FLAG, NCRYPT_USE_CONTEXT_PROPERTY, NCryptSetProperty,
        NCryptSignHash,
    },
};

/// Only digests prepared by the requesting protocol. The PKCS#11
/// P-384 representative can come from several different hash functions.
#[derive(Clone, Copy)]
pub enum ProviderDigest<'a> {
    /// PKCS#1 v1.5.
    RsaSha256(&'a Sha256),
    /// RFC 8017 PSS with the SHA-256 salt width.
    RsaPssSha256(&'a Sha256),
    /// P-256 authentication.
    P256(&'a Sha256),
    /// P-384 prehash, already fitted to the curve order width.
    P384(&'a [u8; SHA384_LEN]),
}

impl std::fmt::Debug for ProviderDigest<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("ProviderDigest")
    }
}

const fn completed(status: i32, expected: u32, written: u32) -> Result<(), KeyOpenError> {
    if status != S_OK {
        Err(KeyOpenError::Native(status))
    } else if expected == 0 || expected != written {
        Err(KeyOpenError::Unavailable)
    } else {
        Ok(())
    }
}

impl AuthenticationKey {
    /// Display the Web eID site in Windows Security for this key use only.
    /// Call from a fresh single-request process with no cached PIN.
    ///
    /// # Errors
    /// Never sign if Windows refuses the context. Propagate cancellation.
    #[allow(unsafe_code, reason = "set a transient CNG key property")]
    pub fn sign_for_site(
        self,
        origin: Origin<'_>,
        input: ProviderDigest<'_>,
        output: &mut [u8],
    ) -> Result<(), KeyOpenError> {
        let context: Vec<u16> = origin.as_str().encode_utf16().chain([0]).collect();
        let bytes = u32::try_from(size_of_val(context.as_slice()))
            .map_err(|_| KeyOpenError::Unavailable)?;
        // SAFETY: the live key and NUL-terminated UTF-16 context outlive
        // both calls. The byte count includes the terminator. No persistence.
        let status = unsafe {
            NCryptSetProperty(
                self.handle(),
                NCRYPT_USE_CONTEXT_PROPERTY,
                context.as_ptr().cast(),
                bytes,
                0,
            )
        };
        if status != S_OK {
            return Err(KeyOpenError::Native(status));
        }
        self.sign_once(input, output)
    }

    /// Request one native signature, without a size query or retry.
    /// CNG returns big-endian RSA or raw ECDSA r || s.
    ///
    /// # Errors
    /// Return the provider's error or reject incomplete output.
    #[allow(
        unsafe_code,
        reason = "bounded call to the Microsoft NCryptSignHash ABI"
    )]
    pub fn sign_once(
        &self,
        input: ProviderDigest<'_>,
        output: &mut [u8],
    ) -> Result<(), KeyOpenError> {
        const NO_PADDING_FLAGS: u32 = 0;
        let pkcs1 = BCRYPT_PKCS1_PADDING_INFO {
            pszAlgId: BCRYPT_SHA256_ALGORITHM,
        };
        let pss = BCRYPT_PSS_PADDING_INFO {
            pszAlgId: BCRYPT_SHA256_ALGORITHM,
            cbSalt: u32::try_from(refineid_digest::SHA256_LEN)
                .map_err(|_| KeyOpenError::Unavailable)?,
        };
        let (digest, padding, flags) = match input {
            ProviderDigest::RsaSha256(hash) => (
                hash.as_bytes().as_slice(),
                std::ptr::from_ref(&pkcs1).cast(),
                NCRYPT_PAD_PKCS1_FLAG,
            ),
            ProviderDigest::RsaPssSha256(hash) => (
                hash.as_bytes().as_slice(),
                std::ptr::from_ref(&pss).cast(),
                NCRYPT_PAD_PSS_FLAG,
            ),
            ProviderDigest::P256(hash) => (
                hash.as_bytes().as_slice(),
                std::ptr::null(),
                NO_PADDING_FLAGS,
            ),
            ProviderDigest::P384(hash) => (hash.as_slice(), std::ptr::null(), NO_PADDING_FLAGS),
        };
        let digest_len = u32::try_from(digest.len()).map_err(|_| KeyOpenError::Unavailable)?;
        let size = u32::try_from(output.len()).map_err(|_| KeyOpenError::Unavailable)?;
        let mut used = 0;
        // SAFETY: the live verified key, selected padding record and both buffers
        // outlive this synchronous call. The supplied sizes are exact.
        let status = unsafe {
            NCryptSignHash(
                self.handle(),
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
}

#[cfg(test)]
mod tests {
    use super::{KeyOpenError, S_OK, completed};
    #[test]
    fn only_a_complete_native_signature_succeeds() {
        const WIDTH: u32 = 96;
        assert_eq!(completed(S_OK, WIDTH, WIDTH), Ok(()));
        assert_eq!(
            completed(S_OK, WIDTH, WIDTH - 1),
            Err(KeyOpenError::Unavailable)
        );
        assert_eq!(completed(S_OK, 0, 0), Err(KeyOpenError::Unavailable));
        assert_eq!(completed(-1, WIDTH, WIDTH), Err(KeyOpenError::Native(-1)));
    }
}
