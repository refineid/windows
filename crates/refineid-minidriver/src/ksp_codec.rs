// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Byte-level encodings the key storage provider hands to CNG, kept free of
//! Windows so the host test suite covers them.
//!
//! CNG public key blobs follow `bcrypt.h`: an `BCRYPT_ECCKEY_BLOB` header
//! (magic, coordinate length) before `X || Y`, and an `BCRYPT_RSAKEY_BLOB`
//! header (magic, bit length, exponent length, modulus length, two zero
//! prime lengths) before `e || n`. All header fields are little-endian
//! 32-bit values.
#![expect(
    clippy::redundant_pub_crate,
    reason = "This private codec module uses pub(crate) for consistency with its sibling modules"
)]

/// `BCRYPT_ECDSA_PUBLIC_P256_MAGIC` (`"ECS1"`).
const ECDSA_PUBLIC_P256_MAGIC: u32 = 0x3153_4345;
/// `BCRYPT_ECDSA_PUBLIC_P384_MAGIC` (`"ECS3"`).
const ECDSA_PUBLIC_P384_MAGIC: u32 = 0x3353_4345;
/// `BCRYPT_RSAPUBLIC_MAGIC` (`"RSA1"`).
const RSAPUBLIC_MAGIC: u32 = 0x3141_5352;

/// Bits in one byte, the step between a modulus length and its byte width.
const BITS_PER_BYTE: usize = 8;
/// Modulus length of an RSA key the `rsa_2048` signing profile covers.
const RSA_2048_MODULUS_BITS: usize = 2048;
/// Modulus length of an RSA key the `rsa_3072` signing profile covers.
const RSA_3072_MODULUS_BITS: usize = 3072;

/// The RSA modulus lengths a signing profile exists for; a certificate with
/// any other modulus is not a key this provider offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RsaKeySize {
    /// A 2048-bit modulus, the `rsa_2048` profile.
    Bits2048,
    /// A 3072-bit modulus, the `rsa_3072` profile.
    Bits3072,
}

impl RsaKeySize {
    /// The profile a modulus of exactly `bits` bits belongs to, if any.
    pub(crate) const fn from_bits(bits: usize) -> Option<Self> {
        match bits {
            RSA_2048_MODULUS_BITS => Some(Self::Bits2048),
            RSA_3072_MODULUS_BITS => Some(Self::Bits3072),
            _ => None,
        }
    }

    /// Modulus length in bits.
    pub(crate) const fn bits(self) -> usize {
        match self {
            Self::Bits2048 => RSA_2048_MODULUS_BITS,
            Self::Bits3072 => RSA_3072_MODULUS_BITS,
        }
    }
}

/// The public key kinds a paired card can present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyKind {
    /// ECDSA on NIST P-256.
    EcP256,
    /// ECDSA on NIST P-384.
    EcP384,
    /// RSA with one of the profiled modulus lengths.
    Rsa(RsaKeySize),
}

// NIST SP 800-186, widths of the Windows ECDSA profiles.
const P256_BITS: usize = 256;
const P384_BITS: usize = 384;
const ECDSA_SCALARS: usize = 2;
const UNCOMPRESSED_POINT: u8 = 0x04; // SEC 1 §2.3.3

impl KeyKind {
    /// Field element length in bytes for an EC key, modulus length for RSA.
    pub(crate) const fn element_bytes(self) -> usize {
        self.bits().div_ceil(BITS_PER_BYTE)
    }

    /// Length of one signature as CNG receives it: `r || s` for ECDSA, the
    /// big-endian modulus-sized integer for RSA.
    pub(crate) const fn signature_bytes(self) -> usize {
        match self {
            Self::EcP256 | Self::EcP384 => self.element_bytes() * ECDSA_SCALARS,
            Self::Rsa(_) => self.element_bytes(),
        }
    }

    /// Key length in bits, as `NCRYPT_LENGTH_PROPERTY` reports it.
    pub(crate) const fn bits(self) -> usize {
        match self {
            Self::EcP256 => P256_BITS,
            Self::EcP384 => P384_BITS,
            Self::Rsa(size) => size.bits(),
        }
    }

    /// `NCRYPT_ALGORITHM_GROUP_PROPERTY` value.
    pub(crate) const fn algorithm_group(self) -> &'static str {
        match self {
            Self::EcP256 | Self::EcP384 => "ECDSA",
            Self::Rsa(_) => "RSA",
        }
    }

    /// `NCRYPT_ALGORITHM_PROPERTY` value.
    pub(crate) const fn algorithm_name(self) -> &'static str {
        match self {
            Self::EcP256 => "ECDSA_P256",
            Self::EcP384 => "ECDSA_P384",
            Self::Rsa(_) => "RSA",
        }
    }
}

/// The digest a caller hands in, told apart by its length the way the Card
/// Module does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Digest {
    /// 28 bytes.
    Sha224,
    /// 32 bytes.
    Sha256,
    /// 48 bytes.
    Sha384,
    /// 64 bytes.
    Sha512,
}

impl Digest {
    /// The digest a hash of `length` bytes must be, if any.
    pub(crate) const fn from_length(length: usize) -> Option<Self> {
        match length {
            refineid_digest::SHA224_LEN => Some(Self::Sha224),
            refineid_digest::SHA256_LEN => Some(Self::Sha256),
            refineid_digest::SHA384_LEN => Some(Self::Sha384),
            refineid_digest::SHA512_LEN => Some(Self::Sha512),
            _ => None,
        }
    }

    /// The digest a CNG hash algorithm identifier names, if supported.
    pub(crate) fn from_cng_algorithm(name: &str) -> Option<Self> {
        match name {
            "SHA256" => Some(Self::Sha256),
            "SHA384" => Some(Self::Sha384),
            "SHA512" => Some(Self::Sha512),
            _ => None,
        }
    }
}

/// `BCRYPT_ECCPUBLIC_BLOB` for an uncompressed SEC 1 point
/// (`UNCOMPRESSED_POINT || X || Y`), or `None` when the point is not a P-256 or P-384 one.
pub(crate) fn ecc_public_blob(point: &[u8]) -> Option<Vec<u8>> {
    let coordinates = point.strip_prefix(&[UNCOMPRESSED_POINT])?;
    let (kind, magic) = [
        (KeyKind::EcP256, ECDSA_PUBLIC_P256_MAGIC),
        (KeyKind::EcP384, ECDSA_PUBLIC_P384_MAGIC),
    ]
    .into_iter()
    .find(|(kind, _)| coordinates.len() == kind.element_bytes() + kind.element_bytes())?;
    let element = kind.element_bytes();
    let mut blob = Vec::new();
    blob.extend_from_slice(&magic.to_le_bytes());
    blob.extend_from_slice(&u32::try_from(element).ok()?.to_le_bytes());
    blob.extend_from_slice(coordinates);
    Some(blob)
}

/// `BCRYPT_RSAPUBLIC_BLOB` for a modulus and public exponent given as
/// big-endian integers without sign padding.
pub(crate) fn rsa_public_blob(modulus: &[u8], exponent: &[u8]) -> Option<Vec<u8>> {
    if modulus.is_empty() || exponent.is_empty() {
        return None;
    }
    let bits = u32::try_from(modulus.len().checked_mul(BITS_PER_BYTE)?).ok()?;
    let mut blob = Vec::new();
    blob.extend_from_slice(&RSAPUBLIC_MAGIC.to_le_bytes());
    blob.extend_from_slice(&bits.to_le_bytes());
    blob.extend_from_slice(&u32::try_from(exponent.len()).ok()?.to_le_bytes());
    blob.extend_from_slice(&u32::try_from(modulus.len()).ok()?.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(exponent);
    blob.extend_from_slice(modulus);
    Some(blob)
}

/// Pads an RSA signature on the left to the modulus length, or rejects one
/// that is longer than the modulus.
pub(crate) fn rsa_signature_to_width(signature: &[u8], width: usize) -> Option<Vec<u8>> {
    if signature.len() > width {
        return None;
    }
    let mut padded = vec![0u8; width - signature.len()];
    padded.extend_from_slice(signature);
    Some(padded)
}

#[cfg(test)]
mod tests {
    use super::{
        BITS_PER_BYTE, Digest, KeyKind, RSA_2048_MODULUS_BITS, RSA_3072_MODULUS_BITS, RsaKeySize,
        ecc_public_blob, rsa_public_blob, rsa_signature_to_width,
    };

    const P256_RAW: usize = 64;
    const P384_RAW: usize = 96;

    #[test]
    fn public_blobs_preserve_the_coordinates() {
        // BCRYPT_ECCKEY_BLOB (bcrypt.h), little-endian magic and cbKey.
        const P256_HEADER: &[u8] = b"ECS1\x20\0\0\0";
        const P384_HEADER: &[u8] = b"ECS3\x30\0\0\0";
        const SEC1_UNCOMPRESSED: u8 = 0x04;
        for (length, header) in [(P256_RAW, P256_HEADER), (P384_RAW, P384_HEADER)] {
            let coordinates = (1..=u8::try_from(length).expect("fixture")).collect::<Vec<_>>();
            let point = [&[SEC1_UNCOMPRESSED][..], &coordinates].concat();
            assert_eq!(
                ecc_public_blob(&point),
                Some([header, &coordinates].concat())
            );
        }
    }

    #[test]
    fn compressed_or_odd_points_are_rejected() {
        const WRONG_FORM: [u8; P256_RAW + 1] = [0x02; P256_RAW + 1];
        const EXTRA_OCTET: &[u8] = &[0x04; P256_RAW + 2];
        for point in [&WRONG_FORM[..], EXTRA_OCTET, &[]] {
            assert!(ecc_public_blob(point).is_none());
        }
    }

    #[test]
    fn an_rsa_blob_carries_the_header_then_e_then_n() {
        // BCRYPT_RSAKEY_BLOB (bcrypt.h), RSA1, bits, cbPublicExp, cbModulus, no primes.
        const HEADER: &[u8] = &[
            b'R', b'S', b'A', b'1', 0, 12, 0, 0, 3, 0, 0, 0, 128, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        const MODULUS: &[u8] = &[0xC1; 384];
        const EXPONENT: &[u8] = &[1, 0, 1];
        assert_eq!(
            rsa_public_blob(MODULUS, EXPONENT),
            Some([HEADER, EXPONENT, MODULUS].concat())
        );
        assert!(rsa_public_blob(&[], EXPONENT).is_none());
    }

    #[test]
    fn signature_widths_follow_the_key_kind() {
        assert_eq!(KeyKind::EcP256.signature_bytes(), P256_RAW);
        assert_eq!(KeyKind::EcP384.signature_bytes(), P384_RAW);
        assert_eq!(
            KeyKind::Rsa(RsaKeySize::Bits3072).signature_bytes(),
            RSA_3072_MODULUS_BITS / BITS_PER_BYTE
        );
        assert_eq!(
            KeyKind::Rsa(RsaKeySize::Bits2048).bits(),
            RSA_2048_MODULUS_BITS
        );
        assert_eq!(KeyKind::EcP384.algorithm_name(), "ECDSA_P384");
        assert_eq!(KeyKind::Rsa(RsaKeySize::Bits2048).algorithm_group(), "RSA");
    }

    #[test]
    fn only_the_profiled_rsa_moduli_are_keys() {
        const UNPROFILED: &[usize] = &[
            RSA_2048_MODULUS_BITS / 2,
            RSA_2048_MODULUS_BITS - 1,
            RSA_3072_MODULUS_BITS + 1,
            RSA_2048_MODULUS_BITS * 2,
        ];
        assert_eq!(
            RsaKeySize::from_bits(RSA_2048_MODULUS_BITS),
            Some(RsaKeySize::Bits2048)
        );
        assert_eq!(
            RsaKeySize::from_bits(RSA_3072_MODULUS_BITS),
            Some(RsaKeySize::Bits3072)
        );
        for &bits in UNPROFILED {
            assert_eq!(RsaKeySize::from_bits(bits), None);
        }
        for size in [RsaKeySize::Bits2048, RsaKeySize::Bits3072] {
            assert_eq!(
                KeyKind::Rsa(size).element_bytes(),
                size.bits() / BITS_PER_BYTE
            );
        }
    }

    #[test]
    fn short_rsa_signatures_are_left_padded_and_long_ones_rejected() {
        const PADDED: &[u8] = &[0, 0, b'A', b'B'];
        let exact = b"ABC";
        assert_eq!(
            rsa_signature_to_width(b"AB", PADDED.len()),
            Some(PADDED.to_vec())
        );
        assert_eq!(
            rsa_signature_to_width(exact, exact.len()),
            Some(exact.to_vec())
        );
        assert!(rsa_signature_to_width(b"ABCD", exact.len()).is_none());
    }

    #[test]
    fn digests_are_told_apart_by_length_and_cng_name() {
        assert_eq!(
            Digest::from_length(refineid_digest::SHA384_LEN),
            Some(Digest::Sha384)
        );
        assert_eq!(Digest::from_length(refineid_digest::SHA1_LEN), None);
        assert_eq!(Digest::from_cng_algorithm("SHA256"), Some(Digest::Sha256));
        assert_eq!(Digest::from_cng_algorithm("SHA1"), None);
    }
}
