// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Package identifiers derived from a single authored value.
//!
//! Windows Installer needs several distinct GUIDs whose stability rules
//! differ: a component identity must never change for the same component, a
//! product code must change with every version, and a package code must
//! change with every build. Hand-managing them is the classic source of
//! broken upgrades, so only the upgrade code is authored and the rest are
//! derived from it by RFC 4122 name-based UUIDs. The same inputs therefore
//! always produce the same package.

use core::fmt;

use sha1::{Digest as _, Sha1};

// RFC 9562 §4 and §5.5, standard UUID text and version-five bit layout.
const GROUP_BYTES: &[usize] = &[4, 2, 2, 2, 6];
const GUID_BYTES: usize = size_of::<u128>();
const HEX_PAIR: usize = 2;
const HEX_RADIX: u32 = 16;
const VERSION_OCTET: usize = 6;
const VARIANT_OCTET: usize = 8;
const VERSION_MASK: u8 = 0xF0;
const VERSION_FIVE: u8 = 0x50;
const VARIANT_MASK: u8 = 0xC0;
const RFC_VARIANT: u8 = 0x80;

/// A 128-bit identifier in Windows Installer's braced, uppercase form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guid([u8; GUID_BYTES]);

/// A GUID could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuidParseError;

impl fmt::Display for GuidParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected a GUID of the form {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}")
    }
}

impl std::error::Error for GuidParseError {}

impl Guid {
    /// Parses a GUID written with or without surrounding braces.
    ///
    /// # Errors
    ///
    /// Returns an error if the text is not 32 hexadecimal digits grouped
    /// 8-4-4-4-12 by hyphens.
    pub fn parse(text: &str) -> Result<Self, GuidParseError> {
        let text = text.trim();
        let bare = match text.strip_prefix('{') {
            Some(inner) => inner.strip_suffix('}').ok_or(GuidParseError)?,
            None => text,
        };
        let mut bytes = [0_u8; GUID_BYTES];
        let mut output = bytes.iter_mut();
        let mut groups = bare.split('-');
        for width in GROUP_BYTES {
            let group = groups.next().ok_or(GuidParseError)?;
            if group.len() != width * HEX_PAIR || !group.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(GuidParseError);
            }
            for pair in group.as_bytes().as_chunks::<HEX_PAIR>().0 {
                let hex = str::from_utf8(pair).map_err(|_| GuidParseError)?;
                *output.next().ok_or(GuidParseError)? =
                    u8::from_str_radix(hex, HEX_RADIX).map_err(|_| GuidParseError)?;
            }
        }
        if groups.next().is_some() {
            return Err(GuidParseError);
        }
        Ok(Self(bytes))
    }

    /// Derives a stable identifier from this GUID as namespace and `name`.
    ///
    /// This is the RFC 4122 version 5 construction: SHA-1 over the namespace
    /// bytes followed by the name, with the version and variant bits set.
    #[must_use]
    pub fn derive(self, name: &str) -> Self {
        let mut hasher = Sha1::new();
        hasher.update(self.0);
        hasher.update(name.as_bytes());
        let digest = hasher.finalize();

        let mut bytes = [0_u8; GUID_BYTES];
        bytes.copy_from_slice(&digest[..GUID_BYTES]);
        bytes[VERSION_OCTET] = (bytes[VERSION_OCTET] & !VERSION_MASK) | VERSION_FIVE;
        bytes[VARIANT_OCTET] = (bytes[VARIANT_OCTET] & !VARIANT_MASK) | RFC_VARIANT;
        Self(bytes)
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("{")?;
        let mut bytes = self.0.iter();
        for (index, width) in GROUP_BYTES.iter().enumerate() {
            if index != 0 {
                f.write_str("-")?;
            }
            for byte in bytes.by_ref().take(*width) {
                write!(f, "{byte:02X}")?;
            }
        }
        f.write_str("}")
    }
}

#[cfg(test)]
mod tests {
    use super::Guid;

    const NAMESPACE: &str = "{DBD5521A-AA2C-45D1-B79C-8535E2C262A5}";

    #[test]
    fn parses_with_and_without_braces() {
        let braced = Guid::parse(NAMESPACE).expect("braced form parses");
        let bare = Guid::parse(NAMESPACE.trim_matches(['{', '}'])).expect("bare form parses");
        assert_eq!(braced, bare);
    }

    #[test]
    fn round_trips_through_display() {
        let guid = Guid::parse(NAMESPACE).expect("parses");
        assert_eq!(guid.to_string(), NAMESPACE);
    }

    #[test]
    fn rejects_malformed_text() {
        for text in [
            "",
            "{}",
            "not-a-guid",
            "{DBD5521A-AA2C-45D1-B79C-8535E2C262A}",
        ] {
            assert!(Guid::parse(text).is_err(), "{text} must be rejected");
        }
    }

    #[test]
    fn derivation_is_stable_and_distinct_per_name() {
        let namespace = Guid::parse(NAMESPACE).expect("parses");
        let first = namespace.derive("MinidriverDll");
        assert_eq!(first, namespace.derive("MinidriverDll"));
        assert_ne!(first, namespace.derive("CalaisRegistration"));
    }

    #[test]
    fn derivation_sets_the_version_and_variant_bits() {
        let derived = Guid::parse(NAMESPACE).expect("parses").derive("anything");
        let text = derived.to_string();
        // Version 5 in the first nibble of the third group, RFC variant in
        // the first nibble of the fourth.
        let [_, _, version, variant, _]: [&str; super::GROUP_BYTES.len()] = text
            .split('-')
            .collect::<Vec<_>>()
            .try_into()
            .expect("UUID groups");
        assert!(version.starts_with('5'), "{text}");
        assert!(variant.starts_with(['8', '9', 'A', 'B']), "{text}");
    }

    #[test]
    fn rejects_unpaired_or_repeated_braces() {
        for bad in [
            "{00000000-0000-0000-0000-000000000000",
            "{{00000000-0000-0000-0000-000000000000}}",
            "00000000-0000-0000-0000-000000000000}",
        ] {
            assert!(Guid::parse(bad).is_err());
        }
    }
}
