// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Typed card operations re-exported from `refineid_rapp`.

pub use refineid_rapp::{
    CardInspection, CardKeyProfile, CardKeyProfile as KeyProfile, CardOperation,
    CardOperationError, CardOperationError as OperationError, CardOperationResult, CertificateKind,
    CredentialKind, DISPLAY_TEXT_BYTES, DisplayText, OperationRequest, SignatureAlgorithm,
};

/// Extension trait providing digest length metadata for signature algorithms.
pub trait SignatureAlgorithmExt {
    /// Returns the length in bytes of the hash digest expected by this algorithm.
    fn digest_length(self) -> usize;
}

impl SignatureAlgorithmExt for SignatureAlgorithm {
    fn digest_length(self) -> usize {
        self.digest_size()
    }
}

/// Extension trait providing action name metadata for card operations.
pub trait CardOperationExt {
    /// Returns the wire action name for this card operation.
    fn action(&self) -> &'static str;
}

impl CardOperationExt for CardOperation {
    fn action(&self) -> &'static str {
        self.action_name()
    }
}
