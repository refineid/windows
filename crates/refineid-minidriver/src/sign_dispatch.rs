// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Pure local-card signing request validation and dispatch onto
//! `refineid-sign`.
//!
//! Kept free of `winscard` FFI so host `cargo test` validates algorithm
//! selection, SHA-1 rejection, and citizen vs. organizational signing chains
//! (including authentication-key inline-digest signing and sealed
//! `QualifiedSignSession` dispatch).

use refineid_digest::{Sha2Alg, Sha2Digest, UnvalidatedDigest};
use refineid_sign::commands::{SHA1_LEN, SHA256_LEN, SHA384_LEN, SHA512_LEN};
use refineid_sign::dispatch::{Padding, PrehashedRequest, SigningKeyProfile};

use crate::ParsedSigningPadding;
use crate::ffi::{
    ALG_ID_NONE, CALG_SHA_256, CALG_SHA_384, CALG_SHA_512, DWORD, SCARD_E_INVALID_PARAMETER,
    SCARD_E_UNSUPPORTED_FEATURE,
};

/// Resolve a legacy `wincrypt.h` `CARD_SIGNING_INFO.aiHashAlg` identifier into
/// the corresponding CNG hash name, rejecting `CALG_SHA1` and any other
/// unsupported non-zero `ALG_ID` so callers cannot silently reinterpret one
/// hash algorithm as another.
const fn hash_name_from_alg_id(ai_hash_alg: DWORD) -> Result<Option<&'static str>, DWORD> {
    match ai_hash_alg {
        ALG_ID_NONE => Ok(None),
        CALG_SHA_256 => Ok(Some("SHA256")),
        CALG_SHA_384 => Ok(Some("SHA384")),
        CALG_SHA_512 => Ok(Some("SHA512")),
        // Rejects CALG_SHA1 and all other unsupported non-zero ALG_ID values.
        _ => Err(SCARD_E_UNSUPPORTED_FEATURE),
    }
}

/// Reconcile an optional padding hash name with an optional `aiHashAlg`-derived
/// hash name. When both are supplied they must match; length inference is only
/// permitted when neither is supplied.
fn resolve_explicit_hash_name<'a>(
    padding_hash: Option<&'a str>,
    alg_hash: Option<&'static str>,
) -> Result<Option<&'a str>, DWORD> {
    match (padding_hash, alg_hash) {
        (Some(pad), Some(alg)) if pad == alg => Ok(Some(pad)),
        (Some(_), Some(_)) => Err(SCARD_E_INVALID_PARAMETER),
        (Some(pad), None) => Ok(Some(pad)),
        (None, Some(alg)) => Ok(Some(alg)),
        (None, None) => Ok(None),
    }
}

/// Translate Windows hash names and legacy algorithm IDs once at the ABI.
pub fn parse(
    profile: SigningKeyProfile,
    padding: &ParsedSigningPadding,
    ai_hash_alg: DWORD,
    digest: &[u8],
) -> Result<PrehashedRequest, DWORD> {
    let alg_hash = hash_name_from_alg_id(ai_hash_alg)?;
    let (name, mode) = match (profile, padding) {
        (
            SigningKeyProfile::Rsa { allow_pss },
            ParsedSigningPadding::Pss {
                hash_name,
                salt_len,
            },
        ) => {
            let hash = resolve_explicit_hash_name(Some(hash_name), alg_hash)?;
            if !allow_pss || hash_name == "SHA1" {
                return Err(SCARD_E_UNSUPPORTED_FEATURE);
            }
            if *salt_len != digest.len() {
                return Err(SCARD_E_INVALID_PARAMETER);
            }
            (hash, Padding::Pss)
        }
        (_, ParsedSigningPadding::Pss { .. }) | (SigningKeyProfile::UnsupportedEc, _) => {
            return Err(SCARD_E_UNSUPPORTED_FEATURE);
        }
        (_, ParsedSigningPadding::Pkcs1 { hash_name }) => (
            resolve_explicit_hash_name(hash_name.as_deref(), alg_hash)?,
            Padding::Default,
        ),
    };
    let digest = UnvalidatedDigest::new(digest);
    let alg = match (name, digest.len()) {
        (Some("SHA1"), _) | (None, SHA1_LEN) => return Err(SCARD_E_UNSUPPORTED_FEATURE),
        (Some("SHA256"), _) | (None, SHA256_LEN) => Sha2Alg::Sha256,
        (Some("SHA384"), _) | (None, SHA384_LEN) => Sha2Alg::Sha384,
        (Some("SHA512"), _) | (None, SHA512_LEN) => Sha2Alg::Sha512,
        _ => return Err(SCARD_E_INVALID_PARAMETER),
    };
    let digest =
        Sha2Digest::from_unvalidated(alg, digest).map_err(|_| SCARD_E_INVALID_PARAMETER)?;
    PrehashedRequest::select(profile, mode, digest).ok_or(SCARD_E_INVALID_PARAMETER)
}

#[cfg(test)]
mod tests {
    use refineid_apdu::iso7816::{
        SelectByAidNoFci, SelectFile, SelectFileResponseMode, SelectFileTarget,
    };
    use refineid_apdu::{
        Aid, ApduClass, CardTransport, CommandApdu, CommandHeader, CredentialCommand, FileId,
        PinRetries, ResponseApdu, StatusWord, TransportOutcome,
    };
    use refineid_auth::verify::{VERIFY_INS, VERIFY_P1};
    use refineid_auth::{Pin2, PinReferenceScheme, PinSlot, UnvalidatedSecret};
    use refineid_digest::{Sha256, Sha384};
    use refineid_pkcs15::ESIGN_AID;
    use refineid_sign::commands::{
        ExternalHashValue, MseSet, PsoComputeDigitalSignature, PsoHashExternal, SHA1_LEN,
        SHA256_LEN, SHA384_LEN, SignatureAlgRef, expected_length_le,
    };
    use refineid_sign::{
        ECDSA_P256_SIG_BYTES, KEY_REF_AUTH, KeyRef, ORG_QUALIFIED_KEY_REF, QualifiedSignSession,
        RSA_3072_SIG_BYTES, SignOps as _, SignScheme,
    };

    use super::{PrehashedRequest, SigningKeyProfile, parse};
    use crate::ParsedSigningPadding;
    use crate::ffi::{
        ALG_ID_NONE, CALG_SHA_256, CALG_SHA_384, CALG_SHA1, DWORD, SCARD_E_INVALID_PARAMETER,
        SCARD_E_UNSUPPORTED_FEATURE,
    };

    const DIGEST_FILL: u8 = 0x5A;
    const SIG_FILL: u8 = 0xC3;
    const PRISTINE_TRIES: u8 = 5;
    const BAD_PSS_SALT_LEN: usize = 16;
    const CALG_MD5_UNSUPPORTED: DWORD = 0x0000_8003;
    const SYNTHETIC_PIN2: &[u8] = b"135790";

    #[derive(Debug)]
    enum ExpectedCommand {
        Plain(CommandApdu),
        VerifyOrganizationPin2,
    }

    impl ExpectedCommand {
        fn matches(&self, credential: bool, wire: &[u8]) -> bool {
            match self {
                Self::Plain(command) => !credential && wire == command.as_bytes(),
                Self::VerifyOrganizationPin2 => {
                    let [
                        class,
                        instruction,
                        parameter,
                        reference,
                        length,
                        digits @ ..,
                    ] = wire
                    else {
                        return false;
                    };
                    credential
                        && *class == ApduClass::Plain.as_byte()
                        && *instruction == VERIFY_INS
                        && *parameter == VERIFY_P1
                        && *reference == PinReferenceScheme::Organizational.reference(PinSlot::Pin2)
                        && usize::from(*length) == digits.len()
                        && digits == SYNTHETIC_PIN2
                }
            }
        }
    }

    #[derive(Debug)]
    struct ScriptedTransport {
        steps: Vec<(ExpectedCommand, ResponseApdu)>,
        cursor: usize,
    }

    impl ScriptedTransport {
        fn plain(steps: Vec<(CommandApdu, ResponseApdu)>) -> Self {
            Self::mixed(
                steps
                    .into_iter()
                    .map(|(command, response)| (ExpectedCommand::Plain(command), response))
                    .collect(),
            )
        }

        fn mixed(steps: Vec<(ExpectedCommand, ResponseApdu)>) -> Self {
            Self { steps, cursor: 0 }
        }

        fn drained(&self) -> bool {
            self.cursor == self.steps.len()
        }

        fn step(&mut self, is_credential: bool, wire: &[u8]) -> Result<TransportOutcome, String> {
            let (expected, response) = self
                .steps
                .get(self.cursor)
                .ok_or_else(|| format!("unexpected extra APDU at step {}", self.cursor))?;
            if !expected.matches(is_credential, wire) {
                return Err(format!("APDU mismatch at step {}", self.cursor));
            }
            self.cursor += 1;
            Ok(TransportOutcome::Response(response.clone()))
        }
    }

    impl CardTransport for ScriptedTransport {
        type Error = String;

        fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
            self.step(false, command.as_bytes())
        }

        fn transmit_credential(
            &mut self,
            command: CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            command.expose_wire(|wire| self.step(true, wire))
        }
    }

    fn ok(body: Vec<u8>) -> ResponseApdu {
        let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
        ResponseApdu { body, sw1, sw2 }
    }

    fn probe_pristine() -> ResponseApdu {
        let [sw1, sw2] = StatusWord::PinIncorrect {
            retries: PinRetries::from_nibble(PRISTINE_TRIES).expect("valid count"),
        }
        .as_u16()
        .to_be_bytes();
        ResponseApdu {
            body: Vec::new(),
            sw1,
            sw2,
        }
    }

    #[test]
    fn parse_rejects_sha1_and_bad_salt_lengths() {
        let sha1 = [DIGEST_FILL; SHA1_LEN];
        let sha256 = [DIGEST_FILL; SHA256_LEN];
        let sha384 = [DIGEST_FILL; SHA384_LEN];

        assert_eq!(
            parse(
                SigningKeyProfile::Rsa { allow_pss: true },
                &ParsedSigningPadding::Pss {
                    hash_name: String::from("SHA1"),
                    salt_len: SHA1_LEN,
                },
                ALG_ID_NONE,
                &sha1,
            ),
            Err(SCARD_E_UNSUPPORTED_FEATURE)
        );
        assert_eq!(
            parse(
                SigningKeyProfile::Rsa { allow_pss: true },
                &ParsedSigningPadding::Pkcs1 {
                    hash_name: Some(String::from("SHA1")),
                },
                ALG_ID_NONE,
                &sha1,
            ),
            Err(SCARD_E_UNSUPPORTED_FEATURE)
        );
        assert_eq!(
            parse(
                SigningKeyProfile::Rsa { allow_pss: true },
                &ParsedSigningPadding::Pkcs1 { hash_name: None },
                ALG_ID_NONE,
                &sha1,
            ),
            Err(SCARD_E_UNSUPPORTED_FEATURE)
        );
        assert_eq!(
            parse(
                SigningKeyProfile::Rsa { allow_pss: true },
                &ParsedSigningPadding::Pss {
                    hash_name: String::from("SHA256"),
                    salt_len: BAD_PSS_SALT_LEN,
                },
                ALG_ID_NONE,
                &sha256,
            ),
            Err(SCARD_E_INVALID_PARAMETER)
        );
        assert_eq!(
            parse(
                SigningKeyProfile::EcP256,
                &ParsedSigningPadding::Pkcs1 { hash_name: None },
                ALG_ID_NONE,
                &sha384,
            ),
            Err(SCARD_E_INVALID_PARAMETER)
        );
        assert_eq!(
            parse(
                SigningKeyProfile::EcP256,
                &ParsedSigningPadding::Pkcs1 {
                    hash_name: Some(String::from("SHA256")),
                },
                ALG_ID_NONE,
                &sha1,
            ),
            Err(SCARD_E_INVALID_PARAMETER),
            "explicit SHA256 with a 20-byte digest is an invalid parameter, not SHA-1 inference"
        );
        assert_eq!(
            parse(
                SigningKeyProfile::EcP384,
                &ParsedSigningPadding::Pkcs1 { hash_name: None },
                ALG_ID_NONE,
                &sha256,
            ),
            Ok(PrehashedRequest::EcdsaP384Sha256(Sha256::from_bytes(
                sha256
            )))
        );
        assert_eq!(
            parse(
                SigningKeyProfile::UnsupportedEc,
                &ParsedSigningPadding::Pkcs1 { hash_name: None },
                ALG_ID_NONE,
                &sha256,
            ),
            Err(SCARD_E_UNSUPPORTED_FEATURE)
        );
    }

    #[test]
    fn pss_hash_disagreement_precedes_container_policy() {
        assert_eq!(
            parse(
                SigningKeyProfile::Rsa { allow_pss: false },
                &ParsedSigningPadding::Pss {
                    hash_name: String::from("SHA384"),
                    salt_len: SHA384_LEN,
                },
                CALG_SHA_256,
                &[DIGEST_FILL; SHA384_LEN],
            ),
            Err(SCARD_E_INVALID_PARAMETER)
        );
    }

    #[test]
    fn parse_validates_legacy_ai_hash_alg_identifiers() {
        let sha256 = [DIGEST_FILL; SHA256_LEN];
        let sha384 = [DIGEST_FILL; SHA384_LEN];

        assert_eq!(
            parse(
                SigningKeyProfile::Rsa { allow_pss: true },
                &ParsedSigningPadding::Pkcs1 { hash_name: None },
                CALG_SHA1,
                &sha256,
            ),
            Err(SCARD_E_UNSUPPORTED_FEATURE),
            "explicit CALG_SHA1 must not silently sign a SHA-256-sized buffer as SHA-256"
        );
        assert_eq!(
            parse(
                SigningKeyProfile::Rsa { allow_pss: true },
                &ParsedSigningPadding::Pkcs1 { hash_name: None },
                CALG_MD5_UNSUPPORTED,
                &sha256,
            ),
            Err(SCARD_E_UNSUPPORTED_FEATURE)
        );
        assert_eq!(
            parse(
                SigningKeyProfile::Rsa { allow_pss: true },
                &ParsedSigningPadding::Pkcs1 { hash_name: None },
                CALG_SHA_256,
                &sha384,
            ),
            Err(SCARD_E_INVALID_PARAMETER),
            "explicit CALG_SHA_256 must reject a mismatched digest length"
        );
        assert_eq!(
            parse(
                SigningKeyProfile::Rsa { allow_pss: true },
                &ParsedSigningPadding::Pkcs1 { hash_name: None },
                CALG_SHA_384,
                &sha384,
            ),
            Ok(PrehashedRequest::RsaPkcs1Sha384(Sha384::from_bytes(sha384)))
        );
        assert_eq!(
            parse(
                SigningKeyProfile::Rsa { allow_pss: true },
                &ParsedSigningPadding::Pkcs1 {
                    hash_name: Some(String::from("SHA384")),
                },
                CALG_SHA_256,
                &sha384,
            ),
            Err(SCARD_E_INVALID_PARAMETER),
            "conflicting padding hash name and aiHashAlg must be rejected"
        );
    }

    #[test]
    fn organizational_auth_key_signs_inline_without_pso_hash() {
        let digest = [DIGEST_FILL; SHA256_LEN];
        let sig_bytes = vec![SIG_FILL; RSA_3072_SIG_BYTES];
        let request = parse(
            SigningKeyProfile::Rsa { allow_pss: true },
            &ParsedSigningPadding::Pss {
                hash_name: String::from("SHA256"),
                salt_len: SHA256_LEN,
            },
            ALG_ID_NONE,
            &digest,
        )
        .expect("RSA-PSS SHA-256 request parses");
        assert!(request.is_rsa());

        let mse = MseSet {
            alg_ref: SignatureAlgRef::SHA256_RSA_PSS,
            key_ref: KEY_REF_AUTH,
        }
        .into_apdu()
        .expect("MSE encodes");
        let inline_cds = PsoComputeDigitalSignature
            .into_apdu_with_digest(
                ExternalHashValue::Sha256(Sha256::from_bytes(digest)),
                expected_length_le(RSA_3072_SIG_BYTES),
            )
            .expect("inline PSO:CDS encodes");

        let mut transport = ScriptedTransport::plain(vec![
            (mse, ok(Vec::new())),
            (inline_cds, ok(sig_bytes.clone())),
        ]);
        let signed = request
            .execute(transport.authentication_key(SignScheme::Organizational))
            .expect("organizational auth signing succeeds inline");
        assert_eq!(signed.into_bytes(), sig_bytes);
        assert!(transport.drained());
    }

    #[test]
    fn citizen_auth_key_uses_pso_hash_then_empty_pso_cds() {
        let digest = [DIGEST_FILL; SHA256_LEN];
        let sig_bytes = vec![SIG_FILL; ECDSA_P256_SIG_BYTES];
        let request = parse(
            SigningKeyProfile::EcP256,
            &ParsedSigningPadding::Pkcs1 { hash_name: None },
            ALG_ID_NONE,
            &digest,
        )
        .expect("P-256 SHA-256 request parses");
        assert!(!request.is_rsa());

        let mse = MseSet {
            alg_ref: SignatureAlgRef::SHA256_ECDSA,
            key_ref: KEY_REF_AUTH,
        }
        .into_apdu()
        .expect("MSE encodes");
        let pso_hash = PsoHashExternal {
            hash: ExternalHashValue::Sha256(Sha256::from_bytes(digest)),
        }
        .into_apdu()
        .expect("PSO:HASH encodes");
        let pso_cds =
            PsoComputeDigitalSignature.into_apdu(expected_length_le(ECDSA_P256_SIG_BYTES));

        let mut transport = ScriptedTransport::plain(vec![
            (mse, ok(Vec::new())),
            (pso_hash, ok(Vec::new())),
            (pso_cds, ok(sig_bytes.clone())),
        ]);
        let signed = request
            .execute(transport.authentication_key(SignScheme::Citizen))
            .expect("citizen P-256 auth signing succeeds");
        assert_eq!(signed.into_bytes(), sig_bytes);
        assert!(transport.drained());
    }

    #[test]
    fn organizational_qualified_session_enters_esign_and_signs_inline() {
        use ExpectedCommand::{Plain, VerifyOrganizationPin2};
        let digest = [DIGEST_FILL; SHA256_LEN];
        let sig_bytes = vec![SIG_FILL; ECDSA_P256_SIG_BYTES];
        let request = parse(
            SigningKeyProfile::EcP256,
            &ParsedSigningPadding::Pkcs1 { hash_name: None },
            ALG_ID_NONE,
            &digest,
        )
        .expect("P-256 request parses");

        let select_mf = SelectFile {
            class: ApduClass::Plain,
            target: SelectFileTarget::AnyByFileId(Some(FileId::MF)),
            response_mode: SelectFileResponseMode::None,
        }
        .into_apdu();
        let select_esign = SelectByAidNoFci {
            aid: Aid::from_slice(ESIGN_AID).expect("valid ESIGN AID"),
        }
        .into_apdu();
        let probe = |slot| {
            CommandApdu::case_1(CommandHeader {
                class: ApduClass::Plain,
                instruction: VERIFY_INS,
                p1: VERIFY_P1,
                p2: PinReferenceScheme::Organizational.reference(slot),
            })
        };
        let mse = MseSet {
            alg_ref: SignatureAlgRef::SHA256_ECDSA,
            key_ref: KeyRef::Sign
                .reference(SignScheme::Organizational)
                .expect("org qualified key ref"),
        }
        .into_apdu()
        .expect("MSE encodes");
        assert_eq!(mse.as_bytes().last().copied(), Some(ORG_QUALIFIED_KEY_REF));
        let inline_cds = PsoComputeDigitalSignature
            .into_apdu_with_digest(
                ExternalHashValue::Sha256(Sha256::from_bytes(digest)),
                expected_length_le(ECDSA_P256_SIG_BYTES),
            )
            .expect("inline PSO:CDS encodes");

        let transport = ScriptedTransport::mixed(vec![
            (Plain(select_mf), ok(Vec::new())),
            (Plain(select_esign), ok(Vec::new())),
            (Plain(probe(PinSlot::Pin2)), probe_pristine()),
            (Plain(probe(PinSlot::Pin1)), probe_pristine()),
            (VerifyOrganizationPin2, ok(Vec::new())),
            (Plain(mse), ok(Vec::new())),
            (Plain(inline_cds), ok(sig_bytes.clone())),
        ]);
        let pin2 = Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(SYNTHETIC_PIN2.to_vec()))
            .expect("valid synthetic PIN 2");
        let session = QualifiedSignSession::open(transport, SignScheme::Organizational, pin2)
            .expect("organizational qualified session opens");
        let (transport, signed) = session.sign_once(|key| request.execute(key));
        assert_eq!(
            signed.expect("qualified signing succeeds").into_bytes(),
            sig_bytes
        );
        assert!(transport.drained());
    }
}
