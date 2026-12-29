// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! A physical card's certificates in `CurrentUser\My`.
//!
//! Windows' Certificate Propagation Service reads an inserted card through
//! the Card Module and writes its certificates to the user's Personal store,
//! where Microsoft documents they remain when the card is removed. A FINEID
//! card's entries stand only while that card is in a reader of this
//! computer (Windows STPA W-R-22): the agent, started at every sign-in,
//! removes every entry whose card is not in a reader when it starts, and
//! again whenever a card leaves. A complete inventory also reports gaps
//! between readable cards and Personal. The watcher may repair a persistent
//! authentication gap with the same insertion's named KSP key.
//!
//! An entry is FINEID's only when all three of these hold, and every other
//! entry is neither read further nor touched:
//!
//! - its key provider is one of Microsoft's two smart card providers;
//! - its container is one the Card Module names; the authentication
//!   container embeds a PIV tag Windows needs at a fixed offset, so that name
//!   alone could recur on another vendor's card;
//! - the certificate carries an object identifier of DVV's arc, which holds
//!   the production policies and the DVV TEST hierarchy's alike.
//!
//! A card is in a reader when the reader reports it present, and the
//! watcher matches the authentication leaf from Core's publication snapshot.
//! Only an unconfirmed signing entry requires a qualified read. A pass judges by one
//! reading of the readers, reads every card in them, and removes only when
//! a second reading of the readers, taken after the store was read, is the
//! same: a card that arrived or left in between makes it judge again. A card
//! the pass cannot read keeps every entry until a later pass reads it.

#[cfg(windows)]
use crate::CredentialStoreError;
#[cfg(windows)]
use crate::win_store::CertStore;

/// The container of the card's authentication key, which the Card Module
/// reports to Windows (`refineid-minidriver` `cardmod`).
pub const FINEID_AUTHENTICATION_CONTAINER: &str = "{00000000-0000-0000-0000-000005fc10a0}";
/// The container of the card's qualified signature key, as the Card Module
/// reports it.
pub const FINEID_QUALIFIED_CONTAINER: &str = "{7A6D5E7C-FE1D-4F1A-B8C2-FA1B1B7C3A02}";

pub(crate) const KSP: &str = "Microsoft Smart Card Key Storage Provider";

/// The providers that hold a card's keys for Windows: the Calais registration
/// of the FINEID cards names both (`refineid-msi`).
const SMART_CARD_PROVIDERS: &[&str] = &["Microsoft Base Smart Card Crypto Provider", KSP];

/// The DER body of the object identifier arc 1.2.246.517, DVV's, under which
/// the FINEID certificate policies lie: the DVV citizen CA's policy is
/// 1.2.246.517.1.10.351.1 (`http://www.fineid.fi/cps61/`), and the DVV TEST
/// hierarchy's lie under 1.2.246.517.99, as in the policy
/// 1.2.246.517.99.10.352.1 that `DVV TEST Certificates - G5E` certificates
/// carry. An opaque registered identifier, per X.690 section 8.19.
const DVV_ARC_DER: &[u8] = b"\x2a\x81\x76\x84\x05";

/// The bytes the Card Module puts before a card's authentication certificate
/// when it derives the card's identifier.
const CARD_ID_DOMAIN: &[u8] = b"refineid-card-id-v8-two-container-freshness";
/// The length of a card identifier: the minidriver specification's `cardid`
/// file holds a GUID.
pub const CARD_ID_BYTES: usize = 16;

/// The identifier the Card Module gives a card in its `cardid` file. Windows
/// records it with each root certificate the card propagated
/// ([`crate::card_roots`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CardId([u8; CARD_ID_BYTES]);

impl CardId {
    /// The identifier of the card whose authentication certificate is
    /// `certificate`: the first [`CARD_ID_BYTES`] of the SHA-256 of
    /// the `refineid-card-id` domain string followed by the certificate.
    #[must_use]
    pub fn of_authentication_certificate(certificate: &[u8]) -> Self {
        let mut seeded = Vec::with_capacity(CARD_ID_DOMAIN.len() + certificate.len());
        seeded.extend_from_slice(CARD_ID_DOMAIN);
        seeded.extend_from_slice(certificate);
        let digest = refineid_digest::Sha256::of(&seeded);
        let mut identifier = [0; CARD_ID_BYTES];
        identifier.copy_from_slice(&digest.as_bytes()[..CARD_ID_BYTES]);
        Self(identifier)
    }

    /// An identifier read back from Windows.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; CARD_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// The `cardid` file's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CARD_ID_BYTES] {
        &self.0
    }
}

/// Whether an entry with key `provider`, key `container` and certificate
/// `certificate` is FINEID's. See the module's description.
#[must_use]
pub fn is_fineid_entry(provider: &str, container: &str, certificate: &[u8]) -> bool {
    SMART_CARD_PROVIDERS.contains(&provider)
        && [FINEID_AUTHENTICATION_CONTAINER, FINEID_QUALIFIED_CONTAINER]
            .iter()
            .any(|name| name.eq_ignore_ascii_case(container))
        && certificate
            .windows(DVV_ARC_DER.len())
            .any(|window| window == DVV_ARC_DER)
}

/// Decode once at the provider or store boundary. Compare certificate fields.
pub use refineid_cms::x509::OwnedCert as CardCertificate;

#[cfg(test)]
pub(crate) fn sample_leaf(text: &str) -> CardCertificate {
    use refineid_cms::{
        oid::known::CERTIFICATE_POLICIES,
        testkit::{OBJECT_IDENTIFIER, SEQUENCE, extension, tlv},
    };
    use refineid_doc_sign::testkit::{CertificateSpec, TestCurve, TestKey, certificate, day};
    const LAST_FIXTURE_DAY: u8 = 28;
    let key = TestKey::derive(TestCurve::P256, b"card store fixtures");
    let policy = tlv(
        SEQUENCE,
        &tlv(
            SEQUENCE,
            &tlv(OBJECT_IDENTIFIER, tests::DVV_TEST_POLICY_DER),
        ),
    );
    let spec = CertificateSpec {
        serial: 1,
        subject: text,
        issuer: text,
        not_before: day(1),
        not_after: day(LAST_FIXTURE_DAY),
        extensions: vec![extension(CERTIFICATE_POLICIES, false, &policy)],
    };
    CardCertificate::from_der(&certificate(&spec, &key, &key)).expect("fixture certificate")
}

/// A reader's name as PC/SC reports it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReaderName(std::ffi::CString);

impl ReaderName {
    /// Keep the native PC/SC name intact even if it cannot be routed
    /// through a Unicode provider. Never alias it to a replacement string.
    #[must_use]
    pub fn from_pcsc(name: &std::ffi::CStr) -> Self {
        Self(name.to_owned())
    }

    /// The exact provider name, if representable.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        self.0.to_str().ok()
    }
}

impl TryFrom<String> for ReaderName {
    type Error = std::ffi::NulError;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        std::ffi::CString::new(name).map(Self)
    }
}

/// Evidence from an occupied slot. Missing and malformed responses both
/// count for the multiple-card guard. Neither can identify a document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnswerToReset {
    /// Parsed reset response, re-encoded only for the Windows card database.
    Reported(refineid_atr::Atr),
    /// No response was returned.
    Missing,
    /// The response was present but could not be decoded.
    Malformed,
}

/// One reader, as one reading of the readers found it. Reading a reader's
/// state touches no card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReaderReading {
    /// The reader.
    pub name: ReaderName,
    /// How many card insertions and removals Windows has counted for the
    /// reader: the upper half of `dwEventState` that `SCardGetStatusChange`
    /// reports. A card that left and another that arrived between two
    /// readings change it although both readings see a card.
    pub card_events: u32,
    /// The card in the reader, by its answer to reset; `None` when the
    /// reader is empty.
    pub card: Option<AnswerToReset>,
}

/// One reading of every reader of this computer, in name order, so two
/// readings that saw the same are equal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadersReading(Vec<ReaderReading>);

impl ReadersReading {
    /// The reading of `readers`.
    #[must_use]
    pub fn new(mut readers: Vec<ReaderReading>) -> Self {
        readers.sort_by(|one, other| one.name.cmp(&other.name));
        Self(readers)
    }

    /// The readers, in name order.
    #[must_use]
    pub fn readers(&self) -> &[ReaderReading] {
        &self.0
    }
}

/// Evidence for the authentication role only. Discovery of a signing key
/// is independent of browser readiness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardRead {
    /// A ready authentication leaf from the selected Core insertion.
    Authentication(CardCertificate),
    /// Setup-only document, confirmed by a counter-safe local activation check.
    AwaitingActivation,
    /// The Card Module does not serve the card, so it holds no FINEID entry.
    NotServed,
    /// The card was not read: what it holds is not known.
    Unread,
}

/// Evidence for deciding the fate of an existing Personal signing entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigningRead {
    /// The leaf on the same insertion as the observed authentication leaf.
    Present(CardCertificate),
    /// The document reader confirmed there is no publishable signing leaf.
    Absent,
    /// Reader failure, changed document or unresolved qualification.
    Unread,
}

/// The readers of this computer and the cards in them.
pub trait CardReaders {
    /// Reads every reader's state now, touching no card; `None` when the
    /// readers cannot be read.
    fn reading(&mut self) -> Option<ReadersReading>;

    /// Observe authentication readiness on this insertion.
    fn certificates(&mut self, reader: &ReaderName, card: &AnswerToReset) -> CardRead;

    /// Resolve only existing signing entries. Failure never proves absence.
    fn signing_for_cleanup(
        &mut self,
        _reader: &ReaderName,
        _auth: &CardCertificate,
    ) -> SigningRead {
        SigningRead::Unread
    }
}

/// A Personal entry already identified by its provider, container and DVV arc.
/// An unsupported certificate can only be retired. A card presenting one
/// yields `CardRead::Unread` and defers the whole pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredEntry {
    /// A public certificate linked to the authentication container.
    Authentication(CardCertificate),
    /// A separate credential, never evidence of authentication readiness.
    Signing(CardCertificate),
    /// Identity for cleanup only. Never a source for publication.
    Unsupported(refineid_digest::Sha256),
}

impl StoredEntry {
    #[cfg(windows)]
    fn identify(container: &str, der: &[u8]) -> Self {
        CardCertificate::from_der(der).map_or_else(
            |_| Self::Unsupported(refineid_digest::Sha256::of(der)),
            |cert| {
                if container.eq_ignore_ascii_case(FINEID_QUALIFIED_CONTAINER) {
                    Self::Signing(cert)
                } else {
                    Self::Authentication(cert)
                }
            },
        )
    }

    fn matches(&self, cert: &CardCertificate) -> bool {
        matches!(self, Self::Authentication(leaf) | Self::Signing(leaf) if leaf == cert)
    }
}

/// The FINEID entries of a certificate store.
pub trait FineidEntries {
    /// A store failure.
    type Error;

    /// The certificate of every FINEID entry.
    ///
    /// # Errors
    /// The store cannot be read.
    fn certificates(&mut self) -> Result<Vec<StoredEntry>, Self::Error>;

    /// Removes every FINEID entry whose certificate is `certificate`, and
    /// returns how many it removed.
    ///
    /// # Errors
    /// The store refused a removal.
    fn remove(&mut self, certificate: &StoredEntry) -> Result<usize, Self::Error>;
}

/// How many times one pass judges before it leaves the decision to the
/// next: it judges again only when a card arrived or left while it judged.
pub const JUDGEMENTS_PER_PASS: usize = 3;

/// An eligible authentication leaf absent from Personal on this insertion.
/// Only a fully read inventory can produce this evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropagationGap {
    pub(crate) reader: ReaderReading,
    pub(crate) authentication: CardCertificate,
}

impl PropagationGap {
    fn identify(
        on_cards: &[(&ReaderReading, CardCertificate)],
        stored: &[StoredEntry],
    ) -> Vec<Self> {
        on_cards
            .iter()
            .filter(|(reader, authentication)| {
                reader.card_events != 0
                    && !stored.iter().any(|entry| {
                        matches!(entry,
                            StoredEntry::Authentication(leaf) if leaf == authentication
                        )
                    })
            })
            .map(|(reader, authentication)| Self {
                reader: (*reader).clone(),
                authentication: authentication.clone(),
            })
            .collect()
    }

    /// Require a nonzero PC/SC generation. An ATR alone cannot prove continuity.
    #[must_use]
    pub fn applies_to(&self, reader: &ReaderReading) -> bool {
        reader.card_events != 0 && self.reader == *reader
    }
}

/// What a pass did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pass {
    /// It judged by `readers` and removed `removed` entries.
    Judged {
        /// The entries it removed.
        removed: usize,
        /// Card entries still missing after enumerating the store.
        gaps: Vec<PropagationGap>,
        /// The reading it judged by.
        readers: ReadersReading,
    },
    /// It removed nothing and leaves the decision to a later pass: a card
    /// was not read, the readers were not, or cards kept arriving or
    /// leaving.
    Deferred {
        /// The last reading it took, if any.
        readers: Option<ReadersReading>,
        /// A known authentication gap remains useful even when
        /// disposition of a conflicting signing entry is uncertain.
        gaps: Vec<PropagationGap>,
    },
}

impl Pass {
    /// The last reading of the readers the pass took.
    #[must_use]
    pub const fn readers(&self) -> Option<&ReadersReading> {
        match self {
            Self::Judged { readers, .. } => Some(readers),
            Self::Deferred { readers, .. } => readers.as_ref(),
        }
    }
}

/// Removes every FINEID entry of `entries` whose card is not in a reader
/// of `readers`. See the module's description.
///
/// # Errors
/// The store failed; entries removed before the failure stay removed.
pub fn remove_entries_of_absent_cards<R, S>(
    readers: &mut R,
    entries: &mut S,
) -> Result<Pass, S::Error>
where
    R: CardReaders + ?Sized,
    S: FineidEntries + ?Sized,
{
    let mut last = None;
    for _ in 0..JUDGEMENTS_PER_PASS {
        let Some(before) = readers.reading() else {
            return Ok(Pass::Deferred {
                readers: last,
                gaps: Vec::new(),
            });
        };
        let mut on_cards = Vec::new();
        let mut setup = Vec::new();
        for reader in before.readers() {
            let Some(card) = &reader.card else {
                continue;
            };
            match readers.certificates(&reader.name, card) {
                CardRead::Authentication(leaf) => on_cards.push((reader, leaf)),
                CardRead::NotServed => {}
                CardRead::AwaitingActivation => setup.push((&reader.name, card)),
                CardRead::Unread => {
                    return Ok(Pass::Deferred {
                        readers: Some(before),
                        gaps: Vec::new(),
                    });
                }
            }
        }
        refineid_dev_errors::insertion::mark(refineid_dev_errors::insertion::Stage::PersonalRead);
        let stored = entries.certificates()?;
        let mut absent = Vec::new();
        let mut signing = Vec::new();
        for entry in &stored {
            match entry {
                StoredEntry::Signing(_) => signing.push(entry),
                StoredEntry::Authentication(leaf)
                    if on_cards.iter().any(|(_, live)| live == leaf) => {}
                _ => absent.push(entry),
            }
        }
        let gaps = PropagationGap::identify(&on_cards, &stored);

        // Counts cannot distinguish B authentication + A signing after a swap.
        // Never request or repair a missing signing credential.
        for (reader, auth) in &on_cards {
            if signing.is_empty() {
                break;
            }
            match readers.signing_for_cleanup(&reader.name, auth) {
                SigningRead::Present(live) => signing.retain(|entry| !entry.matches(&live)),
                SigningRead::Absent => {}
                SigningRead::Unread => {
                    return Ok(Pass::Deferred {
                        readers: Some(before),
                        gaps,
                    });
                }
            }
        }
        absent.extend(signing);
        if absent.is_empty() {
            return Ok(Pass::Judged {
                removed: 0,
                gaps,
                readers: before,
            });
        }
        // An in-place activation need not change the insertion count.
        // Confirm the setup verdict after enumerating the store, before
        // the final inventory check. Any uncertainty restarts the pass.
        if setup
            .into_iter()
            .any(|(name, card)| readers.certificates(name, card) != CardRead::AwaitingActivation)
            || readers.reading().as_ref() != Some(&before)
        {
            last = Some(before);
            continue;
        }
        let mut removed = 0;
        for certificate in absent {
            removed += entries.remove(certificate)?;
        }
        return Ok(Pass::Judged {
            removed,
            gaps,
            readers: before,
        });
    }
    Ok(Pass::Deferred {
        readers: last,
        gaps: Vec::new(),
    })
}

/// The current user's Personal store, as its FINEID entries.
#[cfg(windows)]
pub struct PersonalCardEntries(CertStore);

#[cfg(windows)]
impl core::fmt::Debug for PersonalCardEntries {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PersonalCardEntries")
    }
}

#[cfg(windows)]
impl PersonalCardEntries {
    /// Opens the current user's Personal store.
    ///
    /// # Errors
    /// The store cannot be opened.
    pub fn open() -> Result<Self, CredentialStoreError> {
        CertStore::open_personal().map(Self)
    }
}

#[cfg(windows)]
impl FineidEntries for PersonalCardEntries {
    type Error = CredentialStoreError;

    fn certificates(&mut self) -> Result<Vec<StoredEntry>, Self::Error> {
        Ok(fineid_certificates_in(&self.0, &is_fineid_entry))
    }

    fn remove(&mut self, certificate: &StoredEntry) -> Result<usize, Self::Error> {
        remove_fineid_entries(&self.0, &is_fineid_entry, certificate)
    }
}

/// An entry's certificate filter: provider, container, certificate.
#[cfg(windows)]
type EntryFilter = dyn Fn(&str, &str, &[u8]) -> bool;

/// Calls `visit` with each entry of the open `store` that `is_fineid`
/// accepts, and its certificate, stopping early when `visit` returns an error.
#[cfg(windows)]
fn try_for_each_fineid_entry<E>(
    store: &CertStore,
    is_fineid: &EntryFilter,
    mut visit: impl for<'a> FnMut(crate::win_store::CertContext<'a>, StoredEntry) -> Result<(), E>,
) -> Result<(), E> {
    store.try_for_each(|context| {
        let Some((provider, container)) = context.key_provider_info() else {
            return Ok(());
        };
        let certificate = context.encoded_der();
        if certificate.is_empty() || !is_fineid(&provider, &container, certificate) {
            return Ok(());
        }
        visit(context, StoredEntry::identify(&container, certificate))
    })
}

/// The certificates of the FINEID entries of the open `store`.
#[cfg(windows)]
fn fineid_certificates_in(store: &CertStore, is_fineid: &EntryFilter) -> Vec<StoredEntry> {
    let mut certificates = Vec::new();
    let Ok(()) = try_for_each_fineid_entry::<core::convert::Infallible>(
        store,
        is_fineid,
        |_context, certificate| {
            certificates.push(certificate);
            Ok(())
        },
    );
    certificates
}

/// Removes the FINEID entries of the open `store` whose certificate is
/// `certificate`, and returns how many it removed.
#[cfg(windows)]
fn remove_fineid_entries(
    store: &CertStore,
    is_fineid: &EntryFilter,
    certificate: &StoredEntry,
) -> Result<usize, CredentialStoreError> {
    let mut removed = 0;
    try_for_each_fineid_entry(store, is_fineid, |context, stored| {
        if &stored != certificate {
            return Ok(());
        }
        context.delete_duplicated()?;
        removed += 1;
        Ok(())
    })?;
    Ok(removed)
}

#[cfg(all(test, windows))]
pub(crate) use tests::store::add as add_test_entry;

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    /// A provider that is not a smart card's.
    const OTHER_PROVIDER: &str = "Microsoft Software Key Storage Provider";
    /// A container no FINEID card has.
    const OTHER_CONTAINER: &str = "{11111111-2222-3333-4444-555555555555}";
    /// The DER body of 1.2.246.517.99.10.352.1, the policy of the
    /// `DVV TEST Certificates - G5E` CA's end-entity certificates, as such a
    /// certificate carries it (X.690 section 8.19).
    pub(super) const DVV_TEST_POLICY_DER: &[u8] = b"\x2a\x81\x76\x84\x05\x63\x0a\x82\x60\x01";
    /// The DER body of 1.2.246.517.1.10.352.1, the policy of the
    /// `DVV Citizen Certificates - G4E` CA's end-entity certificates.
    const DVV_CITIZEN_POLICY_DER: &[u8] = b"\x2a\x81\x76\x84\x05\x01\x0a\x82\x60\x01";
    /// The reader of the tests.
    const READER: &str = "Synthetic Reader 0";
    /// A second reader.
    const OTHER_READER: &str = "Synthetic Reader 1";
    /// The card events a reader has counted when a test starts.
    const EVENTS: u32 = 4;
    /// One more card insertion or removal.
    const ONE_EVENT: u32 = 1;
    /// How many times one judgement reads the readers.
    const READINGS_PER_JUDGEMENT: usize = 2;

    fn certificate_with(policy: &[u8]) -> Vec<u8> {
        let mut certificate = b"synthetic before ".to_vec();
        certificate.extend_from_slice(policy);
        certificate.extend_from_slice(b" synthetic after");
        certificate
    }

    fn certificate(text: &str) -> CardCertificate {
        sample_leaf(text)
    }

    fn atr(text: &str) -> AnswerToReset {
        // Synthetic T=0 cards with the label as the historical bytes
        // (ISO/IEC 7816-3 section 8). No interface bytes or checksum.
        let [ts, _] = refineid_atr::MINIMAL_DIRECT_ATR;
        let length = u8::try_from(text.len()).expect("fixture length");
        let mut wire = vec![ts, length];
        wire.extend_from_slice(text.as_bytes());
        AnswerToReset::Reported(refineid_atr::Atr::new(wire).expect("fixture ATR"))
    }

    #[test]
    fn native_names_without_a_unicode_route_do_not_alias() {
        const NON_UTF8: &std::ffi::CStr = c"slot\xff";
        let native = ReaderName::from_pcsc(NON_UTF8);
        let lossy = ReaderName::try_from(NON_UTF8.to_string_lossy().into_owned()).expect("Unicode");
        assert_ne!(native, lossy);
        assert!(native.as_str().is_none());
        assert_eq!(native, ReaderName::from_pcsc(NON_UTF8));
    }

    #[test]
    fn provider_names_cannot_be_truncated_by_windows() {
        const EMBEDDED_NUL: &str = "slot\0other";
        assert!(ReaderName::try_from(EMBEDDED_NUL.to_owned()).is_err());
    }

    fn reader(name: &str, card_events: u32, card: Option<&str>) -> ReaderReading {
        ReaderReading {
            name: ReaderName::try_from(name.to_owned()).expect("reader"),
            card_events,
            card: card.map(atr),
        }
    }

    fn readers(list: Vec<ReaderReading>) -> ReadersReading {
        ReadersReading::new(list)
    }

    /// Readers whose readings follow `readings` (the last one repeats) and
    /// whose cards, by answer to reset, read as `cards`.
    struct FakeReaders {
        readings: VecDeque<Option<ReadersReading>>,
        cards: Vec<(AnswerToReset, CardRead)>,
        signing: SigningRead,
        signing_reads: usize,
    }

    impl FakeReaders {
        fn new<T: Into<Option<ReadersReading>>>(
            readings: Vec<T>,
            cards: Vec<(&str, CardRead)>,
        ) -> Self {
            Self {
                signing: SigningRead::Unread,
                signing_reads: 0,
                readings: readings.into_iter().map(Into::into).collect(),
                cards: cards
                    .into_iter()
                    .map(|(answer, read)| (atr(answer), read))
                    .collect(),
            }
        }
    }

    impl CardReaders for FakeReaders {
        fn reading(&mut self) -> Option<ReadersReading> {
            if self.readings.len() > 1 {
                self.readings.pop_front().flatten()
            } else {
                self.readings.front().cloned().flatten()
            }
        }

        fn signing_for_cleanup(
            &mut self,
            _reader: &ReaderName,
            _auth: &CardCertificate,
        ) -> SigningRead {
            self.signing_reads += 1;
            self.signing.clone()
        }

        fn certificates(&mut self, _reader: &ReaderName, card: &AnswerToReset) -> CardRead {
            self.cards
                .iter()
                .find(|(answer, _)| answer == card)
                .map_or(CardRead::Unread, |(_, read)| read.clone())
        }
    }

    /// A store holding FINEID entries only.
    #[derive(Default)]
    struct FakeStore {
        entries: Vec<CardCertificate>,
    }

    impl FineidEntries for FakeStore {
        type Error = ();

        fn certificates(&mut self) -> Result<Vec<StoredEntry>, ()> {
            Ok(self
                .entries
                .iter()
                .cloned()
                .map(StoredEntry::Authentication)
                .collect())
        }

        fn remove(&mut self, certificate: &StoredEntry) -> Result<usize, ()> {
            let before = self.entries.len();
            self.entries.retain(|entry| !certificate.matches(entry));
            Ok(before - self.entries.len())
        }
    }

    fn store(entries: &[&str]) -> FakeStore {
        FakeStore {
            entries: entries.iter().map(|text| certificate(text)).collect(),
        }
    }

    fn removed(pass: &Pass) -> Option<usize> {
        match pass {
            Pass::Judged { removed, .. } => Some(*removed),
            Pass::Deferred { .. } => None,
        }
    }

    #[test]
    fn a_fineid_entry_needs_provider_container_and_arc() {
        let fineid = certificate_with(DVV_ARC_DER);
        for &provider in SMART_CARD_PROVIDERS {
            for container in [FINEID_AUTHENTICATION_CONTAINER, FINEID_QUALIFIED_CONTAINER] {
                assert!(is_fineid_entry(provider, container, &fineid));
            }
        }
        let provider = SMART_CARD_PROVIDERS[0];
        assert!(!is_fineid_entry(
            OTHER_PROVIDER,
            FINEID_QUALIFIED_CONTAINER,
            &fineid
        ));
        assert!(!is_fineid_entry(provider, OTHER_CONTAINER, &fineid));
        assert!(!is_fineid_entry(
            provider,
            FINEID_AUTHENTICATION_CONTAINER,
            b"another vendor's PIV card under the same container name"
        ));
    }

    #[test]
    fn production_and_dvv_test_policies_are_both_fineid() {
        let provider = SMART_CARD_PROVIDERS[1];
        for policy in [DVV_CITIZEN_POLICY_DER, DVV_TEST_POLICY_DER] {
            assert!(is_fineid_entry(
                provider,
                FINEID_AUTHENTICATION_CONTAINER,
                &certificate_with(policy)
            ));
        }
    }

    #[test]
    fn a_card_in_a_reader_keeps_its_entries_and_an_absent_one_loses_them() {
        let mut readers = FakeReaders::new(
            vec![readers(vec![
                reader(READER, EVENTS, Some("present card")),
                reader(OTHER_READER, EVENTS, None),
            ])],
            vec![(
                "present card",
                CardRead::Authentication(certificate("present authentication")),
            )],
        );
        let present = ["present authentication"];
        let absent = ["absent authentication", "absent signature"];
        let mut entries = store(&[present.as_slice(), absent.as_slice()].concat());
        let pass = remove_entries_of_absent_cards(&mut readers, &mut entries);
        assert_eq!(pass.as_ref().map(removed), Ok(Some(absent.len())));
        assert_eq!(entries.entries, present.map(certificate));
    }

    #[test]
    fn setup_only_insertion_retires_stale_entries_but_preserves_the_other_reader() {
        let mut readers = FakeReaders::new(
            vec![readers(vec![
                reader(READER, EVENTS, Some("factory")),
                reader(OTHER_READER, EVENTS, Some("active")),
            ])],
            vec![
                ("factory", CardRead::AwaitingActivation),
                ("active", CardRead::Authentication(certificate("keep"))),
            ],
        );
        let withdrawn = ["old", "factory"];
        let mut entries = store(&[withdrawn.as_slice(), &["keep"]].concat());
        let pass = remove_entries_of_absent_cards(&mut readers, &mut entries);
        assert_eq!(pass.as_ref().map(removed), Ok(Some(withdrawn.len())));
        assert_eq!(entries.entries, vec![certificate("keep")]);
    }

    #[test]
    fn in_place_activation_during_a_pass_preserves_the_newly_eligible_entry() {
        struct Activating(FakeReaders);
        impl CardReaders for Activating {
            fn reading(&mut self) -> Option<ReadersReading> {
                self.0.reading()
            }
            fn certificates(&mut self, name: &ReaderName, card: &AnswerToReset) -> CardRead {
                let read = self.0.certificates(name, card);
                self.0.cards = vec![(card.clone(), CardRead::Authentication(certificate("new")))];
                read
            }
        }
        let mut readers = Activating(FakeReaders::new(
            vec![readers(vec![reader(READER, EVENTS, Some("same"))])],
            vec![("same", CardRead::AwaitingActivation)],
        ));
        let mut entries = store(&["new"]);
        let pass = remove_entries_of_absent_cards(&mut readers, &mut entries);
        assert!(pass.is_ok());
        assert_eq!(entries.entries, vec![certificate("new")]);
    }

    #[test]
    fn with_no_reader_every_entry_goes() {
        let mut readers = FakeReaders::new(vec![readers(Vec::new())], Vec::new());
        let mut entries = store(&["one card", "another card"]);
        let previous_count = entries.entries.len();
        let pass = remove_entries_of_absent_cards(&mut readers, &mut entries);
        assert_eq!(pass.as_ref().map(removed), Ok(Some(previous_count)));
        assert!(entries.entries.is_empty());
    }

    #[test]
    fn a_card_the_module_does_not_serve_keeps_nothing() {
        let mut readers = FakeReaders::new(
            vec![readers(vec![reader(READER, EVENTS, Some("bank card"))])],
            vec![("bank card", CardRead::NotServed)],
        );
        let mut entries = store(&["absent card"]);
        let pass = remove_entries_of_absent_cards(&mut readers, &mut entries);
        assert_eq!(pass.as_ref().map(removed), Ok(Some(1)));
        assert!(entries.entries.is_empty());
    }

    #[test]
    fn a_card_not_read_keeps_every_entry() {
        let mut readers = FakeReaders::new(
            vec![readers(vec![
                reader(READER, EVENTS, Some("busy card")),
                reader(OTHER_READER, EVENTS, Some("present card")),
            ])],
            vec![
                ("busy card", CardRead::Unread),
                (
                    "present card",
                    CardRead::Authentication(certificate("present")),
                ),
            ],
        );
        let mut entries = store(&["present", "absent"]);
        let pass = remove_entries_of_absent_cards(&mut readers, &mut entries);
        assert_eq!(pass.as_ref().map(removed), Ok(None));
        assert_eq!(
            entries.entries,
            vec![certificate("present"), certificate("absent")]
        );
    }

    #[test]
    fn readers_not_read_keep_every_entry() {
        let mut readers = FakeReaders::new(vec![None::<ReadersReading>], Vec::new());
        let mut entries = store(&["absent"]);
        let pass = remove_entries_of_absent_cards(&mut readers, &mut entries);
        assert_eq!(
            pass,
            Ok(Pass::Deferred {
                readers: None,
                gaps: Vec::new()
            })
        );
        assert_eq!(entries.entries.len(), 1);
    }

    #[test]
    fn a_card_inserted_while_the_pass_judges_keeps_its_entry() {
        // The first reading sees an empty reader; the card arrives, and
        // propagation has written its entry, before the second reading.
        let empty = readers(vec![reader(READER, EVENTS, None)]);
        let inserted = readers(vec![reader(READER, EVENTS + ONE_EVENT, Some("card"))]);
        let mut readers = FakeReaders::new(
            vec![empty, inserted],
            vec![("card", CardRead::Authentication(certificate("card")))],
        );
        let mut entries = store(&["card"]);
        let pass = remove_entries_of_absent_cards(&mut readers, &mut entries);
        assert_eq!(pass.as_ref().map(removed), Ok(Some(0)));
        assert_eq!(entries.entries, vec![certificate("card")]);
    }

    #[test]
    fn a_card_swapped_between_readings_is_judged_again() {
        // Both readings see a card in the reader, but its count moved: one
        // card left and another arrived.
        let first = readers(vec![reader(READER, EVENTS, Some("first card"))]);
        let swapped = readers(vec![reader(
            READER,
            EVENTS + ONE_EVENT + ONE_EVENT,
            Some("second card"),
        )]);
        let mut readers = FakeReaders::new(
            vec![first, swapped],
            vec![
                ("first card", CardRead::Authentication(certificate("first"))),
                (
                    "second card",
                    CardRead::Authentication(certificate("second")),
                ),
            ],
        );
        let mut entries = store(&["first", "second"]);
        let pass = remove_entries_of_absent_cards(&mut readers, &mut entries);
        assert_eq!(pass.as_ref().map(removed), Ok(Some(1)));
        assert_eq!(entries.entries, vec![certificate("second")]);
    }

    #[test]
    fn readers_that_keep_changing_defer_the_removal() {
        // Each judgement reads the readers twice, and every reading differs.
        let readings = (0..=READINGS_PER_JUDGEMENT * JUDGEMENTS_PER_PASS)
            .map(|step| {
                let step = u32::try_from(step).expect("a few steps");
                readers(vec![reader(READER, EVENTS + step, None)])
            })
            .collect();
        let mut readers = FakeReaders::new(readings, Vec::new());
        let mut entries = store(&["absent"]);
        let pass = remove_entries_of_absent_cards(&mut readers, &mut entries);
        assert_eq!(pass.as_ref().map(removed), Ok(None));
        assert_eq!(entries.entries.len(), 1);
    }

    #[test]
    fn an_entry_propagation_writes_again_stays_while_its_card_is_present() {
        let mut entries = store(&["card"]);
        let mut absent = FakeReaders::new(
            vec![readers(vec![reader(READER, EVENTS, None)])],
            Vec::new(),
        );
        let pass = remove_entries_of_absent_cards(&mut absent, &mut entries);
        assert_eq!(pass.as_ref().map(removed), Ok(Some(1)));

        // The card is inserted again and propagation writes its entry anew.
        entries.entries.push(certificate("card"));
        let mut present = FakeReaders::new(
            vec![readers(vec![reader(
                READER,
                EVENTS + ONE_EVENT,
                Some("card"),
            )])],
            vec![("card", CardRead::Authentication(certificate("card")))],
        );
        let pass = remove_entries_of_absent_cards(&mut present, &mut entries);
        assert_eq!(pass.as_ref().map(removed), Ok(Some(0)));
        assert_eq!(entries.entries, vec![certificate("card")]);
    }

    #[test]
    fn only_a_known_insertion_reports_missing_authentication() {
        let auth = certificate("authentication");
        for events in [0, EVENTS] {
            let slot = reader(READER, events, Some("active"));
            let mut cards = FakeReaders::new(
                vec![readers(vec![slot.clone()])],
                vec![("active", CardRead::Authentication(auth.clone()))],
            );
            let mut entries = store(&[]);
            let Pass::Judged { gaps, .. } =
                remove_entries_of_absent_cards(&mut cards, &mut entries).expect("store")
            else {
                panic!("known inventory")
            };
            if events == 0 {
                assert!(gaps.is_empty());
            } else {
                assert_eq!(gaps.len(), 1);
                assert_eq!(gaps[0].authentication, auth);
                assert!(gaps[0].applies_to(&slot));
                assert!(!gaps[0].applies_to(&reader(READER, EVENTS + ONE_EVENT, Some("active"))));
            }
        }
    }

    impl FineidEntries for Vec<StoredEntry> {
        type Error = ();

        fn certificates(&mut self) -> Result<Vec<StoredEntry>, ()> {
            Ok(self.clone())
        }

        fn remove(&mut self, certificate: &StoredEntry) -> Result<usize, ()> {
            let before = self.len();
            self.retain(|entry| entry != certificate);
            Ok(before - self.len())
        }
    }

    #[test]
    fn authentication_needs_no_signing_read_or_signing_repair() {
        let auth = certificate("auth");
        let mut cards = FakeReaders::new(
            vec![readers(vec![reader(READER, EVENTS, Some("active"))])],
            vec![("active", CardRead::Authentication(auth.clone()))],
        );
        let authentication = StoredEntry::Authentication(auth);
        let mut entries = vec![authentication.clone()];
        let pass = remove_entries_of_absent_cards(&mut cards, &mut entries).expect("store");
        assert!(matches!(pass, Pass::Judged {removed: 0, gaps, ..} if gaps.is_empty()));
        assert_eq!(entries, [authentication]);
        assert_eq!(cards.signing_reads, 0);
    }

    #[test]
    fn one_departed_signer_is_not_proof_of_a_complete_store() {
        let auth = certificate("new");
        let current = StoredEntry::Authentication(auth.clone());
        for resolved in [
            SigningRead::Absent,
            SigningRead::Present(certificate("new signing")),
        ] {
            let mut cards = FakeReaders::new(
                vec![readers(vec![reader(READER, EVENTS, Some("active"))])],
                vec![("active", CardRead::Authentication(auth.clone()))],
            );
            cards.signing = resolved;
            let mut entries = vec![
                current.clone(),
                StoredEntry::Signing(certificate("old signing")),
            ];
            let pass = remove_entries_of_absent_cards(&mut cards, &mut entries).expect("store");
            assert!(matches!(pass, Pass::Judged {removed: 1, gaps, ..} if gaps.is_empty()));
            assert_eq!(entries, core::slice::from_ref(&current));
        }
    }

    #[test]
    fn conflicting_signers_need_positive_evidence_but_never_block_authentication_recovery() {
        let auth = certificate("new");
        let signing = certificate("new signing");
        let mut cards = FakeReaders::new(
            vec![readers(vec![reader(READER, EVENTS, Some("active"))])],
            vec![("active", CardRead::Authentication(auth.clone()))],
        );
        let departed = [
            StoredEntry::Authentication(certificate("old")),
            StoredEntry::Signing(certificate("old signing")),
        ];
        let mut entries = departed.to_vec();
        entries.push(StoredEntry::Signing(signing.clone()));
        let before = entries.clone();
        let pass = remove_entries_of_absent_cards(&mut cards, &mut entries).expect("store");
        assert!(
            matches!(pass, Pass::Deferred {gaps, ..} if gaps.len() == 1 && gaps[0].authentication == auth)
        );
        assert_eq!(entries, before);
        cards.signing = SigningRead::Present(signing.clone());
        let pass = remove_entries_of_absent_cards(&mut cards, &mut entries).expect("store");
        assert_eq!(removed(&pass), Some(departed.len()));
        assert_eq!(entries, [StoredEntry::Signing(signing)]);
        let mut empty = FakeReaders::new(vec![readers(vec![])], vec![]);
        let pass = remove_entries_of_absent_cards(&mut empty, &mut entries).expect("store");
        assert_eq!(removed(&pass), Some(1));
        assert_eq!(empty.signing_reads, 0);
    }

    #[test]
    fn readings_compare_in_name_order() {
        let one = ReadersReading::new(vec![
            reader(READER, EVENTS, None),
            reader(OTHER_READER, EVENTS, Some("card")),
        ]);
        let other = ReadersReading::new(vec![
            reader(OTHER_READER, EVENTS, Some("card")),
            reader(READER, EVENTS, None),
        ]);
        assert_eq!(one, other);
    }

    #[cfg(windows)]
    pub(super) mod store {
        use super::super::*;
        use crate::win_store::encode_wide;
        use windows_sys::Win32::Security::Cryptography::{
            CERT_CONTEXT, CERT_KEY_PROV_INFO_PROP_ID, CERT_STORE_ADD_ALWAYS, CRYPT_KEY_PROV_INFO,
            CertAddEncodedCertificateToStore, CertFreeCertificateContext,
            CertSetCertificateContextProperty, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
        };

        /// A synthetic certificate standing in for a FINEID entry.
        const SWEPT: &[u8] = include_bytes!("../../refineid-rapp-cli/src/mock_cert.der");
        /// A synthetic certificate standing in for another vendor's.
        const OTHER: &[u8] = include_bytes!("../../refineid-rapp-cli/src/mock_ca.der");
        /// The provider both carry.
        const PROVIDER: &str = "Microsoft Smart Card Key Storage Provider";
        /// The container of the entry the test removes.
        const SWEPT_CONTAINER: &str = FINEID_QUALIFIED_CONTAINER;
        /// The container of the entry it must leave.
        const OTHER_CONTAINER: &str = "{11111111-2222-3333-4444-555555555555}";

        pub fn add(store: &CertStore, der: &[u8], container: &str) {
            let mut context: *mut CERT_CONTEXT = core::ptr::null_mut();
            let provider = encode_wide(PROVIDER);
            let container = encode_wide(container);
            // SAFETY: the store is open, `der` a certificate, and the
            // property's strings live for the calls, which copy them.
            unsafe {
                assert_ne!(
                    CertAddEncodedCertificateToStore(
                        store.as_raw(),
                        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                        der.as_ptr(),
                        u32::try_from(der.len()).expect("a small certificate"),
                        CERT_STORE_ADD_ALWAYS,
                        &raw mut context,
                    ),
                    0
                );
                let mut info: CRYPT_KEY_PROV_INFO = core::mem::zeroed();
                info.pwszContainerName = container.as_ptr().cast_mut();
                info.pwszProvName = provider.as_ptr().cast_mut();
                assert_ne!(
                    CertSetCertificateContextProperty(
                        context,
                        CERT_KEY_PROV_INFO_PROP_ID,
                        0,
                        (&raw const info).cast(),
                    ),
                    0
                );
                CertFreeCertificateContext(context);
            }
        }

        fn count(store: &CertStore) -> usize {
            let mut seen = 0;
            store.for_each(|_| {
                seen += 1;
            });
            seen
        }

        #[test]
        fn recovery_requires_current_authentication_and_preserves_a_racing_writer() {
            use crate::card_propagation::publish;
            let destination = CertStore::open_memory().expect("destination");
            let auth = sample_leaf("auth");
            let other = sample_leaf("replaced");
            assert!(!publish(&destination, &auth, &other, &mut || true));
            assert!(!publish(&destination, &auth, &auth, &mut || false));
            let mut current = [true, false].into_iter();
            assert!(!publish(&destination, &auth, &auth, &mut || current
                .next()
                .unwrap_or(false)));
            assert_eq!(count(&destination), 0);
            add(&destination, &auth.to_der(), OTHER_CONTAINER);
            // Keeping a racing link intact does not publish our key.
            assert!(!publish(&destination, &auth, &auth, &mut || true));
            assert_eq!(count(&destination), 1);
            assert!(fineid_certificates_in(&destination, &is_fineid_entry).is_empty());
            assert!(destination.close_checked());
        }

        #[test]
        fn unsupported_store_identity_cannot_supply_a_card_certificate() {
            let entry = StoredEntry::identify(FINEID_AUTHENTICATION_CONTAINER, b"unsupported");
            assert!(matches!(entry, StoredEntry::Unsupported(_)));
            assert!(!entry.matches(&sample_leaf("auth")));
            assert_ne!(
                entry,
                StoredEntry::identify(FINEID_AUTHENTICATION_CONTAINER, b"other")
            );
        }

        #[test]
        fn only_the_fineid_entry_with_the_certificate_goes() {
            let store = CertStore::open_memory().expect("an in-memory store");
            add(&store, SWEPT, SWEPT_CONTAINER);
            add(&store, OTHER, OTHER_CONTAINER);
            let is_fineid = |_: &str, container: &str, _: &[u8]| container == SWEPT_CONTAINER;

            let swept = StoredEntry::identify(SWEPT_CONTAINER, SWEPT);
            assert_eq!(
                fineid_certificates_in(&store, &is_fineid),
                vec![swept.clone()]
            );
            let other = StoredEntry::identify(OTHER_CONTAINER, OTHER);
            assert_eq!(
                remove_fineid_entries(&store, &is_fineid, &other).expect("the store answers"),
                0,
                "another vendor's entry is not FINEID's"
            );
            assert_eq!(
                remove_fineid_entries(&store, &is_fineid, &swept).expect("the store answers"),
                1
            );
            assert_eq!(count(&store), 1, "the other entry stays");
            assert!(fineid_certificates_in(&store, &is_fineid).is_empty());
            assert!(store.close_checked());
        }
    }
}
