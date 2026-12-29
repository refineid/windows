// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Windows writes the user's pairing set atomically under DPAPI.
//!
//! Core owns requester records, their stamp, keys and storage confirmation.
//! Windows frames the set and retains keyless revocation notices separately.
//! Only the current RAPP stamp can serve. Never migrate stored key material.

use refineid_rapp::{DisplayName, PAIR_ID_SIZE, PairRecordCodecError, WIRE_VERSION_BYTES};
use refineid_rapp_requester::persistence::{
    self as requester, PairingCodecError as RequesterError,
};
use zeroize::Zeroizing;

use crate::ids::PairId;
use crate::store::{Keys, PairingRecord};

const PAIRING_SET_MAGIC: &[u8] = b"RAPP-pair-set";
const REVOCATION_NOTICE: &[u8] = b"RAPP-revocation";

/// Boolean false on the wire.
const BOOLEAN_FALSE: u8 = 0;
/// Boolean true on the wire.
const BOOLEAN_TRUE: u8 = 1;

/// Bytes of one encoded length.
const LENGTH_BYTES: usize = size_of::<u32>();

/// Bytes of a revoked record's revocation time, big-endian.
const TIME_BYTES: usize = size_of::<u64>();

/// Why a stored pairing blob could not be encoded or decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingCodecError {
    /// The blob did not begin with the pairing-record format tag.
    BadMagic,
    /// The set belongs to an earlier RAPP stamp. Pair again.
    Superseded,
    /// Preserve newer data on downgrade without serving it.
    NewerStamp,
    /// Core refused the requester record.
    Requester(RequesterError),
    /// The blob ended before a field was fully read.
    Truncated,
    /// Bytes remained after the last field was read.
    TrailingBytes,
    /// A boolean or presence field was neither zero nor one.
    InvalidBoolean,
    /// A text field was not valid UTF-8.
    InvalidText,
    /// The peer's display name is blank or longer than 256 bytes.
    InvalidDisplayName,
    /// A field is longer than a length prefix can state.
    Oversized,
}

impl core::fmt::Display for PairingCodecError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadMagic => formatter.write_str("blob is not a pairing record"),
            Self::Superseded => formatter.write_str("earlier RAPP stamp"),
            Self::NewerStamp => formatter.write_str("newer RAPP stamp"),
            Self::Requester(error) => error.fmt(formatter),
            Self::Truncated => formatter.write_str("pairing record ended mid-field"),
            Self::TrailingBytes => formatter.write_str("pairing record had trailing bytes"),
            Self::InvalidBoolean => formatter.write_str("pairing record had a malformed flag"),
            Self::InvalidText => formatter.write_str("pairing record held invalid text"),
            Self::InvalidDisplayName => {
                formatter.write_str("pairing record held an invalid display name")
            }
            Self::Oversized => formatter.write_str("pairing record field too long"),
        }
    }
}

impl core::error::Error for PairingCodecError {}

/// Encode a requester record or a keyless Windows revocation notice.
///
/// # Errors
/// Returns an error when the record or a length cannot be encoded.
fn encode_pairing_record(record: &PairingRecord) -> Result<Zeroizing<Vec<u8>>, PairingCodecError> {
    match &record.keys {
        Keys::Held(pairing) => {
            requester::encode_pairing_record(pairing).map_err(PairingCodecError::Requester)
        }
        Keys::Revoked {
            pair_id,
            by_peer,
            at_ms,
            peer_display_name,
            peer_platform,
        } => {
            let mut out = Zeroizing::new(Vec::new());
            out.extend_from_slice(REVOCATION_NOTICE);
            out.extend_from_slice(pair_id.as_bytes());
            out.push(boolean_tag(*by_peer));
            out.extend_from_slice(&at_ms.to_be_bytes());
            put_bytes(&mut out, peer_display_name.as_str().as_bytes())?;
            put_bytes(&mut out, peer_platform.as_bytes())?;
            Ok(out)
        }
    }
}

/// Decode one member of a Windows pairing set.
///
/// # Errors
/// Only Core can construct a live requester record. A malformed notice
/// or a record belonging to another stamp cannot supply credentials.
fn decode_pairing_record(blob: &[u8]) -> Result<PairingRecord, PairingCodecError> {
    let Some(notice) = blob.strip_prefix(REVOCATION_NOTICE) else {
        return requester::decode_pairing_record(blob)
            .map(PairingRecord::from_requester)
            .map_err(|error| match error {
                RequesterError::UnsupportedVersion { found } if found > WIRE_VERSION_BYTES => {
                    PairingCodecError::NewerStamp
                }
                RequesterError::UnsupportedVersion { .. }
                | RequesterError::Pairing(PairRecordCodecError::UnsupportedVersion) => {
                    PairingCodecError::Superseded
                }
                other => PairingCodecError::Requester(other),
            });
    };
    let mut reader = Reader::new(notice);
    let pair_id = PairId::from_array(reader.take_array::<PAIR_ID_SIZE>()?);
    let by_peer = boolean_from_tag(reader.take_u8()?)?;
    let at_ms = u64::from_be_bytes(reader.take_array::<TIME_BYTES>()?);
    let name = DisplayName::parse(reader.take_text()?)
        .map_err(|_| PairingCodecError::InvalidDisplayName)?;
    let platform = reader.take_text()?;
    reader.finish()?;
    Ok(PairingRecord::revoked(
        pair_id, by_peer, at_ms, name, platform,
    ))
}

/// Serializes a whole pairing set as one device-only blob.
///
/// The durable store persists every record together so one atomic credential
/// write covers an insert, update, or removal. Like a single record,
/// the result carries private keys and is wrapped in [`Zeroizing`].
///
/// # Errors
///
/// Fails when a record cannot be encoded.
pub fn encode_pairing_records<'record>(
    records: impl ExactSizeIterator<Item = &'record PairingRecord>,
) -> Result<Zeroizing<Vec<u8>>, PairingCodecError> {
    let mut out = Zeroizing::new(Vec::new());
    out.extend_from_slice(PAIRING_SET_MAGIC);
    out.extend_from_slice(&WIRE_VERSION_BYTES);
    put_length(&mut out, records.len())?;
    for record in records {
        put_bytes(&mut out, &encode_pairing_record(record)?)?;
    }
    Ok(out)
}

/// A stored pairing set as this build reads it.
#[derive(Debug, Default)]
pub struct PairingSet {
    /// The records this build reads, in stored order.
    pub records: Vec<PairingRecord>,
    /// How many stored records were refused and left out of
    /// [`Self::records`]: from an earlier RAPP stamp.
    pub refused: usize,
}

/// Reconstructs a whole pairing set from a device-only blob.
///
/// An empty slice decodes to an empty set, so a store whose credential does not
/// yet exist starts clean. A refused record is left out and counted in
/// [`PairingSet::refused`]; development builds report each one.
///
/// # Errors
///
/// Fails when the blob is not a pairing set, has a different stamp, ends
/// mid-field, carries trailing bytes, or holds a malformed record.
pub fn decode_pairing_records(blob: &[u8]) -> Result<PairingSet, PairingCodecError> {
    if blob.is_empty() {
        return Ok(PairingSet::default());
    }
    let mut reader = Reader::new(blob);
    if reader.take(PAIRING_SET_MAGIC.len())? != PAIRING_SET_MAGIC {
        return Err(PairingCodecError::BadMagic);
    }
    match reader.take_array()?.cmp(&WIRE_VERSION_BYTES) {
        core::cmp::Ordering::Less => return Err(PairingCodecError::Superseded),
        core::cmp::Ordering::Greater => return Err(PairingCodecError::NewerStamp),
        core::cmp::Ordering::Equal => {}
    }
    let count = reader.take_length()?;
    let mut set = PairingSet::default();
    for _ in 0..count {
        match decode_pairing_record(reader.take_length_prefixed()?) {
            Ok(record) => set.records.push(record),
            Err(error @ PairingCodecError::Superseded) => {
                refineid_dev_errors::report!(Rapp, "stored pairing refused", error);
                set.refused += 1;
            }
            Err(error) => return Err(error),
        }
    }
    reader.finish()?;
    Ok(set)
}

/// Maps a boolean to its wire tag.
const fn boolean_tag(value: bool) -> u8 {
    if value { BOOLEAN_TRUE } else { BOOLEAN_FALSE }
}

/// Maps a wire tag to a boolean.
const fn boolean_from_tag(tag: u8) -> Result<bool, PairingCodecError> {
    match tag {
        BOOLEAN_FALSE => Ok(false),
        BOOLEAN_TRUE => Ok(true),
        _ => Err(PairingCodecError::InvalidBoolean),
    }
}

/// Appends a count as a big-endian `u32`.
fn put_length(out: &mut Vec<u8>, length: usize) -> Result<(), PairingCodecError> {
    let bounded = u32::try_from(length).map_err(|_| PairingCodecError::Oversized)?;
    out.extend_from_slice(&bounded.to_be_bytes());
    Ok(())
}

/// Appends a length-prefixed byte string.
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), PairingCodecError> {
    put_length(out, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
}

/// A bounds-checked forward cursor over a blob.
struct Reader<'blob> {
    remaining: &'blob [u8],
}

impl<'blob> Reader<'blob> {
    const fn new(blob: &'blob [u8]) -> Self {
        Self { remaining: blob }
    }

    /// Takes exactly `count` bytes or reports truncation.
    const fn take(&mut self, count: usize) -> Result<&'blob [u8], PairingCodecError> {
        if self.remaining.len() < count {
            return Err(PairingCodecError::Truncated);
        }
        let (head, tail) = self.remaining.split_at(count);
        self.remaining = tail;
        Ok(head)
    }

    /// Takes one byte.
    fn take_u8(&mut self) -> Result<u8, PairingCodecError> {
        self.take(size_of::<u8>())?
            .first()
            .copied()
            .ok_or(PairingCodecError::Truncated)
    }

    /// Takes a fixed-size array.
    fn take_array<const LENGTH: usize>(&mut self) -> Result<[u8; LENGTH], PairingCodecError> {
        let slice = self.take(LENGTH)?;
        let mut array = [0_u8; LENGTH];
        array.copy_from_slice(slice);
        Ok(array)
    }

    /// Takes a big-endian `u32` length as a `usize`.
    fn take_length(&mut self) -> Result<usize, PairingCodecError> {
        let length = u32::from_be_bytes(self.take_array::<LENGTH_BYTES>()?);
        usize::try_from(length).map_err(|_| PairingCodecError::Oversized)
    }

    /// Takes a length-prefixed byte string.
    fn take_length_prefixed(&mut self) -> Result<&'blob [u8], PairingCodecError> {
        let length = self.take_length()?;
        self.take(length)
    }

    /// Takes a length-prefixed UTF-8 string.
    fn take_text(&mut self) -> Result<String, PairingCodecError> {
        let bytes = self.take_length_prefixed()?;
        core::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_error| PairingCodecError::InvalidText)
    }

    /// Confirms the blob was consumed exactly.
    const fn finish(&self) -> Result<(), PairingCodecError> {
        if self.remaining.is_empty() {
            Ok(())
        } else {
            Err(PairingCodecError::TrailingBytes)
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "test fixtures are constructed to be infallible"
)]
mod tests {
    use super::{
        PAIRING_SET_MAGIC, PairingCodecError, RequesterError, WIRE_VERSION_BYTES,
        decode_pairing_record, decode_pairing_records, encode_pairing_record,
        encode_pairing_records, put_bytes, put_length, requester,
    };

    use crate::store::fixtures::{
        CREATED_AT_MS, FIRST_PAIR, SECOND_PAIR, record, unconfirmed_record,
    };
    use crate::store::{
        MemoryPairingStore, PairingRecord, PairingState, PairingStore, revoke_pairing,
    };

    /// The full record.
    fn sample() -> PairingRecord {
        record(FIRST_PAIR)
    }

    fn round_trip(record: &PairingRecord) -> PairingRecord {
        decode_pairing_record(&encode_pairing_record(record).unwrap()).unwrap()
    }

    fn assert_same(left: &PairingRecord, right: &PairingRecord) {
        assert_eq!(left.pair_id(), right.pair_id());
        assert_eq!(left.state(), right.state());
        assert_eq!(left.granted_profiles(), right.granted_profiles());
        assert_eq!(left.peer_display_name(), right.peer_display_name());
        assert_eq!(left.peer_platform(), right.peer_platform());
        assert_eq!(
            left.pair_record()
                .map(refineid_rapp::PairRecord::grants_hash),
            right
                .pair_record()
                .map(refineid_rapp::PairRecord::grants_hash)
        );
    }

    /// A store holding `record` in the state `prepare` leaves it in.
    fn stored(
        record: PairingRecord,
        prepare: impl FnOnce(&mut MemoryPairingStore),
    ) -> PairingRecord {
        let pair_id = record.pair_id();
        let mut store = MemoryPairingStore::new();
        store.insert(record).unwrap();
        prepare(&mut store);
        round_trip(store.get(pair_id).unwrap())
    }

    #[test]
    fn a_revocation_time_round_trips() {
        let mut store = MemoryPairingStore::new();
        store.insert(sample()).unwrap();
        revoke_pairing(&mut store, FIRST_PAIR, true, CREATED_AT_MS).unwrap();
        let decoded = round_trip(store.get(FIRST_PAIR).unwrap());
        assert_eq!(decoded.revoked_at_ms(), Some(CREATED_AT_MS));
    }

    #[test]
    fn round_trips_every_field() {
        let record = sample();
        assert_same(&record, &round_trip(&record));
    }

    #[test]
    fn round_trips_an_unconfirmed_record() {
        let record = unconfirmed_record(FIRST_PAIR);
        let decoded = round_trip(&record);
        assert_eq!(decoded.state(), PairingState::Unconfirmed);
        assert_same(&record, &decoded);
    }

    #[test]
    fn round_trips_a_revoked_record() {
        let decoded = stored(sample(), |store| {
            revoke_pairing(store, FIRST_PAIR, true, CREATED_AT_MS).unwrap();
        });
        assert_eq!(decoded.state(), PairingState::Revoked { by_peer: true });
        assert_eq!(decoded.pair_id(), FIRST_PAIR);
        assert!(decoded.pair_record().is_none());
    }

    #[test]
    fn round_trips_a_multi_record_set() {
        let records = [sample(), record(SECOND_PAIR)];
        let decoded = decode_pairing_records(&encode_pairing_records(records.iter()).unwrap())
            .unwrap()
            .records;
        assert_eq!(decoded.len(), records.len());
        for (original, decoded) in records.iter().zip(&decoded) {
            assert_same(original, decoded);
        }
    }

    #[test]
    fn an_empty_blob_is_an_empty_set() {
        assert!(decode_pairing_records(&[]).unwrap().records.is_empty());
    }

    #[test]
    fn round_trips_an_empty_set() {
        let none: Vec<PairingRecord> = Vec::new();
        assert!(
            decode_pairing_records(&encode_pairing_records(none.iter()).unwrap())
                .unwrap()
                .records
                .is_empty()
        );
    }

    #[test]
    fn rejects_a_foreign_blob() {
        assert!(matches!(
            decode_pairing_record(b"not a pairing record at all"),
            Err(PairingCodecError::Requester(RequesterError::BadMagic))
        ));
    }

    #[test]
    fn rejects_a_truncated_blob() {
        let blob = encode_pairing_record(&sample()).unwrap();
        let cut = blob.split_last().map_or(&[][..], |(_, rest)| rest);
        assert!(matches!(
            decode_pairing_record(cut),
            Err(PairingCodecError::Requester(RequesterError::Truncated))
        ));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut blob = encode_pairing_record(&sample()).unwrap().to_vec();
        blob.extend_from_slice(b"!");
        assert!(matches!(
            decode_pairing_record(&blob),
            Err(PairingCodecError::Requester(RequesterError::TrailingBytes))
        ));
    }

    #[test]
    fn windows_and_core_read_the_same_requester_record() {
        let local = sample();
        let blob = encode_pairing_record(&local).unwrap();
        let shared = requester::decode_pairing_record(&blob).unwrap();
        assert_eq!(shared.pair_id(), local.pair_id());
        let shared_blob = requester::encode_pairing_record(&shared).unwrap();
        assert_same(&local, &decode_pairing_record(&shared_blob).unwrap());
    }

    #[test]
    fn no_other_stamp_can_load_even_an_empty_set() {
        let mut set = PAIRING_SET_MAGIC.to_vec();
        set.extend_from_slice(&[u8::MIN; WIRE_VERSION_BYTES.len()]);
        put_length(&mut set, 0).unwrap();
        assert_eq!(
            decode_pairing_records(&set).unwrap_err(),
            PairingCodecError::Superseded
        );
        set[PAIRING_SET_MAGIC.len()..][..WIRE_VERSION_BYTES.len()].fill(u8::MAX);
        assert_eq!(
            decode_pairing_records(&set).unwrap_err(),
            PairingCodecError::NewerStamp
        );
    }

    /// A stored set of the record blobs `records`.
    fn set_of(records: &[&[u8]]) -> Vec<u8> {
        let mut set = PAIRING_SET_MAGIC.to_vec();
        set.extend_from_slice(&WIRE_VERSION_BYTES);
        put_length(&mut set, records.len()).unwrap();
        for record in records {
            put_bytes(&mut set, record).unwrap();
        }
        set
    }

    #[test]
    fn a_set_retains_only_current_requester_records() {
        let current = record(SECOND_PAIR);
        let mut earlier = encode_pairing_record(&sample()).unwrap();
        let stamp = earlier
            .windows(WIRE_VERSION_BYTES.len())
            .position(|field| field == WIRE_VERSION_BYTES)
            .unwrap();
        earlier[stamp..][..WIRE_VERSION_BYTES.len()].fill(u8::MIN);
        assert!(requester::is_superseded(&earlier));
        let decoded = decode_pairing_records(&set_of(&[
            &earlier,
            &encode_pairing_record(&current).unwrap(),
        ]))
        .unwrap();
        assert_eq!(decoded.refused, 1);
        let [only] = decoded.records.as_slice() else {
            panic!("expected only the current record")
        };
        assert_same(&current, only);
    }
    #[test]
    fn a_set_of_current_records_refuses_none() {
        let records = [sample(), record(SECOND_PAIR)];
        let decoded =
            decode_pairing_records(&encode_pairing_records(records.iter()).unwrap()).unwrap();
        assert_eq!(decoded.refused, 0);
    }

    #[test]
    fn a_malformed_record_fails_the_whole_set() {
        let mut truncated = encode_pairing_record(&record(FIRST_PAIR)).unwrap();
        truncated.pop();
        assert!(matches!(
            decode_pairing_records(&set_of(&[&truncated])),
            Err(PairingCodecError::Requester(RequesterError::Truncated))
        ));
    }
}
