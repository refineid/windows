// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The presentation of the FINEID cards' CA certificates (Windows STPA
//! W-R-26): after every pass of the card watch, the user's CA store holds
//! the issuing CA of each card in a reader, and in a development build a
//! DVV test card's root, and none of a card that left
//! (`refineid-windows-credential-store` `card_cas`).

use refineid_card_ops::document::{AuthenticationReadiness, IdentityDocument, LocalDocumentReader};
use refineid_cms::x509::OwnedCert;
use refineid_pcsc::PcscBackend;
use refineid_windows_credential_store::card_cas::{CardCas, present_card_cas};
use refineid_windows_credential_store::card_certificates::{
    AnswerToReset, PropagationGap, ReaderReading, ReadersReading,
};
use refineid_windows_credential_store::card_reading::served_by_card_module;
use std::time::{Duration, SystemTime};

/// Result of a publication pass. A busy session is not a departure.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Publication {
    Current,
    Retry,
}

/// Retain a verified issuer only across a transient failure on the same
/// reader, ATR and nonzero PC/SC insertion counter. Never key by ATR alone.
struct Contribution {
    reading: ReaderReading,
    leaf: OwnedCert,
    cas: CardCas,
    expires: Duration,
}

#[derive(Default)]
pub struct Presentations {
    previous: Vec<Contribution>,
    pub(super) returning: Option<refineid_windows_credential_store::card_reading::ReturningCard>,
}

fn time_left(expires: Duration, now: SystemTime) -> Duration {
    now.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(Duration::ZERO, |elapsed| expires.saturating_sub(elapsed))
}

impl Presentations {
    /// Wake after the last valid second even if the insertion never changes.
    pub fn refresh_after(&self) -> Option<Duration> {
        let now = SystemTime::now();
        self.previous
            .iter()
            .map(|entry| time_left(entry.expires, now))
            .min()
    }

    /// Read only registered FINEID insertions, without submitting credentials.
    /// Reconcile the store only against a stable reader snapshot.
    pub fn present(
        &mut self,
        readers: &ReadersReading,
        recover: &[PropagationGap],
        observed: Option<&(
            ReaderReading,
            refineid_windows_credential_store::card_certificates::ProviderPair,
        )>,
        mut unchanged: impl FnMut() -> bool,
    ) -> Publication {
        let mut result = Publication::Current;
        let mut registered = Vec::new();
        let mut withdrawn = Vec::new();
        for reader in readers.readers() {
            let Some(atr) = reader.card.as_ref() else {
                continue;
            };
            match (served_by_card_module(atr), reader.name.as_str(), atr) {
                (Some(true), Some(name), AnswerToReset::Reported(response)) => {
                    registered.push((name, response));
                }
                (Some(false), _, _) => withdrawn.push(&reader.name),
                _ => result = Publication::Retry,
            }
        }
        // A departure is evidence even when another reader changes during
        // discovery. Forget stale contributions now, defer store writes until stable.
        let now = SystemTime::now();
        self.previous.retain(|entry| {
            same_insertion(&entry.reading, readers)
                && !withdrawn.contains(&&entry.reading.name)
                && !time_left(entry.expires, now).is_zero()
        });
        refineid_dev_errors::insertion::mark(refineid_dev_errors::insertion::Stage::Discovery);
        let mut discovery = LocalDocumentReader::new(PcscBackend);
        let Ok(registry) = discovery.refresh_bundles(
            |id| registered.iter().any(|(name, _)| *name == id.as_str()),
            |id, card| {
                registered.iter().any(|(name, atr)| {
                    *name == id.as_str() && card.atr().is_ok_and(|observed| *atr == &observed)
                })
            },
        ) else {
            return Publication::Retry;
        };
        refineid_dev_errors::insertion::mark(refineid_dev_errors::insertion::Stage::Discovered);
        if !unchanged() {
            return Publication::Retry;
        }

        for (name, _) in registered {
            let mut matching = readers
                .readers()
                .iter()
                .filter(|reader| reader.name.as_str() == Some(name));
            let Some(reading) = matching.next() else {
                continue;
            };
            if matching.next().is_some() {
                result = Publication::Retry;
                continue;
            }
            let Some(source) = registry
                .documents()
                .iter()
                .flat_map(IdentityDocument::sources)
                .find(|source| source.insertion().reader().as_str() == name)
            else {
                result = Publication::Retry;
                continue;
            };
            let Some(bundle) = registry.eligible_bundle(source.insertion()) else {
                if source.authentication() == AuthenticationReadiness::AwaitingActivation {
                    self.previous
                        .retain(|entry| entry.reading.name != reading.name);
                }
                result = Publication::Retry;
                continue;
            };
            if let Some(gap) = recover.iter().find(|gap| gap.applies_to(reading))
                && !gap.recover(bundle, &mut unchanged)
            {
                result = Publication::Retry;
            }
            if bundle.path().complete().is_none() {
                self.previous.retain(|entry| {
                    entry.reading.name != reading.name || &entry.leaf == bundle.certificate()
                });
                result = Publication::Retry;
                continue;
            }
            self.previous
                .retain(|entry| entry.reading.name != reading.name);
            if let Some(cas) = CardCas::from_bundle(bundle)
                && let Some(last) = bundle
                    .path()
                    .certificates()
                    .iter()
                    .map(|ca| ca.view().not_after.unix_duration())
                    .min()
            {
                self.remember(observed, reading, bundle);
                self.previous.push(Contribution {
                    reading: reading.clone(),
                    leaf: bundle.certificate().clone(),
                    cas,
                    expires: last.saturating_add(Duration::from_secs(1)),
                });
            }
        }
        self.publish(result)
    }

    fn remember(
        &mut self,
        observed: Option<&(
            ReaderReading,
            refineid_windows_credential_store::card_certificates::ProviderPair,
        )>,
        reading: &ReaderReading,
        bundle: &refineid_card_ops::document::CertBundle,
    ) {
        if let Some((snapshot, pair)) = observed
            && snapshot == reading
        {
            self.returning = refineid_windows_credential_store::card_reading::ReturningCard::learn(
                reading, pair, bundle,
            );
        }
    }

    fn publish(&self, result: Publication) -> Publication {
        let wanted: Vec<_> = self
            .previous
            .iter()
            .map(|entry| entry.cas.clone())
            .collect();
        if let Err(error) = present_card_cas(&wanted) {
            refineid_dev_errors::report!(Agent, "card CAs not presented", error);
            return Publication::Retry;
        }
        result
    }
}

fn same_insertion(prior: &ReaderReading, current: &ReadersReading) -> bool {
    let mut matching = current
        .readers()
        .iter()
        .filter(|reader| reader.name == prior.name);
    prior.card_events != 0 && matching.next() == Some(prior) && matching.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::{Duration, SystemTime, same_insertion, time_left};

    #[test]
    fn expiration_wakes_a_stationary_reader_and_limits_retention() {
        let expires = Duration::from_secs(1);
        let epoch = SystemTime::UNIX_EPOCH;
        assert_eq!(time_left(expires, epoch), expires);
        assert!(time_left(expires, epoch + expires).is_zero());
        assert!(time_left(expires, epoch + expires + expires).is_zero());
    }

    use refineid_windows_credential_store::card_certificates::{
        AnswerToReset, ReaderName, ReaderReading, ReadersReading,
    };

    #[test]
    fn only_a_continuous_insertion_can_retain_prior_issuers() {
        const NEXT_INSERTION: u32 = 2;
        let reading = |name: &str, card_events| ReaderReading {
            name: ReaderName::try_from(name.to_owned()).expect("reader"),
            card_events,
            card: Some(AnswerToReset::Reported(
                refineid_atr::Atr::new(refineid_atr::MINIMAL_DIRECT_ATR).expect("fixture ATR"),
            )),
        };
        let first = reading("A", 1);
        let current = ReadersReading::new(vec![first.clone(), reading("B", 1)]);
        assert!(same_insertion(&first, &current));
        assert!(!same_insertion(&reading("A", NEXT_INSERTION), &current));
        assert!(!same_insertion(&reading("C", 1), &current));
        let unknown = reading("A", 0);
        assert!(!same_insertion(
            &unknown,
            &ReadersReading::new(vec![unknown.clone()])
        ));
    }
}
