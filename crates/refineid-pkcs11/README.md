# refineid-pkcs11

The Windows PKCS#11 module uses [Core's PKCS#11 implementation](../../core/crates/pkcs11/README.md).
`src/phone.rs` supplies the paired phone as a remote slot.

## Firefox startup

`C_Initialize` sets up the module without local reader I/O. Slot enumeration
checks the local authentication certificate and activation. For a FINEID
card with an event count and full chip serial, NSS can query its public
profile without loading issuer files or verifying the EU lists.

The first certificate or trust search resolves issuers for that insertion.
An unrestricted search does the same. Core checks the insertion, chip and
readiness, reads public issuers from the card and verifies cached EU lists
offline. Cards without sufficient continuity evidence use one transaction
for the whole read. On-card issuers stay in process memory for that
insertion. Only verified EU list entries can grant delegator trust.

To check startup, measure module loading, first certificate enumeration
and repeated enumeration separately with the same card and list cache.
Confirm that an unactivated card offers no certificate and that a ready
card offers one authentication certificate with its available issuers.
