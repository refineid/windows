# Windows release checks

The WinUI app can verify a document without a RefineID account, card,
phone or driver MSI. Start certification there. Run the tests on clean
Windows 11 x64 and ARM64 installations and again after upgrading. Record
the package version, architecture, expected result and actual result.
Keep cardholder data and credentials out of the evidence.

## Notes for certification

1. Open RefineID without a reader or phone. Select the
   [original PDF](verification/RefineID-original.pdf) with **Choose…**,
   then press **Verify…**. Expect **Not confirmed**. The quantity is 12.
   The signature covers the content, but its self-signed sample certificate has no trusted issuer.
2. Clear the selection and verify the
   [modified PDF](verification/RefineID-modified.pdf). Expect **Invalid**.
   One signed digit changed the quantity from 12 to 17.
   The report identifies the change. Leave the trust stores untouched.
3. For submission, provide direct links to both files at the candidate
   commit. Include a redistributable, trusted positive sample and its
   expected result separately. Check the trusted-list refresh service
   during review and explain how to reproduce an offline result.

These steps exercise verification. For each advertised hardware feature
give the reviewer the required equipment, a test procedure and the
expected result. Arrange access to a dedicated test card and compatible
phone with the reviewer. Explain which steps require the holder to
authorize locally. If any feature requires a service account, provide a
working demo account privately in Partner Center. See
[Store policies §10.3](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies#103-product-is-testable).

## Acceptance by feature

| Feature | Evidence needed before claiming support |
| --- | --- |
| Verification | Check signed PDF, ASiC-E and BDOC files against valid, changed and inconclusive cases. Exercise a cold cache, cached lists, expired lists and an offline run. An inconclusive result must never appear valid. |
| Local cards and NFC | Test direct PC/SC from the app before installing the MSI. With the MSI installed, prove the personal CAN handoff to the minidriver, PACE, browser authentication, signing and card removal. Never persist an organizational CAN. Test an empty reader, Windows Hello alone and an unactivated card. |
| Remote Reader (RAPP) | Pair a real phone, approve and decline requests, authenticate and sign, then disconnect, reconnect and unpair. Exercise LAN and Bluetooth separately. When the same document is present locally and on the phone, confirm that changing the source invalidates an outstanding operation. |
| Signature Creation Service (SCS) | The [Core protocol](../core/crates/scs/src/lib.rs) needs a Windows host. Bind TLS to loopback, manage the local certificate and key through install and removal, and connect consent and signing to Core's document registry. Test version discovery, signing, origin mismatch, denial, replay and card removal. |
| Browser integration | Test Edge, Chrome and Firefox after insert, swap and reader reconnection. Record the Firefox OS certificate bridge and PKCS#11 paths separately. Include first use on a preloaded page and retry on the same connection. |
| Driver setup | Follow the [distribution checks](store-and-driver-distribution.md). Test missing, unrelated and unreadable registrations. Verify correct native architecture, offline/cancel behavior, upgrade with Firefox open, automatic watcher recovery and clean uninstall. |

Keep PINs, PUK and CAN on the device holding the card. Route operations
through Core's document model. An installed module and a physical reader
are setup information only. They do not prove a document can authenticate.

## Notifications

Repeat verification, pairing, consent, cancellation and driver setup with
Windows notifications disabled. The driver hint and progress are inside
the app. Keep actionable state available in the app even if a notification
never arrives. Any future notification should identify RefineID, open
the relevant app view and omit identities, device labels, documents,
credentials and transaction details. See
[Store policies §10.9](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies#109-notifications).
