# Windows release checks

The WinUI app can verify a document without a RefineID account, card,
phone or driver MSI. Start certification there. Run the tests on clean
Windows 11 x64 and ARM64 installations and again after upgrading. Record
the package version, architecture, expected result and actual result.
Keep cardholder data and credentials out of the evidence.

## First Store installation

Start without RefineID middleware on both architectures. Confirm that
verification works and that no installer download appears. Test advertised
card operations directly through PC/SC. Compare System32 and the machine
Calais card registrations before installation and after first launch.
The app must leave the RefineID Card Module unregistered on a clean PC.
Repeat with existing middleware and verify that updating or removing the
app leaves that installation intact.

## Notes for certification

1. Open RefineID without a reader or phone. Select the
   [original PDF](verification/RefineID-original.pdf) with **Choose…**,
   then press **Verify…**. Expect **The signature could not be verified**.
   The quantity is 12.
   The signature covers the content, but its self-signed sample certificate has no trusted issuer.
2. Go back, clear the selection and verify the
   [modified PDF](verification/RefineID-modified.pdf). Expect
   **The signature is invalid**.
   One signed digit changed the quantity from 12 to 17.
   The result flags changed content. It must not reassure the reader
   that the signed content is unchanged. Leave the trust stores untouched.
3. Go back, add the original and verify the batch. Both results should be
   visible in the compact window. Expand each file. The two content
   checks differ even though both certificate paths are unverified.
   Back restores the queue. Remove one file and verify again to check
   that no previous result remains.
4. For submission, provide direct links to both files at the candidate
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

## Main window and pairing

Use a Release desktop build with the same identity and resources as the
Store build. Check the [accessibility plan](accessibility-and-ui-automation.md).
Only a Debug build shows the version in the title bar. The main page has
no version caption. Confirm the assembly and package still carry the
expected version metadata.

```powershell
foreach ($screen in 'Empty', 'Queue', 'Pairing') {
    ./scripts/capture-store.ps1 -AppDirectory $desktop -Screen $screen -Destination "$captures/$screen"
}
```

The empty view checks the text and Choose button as a single centered
invitation. The queue checks the localized items and invokes the second
remove button through its automation peer after capture. The remaining
names must match in order. The pairing check uses only synthetic input.
Check that lowercase input appears in capitals. An invalid edit, including
a paste with a euro sign after six valid symbols, must leave the previous
value untouched and never start discovery.
Repeat at minimum width and larger sizes with the keyboard. In a long
batch the page owns vertical scrolling. The row actions must remain
reachable and the file names distinguishable.

## Verification screen

Run the desktop build on a matching Windows architecture. The capture
host runs the app’s actual verification bridge on the checked-in sample
PDFs and checks the expected verdicts, language and horizontal bounds.
It does not require a card. Each command needs a new output directory.

```powershell
foreach ($screen in 'Original', 'Modified', 'Batch') {
    ./scripts/capture-store.ps1 -AppDirectory $desktop -Screen $screen -Destination "$captures/$screen"
}
```

Review all four languages at the default window size and at the capture
size. Start with the file and its result. A failure or an inconclusive
check must explain why before expansion. For one valid signature with
no issues, expand the result to see the signer, trusted time, evidence
level and any renewal deadline. Keep one expander per file. Omit routine
checks on success. Show the relevant checks in the same expansion for
warnings, multiple signatures and counter-signatures. Omit a successful
revocation check. Distinguish a revoked certificate, revocation after
signing and an unavailable check in plain language.

Show that signed content is unchanged only when every primary signature
and its content check passed. A signer may still be untrusted. Show the
proven time once. If a signature timestamp establishes that instant, label
it as such. Otherwise show the latest possible time of signing. Do not list
successful document and archive timestamps. Keep timestamp problems visible.

For a missing signer chain, start from a populated, current cache outside
the retry interval. Check for one list refresh and verification of the same
snapshot before the live revocation lookup. Repeat within the interval and
confirm there is no second refresh. Altered content, a failed signature or
missing revocation information alone must not trigger the extra download.

The name uses the certificate surname and full given name as written.
Try a manual resize, a maximized window and a snapped window.

This uses [progressive disclosure](https://www.nngroup.com/articles/progressive-disclosure/).
Keep the three outcomes of [ETSI EN 319 102-1 §5.1.3](https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf#page=34)
distinct in plain language. An unsupported profile alone cannot justify
telling the user a signature is invalid. File read errors and unsigned
documents have no report to expand. A check mark only accompanies a
valid result without warnings. An overdue archive renewal or unconfirmed
countersignature needs a visible notice even when the primary signature
is valid.

### Preservation evidence

Expand each file. The intact self-signed sample shows B-B alongside
**Not confirmed**. The modified file has no verified level. For a live
control, keep an already paired phone in range and start the app with
no local card. With signing available on the phone, queue a disposable
PDF. **Sign** must appear without pairing again. Approve that sample
on the phone, verify the signed copy and keep it local. Expect **The
signature is valid** with the details initially collapsed.

Compare the displayed evidence level with [Core's evidence rules](../core/Documentation/architecture/signature-evidence.md).
B-LT needs retained validation data. Only B-LTA shows a renewal deadline,
in local time. Reaching it changes the renewal message independently of
the signature verdict. Never use a test root to obtain a positive result.

### Safety checks

| Misleading display | Control | Evidence |
| --- | --- | --- |
| A matching signature value hides changed content | Show Core’s document verdict above the separate content and key checks. Only primary signatures determine it. | Both PDF fixtures, alone and in a mixed queue |
| Unavailable or stale evidence appears trusted | Rust applies trusted-list freshness to document and signer verdicts. The managed boundary rejects unknown tags, incomplete findings and contradictory positive verdicts. | Native projection and managed contract tests |
| A claimed date looks like proof | Omit the self-reported signing time from the WinUI contract. Show proof of existence, timestamp outcomes and later revocation separately. | Managed evidence tests |
| A failed file hides another result | Keep typed file failures in the queue. Never format a native error or file path as a signer finding. | Native failure test and mixed batch check |

## Acceptance by feature

Record the MSIX results separately. The MSI handoff, system-wide browser
integration and installer tests apply to the optional middleware. A pass
with the MSI present cannot establish standalone app support.

| Feature | Evidence needed before claiming support |
| --- | --- |
| Verification | Check signed PDF, ASiC-E and BDOC files against valid, changed and inconclusive cases. Exercise a cold cache, cached lists, expired lists and an offline run. An inconclusive result must never appear valid. |
| Local cards and NFC | Test direct PC/SC from the app before installing the MSI. With the MSI installed, prove the personal CAN handoff to the minidriver, PACE, browser authentication, signing and card removal. Never persist an organizational CAN. Test an empty reader, Windows Hello alone and an unactivated card. |
| Remote Reader (RAPP) | Pair a real phone, approve and decline requests, authenticate and sign, then disconnect, reconnect and unpair. Exercise LAN and Bluetooth separately. When the same document is present locally and on the phone, confirm that changing the source invalidates an outstanding operation. |
| Signature Creation Service (SCS) | Run the [local reader checks](#scs) on both architectures. Check removal of the user key and trust entry, including package removal, before Store release. |
| Browser integration | Test Edge, Chrome and Firefox after insert, swap and reader reconnection. Record the Firefox OS certificate bridge and PKCS#11 paths separately. Include first use on a preloaded page and retry on the same connection. |
| Driver setup | Follow the [distribution checks](store-and-driver-distribution.md). Test missing, unrelated and unreadable registrations. Verify correct native architecture, offline/cancel behavior, upgrade with Firefox open, automatic watcher recovery and clean uninstall. |

Keep PINs, PUK and CAN on the device holding the card. Route operations
through Core's document model. An installed module and a physical reader
are setup information only. They do not prove a document can authenticate.

## SCS

The WinUI process hosts [Core SCS](../core/crates/scs/src/lib.rs) on
`https://127.0.0.1:53952`. The current user's non-exportable CNG server
key holds the public certificate pair. Core discards the issuing key.
Closing the app stops the listener. Restart restores the setting only
with the saved key and trusted issuer. If trust was revoked or the leaf
expired, switch off and enable again to provision a new identity.
Core gives the single-use issuer and server certificate the same 30-day
validity window. Check both endpoints on enrollment. The service refuses
to restore a pair with different validity windows. Expiry does not remove
the trust entry. Disable SCS to remove it and the server key.
Uninstall cleanup remains a release check. Turn SCS off before removing
a development build.

With SCS off, run `dotnet run --project tests/ScsLoopback -- <desktop>`
on Windows with the native build directory. This exercises the real
DLL with a disposable key and client-only trust. It needs no card.
With one activated contact card inserted, append `--reader` to check both
consent requests and their cancellation. The test supplies no PIN and
requires both refusals to omit the signature and certificate chain.
Run `cargo test --manifest-path core/Cargo.toml -p refineid-scs --locked`
for protocol checks including transaction replay.

For [live acceptance](windows-development.md) use a matched build.

1. Confirm off on a clean profile. Cancel enable. Check that the port
   stays closed. With the port busy expect a localized failure and retry.
2. Enable, approve the dedicated localhost issuer for this account,
   check `GET /version`, then close and reopen the app. Check discovery
   again without another trust prompt.
3. Test one activated local card at a time, first FINEID and then
   EstEID 2025 in a contact slot. Request an origin-bound
   authentication challenge and then a known test document with
   `nonRepudiation`. Verify PIN1 and PIN2 respectively, each response
   against its own leaf and the exact message. Keep PINs in RefineID.
4. With the Finnish card, verify [DVV Test signing](https://dvv.fineid.fi/en/signing) from a
   browser using the Windows trust store. Check the requesting site and
   signature result independently of the direct loopback checks.
5. Refuse a request. Remove and reinsert the card during another prompt.
   Neither may return a signature. Closing the app must cancel consent.
   Disabling must release the port and remove the exact issuer and key.
   Restart and confirm off.

## Notifications

Repeat verification, pairing, consent, cancellation and any enabled middleware
setup with Windows notifications disabled. Check download progress only
on builds that offer an installer. Keep actionable state available in the app even if a notification
never arrives. Any future notification should identify RefineID, open
the relevant app view and omit identities, device labels, documents,
credentials and transaction details. See
[Store policies §10.9](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies#109-notifications).
