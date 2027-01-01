# Browser Architecture and RAPP on Windows

The browser paths below describe the wider suite. The first
[Store package](store-and-driver-distribution.md) installs neither the
system-wide Card Module nor the Firefox PKCS#11 module.

This document details how Windows software and web browsers access Finnish FINEID
identity cards (both physical smart cards and wireless cards via the Remote
Authorization Proxy Protocol, **RAPP**). It records the browser cryptographic split,
the unified core design, and Plug-and-Play (PnP) integration.

---

## 1. The Windows Browser Cryptographic Split

Web browsers and desktop applications on Windows fall into two distinct cryptographic
architectures:

```text
               ┌────────────────────────────────────────────────────────┐
               │                  Paired Smartphone                     │
               │               (RefineID App / RAPP)                    │
               └───────────────────────────┬────────────────────────────┘
                                           │ (Wi-Fi / BLE TCP Stream)
                                           ▼
               ┌────────────────────────────────────────────────────────┐
               │                     refineid-core                      │
               │   - RAPP Protocol Engine (Noise XX, CBOR deterministic)│
               │   - Pairing Store & Vault                              │
               │   - Card Operations (BrowserAuthenticate, ReadCert)    │
               │   - Card Edge & Crypto (FINEID S4/ECC P-384, X.509)    │
               └─────────────┬────────────────────────────┬─────────────┘
                             │                            │
             ┌───────────────┘                            └───────────────┐
             ▼                                                            ▼
┌─────────────────────────┐                                  ┌─────────────────────────┐
│     refineid_pkcs11     │                                  │   refineid_minidriver   │
│    (User-mode DLL)      │                                  │    (Card Module DLL)    │
└────────────┬────────────┘                                  └────────────┬────────────┘
             │                                                            │
             │ PKCS#11 ABI                                                │ Base CSP / KSP
             ▼                                                            ▼
┌─────────────────────────┐                                  ┌─────────────────────────┐
│  Firefox / Thunderbird  │                                  │   Edge / Chrome / OS    │
└─────────────────────────┘                                  └─────────────────────────┘
```

### A. Edge, Chrome, Brave, Opera, and Windows OS Apps
- Rely on Windows Cryptography Next Generation (CNG) and CryptoAPI (CAPI).
- Query the Windows Personal Certificate Store (`Cert:\CurrentUser\My`).
- Delegate cryptographic operations through the **Microsoft Base Smart Card CSP**
  and **Microsoft Smart Card Key Storage Provider (KSP)** to `refineid_minidriver.dll`.
- Do **not** consume PKCS#11 modules on Windows.

### B. Mozilla Firefox and Thunderbird

Firefox uses Mozilla Network Security Services (NSS). Its internal software
token handles software keys. A smart-card private key stays on the card.
The available providers depend on the Firefox build.

- Mozilla's [Windows certificate bridge](https://github.com/mozilla-firefox/firefox/blob/FIREFOX_162_0_2_RELEASE/security/manager/ssl/osclientcerts/src/backend_windows.rs)
  enumerates certificates and issuers in the Windows user store. It can
  request a signature from the Windows key provider. Firefox controls
  automatic loading with `security.osclientcerts.autoload`.
- The [RefineID PKCS#11 module](../README.md#firefox) exposes its own
  tokens and issuer paths directly to NSS. It also supports paired phones.
  Firefox can load it during startup, including the first card read.

Windows ARM64 Firefox 162.0.2 excludes the OS bridge in
[LoadOSClientCertsModule](https://github.com/mozilla-firefox/firefox/blob/FIREFOX_162_0_2_RELEASE/security/certverifier/NSSCertDBTrustDomain.cpp#L1683-L1696).
The preference cannot enable a backend absent from the build. With an
activated organizational test card and the same Windows installation,
DVV authentication succeeded with the RefineID module and failed before
certificate selection in a clean ARM64 profile without it. The bridge
is compiled for x64. The [x64 checks](../README.md#native-x64-firefox-on-windows-x64)
cover a citizen card and an organizational test card without registering
the RefineID PKCS#11 module.

---

### C. Signature Creation Service

An SCS site calls [ScsHost](../apps/RefineID-winui/ScsHost.cs) in the
desktop app over loopback HTTPS. This entry point is separate from the
browser's TLS client certificate and Web eID paths. The current
[LocalService](../core/crates/scs-local/src/lib.rs) in Core selects a single
local card through the desktop document registry. It supports Finnish cards
and directory-discovered EstEID 2025 contact cards. Core binds PIN 1 to
authentication and PIN 2 to qualified signing, checks the live card again
after consent and verifies the returned signature. Windows owns the listener,
trust settings and consent window. If the PIN is already blocked or at its
retry floor, EstEID discovery refuses the request before consent. Only an
interactive PIN attempt can trigger a local PIN warning. The
[local SCS release checks](windows-release-checks.md#scs)
cover that path. A paired phone currently supplies no SCS operation.

#### Paired reader design

Follow [Core's SCS contract](https://github.com/refineid/core/blob/main/Documentation/architecture/scs-over-rapp.md).
Retain one opt-in loopback listener, its CNG server key, trust lifetime,
cancellation and HTTP limits. Keep the SCS transaction on Windows.
A phone needs neither the localhost key nor an incoming HTTP port.

- Resolve the requested role through DocumentRegistry and select one
  certificate for the reported origin. Prefer a local source for the
  same identity before selection. Resolve a qualified leaf on demand
  for a qualified request. A TLS container or travel offer alone is
  insufficient.
- Bind Core's SCS backend to either the existing local insertion and
  reader generation or one authenticated pair, session and continuous
  phone offer. Keep the selected leaf and role with the binding. Keep
  the local PIN callback and retry feedback exclusive to the local
  branch. On the paired branch the phone handles every credential.
- For a two-step transaction, keep that binding with the verified
  agreement. Check it at execute and again before returning the
  verified reply. Invalidate it on service stop, cancellation, timeout,
  source change, workstation lock, revocation or disconnect. Phone
  lock waits for unlock within the original deadline. Match the live
  session and operation ID before verification. A late reply cannot
  complete a different exchange. Never retry through a minidriver,
  PKCS#11 or a local PIN prompt.
- RAPP v26.12.29 has no SCS action. Expose a paired source only with
  the shared typed contract. Run the [Core acceptance cases](https://github.com/refineid/core/blob/main/Documentation/architecture/scs-over-rapp.md#acceptance-checks)
  through the native boundary and loopback host. Include a phone-only
  request with zero WinUI PIN callbacks, a card moved to the local
  reader after begin and shutdown while a reply is pending.

## 2. Where Windows meets Core

[Core's document model](https://github.com/refineid/core/blob/main/Documentation/architecture/document-sources.md)
defines identity, eligibility and source selection. A Windows caller can
already have selected a particular key or card handle. That constraint
travels with the request. The adapter cannot silently substitute a
different card, container or paired phone.

### One local authentication, two ways to find the key

```mermaid
flowchart TD
    Card["Local card insertion"] --> Prop["Windows Certificate Propagation"]
    Card --> Watch["RefineID watcher"]
    Prop --> Store["CurrentUser / My"]
    Watch -->|reconcile eligible entries| Store
    Store -->|certificate and provider link| Native["Edge or Firefox OS Client Certs"]
    Native -->|use selected key| Provider["Microsoft smart card CSP or KSP"]
    Provider --> Module["RefineID Card Module"]
    Direct["Firefox NSS with RefineID registered"] --> Token["RefineID PKCS#11 token and session"]
    Module -->|Windows card handle| Core["Core card operations"]
    Token -->|registry selection and eligibility| Core
    Core -->|local provider request| KSP["Microsoft Smart Card KSP"]
    KSP -->|FINEID| Module
    KSP -->|other supported card| Vendor["Registered card module"]
    Core --> PCSC["PC/SC transaction on the selected card"]
```

**Publication** makes a current certificate discoverable. Windows Personal
(`CurrentUser\My`) gives native clients a certificate and the provider
link needed to use its key. The private key stays on the card. The
[watcher](../crates/refineid-windows-credential-store/src/card_propagation.rs)
can repair a missing authentication link when propagation policy permits.
It also reconciles departures. The store can lag a card event. Its contents
alone establish neither current presence nor permission to sign.

**Use** starts with a selected key. The
[Card Module](../crates/refineid-minidriver/src/lib.rs) receives the
caller's `CARD_DATA.hScard`. It validates ABI inputs and uses that
handle for the local transaction. Resolving a document here must respect
the existing handle, even if another reader offers the same certificate.
Windows `cardid` and container GUIDs serve Windows mapping and caching.
Keep them out of the project-wide definition of document identity.

**Direct PKCS#11** discovers FINEID tokens and issuers independently of
Personal store publication. Core binds a local request to the selected
insertion, authentication certificate and allowed signing mechanism.
The Windows adapter [opens the key](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptopenkey)
by reader and container. Background discovery opens a silent key and drops it.
A signature request first matches the reader, certificate and insertion
silently. It repeats these checks on a fresh key with UI permitted. A silent
key can cause signing to fail with `NTE_SILENT_CONTEXT` before the PIN prompt.
FINEID uses the authentication container.
A directory card can use the container linked to the same certificate in
Personal by Microsoft Smart Card KSP. Core selects that path at admission.

The adapter checks the provider's reader and parsed certificate before
[signing](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptsignhash).
Only the real signature operation can display Windows Security. Core
releases the module lock for that call and checks the insertion again
before returning a signature. Cancellation, removal or a provider error
ends the request. The module never asks for a second PIN as a fallback.
Phone approval remains a separate registry operation.

### When does Windows need the signing certificate?

The [card model](../crates/refineid-minidriver/src/cardmod.rs) separates
authentication from complete container discovery when Windows supplies
stable insertion evidence. The watcher takes one Core `DocumentRegistry`
snapshot for authentication, departures and issuer presentation. It
learns the returning-card shortcut from a complete `CertBundle` and a
matching KSP authentication link in Personal.

If authentication is missing, the watcher opens only the named
authentication key on the selected reader, silently. It compares the
parsed certificate with the eligible Core leaf before adding a link.
It never requests the provider's whole certificate store or repairs a
missing signing entry. Windows Certificate Propagation can independently
request a complete container map.

| Request | Evidence needed |
|---|---|
| Check existing signing entries during cleanup | Confirm the same authentication leaf on a read-only session before requesting the qualified leaf. Reuse only on the same insertion with the same authentication leaf. A failed read defers deletion and preserves any authentication recovery request. |
| Offer authentication (`ksc00`, PIN1) | Eligible authentication certificate, its own key profile and current activation evidence |
| Enumerate the complete `cmapfile` | Accurate metadata for every offered container, including the signing key when present |
| Read `ksc01` or use the qualified key (PIN2) | The signing certificate and its own key profile. Each qualified signature requires a fresh card read. |

An authentication-only read cannot establish that the signing container
is absent. Keep an unexamined role distinct from an absent or ineligible
one. A complete map must preserve valid Windows container mappings.
Measure insertion to a usable authentication key separately from time to
a complete map. Check both again after removal and replacement. A fast
store update alone cannot prove a browser selected and used the right key.

### Local issuer discovery and signing

The [card authentication diagram](https://github.com/refineid/core/blob/main/Documentation/architecture/card-authentication.svg)
shows how an eligible insertion supplies a `CertBundle`. The watcher and
PKCS#11 module each read the public files in a single PC/SC transaction.
The selected file belongs to the card, so another client selecting a
different file between SELECT and READ BINARY can interrupt discovery.

The watcher presents verified intermediates in `CurrentUser\CA` for the
lifetime of the insertion. It leaves pre-existing entries alone. Firefox
can find those issuers on the PKCS#11 token. An issuer from the card does
not establish trust. The installer never adds a test root to Trusted Root
Certification Authorities. A complete test chain can still show an
untrusted root in Windows.

An RSA-3072 authentication operation can return 256 bytes followed by
`61 80` on T=1. The minidriver and PKCS#11 transport use Core's
`ResponseChain` to fetch the remaining 128 bytes with GET RESPONSE.
The PIN and signing command are each sent only once per exchange.

### Local certificate eligibility

The [document source model](https://github.com/refineid/core/blob/main/Documentation/architecture/document-sources.md)
separates setup from browser authentication. The Card Module, watcher and
local PKCS#11 use Core's `LocalAuthentication` observation. Only a
refined `AuthenticationCertificate` can create the authentication container.
A fresh check on the selected insertion reads PIN1 status without a credential.
A preset PIN can have all its retries and still await activation.

While PIN1 awaits activation, the card keeps its `cardid` for identification
and has an empty container map. Cached mappings cannot create missing
containers. A confirmed setup-only source contributes no certificates to
the watcher's inventory. A failed read alone cannot establish that the
previous card has gone. Other readers keep their own eligible certificates.
PKCS#11 rechecks readiness on a live insertion and retires the token's
sessions when it loses eligibility. Activation remains a local management
operation.

The Card Module checks idle contact sessions on reads of
[`cardcf`](https://learn.microsoft.com/en-us/windows-hardware/drivers/smartcard/file-system-requirements).
The file and container revisions distinguish the published sets. A verified
operation keeps its applet state. Protected sessions take their activation
decision at acquisition. If only a protected channel can read a card and
the provider returns no certificate, the watcher defers cleanup until a
readable inventory. It never requests a CAN for cleanup.

Windows can replace the PC/SC handle while the card stays in the reader.
On a new handle the Card Module reads the document again and checks its
`CardId` before carrying over the current context's virtual container map.
Only containers offered by the new observation appear in `cmapfile`.
The context retains a custom GUID while its container is hidden so the
same card can use that GUID again when it becomes eligible. The CSP cache
lookup runs at acquisition. A lookup inside a locked `cardcf` read can
call back into that same read and block Windows certificate propagation.

To check recovery, keep the card inserted and open a second shared PC/SC
handle. Give the existing card context the second handle, read `cardcf`
twice and count CSP cache lookups after acquisition. Both reads must
finish with the same revision and zero lookups. Confirm that silent
Windows key opens for both published containers still complete. A setup
card must keep its empty map across the same handle change.

### Cosmo X contact startup

The MSI binds the exact Idemia Cosmo X contact ATR recorded in Core.
The ATR identifies a card family. Only the live `LocalAuthentication`
observation determines whether a certificate can be offered.

On an ACR39U, the initial PKCS#15 application SELECT sometimes answers
`6B00` after idle power-down. During acquisition only, the Card Module
can perform one [warm reset](https://learn.microsoft.com/windows/win32/api/winscard/nf-winscard-scardreconnect)
for that refusal on the T=1 contact channel. It verifies the ATR before
reconnecting, restores the [caller's transaction](https://learn.microsoft.com/windows-hardware/drivers/smartcard/smart-card-minidriver-overview#transaction-management),
checks the protocol and ATR again and discovers the document from scratch.
No PIN, signing command or protected session enters this recovery path.
A failed contact observation cannot start a CAN flow. An unactivated
card has its setup identity, an empty container map and no certificate files.

### Where to put shared work

Keep the callback table, pointer checks, virtual files, container mapping
and Windows error translation in the Card Module. Keep Cryptoki sessions,
login state and object handles in the shared PKCS#11 crate. Put card
profile interpretation, activation checks, certificate refinement and
command construction in Core. Pass the typed certificate to an adapter
and encode DER when its caller needs bytes. Re-encoding and parsing it to
pass between Rust components adds work without checking the live card.

The [registry entry points](../core/Documentation/architecture/document-sources.md#operation-entry-points)
also serve the Windows settings app. WinUI and Win32 return the displayed
reader name and chip serial. The native entry starts a `MaintenanceEntry`
before copying identifiers. Core binds a `DisplayedMaintenance` to the
current insertion before the caller copies credentials or queues work.
`open_displayed_maintenance` checks the original prompt generation,
insertion counter, reader and chip, then owns the retry checks and
transaction.
The Windows ABI cannot report a removal and return of the same chip before
that request. A retained Core snapshot can carry the earlier insertion.

| Core decision | Windows responsibility |
| --- | --- |
| `LocalAuthentication` supplies readiness, typed identity and qualified leaf discovery | Use the PC/SC handle supplied through `CARD_DATA` and expose the virtual files and container GUIDs |
| `pin::preflight` resolves numbering, PIN lengths and the Estonian application | Adapt native PIN requests and translate errors |
| `Pin1Scope` checks credential binding and live retry state | Own the cache lifetime, checkout and invalidation on handle changes |
| `PrehashedRequest` selects a supported signature operation | Decode Windows padding and hash identifiers and return the expected signature format |
| Core reads public key components and supplies the T=0 command form | Allocate the Windows key blob and transmit on the caller's handle |

The Card Module uses the reader Windows has already selected. It never
opens a second connection to search for a different card. For a ready contact card with a stable insertion
counter, acquiring the context and reading `ksc00` need only the
authentication credential. The first request for a complete map, signing
metadata or `ksc01` loads the qualified certificate through Core. The
minidriver checks the handle, reader and insertion before and after the
read, then applies the cached container records. Later calls on that
context reuse the result.

Setup-only cards expose neither certificate. Protected channels and
readers without reliable insertion evidence keep discovery in the
original transaction. Reusing the public container map after a handle
change requires a matching parsed authentication certificate. See the
[measurement procedure](insertion-timing.md#separate-authentication-from-signing-discovery).

---

## 3. RAPP Remote Cards on Windows

RAPP allows Windows to authenticate using a FINEID card held by the holder's phone.

### A. In Firefox
- The PKCS#11 module exposes paired phones as virtual slots (`rapp:<device_id>`).
- When client certificate authentication is requested, Firefox selects the certificate
  and calls `C_Sign`.
- The module invokes `CardOperation::BrowserAuthenticate` over the local network stream.
- The phone prompts the user for biometric or PIN confirmation and returns the signature.
- **100% user-space**: zero kernel or virtual reader drivers needed.

### B. In Edge and Chrome
- Chromium browsers pick client certificates from `Cert:\CurrentUser\My` and sign
  through CNG, so a paired phone needs no reader at all.
- The RefineID app places the phone's authentication certificate in that store
  when it reads the card, bound to the **RefineID Key Storage Provider**
  (`ksp.rs` in the minidriver DLL, key name `rapp:<pair id>`).
- The browser's `NCryptSignHash` lands in the provider's `SignHash`, which sends
  `CardOperation::BrowserAuthenticate` to the phone over RAPP and returns the
  signature. The phone prompts the holder; Windows collects no PIN.
- **100% user-space**: the provider is a DLL loaded into the browser process; no
  driver, no virtual reader, no elevation at run time.
- A user-mode virtual reader presenting `REMOTE_SYNTHETIC_ATR` remains the later
  stage for software that only speaks the smart-card stack (Windows logon, RDP,
  EAP-TLS); it reuses the minidriver's remote arm unchanged.

---

## 4. Windows Plug and Play (PnP) Device Names

### "Unknown Smart Card"
When a card is inserted, the smart card filter driver gives it a device in
the SmartCard class (`{990A2BD7-E738-46c7-B26F-1CF8FB9F1391}`) whose hardware
ID is `SCFILTER\CID_` followed by all of the ATR historical bytes in
hexadecimal (Microsoft, [Discovery Process](https://learn.microsoft.com/windows-hardware/drivers/smartcard/discovery-process)):

| Card | Hardware ID |
| --- | --- |
| FINEID S4-1 v3.1 | `SCFILTER\CID_8031b865b08504021b1200f6829000` |
| FINEID S4-1 v4.0, chip 1.0.0 | `SCFILTER\CID_8031b865b085050011122460829000` |
| FINEID S4-1 v4.0, chip 2.0.0 | `SCFILTER\CID_8031b865b085051024122460829000` |
| Organisation card (FINEID S1 v5.0), contact and contactless | `SCFILTER\CID_0031b8640429ecc17394018083` |

With no INF naming that ID, Windows installs the inbox `scunknown.inf`, which
matches the compatible ID `SCFILTER\CID_87D25E32-AC0D-4EF0-B1E0-502C6B7DFB77`
with a null service and the name "Unknown Smart Card". Microsoft documents
that pairing a card with its minidriver uses only the ATR and `ATRMask`
under `Calais\SmartCards` ([Smart Card Plug and Play](https://learn.microsoft.com/windows-hardware/drivers/smartcard/smart-card-plug-and-play),
Pairing Process; Discovery Process, Winscard Discovery Process), so the
name has no documented effect on the Base CSP, the smart card KSP,
certificate propagation or client authentication.

### The INF
`refineid-msi` derives `refineid_card.inf` from the same card table that
writes the Calais registrations (`crates/refineid-msi/src/cards.rs`): one
exact hardware ID per field-observed contact ATR of each registered model
(`FineidCardModel::contact_atr_byte_sets`), each checked to fall inside its
registration's mask, decorated `NTamd64.10.0` and `NTarm64.10.0`. An INF
hardware ID has no wildcard, and the v4.0 historical bytes carry the chip
revision, so a revision not yet recorded keeps working through the Calais
mask and shows as "Unknown Smart Card" until a release records it. The only
identifier Windows offers for a card family is the Windows Smart Card
Framework card identifier (`GET DATA` tag `7F68` under the SC PnP AID),
which the card itself must carry. The install sections are those of the
inbox `msclmd.inf`: `Include=umpass.inf` with all five `UmPass` sections.
The INF writes no registry, copies no files and has no `DefaultInstall`: the
MSI stays the one writer of the Calais registrations. A known citizen NFC profile shares the contact
card's historical bytes and INF identifier. The MSI also registers its
complete proximity response with an exact mask.

### Citizen NFC

The app offers enrollment only on a recognized pad presentation. It
binds the form to that reader and generation. Core checks EF.CardAccess,
PACE, the protected serial and citizen numbering in one transaction.
The user chooses whether to save the printed CAN. Only the local
credential adapter persists it. The travel window uses a separate RAM
cache. No credential passes over RAPP.

The per-user watcher supplies the enrolled CAN to Core's
`refresh_bundles_with_can`. The usual readiness and issuer rules apply.
The minidriver uses the handle supplied by the Base CSP and Core's
`open_citizen`. On replacement it checks the original slot, generation
and protected serial before it adopts the channel. The initial lookup
uses the proximity profile. Later idle operations reopen with the serial
inside their own PC/SC transaction. Another public read can replace PACE
without changing the card handle. A sealed one-use PIN 2 operation
cannot be reopened or retried.
A contact read failure cannot switch an operation to PACE. The separate
Firefox PKCS#11 module does not consume these Windows registrations.

### Signing
Windows stages a driver package only with a signed catalog
([PnP Device Installation Signing Requirements](https://learn.microsoft.com/windows-hardware/drivers/install/pnp-device-installation-signing-requirements--windows-vista-and-later-)):

- On x64, a catalog signed by a trusted code-signing certificate is enough,
  and ranks with WHQL ([Signature Score](https://learn.microsoft.com/windows-hardware/drivers/install/signature-score--windows-vista-and-later-)).
- On Arm64, a release-signed catalog must be signed by WHQL (same page).
  The certified route is a Partner Center submission with an EV
  certificate; attestation signing is offered for testing only and cannot
  publish to Windows Update for retail ([Driver Signing Options](https://learn.microsoft.com/windows-hardware/drivers/dashboard/driver-signing-offerings)).

`packaging/windows/build-msi.ps1 -DriverPackage <dir>` embeds a signed
package; with only `-CertificateThumbprint` it generates the INF, catalogs it
with `makecat.exe` and signs the catalog. An unsigned build carries no INF.
The MSI installs the INF and catalog beside the agent, and the Card Module's
`RefineIdInstallCardDriver` custom action calls `DiInstallDriverW` on them;
`RefineIdUninstallCardDriver` (`DiUninstallDriverW`) removes the package on
uninstall and on rollback. A package Windows refuses leaves the installation
successful and is reported in a development build.

---

## 5. Technical Details for Windows PKCS#11

1. **Data Model (`CK_ULONG`)**:
   - Unix LP64: `CK_ULONG` is 64-bit (`u64`).
   - Windows LLP64 (MSVC x64 / ARM64): `unsigned long` is 32-bit (`u32`).
   - `ck.rs` must conditionally define `CK_ULONG` as `std::os::raw::c_ulong`.
2. **Calling Convention & Export**:
   - Export `C_GetFunctionList` with standard Windows `extern "system"` calling convention.
3. **Firefox registration**. The MSI installs the architecture-specific
   module at `C:\Program Files\RefineID\refineid_pkcs11.dll`. Each profile
   can load the library through [Security Devices](../README.md#firefox).
   Administrators can use Mozilla's
   [SecurityDevices Add policy](https://firefox-admin-docs.mozilla.org/reference/policies/securitydevices/)
   with the installed library path. The MSI owns only the library.

---

## 6. Key Storage Provider for a Paired Phone (Edge & Chrome)

On Windows, Microsoft Edge and Google Chrome authenticate client certificates through
CryptoAPI and CNG. For a mutual-TLS site (such as `https://suomi.fi` or
`https://card.refineid.fi`) the path to the phone is:

1. **Certificate in the user store**:
   - The agent alone publishes the phone's authentication certificate.
     RAPP §8.4 identifies the card by its leaf fingerprint. Each new
     session confirms the parsed leaf against its own current report.
     The pairing record stores no certificate. WinUI tracks its own live
     selection and never changes the browser store.
   - The agent adds the leaf and its provider link together in `Cert:\CurrentUser\My`.
     An existing entry must match both the leaf and `rapp:<pair id>`
     under `RefineID Key Storage Provider`. A foreign link stays untouched.
   - Core's document registry grants remote access while all physical
     slots are empty. Insertion suspends the phone before card inspection
     and invalidates outstanding requests. Removal allows fresh discovery.
     A browser offer may survive brief transport loss for up to 120 seconds
     since the last sighting. Signing always requires a current selection.
     The agent removes owned entries on withdrawal, expiry, loss of the
     pairing, exit and startup. A new local or remote source never inherits
     an operation already in progress.
   - The agent runs from sign-in to sign-out (`HKLM\...\Run`, value
     `RefineIDAgent`) and dials the phone when it appears (RAPP section
     8.3), so the entry is in place before a browser asks once the phone is
     in reach. A browser chooses a client certificate from the store
     (Chromium's `ClientCertStoreWin` enumerates `CurrentUser\My`) before
     any key storage provider is called, so when no entry stands nothing of
     RefineID is asked, and nothing can wake the phone for that handshake;
     the KSP's key calls come only after a certificate was chosen.
   - The KSP, the PKCS#11 module and the card module's remote arm read the
     offered certificate from this entry, while the pairing store's sighting
     says the offer stands (`offered_phone_certificate`).
2. **Provider registration**:
   - The DLL registers itself through `BCryptRegisterProvider` and
     `BCryptAddContextFunctionProvider` (`ksp_register.rs`), which write
     `HKLM\SYSTEM\CurrentControlSet\Control\Cryptography\Providers\RefineID Key Storage Provider`
     and append the name to the machine's `KEY_STORAGE` provider list, and
     tell CNG about them. A registration written straight to the registry is
     not seen until the next boot, because CNG caches its configuration.
   - The driver MSI calls the DLL's `RefineIdRegisterKeyStorageProvider`
     custom action after the file is installed and
     `RefineIdUnregisterKeyStorageProvider` before it is removed. The same
     unregister entry point is the registration's rollback action,
     sequenced before it, so a first installation that fails after
     registering leaves no provider entry behind; `install-dev.ps1` runs the same code
     through `rundll32`.
3. **Signing**:
   - The browser calls `CryptAcquireCertificatePrivateKey`; `ncrypt.dll` loads the
     DLL into the browser process, resolves `GetKeyStorageInterface`, and opens the
     key. `OpenKey` finds the pairing by its id in the Credential Manager store and
     fails with `NTE_BAD_KEYSET` unless it serves (confirmed by the phone, neither
     revoked nor forgotten) and carries the certificate.
   - `SignHash` maps the hash and padding to a RAPP signature algorithm
     (ECDSA by digest length; RSA PKCS#1 v1.5 with SHA-256/384/512; RSA-PSS with
     SHA-256), sends `CardOperation::BrowserAuthenticate` to the phone, and
     returns `r || s` or the big-endian RSA integer. A denial on the phone is
     `NTE_USER_CANCELLED`.
   - The provider is read-only: no key creation, import, decryption or secret
     agreement; every such entry answers `NTE_NOT_SUPPORTED`.
   - Zero PIN transport occurs over the network, and zero PIN logging occurs on either host.

The TPM virtual smart card of earlier builds is gone: its registration claimed every
TPM virtual card on the machine (issue #71), and Hyper-V guests cannot create one.

---

## 7. Windows Installer (MSI) Packaging

Packaging is implemented natively in Rust via `crates/refineid-msi`:
- Generates standalone architecture-specific MSIs (`RefineID.CardDriver-<version>-<arch>.msi`)
  using the Windows Installer Win32 API and `makecab.exe` without third-party dependencies.
- Installs `refineid_minidriver.dll` to `C:\Windows\System32`.
- Registers the three FINEID card identities in `Calais\SmartCards`:
  1. `FINEID-S4-1-v3.1` (Physical card)
  2. `FINEID-S4-1-v4.0` (Physical card)
  3. `FINEID-S1-v5.0` (Idemia Cosmo X organizational card, contact only)
- Registers the same DLL as the `RefineID Key Storage Provider` for CNG
  through two custom actions in the DLL itself (section 6), removes the
  registration on uninstall, and rolls it back when an installation fails
  after it.
- Leaves the shared Windows Smart Card service running during upgrades.
- When given a signed driver package, installs `refineid_card.inf` and its
  catalog beside the agent and adds them to the driver store (section 4).
- Replaces every installed package of an earlier or the same version,
  refuses a downgrade, and removes what development installs outside the
  package left: [installer-upgrade.md](installer-upgrade.md).

---

## 8. RefineID WinUI 3 Desktop App

The Windows desktop application (`apps/RefineID`) is built with modern WinUI 3 and
Windows App SDK:
- Fluent Design with Mica backdrop and system styling.
- Local smart card verification (PC/SC) by default, pairing management, and outbound phone reader discovery (deprecating inbound firewall rules and UAC elevation per [remote-transport-and-discovery-architecture.md](remote-transport-and-discovery-architecture.md)).
- Native builds for `win-arm64` and `win-x64` targeting .NET 10.

## 9. Remote use is off by default

RAPP ships present but disabled until pairing completes. An unconfigured
machine runs no agent process, no named pipe, no listener and no startup
entry: nothing to attack. While the app is open it dials out to the
phone itself and is the sole writer of the phone's certificates into
the Windows certificate store; the phone is usable only while the app
is open. After a first successful
RAPP setup the app offers a startup task once, in settings rather than
as a prompt. Local drivers (minidriver, KSP) ride in a separate admin
installer, not the Store app.
