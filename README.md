# RefineID for Windows

Public, native Windows middleware for Finnish FINEID (citizen and
organizational) and Estonian eID cards.

The [first Microsoft Store release](doc/store-and-driver-distribution.md)
targets document verification and in-app card operations. Microsoft signs
the MSIX. The app can verify documents without a reader, phone or separate
installer.

The [middleware bundle preview](doc/store-and-driver-distribution.md#middleware-bundle-preview)
packages the app and middleware together for x64 and ARM64. It tests
delivery while system-wide registration remains unresolved.

The diagram below shows the wider RefineID software suite. System-wide
card access uses optional middleware installed separately from the Store
app. Our Rust Card Module is a user-mode smart-card minidriver. It implements the
Microsoft Card Module ABI and connects the Windows Base Smart Card CSP/KSP
stack to a FINEID card through PC/SC.

```text
Edge / Chrome / VPN / RDP                    Firefox / Thunderbird
Firefox x64 (OS Client Certs)                   (direct PKCS#11)
            |                                refineid_pkcs11.dll
 Microsoft Base CSP/KSP <--- local key via KSP -------|
            |                                         |
 refineid_minidriver.dll                       token discovery
            \                                         /
             +───────────────+───────────────────────+
                             |
                       refineid-core
                             |
               +─────────────+─────────────+
               |                           |
             PC/SC                    RAPP Stream
               |                           |
          FINEID card                 Paired phone
```

This is a user-mode DLL, not a kernel driver. No C++ compatibility layer is
used. Windows requires a small `unsafe extern "system"` boundary for the Card
Module function table and caller-owned pointers; the protocol, parsing, PIN
handling, and cryptographic state machines remain safe Rust.

[Follow a browser request](doc/browser-architecture-and-rapp.md#2-where-windows-meets-core)
through the Windows certificate store or direct PKCS#11. The guide
separates certificate publication from use of the card's private key.

Status: beta. The imported reference implementation has been hardware-tested
with FINEID S4-1 v3.1 and v4.0 cards, including:

- authentication and qualified-signature certificate enumeration;
- PIN1 and PIN2 verification;
- RSA-3072 PKCS#1 v1.5 and RSA-PSS signing;
- ECDSA P-384 signing;
- Windows certificate propagation and Edge client authentication;
- Field-tested on Ubuntu with Chrome & Firefox.

This public port has revalidated the contact path locally with a real FINEID
S4-1 v3.1 RSA card and an ACR39U reader:

- `certutil -scinfo -silent` selected the RefineID Card Module without an
  unknown-card error;
- the PIN page restored PIN2 with the recovery code and the card reported
  five attempts plus the changed-from-factory flag afterwards; and
- Microsoft KSP calls completed and locally verified RSA-3072 PKCS #1 v1.5 and
  RSA-PSS signatures with both PIN1 and PIN2.

CI still cannot replace that hardware proof, and the separate NFC acceptance
boundary is documented below.

### Contactless NFC status

For a supported Finnish citizen card, put the card on the NFC pad and
choose **Enter card CAN**. **Save CAN in Windows** checks the printed
number on the card before saving it in your Windows Credential Manager.
With the enrolled card on the pad, open Settings and choose **Forget
this card's CAN** to remove its two local entries. The initial lookup
uses the exact proximity profile. A replacement handle requires the
protected chip serial. Enrolling another card of the same model changes
which card can open automatically. No PIN, PUK or document image is
saved by this feature.

An upgrade keeps existing personal card credentials from the experimental
Windows minidriver. To remove an older entry without presenting the card,
open **Credential Manager → Windows Credentials** and remove the relevant
RefineID generic credentials (`RefineID_NFC_SERIAL_` and `RefineID_NFC_ATR_`).
The profile entry is shared by cards of the same model.

On an ACS ACR1581, PICC is the NFC pad and ICC is the contact slot.
The internal SAM is not a document reader. The Windows smart card
provider, watcher and Firefox module use Core's protected read path.
Save the citizen card CAN in RefineID before opening Firefox. Keep the
card on the pad through authentication. Windows Security requests PIN 1
when the browser needs the local key.

### PINs

The PINs entry of `apps/RefineID-winui`, shown while a card reader is
connected, opens the PIN page, a narrow C# UI over the Rust card-service DLL
(`refineid_settings_ffi`). It can:

- inspect a card, counter-safe, to learn what it waits for;
- change PIN 1 or PIN 2;
- restore either PIN with the recovery code;
- activate a new card while binding every modifying command to the inspected
  reader and card serial: a card that still waits for its activation opens
  the PIN page with the activation section alone as soon as it is seen; and
- verify and save a personal card’s printed CAN for the NFC pad.

PIN, recovery, and activation values cross the FFI as bounded byte arrays, are
zeroized in the Rust domain types, and never enter the JSON response or event
stream. The CAN is saved only after a live PACE proof. No PIN or recovery code
is placed in Windows Credential Manager.

## Nightly and beta builds

Download the [Windows installers](https://refineid.github.io/windows/).
Each EXE contains the native x64 and ARM64 app, runtimes and optional
Card Driver. Choose Release for testing without RefineID diagnostic
logging or Development for the Log window. Close the app and run a newer
installer of the same edition to update. The two editions have separate
per-user installations and share one optional machine-wide Card Driver.

Nightly and beta builds are for public testing. These builds can be
unsigned, including the ARM64 and x64 Card Driver installers (`.msi`).
Windows may display “Unknown publisher” or block an unsigned installer.

When the middleware is missing, the unpackaged test apps offer to download the unsigned
nightly for your Windows architecture. Windows on Arm gets ARM64 even
when the app runs under x64 emulation. The app checks the download
against [SHA256SUMS](https://refineid.github.io/windows/SHA256SUMS)
before you save it. You start the installer separately.

The [unsigned nightly app bundle](https://refineid.github.io/windows/RefineID-nightly.msixbundle)
includes x64 and ARM64. It requires local test signing before installation.
It does not register system-wide middleware. Check the
[bundle SHA-256](https://refineid.github.io/windows/RefineID-nightly.msixbundle.sha256)
before testing. Use an isolated Windows test environment.

Separate unsigned driver test downloads are available for
[ARM64](https://refineid.github.io/windows/windows-drivers-nightly-arm64.msi)
and [x64](https://refineid.github.io/windows/windows-drivers-nightly-x64.msi).
The [build record](https://refineid.github.io/windows/nightly.json) identifies
the source revision and GitHub Actions run.

### Firefox

#### Native x64 Firefox on Windows x64

Install the x64 Card Driver MSI and insert an activated card in a contact
reader. Try [DVV authentication](https://dvv.fineid.fi/en/authentication)
with Firefox's default settings. The built-in OS Client Certs bridge uses
the Windows certificate store and the RefineID minidriver.

On Windows 11 x64 with Firefox 162.0.2 and an ACS ACR39U, an ECC citizen
card worked on Suomi.fi and DVV. An RSA organizational test card also
worked on DVV. Neither card needed RefineID PKCS#11 registration.

**After a card swap**, the watcher checks for missing certificates on
the first scan. It publishes only after reading the card and confirming
that the authentication certificate is ready. Firefox can ask Windows
for certificates before the scan finishes. If that happens, leave the
card inserted, check the current user's Personal store (`certmgr.msc`)
and start a fresh sign-in once the certificate appears.

When a previously verified card returns to the same empty reader, the
watcher can use the Windows propagation service's fresh read. It checks
the current insertion and key container, revalidates the public issuer
path and publishes only the authentication certificate early. Windows
can finish the signing certificate while the browser uses the reader.
A new card or a missed notification still goes through full discovery.
See [insertion timing](doc/insertion-timing.md) for the diagnostic procedure.

Both swap directions passed on the first attempt with Firefox running
once Windows had published the new certificates. An earlier failed
attempt required a full Firefox restart. [Windows #73](https://github.com/refineid/windows/issues/73)
tracks that intermittent failure and the separate 32-bit Firefox test.

#### Native ARM64 Firefox

Register the RefineID PKCS#11 module once per profile.
For supported local FINEID cards, Windows Security handles the PIN through
Microsoft Smart Card KSP. Directory-discovered cards such as Estonian eID
use this path when Windows already links the same certificate to that
provider. Other directory cards retain the direct login path. Paired
phones continue to handle their own approval.
[Firefox 162.0.2 excludes Windows ARM64 from OS Client Certs](https://github.com/mozilla-firefox/firefox/blob/FIREFOX_162_0_2_RELEASE/security/certverifier/NSSCertDBTrustDomain.cpp#L1683-L1696).
Changing `security.osclientcerts.autoload` cannot enable it there.

The Card Driver MSI installs the native PKCS#11 module in
`C:\Program Files\RefineID\refineid_pkcs11.dll`. Use Firefox of the same
architecture as the module. In Firefox Settings, open **Privacy & Security
→ Certificates → Security Devices → Load**. Enter `RefineID` and select
the installed DLL. Insert a card and check that a token appears under
**RefineID** before starting sign-in.

For RSA-3072 cards, the module offers PKCS#1 v1.5 and RSA-PSS. Its PSS
profile uses SHA-256, MGF1-SHA256 and a 32-byte salt. This supports
[rsa_pss_rsae_sha256 in TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.3).
With an activated organizational RSA test card already in the reader,
Firefox Private on Windows 11 ARM64 authenticated on fresh TLS 1.3
connections in the [loopback test](tests/BrowserTls/README.md).
[Windows #99](https://github.com/refineid/windows/issues/99) tracks the
separate case where Firefox loads the page before card insertion.

You can leave Firefox open during upgrades. It uses the new module the next
time it starts. Before uninstalling, select
**RefineID → Unload** in Security Devices. The installer leaves Firefox
profiles and enterprise policies untouched.

Production Windows binaries must be Authenticode-signed. See the
[release policy](SECURITY.md#release-policy) for the checks required
before a public end-user release.

## Build

Start with [Windows 11 development and live tests](doc/windows-development.md)
for VM setup, GitHub access, signed commits and checking what is running.

Requirements:

- Windows 11;
- the latest stable Rust through `rustup`; the exact release is pinned in
  `rust-toolchain.toml`;
- the latest .NET 10 SDK for the WinUI apps;
- the latest Visual Studio (2026 or later, Community or Build Tools) with the
  *Desktop development with C++* workload, including the MSVC build tools for
  x64 and ARM64 and the latest Windows 11 SDK.

On a machine with none of this, start from [doc/toolchain.md](doc/toolchain.md),
which gets Git and the repository first. With a checkout, install all of them,
or update them to their latest releases, at the desktop and not over SSH, with:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/setup-dev-tools.ps1
```

See [doc/toolchain.md](doc/toolchain.md) for what the script installs, the
architecture-specific tool requirements, and cross-building the Windows target
from macOS or Linux, and
[doc/store-and-driver-distribution.md](doc/store-and-driver-distribution.md)
for Store submission and optional middleware distribution.
The [release checks](doc/windows-release-checks.md) include two sample
PDFs for testing verification without a reader or phone.

Build the development Card Module for both supported architectures:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass `
  -File scripts/build.ps1 -Architecture x64,arm64
```

The script builds the debug configuration, which reports its errors (see
[Development builds](#development-builds)); `-Configuration Release` builds
the release profile instead.

Outputs:

```text
dist/x64/refineid_minidriver.dll
dist/arm64/refineid_minidriver.dll
dist/SHA256SUMS
```

Run the host checks:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Managing build cache

During development, Cargo build artifacts and `rustc` incremental compilation caches can grow significantly.

```sh
# Sweep unused build artifacts older than 14 days
cargo sweep -t 14

# Clean incremental compilation cache if disk space is needed
find target -type d -name "incremental" -prune -exec rm -rf {} +
```

Build the unpackaged x64 app:

```powershell
dotnet build apps/RefineID-winui/RefineID.csproj `
  -c Release `
  -p:Platform=x64 `
  -p:WindowsPackageType=None `
  -p:EnableMsixTooling=false
```

## Development builds

A development build makes every error visible. The debug configuration
(Rust `debug_assertions`, C# `DEBUG`) reports each failure of every
RefineID process, the app, the agent, the Card Module inside `lsass.exe`,
browsers and `certutil.exe`, the PKCS#11 module, the document signer and
the RAPP crates, to the Windows Event Log: Application log, source
`RefineID`, event and cause by name only (`refineid-dev-errors`). The app
opens its Log window when an error arrives; Ctrl+Shift+E or the version
line opens it again. A release build contains no logging at all.

Read the entries from PowerShell:

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'RefineID' } |
  Format-Table TimeCreated, Id, Message -AutoSize
```

Build the development app package, the debug configuration signed with the
development certificate (`CN=RefineID` with the code-signing EKU):

```powershell
dotnet publish apps/RefineID-winui/RefineID.csproj `
  -c Debug `
  -p:Platform=x64 `
  -p:WindowsPackageType=MSIX `
  -p:EnableMsixTooling=true `
  -p:GenerateAppxPackageOnBuild=true `
  -p:AppxPackageDir=dist\msix\ `
  -p:PackageCertificateThumbprint=<thumbprint>
```

### Desktop app and Store screenshots

The [Windows Store candidates workflow](.github/workflows/store.yml) produces
an unsigned `RefineID-Desktop-<architecture>-<commit>` alongside each Store
upload. Download a trusted build for your CPU, extract the whole archive
and run `RefineID.exe` with Windows App Runtime 2 installed. The desktop
app uses the same Release configuration, build time and native bridges as
the Store candidate. It runs unpackaged and does not install drivers.

For card or phone tests, [build the matching desktop and driver
package](doc/windows-development.md#deploy-one-matching-build). The
development installer checks the driver files and running processes by
default. Use `-VerifyOnly` before testing.

For standalone UI work with no hardware acceptance, use PowerShell 7.3
or later and a trusted, unpacked build folder.

```powershell
$app = ./scripts/install-dev-app.ps1 -Source .\desktop-build -AppOnly
& $app
```

The script checks the CPU and copies the build to
`%LOCALAPPDATA%\RefineID\Development\Desktop`. It checks the files before
asking the previous development window to close normally. Added files or
changed contents stop the update. A successful update retires the previous
copy. Keep documents outside this folder. The source folder, installed
drivers, Store app and phone pairings stay untouched.

To capture Store images, use an unlocked Windows desktop with the matching
checkout, PowerShell 7.3 or later and the .NET 10 SDK. Pick a new output
directory for each run.

```powershell
./scripts/capture-store.ps1 -AppDirectory C:\RefineID\desktop -Destination C:\RefineID\screenshots
```

The [capture host](tests/StoreScreenshots) opens the built app's real WinUI
window in a separate process for each of English, Finnish, Swedish and
Estonian. It disables live discovery before the page loads and supplies
a fictional cardholder and sample PDF names. It checks the language,
document count and layout, then captures just that window at 1366 × 768.
Review all four PNGs before uploading them. The host and sample data stay
outside both app artifacts.

## Development install

Keep test-signed DLLs on development machines.

For an isolated development machine with Windows test-signing policy configured,
build the matching architecture and run an elevated PowerShell. The script
first uninstalls any RefineID Card Driver MSI and whatever an earlier
development install left, so a development install and the MSI never stand
side by side (`doc/installer-upgrade.md`). It also registers the `RefineID`
event source that development builds report to:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass `
  -File scripts/install-dev.ps1 `
  -DllPath dist/x64/refineid_minidriver.dll `
  -AllowUnsigned
```

The MSI registers the exact citizen NFC profiles supported by Core. For
the standalone development script only, read the full ATR reported by
the ACR1581 PICC interface with `certutil -scinfo` and use that value.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass `
  -File scripts/install-dev.ps1 `
  -DllPath dist/x64/refineid_minidriver.dll `
  -ContactlessAtrHex '<exact ATR from certutil -scinfo>' `
  -AllowUnsigned
```

Choose **Enter card CAN** in RefineID and confirm **Save CAN in Windows**.
The installer and command line do not take a CAN.

Validate with a reader and card:

```powershell
certutil -scinfo
powershell -NoProfile -ExecutionPolicy Bypass `
  -File scripts/test-card-sign.ps1
```

Log in to card-authenticating sites in Edge, with the card in a reader. The
script drives Edge with a fresh profile and selects the card's certificate
for each site for the run only; enter PIN 1 in the Windows Security dialog
when Windows asks for it. It needs Python 3 with the `playwright` package:

```powershell
python3 -m pip install playwright
python3 scripts/test-browser-edge.py --url https://card.refineid.fi `
  --expect-title "Card-authenticated guestbook"
```

The [loopback browser test](tests/BrowserTls/README.md) compares Firefox, Edge
and Chrome with a card already present or inserted after page load. It records
which requests share a TLS connection and whether the browser presented the
test card on TLS 1.2 or TLS 1.3. No external login service is involved.

Remove the development installation, and any RefineID Card Driver MSI:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass `
  -File scripts/install-dev.ps1 -Uninstall
```

A Card Module that a running program has loaded is deleted when Windows
restarts; the script says when that is needed.

## Web eID authentication

The [development installation](doc/windows-development.md#web-eid)
can serve Estonia's official Web eID extension in Firefox and Edge.
It handles ID-card login only. Installations that use ID-software for
Web eID should keep their existing provider. Registering another host
under the same name can interrupt browser document signing.

Choose ID-card login on the service. Check the address in Windows Security
before entering PIN 1. With an eligible paired phone,
review and approve on the phone. Keep SCS off unless a separate service
needs it. Web eID needs no local HTTPS certificate.

## Signature Creation Service (SCS)

Open **Settings** (gear) → **Signature service (SCS)**. The service is
off by default. When enabled, it runs while the app is open. The first
use asks Windows to trust a dedicated localhost certificate authority
for the current user. Turning the switch off removes that trust and
the server key. Turn it off before uninstalling.

Use one activated Finnish citizen, Finnish organizational or EstEID 2025 card
in a local contact reader. Approve only operations you started. Check the site
reported in the request against your browser. A local application
can also supply that address.
PIN1 authenticates, PIN2 signs. A website never needs your card PIN.
See the [Windows acceptance checks](doc/windows-release-checks.md#scs).

## Local identity card travel details

Select the name or icon of a Finnish citizen card in a Windows reader.
Enter the printed CAN in **Travel details** and choose **Read**. The app
reads the fields, portrait and available handwritten signature in one
protected session. Close the travel window with its title-bar **X** or
Esc. Reopen it with the same card inserted to see the checked result
without another CAN prompt. Core keeps the CAN and result in memory
until card or reader removal, session lock, disconnect or exit. If Windows
cannot report session changes, closing or leaving the view clears it.

Use either image's menu to copy or save its original pixels as PNG.
Only the preview adapts the backdrop and ink to the current theme.
With an empty local reader, the home page prompts for a card. It suggests
a phone reader only when no local reader is attached. If an inserted card
does not answer, Core can request one shared power-up before inspection.
Check the chip orientation if **Card not responding** persists.

## Remote authorization (RAPP)

`crates/refineid-rapp-core` implements the requester role of the Remote
Authorization Proxy Protocol, [RAPP v26.12.29](core/Documentation/protocols/rapp-v26.12.29.md), through the `refineid_rapp` engine.
RAPP lets this Windows machine use an identity card held by the holder's
phone: pairing takes the six-character code the phone shows (`CPace`,
then `Noise_XXpsk3`), every session is a mutually authenticated
`Noise_KK` channel that the phone opens with `session.ready` and its card
status, each operation lives inside its session, the phone takes the PIN
for each key it uses (PIN 1 asked once and held in its memory, PIN 2 for
every signature), and no CAN, PIN, or private key ever reaches the
requester. Browsers, the PKCS#11 slot and the card module are offered the
phone's certificate while a session on this computer heard its card
within the last 120 seconds. WinUI displays the cardholder only while the
live session confirms that same card. Signing also requires the phone's
current signing offer.

A card in any physical reader takes precedence, including an unactivated
card. The agent withdraws the phone's browser entry before inspecting the
local card. Removing the card lets Windows reconnect without pairing again.
Only the agent writes that entry. WinUI and Firefox check the selected
phone and card independently before releasing an operation's result.

### Read a passport or identity card

Keep RefineID open on the paired phone. For a passport, open the passport
on the phone and select **Scan with phone** in Windows. For an eligible
identity card, select the holder’s name or icon. Follow any reader prompts
on the phone. Keep the document open and Windows in the foreground.

**Load photo** and **Load signature** request images separately. The
signature option appears only if the chip lists a handwritten signature.
Select a loaded image for **Copy** or **Save as…** (full-resolution PNG).
Choose a new filename. Opening the file picker clears the document view,
even if you cancel.
Windows shows an image only if its document type, issuing country and
document number match the details on screen. Leaving the window clears
the result. The phone checks the disclosed data against the chip's
security object. The display makes no claim about issuer trust.

### Pairing and transport

Windows reuses its saved pairing. To change phones, forget the pairing
first. Forgetting sends a best-effort `pairing_revoked` close on an open
session. The receiving peer removes the pairing immediately. If the
devices are disconnected, forget the pairing separately on each device.
A failed connection alone never deletes a pairing. Keep the phone,
desktop app and browser drivers on the same RAPP version. Core checks
the RAPP date in Bonjour discovery and saved pairing keys. After a
RAPP version change, pair again.

Windows discovers local network and Bluetooth LE readers together.
An existing pairing prefers TCP and can also use Bluetooth GATT for
the entire operation. Multiple phones can stay open. Only the phone
that confirms the pairing can serve requests. A busy phone gets another
turn after the other candidates.

The agent publishes browser identities. A signing request names both
the pairing and the card selected by Windows. The key provider verifies
the answer against the certificate it opened. See [phone discovery and
transport](doc/remote-transport-and-discovery-architecture.md) for the
handoff between processes.

On launch, WinUI refreshes [DVV's public CA directory](https://dvv.fineid.fi/api/v1/cas)
if the local copy is at least a week old. This runs independently of card
use. The agent and Firefox module can then build the authentication path
offline when the phone supplies only the leaf. The directory grants no
trust. RefineID never adds a test root to Trusted Root Certification Authorities.

During pairing, Windows skips incompatible offers and keeps looking for
a compatible phone. If the search ends with only incompatible offers,
WinUI asks you to update RefineID on both devices. A saved pairing does
not exchange version numbers in the clear. If the handshake fails or the
phone closes it early, an explicit connection attempt suggests checking
for updates. An offline phone or discovery timeout gives no version hint.
Keep the existing pairing when updating the app and its native libraries.

WinUI accepts a live document-signing offer for the displayed card,
including `on_demand`. Discovery never asks the phone for that deferred
certificate. After the user chooses a document, Windows connects to the
displayed pairing and checks the authentication fingerprint again after
processing queued status reports. It reads the qualified certificate and
requests the signature on that same session. A card change or withdrawal
invalidates the selection even if the original card returns.

Browser identity grace never authorizes signing. A required PIN 2 change
leaves PIN 1 authentication and document verification available.

After signing and verifying each PDF, WinUI opens Save As with the source
folder and Core's timestamped filename suggested. The completed PDFs wait
in a temporary folder until you choose where to save them. Existing files
are preserved. Choosing another name after a write error uses the same
signature. Cancelling discards that signed copy and keeps the original
in the queue. ASiC-E output is unchanged.

## Accessibility and UI Automation (UIA)

The RefineID application (`apps/RefineID-winui`) implements first-class
Windows Accessibility support through Microsoft UI Automation (UIA) and WinUI 3
`AutomationProperties` (`HeadingLevel`, `AutomationId`, `Name`, `HelpText`). This
provides accessible semantics for screen readers (such as Windows Narrator) and
serves as assistive technology for autonomous AI agents navigating the desktop
deterministically. See [doc/accessibility-and-ui-automation.md](doc/accessibility-and-ui-automation.md)
for architecture details.

The application follows the Windows display language in English, Finnish and
Swedish, with English as the fallback; the strings are under
`apps/RefineID-winui/Strings`.

## Security boundary

- PIN values and private card material must never be logged.
- A card in a reader of this computer follows the phone's PIN rule (RAPP
  v26.11.2 section 11 item 2): PIN 1 is held in process memory only after a
  card-confirmed PIN 1 verification (which resets the card's retry counter to
  the try limit, FINEID S1 v4.2 section 3.5), never before verification
  success when the counter is below the try limit (with no one-use bridge),
  never in storage, and with no time window. It ends when the card is removed
  or replaced, rejects it, or reports a retry counter below the try limit (or
  unreadable), or when the user or the process ends it; a transport failure
  or failed counter read may retain an existing entry, but retaining it never
  authorizes presenting it without a fresh live counter reading permitting
  reuse. PIN 2 is entered for every signature and never held.
- Secret byte containers are zeroized on drop.
- `unsafe_code` is denied workspace-wide and explicitly expected only in the
  Windows ABI adapter.
- Every operation is bounded by the card and Windows API result; unsupported
  Card Module operations fail closed.
- Release optimization keeps integer overflow checks enabled.
- x64 and ARM64 release DLLs enable high-entropy ASLR, NX, and Windows
  Control Flow Guard.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and
[CONTRIBUTING.md](CONTRIBUTING.md) for the public review rules.

## License

Apache License 2.0.
