# Installer upgrade and cleanup

Installing a RefineID Card Driver package leaves exactly that build on the
machine: no earlier package, and nothing an earlier development install or
earlier build wrote that this build cannot use. This file says how the
package (`crates/refineid-msi`), the Card Module's custom actions, the
development installer (`scripts/install-dev.ps1`) and the pairing store
achieve that, and what they leave alone.

## Package identity

- **UpgradeCode** `{DBD5521A-AA2C-45D1-B79C-8535E2C262A5}` is the one
  authored identifier and has never changed (`crates/refineid-msi/src/main.rs`).
  Windows Installer finds every earlier package by it.
- **ProductCode** and **PackageCode** are derived from it (RFC 4122 version 5)
  over the build stamp and a SHA-1 of the payload files. Two builds with
  different files are different products, even with one stamp; the same
  files rebuilt give the same codes, so the second install of an identical
  package is a repair, not a second product.
- **ProductVersion** is the build stamp `YY.M.D.HHMM` (UTC, `HHMM` = hour ×
  100 + minute; `packaging/windows/build-msi.ps1`, `crates/refineid-stamp`)
  folded into the three fields Windows Installer compares:
  `YY.M.(D × 1000 + slot)`, the slot being the minute of the day scaled to
  0–999 (`Version::product_version`). Builds two minutes apart always get
  distinct, ordered versions.

## Upgrade: every newer build replaces the installed one

The `Upgrade` table has two rows for the package's UpgradeCode:

| Range | Attributes | Property | Effect |
|---|---|---|---|
| `0.0.0` to this version, both inclusive | min and max inclusive | `OLDERVERSIONBEINGUPGRADED` | removed by `RemoveExistingProducts` |
| above this version | detect only | `NEWERVERSIONDETECTED` | install refused |

- The removing range includes the package's own version, so a rebuild in the
  same version slot (same ProductVersion, other ProductCode) replaces the
  earlier one. `FindRelatedProducts` runs only on the first install of a
  ProductCode, so a package never removes itself.
- `FindRelatedProducts` runs at sequence 25, before `LaunchConditions` at
  100, in both the UI and the execute sequence: the downgrade guard is the
  launch condition `NOT NEWERVERSIONDETECTED`, with the message
  "A newer version of RefineID Card Driver is already installed."
- Both properties are listed in `SecureCustomProperties`, so an
  installation started from a user's session (double-click, UAC prompt)
  passes the products it found to the elevated part that removes them.
- `RemoveExistingProducts` runs right after `InstallInitialize`: the
  earlier package is uninstalled completely, its own uninstall custom
  actions included, before any file of the new one is laid down.

## File replacement

The minidriver, PKCS#11 module and watcher carry a four-part `VERSIONINFO`
from the same `REFINEID_VERSION` as the MSI. The packager reads the images
with [MsiGetFileVersionW](https://learn.microsoft.com/en-us/windows/win32/api/msi/nf-msi-msigetfileversionw)
and rejects missing or mismatched metadata before building the cabinet.
Their `File.Version` fields keep the full stamp, including the minute.
Only `ProductVersion` uses the shorter upgrade ordering above.
The optional INF and catalog have no file version.

Under [Windows Installer file versioning rules](https://learn.microsoft.com/en-us/windows/win32/msi/file-versioning-rules),
a versioned image replaces an older or unversioned copy even when the
older file looks user-modified. A process may still hold an old image.
After an upgrade, check all three installed versions and hashes against
the extracted MSI. Report a 3010 result as pending and let the next normal
restart finish it. Never force a reboot or reinstall for an acceptance test.

## Uninstall removes what the package wrote

| What | How |
|---|---|
| `System32\refineid_minidriver.dll`, `Program Files\RefineID\refineid-agent.exe`, `Program Files\RefineID\refineid_pkcs11.dll` and the optional driver package's INF and catalog | `File` rows of the package's components |
| The Calais registrations the package authors (`crates/refineid-msi/src/cards.rs`) | their `Registry` values, and a `Registry` row with name `-` per key, which removes the key with every value and subkey |
| Every other Calais registration whose `80000001` names `refineid_minidriver.dll`, in both registry views | the Card Module's `RefineIdRemoveCardRegistrations` (`crates/refineid-minidriver/src/card_registrations.rs`), before the files go |
| The `RefineIDAgent` value under `HKLM\...\CurrentVersion\Run`, which starts the agent at every sign-in | its `Registry` row |
| The `RefineID Key Storage Provider` CNG registration | `RefineIdUnregisterKeyStorageProvider` |
| The driver package in the driver store | `RefineIdUninstallCardDriver` |

## Installing removes what installations outside the package left

Development installs (`scripts/install-dev.ps1` before this change, and its
earlier revisions) wrote outside any package. On a first installation of
its ProductCode, a fresh one or an upgrade, the package removes:

- **The System32 Card Module copy.** A `RemoveFile` row deletes
  `System32\refineid_minidriver.dll` before `InstallFiles`. This also cleans
  up copies from development installations outside Windows Installer.
- **The Firefox module copy.** The same rule replaces a previous
  `Program Files\RefineID\refineid_pkcs11.dll` even if it was manually
  updated in place. Firefox profiles retain their module registration.
- **Calais registrations of this module the package does not author**
  (`FINEID-Dev-CCID`, `FINEID-S4-1-v4.0-contactless`,
  `FINEID-RAPP-Virtual`, and any other). `RefineIdRemoveCardRegistrations`
  runs deferred as `LocalSystem` after the files are in place and before
  `WriteRegistryValues`. It deletes every registration whose `80000001`
  names `refineid_minidriver.dll`, bare or at the end of a path, in any
  case, in the 64-bit and the 32-bit view; then the package writes its own.
  Ownership is that value alone: another vendor's registration names
  another module and is never touched. The action has no undo, and a repair
  does not run it, because a repair need not rewrite the registrations.
- **The development backup** `ProgramData\RefineID\backup\refineid_minidriver.dll`,
  with its folders when empty (`RemoveFile`, on install and uninstall).
- **The development event source**
  `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\RefineID`
  (`RemoveRegistry`). Release builds never log.
- **The key storage provider** of a development install has the same name
  and the same image, `refineid_minidriver.dll`, so the package's
  registration takes it over (`CRYPT_OVERWRITE`) and its uninstall removes
  it.

### Files in use

Keep Firefox open. Windows can move a loaded file into
`Config.Msi` as a rollback copy, install its replacement at the original
path and defer cleanup of the old copy until a normal Windows restart
(log message 1903). A running process keeps using its existing mapping.
Firefox loads the update on its next launch. No profile edits are needed.

The package sets [REBOOT](https://learn.microsoft.com/en-us/windows/win32/msi/reboot)
to `ReallySuppress` and [MSIRESTARTMANAGERCONTROL](https://learn.microsoft.com/en-us/windows/win32/msi/msirestartmanagercontrol)
to `DisableShutdown`. Restart Manager identifies processes holding files
open without closing them. Fully disabling Restart Manager forces the
slower legacy file scan. Windows Installer runs
[`InstallValidate`](https://learn.microsoft.com/en-us/windows/win32/msi/installvalidate-action)
for both the incoming package and the cached package it removes. An
upgrade from a package with `Disable` can still pay for one legacy scan.
When timing an upgrade, check both actions in the verbose MSI log
separately from time waiting for elevation.

For interactive installs the [embedded UI](https://learn.microsoft.com/en-us/windows/win32/msi/msiembeddedui-table)
requests [elevation-only mode](https://learn.microsoft.com/en-us/windows/win32/api/msi/nf-msi-msisetinternalui).
It handles file locks during installation and removal of the earlier MSI
and reports errors. The package check verifies the embedded DLL against
the packaged Card Module.

### Smart-card service and watcher handoff

Windows owns the shared Smart Card service (`SCardSvr`). The MSI updates
the [card registrations](https://learn.microsoft.com/en-us/windows-hardware/drivers/smartcard/minidriver-registration)
without stopping or starting that service. The old package removes its keys
before the new package writes them. For a known FINEID card, the watcher
confirms a missing binding with a second lookup bracketed by idle installer
observations. If installer status remains inaccessible, a missing FINEID
binding stays inconclusive while the card is seated. An unrelated card
does not need installer status.

The watcher and app each use a one-shot Calais subscription with
[`RegNotifyChangeKeyValue`](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regnotifychangekeyvalue).
A change invalidates the registration snapshot before certificate cleanup.
With a card seated, the watcher also checks that event at least once per
retry interval during a long PC/SC wait. No card read is needed to check
the event. Card insertion and removal still interrupt the wait immediately.
If the subscription is unavailable, the watcher rechecks the bindings
before cleanup and keeps the periodic full refresh.

An upgrade also runs the **cached** package's uninstall sequence.
Older packages request a stop on uninstall through
[`ServiceControl`](https://learn.microsoft.com/en-us/windows/win32/msi/servicecontrol-table).
That stop can still run on the first upgrade from such a package. A client
that reopens the service during the stop can prolong the wait.

The per-user watcher keeps its reader inventory, insertion counters and
cached presentations within one PC/SC context. Losing that context ends
the observation. Only a live inventory can establish absence. Service
loss alone never removes the card's certificates (W-R-22 and W-R-26).

Opening a new context can start `SCardSvr`. Before opening one the watcher
queries SCM without starting a service. It defers during service transitions
and while Windows Installer reports an [active execute sequence](https://learn.microsoft.com/en-us/windows/win32/msi/-msiexecute-mutex).
A resident idle installer allows ordinary demand start. If installer
status cannot be read and the resource manager is not known to be
running, the watcher backs off as for a failed demand start and checks
again before permitting a probe. A known transition or active installer
always defers the probe. The watcher discovers the cards afresh after
restart or rollback. The RAPP request thread stays available.

The same rule applies to provider lookups on an existing context. During
an ARM64 upgrade with an ACR39U and a Cosmo X, the Calais registrations
briefly disappeared. Windows tracing showed that callers of
[`SCardListCards`](https://learn.microsoft.com/windows/win32/api/winscard/nf-winscard-scardlistcardsw)
opened transactions on the reader during that gap. The next public
PKCS#15 selection triggered Core's warm recovery in the replacement
watcher, resetting a peer's connection.

The watcher uses Core's ATR classification and the app's read-only
Calais scan. It matches the module path, ATR and mask from one stable
registry observation. This lookup cannot open a reader, even if an
installation starts mid-scan or SCM is inaccessible. An active installer
defers the lookup. Only two stable misses with an idle installer can
establish that a supported card's binding is gone. Core still owns
document discovery and recovery from an actual cold selection failure.

The check coordinates reconnects across sessions without a privileged
control channel. It observes service state, takes no lock and cannot
prevent another client from starting the service. An upgrade from a
watcher without this behavior can still incur the delay because the old
watcher runs through removal of its MSI.

After a major upgrade commits, the installed executable queues behind
any active request on the user's existing agent pipe. The old watcher
checks the replacement's installed path, user and session and verifies
that Windows moved its own executable into rollback storage. It waits
for the replacement to acknowledge the handoff before withdrawing its
RAPP offer and exiting. No signing material crosses this connection.
The new watcher waits for the per-session lock. MSI does not wait.

A stopped watcher stays stopped. If the watcher is still busy at the
deadline or lacks handoff support, it keeps running until the next sign-in.
A displaced legacy watcher can still monitor card removal, but the
Windows RAPP provider rejects the renamed server image until the next
sign-in. Never relax the installed-server identity check to cover this gap.
Other sessions are unaffected. Elevated and system helpers skip the handoff.
A failure to hand off cannot roll back a committed installation.

For an interactive upgrade, launch the MSI from the ordinary desktop.
The [installer client determines the custom action's user context](https://learn.microsoft.com/en-us/windows/win32/msi/custom-action-security).
Starting an elevated client with `/qn` can install all three files and
return zero while the elevated helper declines the handoff. The embedded
UI requests elevation for the installation itself.

For live acceptance, start with the watcher running and the installed
modules loaded in Firefox and Edge. Follow the [development upgrade](windows-development.md#deploy-one-matching-build).
Check that each browser's PID, creation time and module base stay
unchanged and that a single watcher maps the installed executable.
Check the MSI log for file dialogs, failed actions and the exit code.
The live browser check should continue to reject the earlier mappings
until the browsers exit normally.

For a timing comparison, keep a test card seated through two upgrades.
During removal of a legacy MSI observe service state and process IDs with
`QueryServiceStatusEx` only. A PC/SC probe can itself restart the service.
Measure each `ServiceControl` stop to the next operation in the verbose log.
Between two current packages, hold a shared card handle across the upgrade.
Check for zero service controls, an unchanged service PID, a valid original
context and handle, and all three ATR-to-module bindings. Check the
bindings with `SCardListCards` and `SCardGetCardTypeProviderName` before
starting MSI and again after it returns. During installation poll
`SCardState` on the original handle and observe registration changes
through the registry only. A test that repeatedly calls `SCardListCards`
during removal can itself disturb the card. Verify the installed files
and running watcher against the new package.

Keep the same shared handle open after the MSI exits. Install the matching
desktop from the same `build-dev.ps1` output and check the running app with
[`install-dev-app.ps1 -VerifyOnly`](windows-development.md). Check the
original handle after the app displays the contact card and after a second
launch without the installer. Leave the card seated throughout. Reconnecting
would hide a reset. Treat `SCARD_W_RESET_CARD` at any point as a failure.

## Per-user state

A per-machine package does not reach into user profiles. The protected
pairing store (`crates/refineid-windows-credential-store/src/pairing.rs`)
judges `%LOCALAPPDATA%\RefineID` at every load, and the agent loads it
at every sign-in:

- `agent.log` (a log of builds that logged) and `bin\` (agent copies
  outside Program Files, which the pipe client refuses) are removed.
- `pairing-set.lock` coordinates pairing updates across processes. Cleanup
  holds that lock from the read through any deletion or rewrite so it
  cannot erase a pairing another process has just stored.
- The protected set and each record begin with their format tag followed
  by the RAPP wire date, one byte each for year, month and day. Core
  checks the same date inside the key record. A superseded record or an
  incompatible inner key record is omitted when rewriting a current set.
  Windows never migrates a pairing between RAPP versions.
- The store removes a superseded or malformed set with its card sightings.
  A later RAPP date on the set or on a record stops the load and preserves
  the file for that build. A set DPAPI cannot unprotect is also kept
  because the user's profile keys may be unavailable.
- When removing incompatible pairings the store leaves the empty file
  `earlier-pairing-removed`.
  While it is there and nothing is paired, the app shows "The pairing was
  made with an earlier RefineID. Pair again." in place of "No phone is
  paired with this device."; storing a pairing removes it.
- Kept: `pairing-set.dpapi` of the current format, `card-sightings`,
  `trusted-lists`, `ca-certificates`, and the development app's
  `dev-errors-cleared`.

## Development installs

`scripts/install-dev.ps1` never leaves a development install beside a
package. Before it installs it uninstalls every product of the UpgradeCode
(`msiexec /x /qn`) and removes what any earlier development install left,
by the same ownership rule as the package. `-Uninstall` does only the
removal. A Card Module a process has loaded is renamed beside itself and
deleted at restart. `scripts/uninstall-dev.ps1` is replaced by
`install-dev.ps1 -Uninstall`.

## Not touched

- Calais registrations of other vendors' Card Modules.
- Certificates in any store. The roots and issuing CAs that Windows
  propagated from earlier builds' `msroots` file, and card certificates in
  `CurrentUser\My`, are handled by the Card Module's own root removal and
  the agent, which removes a card's entries when the card leaves
  (`crates/refineid-minidriver/README.md`,
  `doc/stpa-windows-ble-requester.md` W-R-22).
- The RefineID app's MSIX package: Windows replaces it by its package
  identity when a newer version is installed.
- Files under `%LOCALAPPDATA%\RefineID` no RefineID build wrote, such as a
  developer's Python environment for the browser tests.

## STPA

Losses and hazards are the RAPP record's (refineid-core
`doc/security/stpa-rapp.md`). The controllers are Windows Installer acting
on the package's tables, the Card Module's cleanup action, the development
installer, and the pairing store; their feedback is what is registered and
stored on the machine.

| UCA | Hazard | Constraint |
|---|---|---|
| UCA-1: An upgrade installs beside the earlier product instead of replacing it, so two builds answer for one card or two agents run. | H-5 | CC-1: every newer package removes the installed one before it installs (`Upgrade` table, `SecureCustomProperties`, `RemoveExistingProducts` first). |
| UCA-2: An older package installs over a newer one, putting back code with defects the newer build fixed. | H-1, H-5 | CC-2: the downgrade is detected before the launch conditions and refused. |
| UCA-3: A card stays bound to a registration that no installed package owns, or to an old module copy, after install or uninstall. | H-3, H-5 | CC-3: the package removes every registration naming its module, and replaces the System32 copy whatever its dates. |
| UCA-4: The cleanup removes another vendor's registration, so that vendor's cards stop working. | L-3 | CC-4: a registration is removed only when its `80000001` names `refineid_minidriver.dll`. |
| UCA-5: A pairing set this build cannot read stays, so every load fails and the user is not told to pair again. | H-5, H-7 | CC-5: an unreadable set no later build wrote is removed, and the user is told to pair again until a pairing is stored. |
| UCA-6: A pairing a later build wrote is removed by an earlier one. | H-7 | CC-6: a later RAPP date on the protected set or any record prevents a downgrade from rewriting the set. |
