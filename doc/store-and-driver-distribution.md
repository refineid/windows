# Windows distribution

## First Microsoft Store release

Submit the WinUI app and its native libraries as MSIX for ARM64 and x64.
[Microsoft signs the Store package](https://learn.microsoft.com/en-us/windows/apps/publish/store-readiness-checklist).
Use the reserved publisher identity. No purchase of a code-signing
certificate or publication of a separate installer is needed for this
submission. Keep `DriverRelease.json` empty. Verify documents and test
in-app card access through Windows PC/SC on a clean machine.

## What Windows registers

RefineID develops the Card Module, a user-mode DLL implementing Microsoft's
[smart card minidriver API](https://learn.microsoft.com/en-us/windows-hardware/drivers/smartcard/smart-card-minidriver-overview).
Windows cryptographic providers load it to use cards from other applications.
The separate **RefineID Card Driver** MSI installs the DLL in System32 and
writes machine-wide [card registrations](https://learn.microsoft.com/en-us/windows-hardware/drivers/smartcard/minidriver-registration)
under `HKLM\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards`.
The DLL also implements the RefineID key storage provider for remote
cards. The MSI installs the PKCS#11 module and certificate watcher. The optional
Plug and Play INF and catalog have their own signing requirements.

The DLL runs in user mode. That alone does not establish eligibility under
[Store policies §§10.1.5 and 10.2.4](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies)
or solve [MSIX deployment constraints](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-prepare).
The current MSIX omits these components. Before proposing one Store install,
ask Microsoft whether it permits this first-party middleware and which
deployment mechanism supports registration and loading outside the app.
Test installation, upgrade and removal on both architectures before
claiming system-wide support. Record any dependency in certification notes
and any primary dependency at the start of the listing.

## Windows test installers

The [nightly workflow](../.github/workflows/ci.yml) runs on pushes to
main, daily and on demand. It publishes only from the current main
revision. The [download page](https://refineid.github.io/windows/)
links to the current versioned EXEs. Refer to the page for a permanent
link. Earlier installers leave Pages on the next deployment.

Each Inno Setup EXE selects a native self-contained app for Windows 10
build 19041 or newer on x64 or ARM64. Development uses Debug with the
Log window. Release excludes RefineID error reporting. Windows and Windows
Installer may still log system events. Both editions include the same
Release middleware MSI. Its optional machine-wide installation can
request elevation. Close the app before upgrading. Each edition has a
stable per-user installer ID. Runtime files live in versioned directories
to keep obsolete DLLs out of the loader path. Uninstalling an edition
removes its retained versions. Setup refuses a downgrade. Opt in to the
shared Card Driver when needed and remove it separately.

Hosted tests install a minimal older fixture, replace it with each real
app, verify one uninstall entry per edition, start the app and remove it.
Test the optional MSI separately with a card and an interactive desktop.
The EXEs do not upgrade the Store package. A Windows 11
[unsigned test package](https://learn.microsoft.com/en-us/windows/msix/package/unsigned-package)
would require a different publisher identity. The preview retains the
Store reservation and does not use this mechanism.

## Middleware bundle preview

Run [Windows middleware bundle preview](../.github/workflows/store-preview.yml)
on packaging pull requests or by manual dispatch. Download `Middleware-preview-<commit>` from a
successful run. Its single unsigned `.msixupload` contains an
`.msixbundle` with the x64 and ARM64 app packages. Windows selects the
matching package. The two short-lived `Middleware-input-*` artifacts
are build intermediates.

The nightly workflow calls this same build and extracts the checked
bundle from the upload. Only the current main revision can publish it to
GitHub Pages as `RefineID-nightly.msixbundle`. Verify it against
`RefineID-nightly.msixbundle.sha256`. The two MSI hashes stay in
`SHA256SUMS`. The upload wrapper stays in Actions. Local test signing
is required before installing the unsigned bundle.

The preview uses the same reserved identity as the app. Test on isolated
Windows machines to avoid replacing an installed copy. Each native build
adds the Card Module, PKCS#11 DLL and watcher beside the app. The workflow
checks their PE architectures, runs the kit on both packages and compares
their SHA-256 hashes after [MakeAppx bundling](https://learn.microsoft.com/en-us/windows/msix/package/create-app-package-with-makeappx-tool).
Run `./scripts/test-store-preview.ps1` for offline package validation tests.

This experiment tests delivery only. The package does not register the
Card Module or KSP, configure Firefox, or start the watcher. Check that
an install, upgrade and removal leave existing middleware registrations
and processes alone. Do not submit the preview using the app-only
certification notes. Before promotion, resolve registration with Microsoft,
verify browser access on clean PCs and update the listing and submission
checks to cover the actual bundle.

## Store candidates

[Windows Store candidates](../.github/workflows/store.yml) builds the GUI
on native ARM64 and x64 runners on pushes to main, manual runs and changes to
the packaging checks in pull requests. Use both artifacts from one successful
main run. They are unsigned submission inputs. The workflow never publishes,
signs, or changes the nightly site. Do not upload pull request artifacts.

Set the repository variable `REFINEID_STORE_IDENTITY` to a JSON object with
`name`, `publisher` and `publisherDisplayName` copied exactly from Partner
Center. These public strings appear in every upload. No account credentials
belong in this variable. Use the same environment variable for local builds.
With PowerShell 7.3 or later and the development tools installed, run

```powershell
$ticks = [datetime]::UtcNow.Ticks
foreach ($arch in 'arm64', 'x64') {
    ./scripts/build-store.ps1 -Architecture $arch -BuildTicks $ticks -Destination "store-$arch"
}
```

The workflow uses the GitHub run creation instant, including on retries.
Store versions use UTC YY.M.D.0. Choose one revision per day for submission.
Each job uses fresh intermediates and validates the manifest inside the
upload against that instant, architecture and reservation. A renamed or
stale upload fails even when the SDK's separate test MSIX is current.
The shared package checks verify the native binaries and reject drivers.

The x64 kit checks both embedded packages without deployment. Run the same
check on Windows 11 x64 in elevated PowerShell with a fresh report path and
the SDK's Windows App Certification Kit feature installed.

```powershell
./scripts/test-store-kit.ps1 -Upload $upload -Report $report
```

Keep full reports local. Review each optional **Blocked executables** finding
on both architectures. Check the named binary and distinguish a process
launch from a string match. The .NET app host is named `RefineID.exe`.
The managed app is `RefineID.dll`. Startup uses the Windows Firewall API
to retire the legacy inbound allow rule without launching a command.
Investigate any new matches in the app or its native libraries. A failed or partial
report blocks acceptance. Hosted package checks do not replace testing the
installed app on both platforms or Microsoft certification.

## Separate installer options

Consider these only if system-wide integration needs a separate delivery
path. Store signing of the app does not extend to an external MSI.

- **Separate Store product.** Confirm eligibility with Microsoft before
  linking to another listing or offering any download. The existing MSI
  installs middleware only.
- **Standalone PC installer.** [Policy §10.2.9](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies)
  allows eligible PC apps to submit versioned HTTPS installer URLs.
  For one install, first build a complete offline package including WinUI,
  its runtime and the native components. Submit immutable ARM64 and x64
  URLs together, replacing the URLs with each new submission. Sign the
  installer and every PE with a certificate chaining to a Microsoft
  Trusted Root Program CA. Validate an unattended install and upgrade.
  [The Store runs MSI with `/qn`](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msi/upload-app-packages).
  Windows may prompt for elevation. Test uninstall and Start menu discovery
  using the [certification checklist](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msi/app-certification-process).

See [Windows release checks](windows-release-checks.md) for reviewer
instructions and the feature test matrix.

## Two download channels

With a download channel enabled, the app offers a missing driver for the native OS. An x64 app running
on Windows on Arm selects ARM64. Unsupported systems show no action.
The user chooses where to save the verified MSI and starts it separately.

- **Development and nightly** builds offer the unsigned test driver
  from [GitHub Pages](https://refineid.github.io/windows/). The nightly
  workflow owns that site, including both installers and `SHA256SUMS`.
  Its checksum detects download errors. These builds are for testing.
- **Store** builds (`RefineIdStoreBuild=true`) use only the version and
  SHA-256 digests embedded from `apps/RefineID-winui/DriverRelease.json`.
  An empty or invalid record hides the action. The app downloads
  `https://github.com/refineid/windows/releases/download/v{version}/windows-drivers-stable-{arch}.msi`
  for `arm64` or `x64` and checks the approved digest before saving.
  It never falls back to Pages. Keep published versions available for
  older apps. Ship a new Store build to change the approved driver.

## Stable releases

This procedure applies only to a future approved external MSI download.
Skip it for the first Store submission.

1. Confirm the distribution route above. Enable [immutable releases](https://docs.github.com/en/rest/repos/repos#check-if-immutable-releases-are-enabled-for-a-repository).
   Limit draft editing to the release operator and freeze edits during
   promotion. GitHub verifies and publishes in separate requests. The
   workflow checks the assets again after publication, and the app
   independently checks each download against the approved hash.
   Restrict the `driver-release` environment to `main`. Set its
   `REFINEID_DRIVER_SIGNER_SHA256` variable to the production certificate's
   SHA-256 fingerprint, obtained independently from the signing service.
   Keep the private key on the signing host or in the signing service.
2. From the approved source revision build both MSIs together with
   [build-msi.ps1](../packaging/windows/build-msi.ps1) using the production
   certificate and timestamp service. Verify any optional card-naming
   catalog, which requires Microsoft signing on ARM64. Test installation,
   upgrade with the DLL loaded, downgrade refusal, reboot, card use and
   uninstall on both native systems. Resolve [the upgrade issue](https://github.com/refineid/windows/issues/7)
   before promotion.
3. On the signing host use PowerShell 7.3 or later with the package
   directory, four-part version, approved fingerprint and a new staging
   directory. Omit `-CreateDraft` for local checks only.

   ```powershell
   ./packaging/windows/stage-drivers.ps1 -Packages $packages -Version $version -SignerSha256 $fingerprint -Destination $staging -CreateDraft
   ```

4. Check the draft's target commit and review the generated
   `DriverRelease.json` into `apps/RefineID-winui/`. Merging this record
   triggers **Stable Windows drivers** on `main`. The workflow verifies
   both MSI hashes, product and version, machine types and timestamped
   publisher signatures on each MSI and its three executable payloads.
   It promotes the matching GitHub Release draft. It has no Pages job.
   Retry by manual dispatch on current `main`. A blank record skips
   publication and does not withdraw earlier releases.
5. Verify the public assets before submitting an MSIX that offers them. Build Release
   for both `-p:Platform=arm64` and `-p:Platform=x64` with
   `-p:RefineIdStoreBuild=true`. The nightly packaging script builds the
   test channel only. Associate the app with its Partner Center identity,
   submit through Partner Center, check the package revision is
   zero and justify `runFullTrust`. Disclose driver dependencies in the
   certification notes and any primary dependency at the start of the
   listing. See [Store policies §10.2.4](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies)
   and [MSIX limitations](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-prepare).

Nightly artifacts are unsigned test packages. The stable workflow does
not consume them or use a signing key.
