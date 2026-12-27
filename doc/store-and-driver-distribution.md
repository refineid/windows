# Windows distribution

The WinUI app ships as MSIX. The optional native Card Driver MSI installs
the minidriver, the Firefox PKCS#11 module and the certificate watcher.
Document verification works without the driver. Test Remote Reader
separately with a compatible phone and card.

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

Keep full reports local. Inspect optional findings, including process launch
references in the framework and legacy firewall cleanup. A failed or partial
report blocks acceptance. Hosted package checks do not replace testing the
installed app on both platforms or Microsoft certification.

## Choose the Store route before promotion

The UI and the native components have separate installers.
The driver MSI alone does not install WinUI.

- **MSIX app.** Associate the app with its Partner Center identity. Keep
  verification usable on its own. Leave `DriverRelease.json` blank until
  Microsoft confirms the permitted acquisition route. If a separate
  driver product is approved in the Store, prefer opening its Store
  listing so the Store handles acquisition.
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

Ask Partner Center how it classifies the user-mode Card Module and
whether either route is eligible. [Sections 10.1.5 and 10.2.4](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies)
exclude third-party drivers from the add-on permission and generally
restrict driver dependencies, with case-by-case consideration for WHCP
certification. Disclose dependencies in certification notes and primary
dependencies at the start of the listing. Signing and an immutable URL
alone do not authorize an in-app driver download.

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
5. Verify the public assets before submitting the MSIX. Build Release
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
