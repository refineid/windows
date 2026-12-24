# Windows distribution

The Store delivers the WinUI MSIX. The optional Card Driver MSI installs
the user-mode minidriver and agent. Document verification works without
the driver. Test Remote Reader separately with a compatible phone and card.

## Download driver

When the driver is missing, RefineID offers one action for the host OS.
An x64 app running on Windows on Arm selects ARM64. Unsupported systems
and builds with an empty release record show no action.

On request the app fetches one of these files and checks its SHA-256
against the approved digest embedded in the app before showing Save.

- `https://refineid.github.io/windows/windows-drivers-stable-arm64.msi`
- `https://refineid.github.io/windows/windows-drivers-stable-x64.msi`

If the stable file is unavailable or has changed, the app requests its
pinned GitHub Release asset and requires the same digest. Keep previous
release assets immutable. The user starts installation separately.

## Stable releases

1. Configure GitHub Pages for Actions and restrict the `github-pages` and
   `driver-release` environments to the `main` branch. In `driver-release`,
   set `REFINEID_DRIVER_SIGNER_SHA256` to the approved production certificate's
   SHA-256 fingerprint, obtained independently from the signing service.
   Keep the private key in the signing service or Windows certificate store.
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

4. Review the generated `DriverRelease.json` into `apps/RefineID-winui/`.
   Merging that record into `main` triggers **Stable Windows drivers**.
   The workflow checks both MSI digests, the product and version, machine
   types, and timestamped signatures on each MSI, minidriver and agent.
   It publishes the matching draft and deploys just the two installers
   and `SHA256SUMS`. Manual dispatch on current `main` retries deployment.
   A blank initial record skips publication. Clearing the record does
   not withdraw a previously deployed release.
5. Associate the MSIX with the Partner Center identity. Check revision
   zero and justify `runFullTrust`. Disclose driver dependencies in the
   certification notes and any primary dependency at the start of the
   listing. See [Store policies §10.2.4](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies)
   and [MSIX limitations](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-prepare).

Nightly artifacts are unsigned test packages. The stable workflow does
not consume them or use a signing key.
