# Windows 11 development and live tests

These instructions install development components for integration tests.
For the [first Store release](windows-release-checks.md), start with a
clean machine before adding any middleware.

Use a native Windows desktop session for the target CPU. Work in a local
NTFS checkout. Keep private keys, browsers, the build tree and test
credentials off VM shared folders.

## Prepare a machine

1. Follow [Toolchain](toolchain.md#windows) for Git, a recursive clone,
   Visual Studio, Rust, .NET, Python, the SDK and the repository hooks.
   Install PowerShell 7 with `winget install --id Microsoft.PowerShell --exact`.
   Reopen the terminal and run `pwsh`. Use a standard desktop session.
   The machine-wide installers may need local elevation.
2. Run `git submodule update --init --checkout core` in each new
   [worktree](process/agent-worktrees.md). Check `git submodule status core`.
   A leading `+` means the checkout differs from the pinned Core commit.
   Update the pin deliberately when changing protocols.
3. Confirm `rustc -vV`, `rustup target list --installed`, `dotnet --list-sdks`,
   `dotnet tool restore` and `git config --get core.hooksPath`. The hooks
   live in `git/hook`. Native MSVC tools must match the host even when
   cross-compiling. Test ARM64 on ARM64 and x64 on x64.

For local builds, tests and pushes in the same PowerShell session, reuse
the Cargo target that the MSI build uses. Keep an existing override.

```powershell
if (!$env:CARGO_TARGET_DIR) {
    $env:CARGO_TARGET_DIR = Join-Path ([IO.Path]::GetTempPath()) 'refineid-cargo-target'
}
```

## GitHub and signed commits

Use a separate key per VM. In an elevated PowerShell, enable the Windows
OpenSSH agent once if it is disabled. Other processes running as this
user can ask the agent to sign.

```powershell
Set-Service -Name ssh-agent -StartupType Automatic
Start-Service ssh-agent
```

Back in the normal desktop session, generate a passphrase-protected
project key only if the machine has none. Use the Windows OpenSSH tools
consistently, including from Git for Windows.

```powershell
$ssh = "$env:WINDIR\System32\OpenSSH"
$key = "$HOME\.ssh\id_ecdsa_refineid"
New-Item -ItemType Directory -Force "$HOME\.ssh" | Out-Null
& "$ssh\ssh-keygen.exe" -t ecdsa -b 384 -C "refineid-$env:COMPUTERNAME" -f $key
& "$ssh\ssh-add.exe" $key
& "$ssh\ssh-add.exe" -l
Get-Content -LiteralPath "$key.pub"
```

[Add the public key to the project GitHub account twice](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/adding-a-new-ssh-key-to-your-github-account),
once for authentication and once for signing. Keep the private key local.
Use a repository-specific configuration to leave work accounts alone.

```powershell
git config --local core.sshCommand 'C:/Windows/System32/OpenSSH/ssh.exe -o IdentitiesOnly=yes -i ~/.ssh/id_ecdsa_refineid'
git config --local gpg.format ssh
git config --local gpg.ssh.program "$ssh\ssh-keygen.exe"
git config --local user.signingkey "$key.pub"
git config --local commit.gpgsign true
git remote set-url origin git@github.com:refineid/windows.git
& "$ssh\ssh.exe" -T -o IdentitiesOnly=yes -i $key git@github.com
git ls-remote origin HEAD
```

On first connection check [GitHub's host fingerprints](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints).
Check which account GitHub greets. Check `git var GIT_AUTHOR_IDENT`
against the repository's `git/hook/pre-commit` policy before committing.
A contributor using a different identity should use their own fork.
Use `git commit -S`. After pushing, verify the signature with
`gh api "repos/refineid/windows/commits/$(git rev-parse HEAD)" --jq .commit.verification.verified`.

GitHub CLI uses separate API credentials. Run `gh auth login --hostname github.com --web --git-protocol ssh --skip-ssh-key`
and check `gh api user --jq .login` before opening a PR. Switch accounts
with `gh auth switch` if necessary. Request `gh auth refresh -h github.com -s workflow`
when editing workflows requires it. After reboot, repeat the agent list,
remote lookup and CLI account check.

For an optional remote test VM, verify its SSH host fingerprint on its
console first. The default Windows OpenSSH server reads administrators'
public keys from `%ProgramData%\ssh\administrators_authorized_keys`.
That file is shared by administrators. Follow
[Microsoft's key and ACL instructions](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_keymanagement).
Use the signed-in desktop for user certificate, pairing and browser tests.
An SSH session has a different session ID.

## Install on another Windows PC

Use a trusted SSH host alias with key access, a verified host key and
PowerShell 7 on the target. Create `$HOME/rid` there once. From the build
machine run `./scripts/build-dev.ps1 -Architecture x64 -TransferTo test-pc`.
Substitute your SSH alias and use `arm64` for an ARM target.

The command copies a unique build, its receipt and the matching deployment
scripts over SSH. Run the printed command in ordinary PowerShell 7 on the
target's signed-in desktop. Approve Windows elevation there. The target
checks its copy, installs the MSI and desktop, launches the app and runs
the live checks below. Only then does the sender retire its temporary
copy. Keep the target folder for repeat checks with `install-dev-app.ps1`.

The sender waits up to ten minutes. If disconnected, use the printed
`send-dev-build.ps1 -Resume` command on the build host. Failed or unconfirmed
installs keep the build. If the matching build is already installed, for
example after closing a browser that held the old driver, add `-VerifyOnly`
to the target command. Each transfer can succeed once. For a new installation
start a new transfer. An explicit `-Destination` creates an unmanaged export.

## Deploy one matching build

Use ordinary PowerShell on the signed-in desktop. The app and unsigned
test MSI share a UTC version. This command builds for the current machine.

```powershell
$bundle = ./scripts/build-dev.ps1
$msi = Get-ChildItem -LiteralPath $bundle -Filter '*.msi' -File
$desktop = Join-Path $bundle 'Desktop'
./scripts/install-dev-drivers.ps1 -Package $msi.FullName
```

Let Windows Installer request elevation. Starting the client with
`-Verb RunAs` also elevates the watcher helper, which refuses to take
over. The package already suppresses progress and file-in-use prompts.

The script checks the installed files and, if a watcher was running, its
mapped image. The MSI log is next to the package. A stopped watcher stays
stopped. If a browser still uses an earlier DLL, leave it running until
the user reopens it normally. Deploy the desktop only after that. The
live check below rejects stale or unreadable modules.

```powershell
$app = ./scripts/install-dev-app.ps1 -Source $desktop
Start-Process -FilePath $app
```

With the desktop and browser open, run the matching check **before**
asking anyone to authenticate. Use the second command for Firefox with
the RefineID PKCS#11 module.

```powershell
./scripts/install-dev-app.ps1 -Source $desktop -VerifyOnly
./scripts/install-dev-app.ps1 -Source $desktop -VerifyOnly -RequireFirefoxModule
```

A failure stops acceptance. The check compares all installed desktop
files to the source, checks for one running managed app and one watcher,
checks the running app and its loaded RefineID libraries, and compares
all three driver files to the native MSI by SHA-256. It
checks Windows' [mapped file names](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getmappedfilenamew)
for the watcher and RefineID modules loaded by Firefox, Edge and Chrome
in this session. It does not inspect system services such as Certificate
Propagation or Key Isolation. A pass cannot certify what a service has
loaded. A version read from disk alone can describe the replacement
while a process is still running the old file. A browser may load the
minidriver only during use. Repeat the check after the attempt.

The desktop installer moves each verified file from `Incoming` to its
final path in `Desktop`, publishing `RefineID.exe` last. On Windows,
renaming the parent directory can leave the staging path on a newly
mapped image. Launch the returned executable directly. No delay is
needed. Treat a mapping mismatch as a failed check.

On a reused test PC, check `Get-StartApps -Name RefineID` as well.
An older sideloaded app can have a GUID package name and escape
`Get-AppxPackage *RefineID*`. For a packaged entry, match the part
before `!` to `PackageFamilyName` and confirm the publisher and executable
before removing an obsolete test package. Point development shortcuts at
`%LOCALAPPDATA%\RefineID\Development\Desktop\RefineID.exe`. Recheck
the running app after launching from the shortcut.

After an interrupted file move, rerun the installer. It rolls back
the partial copy only if both directories together match the saved
file hashes. Unexpected content stops recovery for inspection.

Run `./scripts/test-loaded-image.ps1` to check immediate mappings,
rollback with a locked launcher and rejection of an old mapped file
after a replacement.

For driver-only work run `./scripts/check-dev-drivers.ps1 -Package $msi.FullName`.
For screenshots or UI-only work, `-AppOnly` deploys a standalone desktop
without proving driver readiness. Keep the trusted inputs until testing
finishes. The check establishes agreement with that build, not whether
GitHub has a newer commit. Fetch and check the intended revision first.

The default build returns a temporary folder shared across this clone's
worktrees. A successful paired install removes older temporary builds
immediately. It keeps the matching inputs for verification and preserves
MSI logs. App-only installs skip cleanup. Run `scripts/agent-housekeeping.sh`
in Git Bash to preview deferred cleanup and add `--clean` to retry it.
The first successful paired install records the hashes needed for retries.
To keep a build, pass `-Destination <new-folder>` and manage it yourself.
Use that option for parallel deployments. A newer paired install can
retire an older temporary bundle between its driver and desktop steps.
See [build cleanup](process/agent-worktrees.md#temporary-windows-builds).

## Readers, browsers and phones

- **USB**. Connect the physical reader directly to the Windows guest in
  Parallels or Fusion. For a driver test in Fusion choose the physical
  device instead of the shared smart-card reader. Check
  `Get-PnpDevice -Class SmartCardReader -PresentOnly` and
  `Get-Service SCardSvr,CertPropSvc`. Windows Hello alone does not prove a
  physical card is present. If a reader reports empty after a USB write
  timeout, inspect the Windows System log. Power-cycling the reader and
  assigning it back to the guest restored it in the ARM64 lab.
- **Firefox with Windows Security**. Start the regular registered profile
  after the upgrade. Run the matching app check with `-VerifyOnly` and
  `-RequireFirefoxModule`. Check the token advertises protected authentication
  without requiring a browser login. Test a fresh DVV authentication with
  the Finnish card. Record the native prompt and the site result separately.
  For Estonian eID check the installed card module and the Microsoft Smart
  Card KSP link, then use a local challenge or a compatible service.
- **Local NFC**. On the ACR1581 use PICC for the pad and ICC for contact.
  SAM is internal. With a supported citizen card on the pad, select
  **Enter card CAN** and **Save CAN in Windows**. Verify that a second
  protected discovery on the same insertion returns a ready authentication
  bundle. Check its Personal store key uses the Microsoft Smart Card Key
  Storage Provider on that exact pad. Stop if the insertion, serial or
  retry count changes. With the holder’s permission, verify a local
  challenge against the authentication public key before testing Edge in
  a fresh session. Record discovery, key access and browser outcomes
  separately. [NFC architecture](browser-architecture-and-rapp.md#citizen-nfc)
  describes the boundaries.
- **Browser path**. [Firefox setup](../README.md#native-arm64-firefox)
  covers the native module. Recheck registration after Firefox Refresh.
  On x64 we tested Firefox's Windows certificate bridge without a separate
  module. Record which path you tested. Edge and Chrome use Windows.
- **RAPP**. Keep the phone app available on the same network. Reuse
  the saved pairing. A certificate chooser can appear before the phone
  receives a request. Check the browser DLL, watcher and phone protocol
  before trying to pair again. For NFC, follow the phone's prompt.
  Never record a pairing code, PIN, PUK, CAN, certificate or holder data.
- **Acceptance**. Start with a ready card and a fresh private session
  at [DVV](https://dvv.fineid.fi/en/authentication). Record the browser,
  CPU, versions, local or phone reader, whether a prompt appeared and the
  actual result. A prompt alone is insufficient. Stop on a PIN warning.
  Test a card swap, a click before publication and a full USB reattach
  separately. A failed page can keep failing on the same connection.
  Compare a fresh session or the [loopback test](../tests/BrowserTls/README.md)
  before changing trust or clearing a profile. No permanent test root
  is needed for the DVV checks we ran.


### Web eID

The unpackaged `scripts/build-dev.ps1` build includes a versioned
`refineid-web-eid.exe`. Install the matching desktop and drivers first.
The current-user opt-in is separate from the driver MSI and Store app.

1. With the verified desktop running, run
   `./scripts/register-dev-web-eid.ps1 -Source "$bundle/Desktop"`.
   This checks the running pair and refuses to shadow another native host.
2. Install the official [Firefox](https://addons.mozilla.org/en-US/firefox/addon/web-eid-webextension/)
   and [Edge](https://microsoftedge.microsoft.com/addons/detail/web-eid/gnmckgbandlkacikdndelhfghdejfido)
   extensions from the browser stores. Use a regular browser window.
   Close earlier browser sessions if an extension cached a failed status.
3. For an activated Estonian contact card, first check its Windows key link.
   Choose ID-card login on [eesti.ee](https://www.eesti.ee/). Check the
   relying party shown at the identity provider. Windows Security must show
   the expected HTTPS origin with the PIN field. Cancel once and check that
   there is no second prompt or sign-in. Start a new login and approve it.
   Repeat in the same browser session to confirm a fresh PIN prompt.
   Never record the challenge, token, personal details or codes.
4. To undo the opt-in, run `./scripts/register-dev-web-eid.ps1 -Remove`.
   Use this before reverting to a desktop without the host or installing
   another provider. Remove the extensions through the browsers if desired.

[Firefox](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging)
and [Edge](https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging)
launch `eu.webeid` on demand. The manifests reference the stable desktop
location. The browser enforces the manifest's extension allowlist. The
host checks the expected arguments and requires the same installed
browser on both pipes in the user's session. This rejects direct calls
from other applications. It cannot attest to an extension independently
of the browser or protect a compromised profile or Windows account.
Each host process handles one request and exits. The Microsoft smart-card
provider's [normal PIN cache](https://learn.microsoft.com/en-us/windows-hardware/drivers/smartcard/card-pin-operations)
is per process and logon. Do not pool hosts or reuse their keys. The host
sets [the use context](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers#ncrypt_use_context_property)
on the verified key so Windows Security displays the bound HTTPS origin
with the PIN prompt. If setting it fails, the host stops before signing.
Phone approval remains on the phone.
Core selects a single registry credential, binds the site and nonce,
and verifies the proof. A failed operation cannot switch sources or trigger a
second PIN attempt. A phone login requires an existing live authentication
offer. A local login uses the same Microsoft smart-card provider as the
PKCS#11 module. No generic signing request is accepted.

### Dual-interface reader check

With a contact card seated and the pad empty, compare the PC/SC slot
inventory with the desktop menu. Core keeps every physical observation
for routing and removal. A second unrecognized proximity sighting alone
must not move the identity row. Two supported cards must remain selectable.

On the ACR1581 the ICC vendor command queries shared or exclusive mode.
Windows routes it through `SCardControl`. Microsoft’s USB CCID driver
can disallow vendor commands even when ordinary card operations work.
The app leaves the driver policy and reader configuration alone.
