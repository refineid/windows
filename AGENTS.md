# refineid-windows

Windows app, Card Module / minidriver, and PC/SC integration for
national electronic identity cards.

## Hard stops (zero exceptions)

- **Worktrees only:** never edit the main checkout or put worktrees
  under `/tmp`; use `../wt/refineid-windows-<topic>` ([agent-worktrees.md](doc/process/agent-worktrees.md)).
- **No credential transport:** PIN1, PIN2, PUK, and CAN never travel over
  any network (including RAPP). Personal card CAN lives only in the
  DPAPI-protected store ([credential-custody.md](https://github.com/refineid/core/blob/main/Documentation/security/credential-custody.md)).
- **Zero credential logging:** never log or format PIN1, PIN2, PUK, CAN,
  candidate lengths, or offsets anywhere. Debug builds (`debug_assertions`
  / `DEBUG`) report typed failures via `refineid_dev_errors::report!` /
  `DevErrorLog.Report` (Event Log `RefineID` + Log window; failed
  sessions may name paired device label and transport); Release/Store
  builds contain zero logging code.
- **Public repo & releases:** never put credentials, personal data,
  private paths, or private repo names in commits, PRs, issues, logs,
  screenshots, or fixtures. Unsigned nightly and beta builds, including
  driver MSIs, may be published for public testing under the
  [release policy](SECURITY.md#release-policy). Label them clearly as
  unsigned test builds. Never publish unsigned or test-signed binaries
  as production releases.
- **No gate bypass:** `git/hook/pre-commit` and `git/hook/pre-push`
  are mandatory; never `--no-verify` or weaken checks.

## Product and engineering

- **Product:** terse UI, no confirmation dialogs, no recovery buttons,
  red/orange for errors only (`refineid-apple` `Documentation/design/ui.md`
  is the UX reference).
- **Safety & ABI:** safe Rust owns protocol, parsing, and secrets; keep
  `unsafe` inside the Windows Card Module / PC/SC boundary and validate
  every Windows ABI pointer's nullability and length before dereferencing.
- **Types, STPA & no backwards compat:** follow `refineid-core`
  [refinement-types.md](https://github.com/refineid/core/blob/main/Documentation/policy/refinement-types.md)
  (no magic numbers), size STPA to the change, and delete replaced
  code/APIs in the same change.
- **Toolchain & style:** on Windows run `scripts/setup-dev-tools.ps1`
  ([doc/toolchain.md](doc/toolchain.md)). Reuse the
  [shared Cargo target](doc/windows-development.md#prepare-a-machine)
  across worktrees unless the task needs isolation. Rust stays on `stable`; refresh
  `refineid-core` deps (`cargo update -p refineid-rapp`) when core moves.
  Format with `cargo fmt` and `csharpier`, Clippy `-D warnings` on host
  and Windows targets, rustdoc warnings denied. ISO-8859-15 symbols
  (e.g. `§`) are allowed in UTF-8 Rust/prose; yearless `Copyright Petri Koistinen`
  on new and touched files (enforced on commit, push, and CI by
  `tools/touched-files-gate.py`); comments describe present behavior only; verify claims
  against primary specs.

## Workflow and review

- **Roles, issues & review:** follow
  [working-method.md](https://github.com/refineid/core/blob/main/Documentation/policy/working-method.md)
  and
  [Core's review procedure](https://github.com/refineid/core/blob/main/.agents/skills/deep-code-review/SKILL.md).
  Only the front agent writes to the issue tracker (judgment call, not a
  reflex; search open issues first; discuss ambiguous findings with the
  owner or file clear out-of-scope defects directly).
- **Live Windows tests:** follow [Windows development](doc/windows-development.md).
  Build the desktop and MSI together with `$bundle = ./scripts/build-dev.ps1`.
  Use the returned temporary folder for tests. Reserve `-Destination`
  for copies you intend to keep and manage yourself. For another Windows
  PC use `-Architecture x64 -TransferTo <ssh-alias>` (or arm64) and the
  printed target command. Verify the signed-in session and let the sender
  retire the local copy. For a local build install
  the MSI with `scripts/install-dev-drivers.ps1 -Package <msi>` from the
  non-elevated desktop so the watcher can take over. Before
  asking for card or phone interaction, run `scripts/install-dev-app.ps1
  -Source <desktop> -VerifyOnly` in the test desktop session with the app
  and browser open. Add `-RequireFirefoxModule` on the PKCS#11 path.
  Driver-only tests use `scripts/check-dev-drivers.ps1 -Package <msi>`.
  Stop on mismatch. Record the verified version and path used in the test
  report. Repeat after any upgrade or restart. Never infer the loaded
  version from the file on disk.
- **UI only:** use `scripts/install-dev-app.ps1 -Source <desktop> -AppOnly`
  for trusted standalone builds without live acceptance. Launch the
  returned executable. Keep documents outside the managed deployment.
  Leave the matching inputs for verification. The next paired install
  cleans up older managed builds. Remove your own scratch copies after testing.
- **Signing:** SSH-sign each local commit, including merges. Check
  `git config --get gpg.format` (ssh), `user.signingkey` and
  `commit.gpgsign` (true) in this clone. Use `git commit -S` and verify
  the signatures on GitHub after pushing.
- **Commits & integration:** imperative commits, no attribution trailers.
  Front agent runs `scripts/agent-housekeeping.sh --clean` before/after
  write tasks, opens PRs, and squash-merges once local hooks, required
  review, and any hardware acceptance pass (GitHub Windows workflow is
  not a merge gate).
