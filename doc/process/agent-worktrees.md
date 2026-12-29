# Agent Worktrees

Status: Active

Date: 2026-09-13

## Context

Several agents (and the owner) work on this repository at the same time.
One task, one worktree, one branch, one pull request keeps that work from
colliding and keeps the main checkout pristine for integration.

## Topology and naming

- Reading does not require a worktree; writing does. The main checkout is
  never edited directly. It integrates and releases.
- Each task gets a worktree under `../wt/`, never under `/tmp` or loose beside repositories:
  `../wt/refineid-windows-<topic>` on branch `<topic>`.
- One branch carries one pull request. Never stack unrelated work onto a
  branch that already has an open pull request.

## Starting a task

1. Update local main: `git checkout main && git pull --ff-only`.
2. Create the worktree: `git worktree add ../wt/refineid-windows-<topic> -b <topic>`.
3. Activate the quality gate hooks in the worktree: `git config core.hooksPath git/hook`.
4. Never copy Authenticode or test-signing credentials (`*.p12`, `*.pfx`,
   `artifacts/`): worktrees build unsigned development binaries only,
   signing stays in the main checkout.
5. Run `scripts/agent-housekeeping.sh` and act on what it reports.

The Cargo registry, git, and NuGet caches live outside the checkout, so a
fresh worktree downloads nothing and reuses its dependencies. Only the Rust
crates and .NET apps recompile from scratch.

## Housekeeping

`scripts/agent-housekeeping.sh` reports every worktree with its branch,
merge state, dirty files, unpushed commits, activity freshness, and disk use.
With `--clean` it removes only what is provably done:

- The branch is merged into main, the tree is clean, nothing is unpushed,
  and the worktree has been idle for a day. The work is fully preserved in
  main, so deleting the worktree loses nothing. The branch goes with it.

Everything else is reported, never destroyed, with the latest commit headline
quoted so the evaluator — owner or agent — can decide in seconds whether to
resume work or clean up. In particular:

- Fresh activity (or dirty working tree) is hands off, unconditionally.
- Uncommitted changes or unpushed commits are never auto-deleted.

Use `scripts/agent-housekeeping.sh --branch NAME` to preview one local
branch and `scripts/agent-housekeeping.sh --clean --branch NAME` to act on
that branch alone. Both use the same eligibility checks as a full run.
A scoped run skips global pruning. A locked worktree, the calling checkout,
or a checkout outside the managed directory stays in place.

[Git requires force for submodule worktrees](https://git-scm.com/docs/git-worktree).
Before allowing it, the script uses Python 3 to check the recorded commits,
local files and private repositories of nested modules. A clean parent can
still hide a stash or unpublished branch. The check includes deinitialized
module history and uses local remote-tracking refs. Ignored files are
preserved except for the parent checkout's Cargo `target/` and .NET
`bin/` and `obj/` build directories under apps and tests. If a probe fails, review
the worktree manually. No submodule is deinitialized in the shared config.
Ordinary worktrees keep Git's normal removal checks.

`scripts/test-agent-housekeeping.sh` exercises the verdicts in a throwaway
repository, including a worktree with a populated submodule.

## Temporary Windows builds

On Windows, `$bundle = ./scripts/build-dev.ps1` creates a unique folder
under `refineid-dev-builds` in the clone's common Git directory. A successful
build writes a receipt beside that folder. Its SHA-256 digest covers the
folder ID, branch, version, directory names, desktop files and MSI.
An explicit `-Destination` stays under the caller's control.

Managed transfers (`build-dev.ps1 -TransferTo`) include the architecture,
SSH target and deployment scripts in the digest. The sender waits for
the matching digest from the target after live verification, marks the
transfer confirmed and immediately retires its build-host copy. A busy
copy stays eligible for the next `--clean` run. Housekeeping itself stays
offline. Local version numbers cannot retire an unconfirmed transfer.

A successful paired desktop install immediately removes unchanged bundles
with a lower version. It keeps the installed version, newer candidates and
MSI logs. Incomplete, changed, busy or linked builds stay in place. The
driver and desktop installers share one update lock across worktrees.

`scripts/agent-housekeeping.sh` previews the same cleanup independently of
worktree age. With `--clean` it retries deferred builds only when the desktop
and all three driver files match the hashes from the last successful paired
installation. This works even after the original worktree is gone.
`--branch NAME` limits both checks to that branch.

## Build artifacts and disk space

By default Cargo builds in each worktree's own `target/` directory. On
Windows, use the [shared Cargo target](../windows-development.md#prepare-a-machine)
for local builds and pushes. The build cleanup above never removes Cargo
targets.

- `Cargo.toml` sets `debug = 1` for the `dev` profile (inherited by `test`).
  This generates line number tables so panic backtraces (with `RUST_BACKTRACE=1`)
  and test failures still identify exact source files and line numbers, while
  omitting heavy type and variable debug information. If full variable inspection
  in a debugger is ever needed, it can be overridden locally without modifying the
  repository via `CARGO_PROFILE_DEV_DEBUG=2 cargo build` (or `cargo test`).
- Before cleaning a private target, check its resolved path, confirm that
  nothing is using it and pass that exact directory to `cargo clean --target-dir`.

## Finishing a task

1. Run the quality gates (`cargo fmt --all -- --check`,
   `dotnet csharpier check .`,
   `cargo clippy --workspace --all-targets -- -D warnings`,
   `cargo test --workspace`) in the worktree.
2. Commit on the task branch (subject and body only) and push.
3. Open one pull request for the branch.
4. Squash-merge after the mandatory local gates pass and the pull request is
   reviewed, so the `main` history stays linear. The scheduled/manual Windows
   portability workflow does not gate pull requests. The pull request preserves
   the branch history.
5. Remove the worktree (`git worktree remove`), delete the branch, and
   fast-forward local main.

## Out of scope

Physical readers and FINEID cards are owner-coordinated. Agents do not
arbitrate or reserve PC/SC readers; if a reader is busy, the work waits.
Hardware claims require a real reader and card.
