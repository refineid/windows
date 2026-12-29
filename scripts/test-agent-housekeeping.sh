#!/usr/bin/env bash
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#
# Exercise the verdicts of scripts/agent-housekeeping.sh in a throwaway
# repository that is removed on exit:
#
#   - a freshly created worktree whose branch has no commits of its own
#     reports KEEP and survives --clean;
#   - an idle worktree whose branch has no commits of its own is removed;
#   - an idle, clean worktree whose branch is merged into main is removed;
#   - an idle, clean worktree whose branch is not merged reports REVIEW
#     and survives --clean.
#
# Usage:
#
#   scripts/test-agent-housekeeping.sh

set -euo pipefail

housekeeping="$(cd "$(dirname "$0")" && pwd)/agent-housekeeping.sh"

# agent-housekeeping.sh calls a worktree stale after one day; twice that is
# idle beyond any doubt.
stale_after_seconds=86400
idle_seconds=$((2 * stale_after_seconds))

sandbox=$(mktemp -d)
sandbox=$(cd "${sandbox}" && pwd -P)
trap 'rm -rf "${sandbox}"' EXIT

# The layout mirrors the policy: the repository beside a wt/ directory under
# a src/ parent, so the housekeeping script raises no placement warning.
repo="${sandbox}/src/repo"
worktrees="${sandbox}/src/wt"
mkdir -p "${repo}" "${worktrees}"

git -C "${repo}" init --quiet --initial-branch=main
# Match worktree paths to the form Git prints in its porcelain listing.
# Keep sandbox itself in POSIX form for the wrapper directory in PATH.
repo=$(git -C "${repo}" rev-parse --show-toplevel)
worktrees="${repo%/*}/wt"
git -C "${repo}" config user.name "Housekeeping Test"
git -C "${repo}" config user.email "housekeeping@example.invalid"
echo '* text=auto eol=lf' >"${repo}/.gitattributes"
git -C "${repo}" add .gitattributes
git -C "${repo}" commit --quiet -m "Initial commit"

seconds_ago() {
  echo $(( $(date +%s) - $1 ))
}

# Set a path's modification time to a past epoch second on GNU and BSD touch.
set_mtime() {
  local target="$1" when="$2"
  if touch -d "@${when}" "${target}" 2>/dev/null; then
    return
  fi
  touch -t "$(date -r "${when}" +%Y%m%d%H%M.%S)" "${target}"
}

run_housekeeping() {
  (cd "${repo}" && "${housekeeping}" "$@")
}

expect_verdict() {
  local label="$1" expected="$2" output="$3"
  if [[ "${output}" != *"verdict: ${expected}"* ]]; then
    echo "FAIL ${label}: expected 'verdict: ${expected}', got:" >&2
    echo "${output}" >&2
    exit 1
  fi
}

expect_present() {
  local label="$1" path="$2" branch="$3"
  if [[ ! -d "${path}" ]] || ! git -C "${repo}" show-ref --quiet --verify "refs/heads/${branch}"; then
    echo "FAIL ${label}: worktree or branch is gone" >&2
    exit 1
  fi
}

expect_absent() {
  local label="$1" path="$2" branch="$3"
  if [[ -d "${path}" ]] || git -C "${repo}" show-ref --quiet --verify "refs/heads/${branch}"; then
    echo "FAIL ${label}: worktree or branch survived" >&2
    exit 1
  fi
}

# A worktree created moments ago with no commits of its own is a live claim.
label="fresh worktree, no commits"
path="${worktrees}/fresh"
git -C "${repo}" worktree add --quiet "${path}" -b fresh
output=$(run_housekeeping --clean)
expect_verdict "${label}" "KEEP (live claim)" "${output}"
expect_present "${label}" "${path}" fresh
git -C "${repo}" worktree remove "${path}"
git -C "${repo}" branch --quiet -d fresh
echo "ok: ${label}"

# The same worktree left untouched past the stale threshold is removed.
label="idle worktree, no commits"
path="${worktrees}/idle"
git -C "${repo}" worktree add --quiet "${path}" -b idle
set_mtime "${path}" "$(seconds_ago "${idle_seconds}")"
output=$(run_housekeeping --clean)
expect_verdict "${label}" "REMOVED" "${output}"
expect_absent "${label}" "${path}" idle
echo "ok: ${label}"

# A branch whose commit is merged into main, with a clean idle worktree,
# is removed.
label="idle worktree, merged branch"
path="${worktrees}/merged"
git -C "${repo}" worktree add --quiet "${path}" -b merged
echo "merged" >"${path}/merged.txt"
git -C "${path}" add merged.txt
git -C "${path}" commit --quiet -m "Add merged file"
git -C "${repo}" merge --quiet --ff-only merged
set_mtime "${path}" "$(seconds_ago "${idle_seconds}")"
output=$(run_housekeeping --clean)
expect_verdict "${label}" "REMOVED" "${output}"
expect_absent "${label}" "${path}" merged
echo "ok: ${label}"

# A branch with an old, unmerged commit and a clean idle worktree needs an
# owner decision and survives --clean.
label="idle worktree, unmerged branch"
path="${worktrees}/pending"
git -C "${repo}" worktree add --quiet "${path}" -b pending
echo "pending" >"${path}/pending.txt"
git -C "${path}" add pending.txt
commit_time="$(seconds_ago "${idle_seconds}") +0000"
GIT_AUTHOR_DATE="${commit_time}" GIT_COMMITTER_DATE="${commit_time}" \
  git -C "${path}" commit --quiet -m "Add pending file"
set_mtime "${path}" "$(seconds_ago "${idle_seconds}")"
output=$(run_housekeeping --clean)
expect_verdict "${label}" "REVIEW (needs an owner decision)" "${output}"
expect_present "${label}" "${path}" pending
echo "ok: ${label}"

# A detached checkout must be judged by its own commit and retained even
# when its commit is merged, because it has no upstream to prove publication.
label="detached worktrees and subsequent branch"
unmerged="${worktrees}/detached-unmerged"
merged_detached="${worktrees}/detached-merged"
fresh_detached="${worktrees}/detached-fresh"
dirty_detached="${worktrees}/detached-dirty"
following="${worktrees}/following"
git -C "${repo}" worktree add --quiet --detach "${unmerged}" main
echo "detached work" >"${unmerged}/detached.txt"
git -C "${unmerged}" add detached.txt
commit_time="$(seconds_ago "${idle_seconds}") +0000"
GIT_AUTHOR_DATE="${commit_time}" GIT_COMMITTER_DATE="${commit_time}" \
  git -C "${unmerged}" commit --quiet -m "Unmerged detached work"
git -C "${repo}" worktree add --quiet --detach "${merged_detached}" main
git -C "${repo}" worktree add --quiet --detach "${fresh_detached}" main
git -C "${repo}" worktree add --quiet --detach "${dirty_detached}" main
echo "uncommitted" >"${dirty_detached}/uncommitted.txt"
git -C "${repo}" worktree add --quiet "${following}" -b following
for target in "${unmerged}" "${merged_detached}" "${dirty_detached}" "${following}"; do
  set_mtime "${target}" "$(seconds_ago "${idle_seconds}")"
done
output=$(run_housekeeping --clean)
[[ "${output}" != *"policy: NON-COMPLIANT"* ]] || { echo "FAIL ${label}: compliant worktree reported outside wt" >&2; exit 1; }
for target in "${unmerged}" "${merged_detached}" "${fresh_detached}" "${dirty_detached}"; do
  if [[ ! -d "${target}" ]]; then
    echo "FAIL ${label}: detached worktree was removed" >&2
    exit 1
  fi
done
for target in "${unmerged}" "${merged_detached}"; do
  entry=$(awk -v path="${target}" 'index($0, "--- " path " [") == 1 {found=1} found {print} found && /^$/ {exit}' <<<"${output}")
  expect_verdict "${label}" "REVIEW (needs an owner decision)" "${entry}"
  [[ "${entry}" == *"unpushed: ?"* ]] || { echo "FAIL ${label}: detached publication was assumed" >&2; exit 1; }
done
entry=$(awk -v path="${unmerged}" 'index($0, "--- " path " [") == 1 {found=1} found {print} found && /^$/ {exit}' <<<"${output}")
[[ "${entry}" == *"merged: no"* && "${entry}" == *"latest: Unmerged detached work"* ]] || { echo "FAIL ${label}: wrong detached commit assessed" >&2; exit 1; }
entry=$(awk -v path="${merged_detached}" 'index($0, "--- " path " [") == 1 {found=1} found {print} found && /^$/ {exit}' <<<"${output}")
[[ "${entry}" == *"merged: yes (ancestry)"* ]] || { echo "FAIL ${label}: merged checkout not identified" >&2; exit 1; }
for target in "${fresh_detached}" "${dirty_detached}"; do
  entry=$(awk -v path="${target}" 'index($0, "--- " path " [") == 1 {found=1} found {print} found && /^$/ {exit}' <<<"${output}")
  expect_verdict "${label}" "KEEP (live claim)" "${entry}"
done
entry=$(awk -v path="${dirty_detached}" 'index($0, "--- " path " [") == 1 {found=1} found {print} found && /^$/ {exit}' <<<"${output}")
[[ "${entry}" == *"dirty: yes"* && "${entry}" == *"activity: stale"* ]] || { echo "FAIL ${label}: dirty protection not exercised" >&2; exit 1; }
entry=$(awk -v path="${fresh_detached}" 'index($0, "--- " path " [") == 1 {found=1} found {print} found && /^$/ {exit}' <<<"${output}")
[[ "${entry}" == *"dirty: no"* && "${entry}" == *"activity: fresh"* ]] || { echo "FAIL ${label}: fresh protection not exercised" >&2; exit 1; }
expect_absent "${label}" "${following}" following
echo "ok: ${label}"

# Advance a clean candidate after its snapshot, while du reports its size.
label="worktree advances during report"
racing="${worktrees}/racing"
git -C "${repo}" worktree add --quiet "${racing}" -b racing
set_mtime "${racing}" "$(seconds_ago "${idle_seconds}")"
wrapper_dir="${sandbox}/bin"
mkdir -p "${wrapper_dir}"
real_du=$(command -v du)
cat >"${wrapper_dir}/du" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${2:-}" == "${HOUSEKEEPING_TEST_WORKTREE}" ]]; then
  echo "new work" >"${HOUSEKEEPING_TEST_WORKTREE}/new.txt"
  git -C "${HOUSEKEEPING_TEST_WORKTREE}" add new.txt
  git -C "${HOUSEKEEPING_TEST_WORKTREE}" commit --quiet -m "New work during report"
fi
exec "${HOUSEKEEPING_TEST_DU}" "$@"
EOF
chmod +x "${wrapper_dir}/du"
output=$(PATH="${wrapper_dir}:${PATH}" HOUSEKEEPING_TEST_WORKTREE="${racing}" \
  HOUSEKEEPING_TEST_DU="${real_du}" run_housekeeping --clean)
entry=$(awk -v path="${racing}" 'index($0, "--- " path " [") == 1 {found=1} found {print} found && /^$/ {exit}' <<<"${output}")
expect_verdict "${label}" "REVIEW (needs an owner decision)" "${entry}"
expect_present "${label}" "${racing}" racing
[[ "$(git -C "${racing}" log -1 --format=%s)" == "New work during report" ]] || { echo "FAIL ${label}: new commit lost" >&2; exit 1; }
echo "ok: ${label}"

# An initialized submodule has its own repository under the linked
# worktree's administration directory. A clean parent alone proves little.
label="submodule worktrees"
source_repo="${sandbox}/library"
git init --quiet -b main "${source_repo}"
echo "* text=auto eol=lf" >"${source_repo}/.gitattributes"
echo "public" >"${source_repo}/tracked"
git -C "${source_repo}" add .gitattributes tracked
git -C "${source_repo}" -c user.name=Test -c user.email=test@example.invalid \
  commit --quiet -m "Published library"
module="card library"
git -C "${repo}" -c protocol.file.allow=always submodule add --quiet \
  --name libraries/card "${source_repo}" "${module}"
printf '%s\n' '.env' 'tests/**/bin/' 'target/' >"${repo}/.gitignore"
git -C "${repo}" add .gitignore
git -C "${repo}" commit --quiet -m "Record library"

make_candidate() {
  local checkout="${worktrees}/$1"
  git -C "${repo}" worktree add --quiet "${checkout}" -b "$1" main
  git -C "${checkout}" -c protocol.file.allow=always submodule update --quiet --init
  set_mtime "${checkout}" "$(seconds_ago "${idle_seconds}")"
}

make_candidate clean-module
make_candidate hidden-work
make_candidate locked-module
git -C "${repo}" worktree lock "${worktrees}/locked-module"

# Even with a clean index at the recorded commit, a local-only branch
# must survive. Report mode and a scoped clean must leave other trees alone.
hidden="${worktrees}/hidden-work/${module}"
original=$(git -C "${hidden}" rev-parse HEAD)
git -C "${hidden}" switch --quiet -c unpublished
echo "private" >>"${hidden}/tracked"
git -C "${hidden}" -c user.name=Test -c user.email=test@example.invalid \
  commit --quiet -am "Local library work"
git -C "${hidden}" switch --quiet --detach "${original}"
output=$(run_housekeeping --branch clean-module)
expect_verdict "${label}" "REMOVE (rerun with --clean)" "${output}"
expect_present "${label}" "${worktrees}/clean-module" clean-module
output=$(run_housekeeping --clean --branch hidden-work)
expect_verdict "${label}" "REVIEW (submodule has unpublished history)" "${output}"
expect_present "${label}" "${worktrees}/clean-module" clean-module
git -C "${hidden}" show-ref --verify --quiet refs/heads/unpublished

# Override local settings that normally hide dirty and untracked files.
git -C "${repo}" config submodule.libraries/card.ignore all
git -C "${repo}" config status.showUntrackedFiles no
echo "untracked" >"${hidden}/notes"
output=$(run_housekeeping --clean --branch hidden-work)
expect_verdict "${label}" "KEEP (live claim)" "${output}"
[[ -f "${hidden}/notes" ]]
git -C "${repo}" config --unset status.showUntrackedFiles
git -C "${repo}" config --unset submodule.libraries/card.ignore

# Both of these look clean to ordinary status. Hidden index changes
# and ignored parent files must block the force path.
candidate="${worktrees}/clean-module"
git -C "${candidate}/${module}" update-index --assume-unchanged tracked
output=$(run_housekeeping --clean --branch clean-module)
expect_verdict "${label}" "REVIEW (index contains hidden" "${output}"
git -C "${candidate}/${module}" update-index --no-assume-unchanged tracked
echo "private" >"${candidate}/.env"
set_mtime "${candidate}" "$(seconds_ago "${idle_seconds}")"
output=$(run_housekeeping --clean --branch clean-module)
expect_verdict "${label}" "REVIEW (checkout contains ignored local files)" "${output}"
[[ -f "${candidate}/.env" ]]
rm "${candidate}/.env"
mkdir -p "${candidate}/tests/sample/bin"
echo "generated" >"${candidate}/tests/sample/bin/output"
set_mtime "${candidate}" "$(seconds_ago "${idle_seconds}")"

# Keep a recoverable commit even without a ref or checkout.
make_candidate deinitialized
orphan="${worktrees}/deinitialized"
git -C "${orphan}/${module}" -c user.name=Test -c user.email=test@example.invalid \
  commit-tree 'HEAD^{tree}' -m "Local orphan" >/dev/null
git -C "${orphan}" submodule deinit --quiet -- "${module}"
set_mtime "${orphan}" "$(seconds_ago "${idle_seconds}")"
output=$(run_housekeeping --clean --branch deinitialized)
expect_verdict "${label}" "REVIEW (submodule has recoverable local commits)" "${output}"
expect_present "${label}" "${orphan}" deinitialized

output=$(run_housekeeping --clean --branch locked-module)
expect_verdict "${label}" "REVIEW (locked worktree)" "${output}"
expect_present "${label}" "${worktrees}/locked-module" locked-module

# A borrowed object directory inside the candidate disappears with it.
# Once the same store is outside the checkout, both independent external
# stores can contribute commits without preventing cleanup.
store="${worktrees}/saved-reference"
mkdir -p "${candidate}/target"
git init --quiet -b main "${store}"
for other in "${store}" "${source_repo}"; do
  empty_tree=$(git -C "${other}" mktree </dev/null)
  git -C "${other}" -c user.name=Test -c user.email=test@example.invalid \
    commit-tree "${empty_tree}" -m "Different objects from ${other##*/}" >/dev/null
done
objects=$(git -C "${candidate}/${module}" rev-parse --path-format=absolute --git-path objects)
library_objects=$(git -C "${source_repo}" rev-parse --path-format=absolute --git-path objects)
mv "${store}/.git/objects" "${candidate}/target/objects"
printf '%s\n' "${library_objects}" "${candidate}/target/objects" >"${objects}/info/alternates"
set_mtime "${candidate}" "$(seconds_ago "${idle_seconds}")"
output=$(run_housekeeping --clean --branch clean-module)
expect_verdict "${label}" "REVIEW (unexpected alternate object store)" "${output}"
expect_present "${label}" "${candidate}" clean-module
mv "${candidate}/target/objects" "${store}/.git/objects"
printf '%s\n' "${library_objects}" "${store}/.git/objects" >"${objects}/info/alternates"
output=$(run_housekeeping --clean --branch clean-module)
expect_verdict "${label}" "REMOVED" "${output}"
expect_absent "${label}" "${worktrees}/clean-module" clean-module
expect_present "${label}" "${worktrees}/hidden-work" hidden-work
[[ "$(git -C "${repo}/${module}" rev-parse HEAD)" == "${original}" ]]
echo "ok: ${label}"

if [[ "$(uname -s)" == MINGW* ]]; then
  pwsh -NoProfile -NonInteractive -File "$(dirname "${housekeeping}")/test-dev-builds.ps1"
fi

echo "ok: all housekeeping verdicts"
