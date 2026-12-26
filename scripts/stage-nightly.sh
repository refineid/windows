#!/usr/bin/env bash
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#
# Stage only the two driver installers from this run. The MSIX archives
# stay in Actions. A failed stage never reaches the Pages upload step.
set -euo pipefail
shopt -s nullglob

source_dir=${1:?expected the downloaded artifacts directory}
destination=${2:?expected a new staging directory}
[[ ${GITHUB_SHA:-} =~ ^[0-9a-f]{64}$ && ${GITHUB_RUN_ID:-} =~ ^[0-9]+$ &&
   ${GITHUB_RUN_ATTEMPT:-} =~ ^[1-9][0-9]*$ ]] ||
    { echo "Missing source revision or run ID" >&2; exit 1; }

mkdir -- "$destination"
for arch in arm64 x64; do
    files=("$source_dir/RefineID-unsigned-test-$arch/"*.msi)
    if [[ ${#files[@]} != 1 || ! -s ${files[0]} || ! -f ${files[0]} || -L ${files[0]} ||
          ${files[0]##*/} != RefineID.CardDriver-*-"$arch".msi ]]; then
        echo "Expected exactly one $arch driver MSI" >&2
        exit 1
    fi
    cp -- "${files[0]}" "$destination/windows-drivers-nightly-$arch.msi"
done

cd "$destination"
# Use the same two-space separator on Linux and Git Bash.
sha256sum --binary windows-drivers-nightly-{arm64,x64}.msi | sed 's/ \*/  /' > SHA256SUMS
{
    read -r arm_hash arm_file
    read -r x64_hash x64_file
} < SHA256SUMS
cat > nightly.json <<EOF
{
  "channel": "nightly",
  "signed": false,
  "commit": "$GITHUB_SHA",
  "run": "https://github.com/refineid/windows/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT",
  "sha256": {
    "$arm_file": "$arm_hash",
    "$x64_file": "$x64_hash"
  }
}
EOF
