#!/usr/bin/env bash
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#
# The checked bundle and both driver installers come from this run.
# Keep the Partner Center wrapper in Actions.
set -euo pipefail
shopt -s nullglob

source_dir=${1:?expected the downloaded artifacts directory}
destination=${2:?expected a new staging directory}
[[ ${GITHUB_SHA:-} =~ ^[0-9a-f]{64}$ && ${GITHUB_RUN_ID:-} =~ ^[0-9]+$ &&
   ${GITHUB_RUN_ATTEMPT:-} =~ ^[1-9][0-9]*$ ]] ||
    { echo "Missing source revision or run ID" >&2; exit 1; }

assets="$(dirname "$0")/downloads"
mkdir -- "$destination"
cp -- "$assets"/{refineid.png,finnish-card.webp,windows.css} "$destination/"
for arch in arm64 x64; do
    files=("$source_dir/RefineID-unsigned-test-$arch/"*.msi)
    if [[ ${#files[@]} != 1 || ! -s ${files[0]} || ! -f ${files[0]} || -L ${files[0]} ||
          ${files[0]##*/} != RefineID.CardDriver-*-"$arch".msi ]]; then
        echo "Expected exactly one $arch driver MSI" >&2
        exit 1
    fi
    cp -- "${files[0]}" "$destination/windows-drivers-nightly-$arch.msi"
done

uploads=("$source_dir/bundle/"*.msixupload)
if [[ ${#uploads[@]} != 1 || ! -f ${uploads[0]} || -L ${uploads[0]} ]]; then
    echo "Expected exactly one middleware upload" >&2
    exit 1
fi
python3 - "${uploads[0]}" "$destination/RefineID-nightly.msixbundle" <<'PYTHON'
import pathlib
import re
import shutil
import sys
import zipfile

source, output = map(pathlib.Path, sys.argv[1:])
with zipfile.ZipFile(source) as upload:
    if (not re.fullmatch(r"RefineID_MiddlewarePreview_[0-9]+\.[0-9]+\.[0-9]+\.0", source.stem)
            or upload.namelist() != [source.stem + ".msixbundle"]):
        raise SystemExit("Unexpected preview upload contents")
    with upload.open(upload.namelist()[0]) as bundle, output.open("xb") as target:
        shutil.copyfileobj(bundle, target)
with zipfile.ZipFile(output) as bundle:
    if "AppxMetadata/AppxBundleManifest.xml" not in bundle.namelist() or bundle.testzip():
        raise SystemExit("Invalid nightly bundle")
PYTHON

for channel in Development Release; do
    files=("$source_dir/installers/RefineID-$channel-"*.exe)
    if [[ ${#files[@]} != 1 || ! -s ${files[0]} || ! -f ${files[0]} || -L ${files[0]} ||
          ! ${files[0]##*/} =~ ^RefineID-$channel-([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\.exe$ ]]; then
        echo "Expected exactly one versioned $channel setup" >&2
        exit 1
    fi
    version=${BASH_REMATCH[1]}
    if [[ ${stamp:-$version} != "$version" ]]; then echo "Mixed installer versions" >&2; exit 1; fi
    stamp=$version
    cp -- "${files[0]}" "$destination/"
done
for arch in arm64 x64; do
    [[ -f "$source_dir/RefineID-unsigned-test-$arch/RefineID.CardDriver-$stamp-$arch.msi" ]] ||
        { echo "Driver version differs from desktop" >&2; exit 1; }
done
[[ ${uploads[0]##*/} == "RefineID_MiddlewarePreview_${stamp%.*}.0.msixupload" ]] ||
    { echo "Bundle date differs from desktop" >&2; exit 1; }
run="https://github.com/refineid/windows/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT"
sed -e "s/@VERSION@/$stamp/g" -e "s|@RUN@|$run|g" "$assets/index.html" > "$destination/index.html"
cd "$destination"
sha256sum RefineID-{Development,Release}-"$stamp".exe > installers.sha256
# The app and existing monitors expect exactly two MSI lines in SHA256SUMS.
sha256sum RefineID-nightly.msixbundle > RefineID-nightly.msixbundle.sha256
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
  "run": "$run",
  "desktopVersion": "$stamp",
  "desktopChecksums": "$(sha256sum installers.sha256 | cut -d' ' -f1)",
  "bundleChecksum": "$(cut -d' ' -f1 RefineID-nightly.msixbundle.sha256)",
  "sha256": {
    "$arm_file": "$arm_hash",
    "$x64_file": "$x64_hash"
  }
}
EOF
