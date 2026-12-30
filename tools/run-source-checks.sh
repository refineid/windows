#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
#
# Run the source-only checks shared by the commit and push gates.
# Pass --meta-only when only non-Rust scripts, hooks, workflows, or docs changed.
set -eu

meta_only=0
if [ "${1:-}" = "--meta-only" ]; then
    meta_only=1
fi

root=$(git rev-parse --show-toplevel)
cd "$root"

if command -v dotnet > /dev/null 2>&1; then
    python3 -B "$root/tools/check-csharp.py" "$@"
else
    case " $* " in
        *" --staged "*) git diff --cached --quiet -- '*.cs' || {
            echo "Install the .NET SDK to check staged C# sources." >&2
            exit 1
        } ;;
        *" --diff-base "*) git diff --quiet "$2" "$4" -- '*.cs' || {
            echo "Install the .NET SDK to check outgoing C# sources." >&2
            exit 1
        } ;;
    esac
fi

if [ "$meta_only" -eq 0 ]; then
    cargo fmt --check
    cargo run -q -p xtask -- check-magic-numbers "$@"
    # The image decoder reviews cover only std. Cargo unifies features,
    # including those selected by other crates in this workspace.
    tree=$(cargo tree --workspace --locked --target all --prefix none --format '{p} [{f}]')
    if printf '%s\n' "$tree" | grep -E '^(zune-core|zune-jpeg|hayro-jpeg2000) v' | grep -vF ' [std]'; then
        echo 'Review the new image decoder features before enabling them.' >&2
        exit 1
    fi
fi

PYTHONDONTWRITEBYTECODE=1 python3 "$root/scripts/TestDocumentationGate.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/test-push-scope.py"
sh "$root/scripts/test-version-stamp.sh"
if command -v shellcheck > /dev/null 2>&1; then
    shellcheck -s sh "$root/git/hook/"* "$root/tools/"*.sh
fi
