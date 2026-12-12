#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
set -eu

root=$(git rev-parse --show-toplevel)
git -C "$root" config core.hooksPath git/hook
echo "Git hooks enabled: core.hooksPath = git/hook"
