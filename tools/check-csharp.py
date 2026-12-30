#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Send stored Git blobs to the local SDK parser, including conditional code."""

import json
import subprocess
import sys


def git(*args):
    return subprocess.check_output(["git", *args]).decode()


tree = git("write-tree").strip() if "--staged" in sys.argv else "HEAD"
if "--diff-head" in sys.argv:
    tree = sys.argv[sys.argv.index("--diff-head") + 1]
paths = git("ls-tree", "-rz", "--name-only", tree, "--", "apps", "tests").split("\0")
files = {p: git("show", tree + ":" + p) for p in paths if p.endswith(".cs")}
result = subprocess.run(["dotnet", "run", "--project", "tests/NumericPolicy"],
                        input=json.dumps(files), text=True)
sys.exit(result.returncode)
