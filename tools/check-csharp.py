#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Send stored Git blobs to the local SDK parser, including conditional code."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def git(*args):
    return subprocess.check_output(["git", *args]).decode()


parser = argparse.ArgumentParser()
parser.add_argument("--staged", action="store_true")
parser.add_argument("--meta-only", action="store_true")
parser.add_argument("--diff-base")
parser.add_argument("--diff-head", default="HEAD")
args = parser.parse_args()
tree = git("write-tree").strip() if args.staged else args.diff_head
if not shutil.which("dotnet"):
    base = "HEAD" if args.staged else args.diff_base
    if base and base != tree and not git("diff", "--name-only", base, tree, "--", "*.cs", "tests/NumericPolicy"):
        sys.exit(0)
    sys.exit("Install the .NET SDK to check C# sources.")

paths = git("ls-tree", "-rz", "--name-only", tree, "--", "apps", "tests").split("\0")
files = {p: git("show", tree + ":" + p) for p in paths if p.endswith(".cs")}
# Use only the selected snapshot, including the Roslyn policy itself.
with tempfile.TemporaryDirectory(prefix="refineid-csharp-") as directory:
    project = Path(directory)
    for name in ("NumericPolicy.csproj", "Program.cs"):
        (project / name).write_bytes(subprocess.check_output(
            ["git", "show", f"{tree}:tests/NumericPolicy/{name}"]))
    build = subprocess.run(["dotnet", "build", str(project), "--nologo"], capture_output=True)
    if build.returncode:
        sys.exit("Cannot compile the C# policy checker. Build tests/NumericPolicy locally to diagnose.")
    result = subprocess.run(["dotnet", "run", "--no-build", "--project", str(project)],
                            input=json.dumps(files), text=True)
sys.exit(result.returncode)
