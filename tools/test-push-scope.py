#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for tools/push-scope.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).with_name("push-scope.py").resolve()
SPEC = importlib.util.spec_from_file_location("push_scope", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
push_scope = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(push_scope)


class PushScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir_to_pkg = {
            "crates/refineid-agent-pipe": "refineid-agent-pipe",
            "crates/refineid-agent": "refineid-agent",
            "crates/refineid-minidriver": "refineid-minidriver",
            "crates/refineid-windows-doc-sign": "refineid-windows-doc-sign",
            "crates/refineid-settings-ffi": "refineid-settings-ffi",
            "tools/xtask": "xtask",
        }
        self.rev_deps = {
            "refineid-agent-pipe": {"refineid-agent", "refineid-minidriver"},
            "refineid-agent": set(),
            "refineid-minidriver": set(),
            "refineid-windows-doc-sign": {"refineid-settings-ffi"},
            "refineid-settings-ffi": set(),
            "xtask": set(),
        }
        self.all_pkgs = set(self.dir_to_pkg.values())

    def test_meta_only_skips_rust(self) -> None:
        scope = push_scope.classify_paths(
            ["doc/toolchain.md", "git/hook/pre-push", "tools/verify-push.sh"],
            self.dir_to_pkg,
            self.rev_deps,
            self.all_pkgs,
        )
        self.assertEqual(scope["SCOPE_MODE"], "meta")
        self.assertFalse(scope["RUN_RUST"])
        self.assertFalse(scope["RUN_CSHARP"])

    def test_csharp_only_skips_rust_and_runs_csharp(self) -> None:
        scope = push_scope.classify_paths(
            ["apps/RefineID-winui/MainPage.xaml.cs"],
            self.dir_to_pkg,
            self.rev_deps,
            self.all_pkgs,
        )
        self.assertEqual(scope["SCOPE_MODE"], "csharp")
        self.assertFalse(scope["RUN_RUST"])
        self.assertTrue(scope["RUN_CSHARP"])

    def test_contract_tests_only_runs_csharp_lane(self) -> None:
        scope = push_scope.classify_paths(
            ["tests/RefineID.Contract.Tests/FfiTests.cs"],
            self.dir_to_pkg,
            self.rev_deps,
            self.all_pkgs,
        )
        self.assertEqual(scope["SCOPE_MODE"], "csharp")
        self.assertFalse(scope["RUN_RUST"])
        self.assertTrue(scope["RUN_CSHARP"])

    def test_crate_edit_propagates_to_reverse_dependents(self) -> None:
        scope = push_scope.classify_paths(
            ["crates/refineid-windows-doc-sign/src/verify.rs"],
            self.dir_to_pkg,
            self.rev_deps,
            self.all_pkgs,
        )
        self.assertEqual(scope["SCOPE_MODE"], "scoped")
        self.assertEqual(
            scope["AFFECTED_PACKAGES"],
            ["refineid-settings-ffi", "refineid-windows-doc-sign"],
        )
        self.assertTrue(scope["RUN_RUST"])
        self.assertFalse(scope["RUN_AUDIT"])

    def test_core_submodule_forces_full_scope(self) -> None:
        scope = push_scope.classify_paths(
            ["core"],
            self.dir_to_pkg,
            self.rev_deps,
            self.all_pkgs,
        )
        self.assertEqual(scope["SCOPE_MODE"], "full")
        self.assertTrue(scope["RUN_ALL_CRATES"])
        self.assertTrue(scope["RUN_AUDIT"])
        self.assertTrue(scope["RUN_VET"])


if __name__ == "__main__":
    unittest.main()
