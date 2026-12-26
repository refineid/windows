#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Classify a stale linked checkout for agent-housekeeping.sh. Never write it."""

import os
from pathlib import Path
import subprocess
import sys


class NeedsReview(Exception):
    pass


def git(directory, *args, **kwargs):
    return subprocess.check_output(
        ['git', '--no-optional-locks', '-C', directory, *args], stderr=subprocess.PIPE, **kwargs
    )


def inspect_checkouts(tree, storage):
    """Inspect actual gitlinks even when submodule.active or ignore hides one."""
    populated = False
    for entry in git(tree, 'ls-files', '-v', '--stage', '-z').split(b'\0'):
        if not entry:
            continue
        if not entry.startswith(b'H '):
            raise NeedsReview('index contains hidden or unresolved entries')
        if not entry.startswith(b'H 160000 '):
            continue
        metadata, name = entry.split(b'\t', 1)
        child = tree / os.fsdecode(name)
        if child.resolve() != child:
            raise NeedsReview('redirected submodule path')
        if not child.exists() or not any(child.iterdir()):
            continue
        # A nonempty directory is not necessarily a checkout. In particular,
        # Git can discover the parent repo when the nested .git is missing.
        if not (child / '.git').is_file():
            raise NeedsReview('unrecognized submodule directory')
        admin = Path(os.fsdecode(git(child, 'rev-parse', '--absolute-git-dir').rstrip()))
        if storage not in admin.resolve().parents:
            raise NeedsReview('external submodule repository')
        if git(child, 'rev-parse', '--verify', 'HEAD').strip() != metadata.split()[2]:
            raise NeedsReview('submodule commit differs from gitlink')
        if git(child, 'status', '--porcelain', '--untracked-files=all',
               '--ignored=matching', '--ignore-submodules=none'):
            raise NeedsReview('submodule has local files')
        inspect_checkouts(child, storage)
        populated = True
    return populated


def inspect_history(admin, removed):
    def plumbing(*args, **kwargs):
        return git(admin, '--git-dir=.', '--work-tree=.', *args, **kwargs)

    if plumbing('rev-list', '-1', '--all', '--reflog', '--not', '--remotes'):
        raise NeedsReview('submodule has unpublished history')

    # A reset and expired reflog can leave recoverable commits. fsck also
    # sees objects borrowed from a reference clone. Its copies survive the
    # removal, so check that store alone before counting them as local work.
    output = plumbing('fsck', '--connectivity-only', '--unreachable', '--no-progress',
                      env=dict(os.environ, LC_ALL='C'))
    commits = [line.split()[2] for line in output.splitlines()
               if line.startswith(b'unreachable commit ')]
    if not commits:
        return
    objects = admin / 'objects'
    alternates = objects / 'info' / 'alternates'
    if alternates.is_file():
        for name in alternates.read_bytes().splitlines():
            shared = (objects / os.fsdecode(name)).resolve(strict=True)
            if any(shared.is_relative_to(root) for root in removed):
                raise NeedsReview('unexpected alternate object store')
            kinds = plumbing('cat-file', '--batch-check=%(objecttype)',
                             input=b'\n'.join(commits) + b'\n',
                             env=dict(os.environ, GIT_OBJECT_DIRECTORY=str(shared)))
            commits = [oid for oid, kind in zip(commits, kinds.splitlines(), strict=True)
                       if kind != b'commit']
            if not commits:
                return
    raise NeedsReview('submodule has recoverable local commits')


def inspect_storage(directory, removed):
    """Removing a linked worktree also discards its private modules directory.

    Include deinitialized modules, names with slashes and nested modules.
    A stash, side branch or detached commit can survive a clean checkout
    without reaching a remote-tracking ref.
    """
    for child in directory.iterdir():
        if child.resolve() != child or not child.is_dir():
            raise NeedsReview('unexpected submodule storage')
        if not (child / 'HEAD').is_file():
            inspect_storage(child, removed)
            continue
        if (child / 'worktrees').exists():
            raise NeedsReview('submodule has linked worktrees')
        inspect_history(child, removed)
        nested = child / 'modules'
        if nested.exists():
            inspect_storage(nested, removed)


def classify(path):
    tree = Path(path).resolve(strict=True)
    admin = Path(os.fsdecode(git(tree, 'rev-parse', '--absolute-git-dir').rstrip())).resolve()
    if (admin / 'locked').exists():
        raise NeedsReview('locked worktree')
    storage = admin / 'modules'
    # Git status normally omits ignored files. Allow the disposable build
    # trees used here, but preserve local config, credentials and other files.
    if git(tree, 'ls-files', '--others', '--ignored', '--exclude-standard', '-z',
           '--', '.', ':(exclude)target/**', ':(exclude,glob)apps/*/bin/**',
           ':(exclude,glob)apps/*/obj/**', ':(exclude,glob)tests/*/bin/**',
           ':(exclude,glob)tests/*/obj/**'):
        raise NeedsReview('checkout contains ignored local files')
    if storage.exists():
        if storage.resolve() != storage:
            raise NeedsReview('redirected submodule storage')
        inspect_storage(storage, (tree, admin))
    populated = inspect_checkouts(tree, storage)
    return 'submodules' if populated or storage.exists() else 'ordinary'


if __name__ == '__main__':
    try:
        sys.stdout.write(classify(sys.argv[1]))
    except NeedsReview as reason:
        sys.exit(str(reason))
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError):
        sys.exit('could not verify submodules')
