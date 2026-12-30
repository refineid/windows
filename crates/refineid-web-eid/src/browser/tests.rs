// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Browser, EDGE_EXTENSION, FIREFOX_EXTENSION};

#[test]
fn require_an_official_extension_and_matching_browser() {
    const MANIFEST: &str = r"C:\Test\eu.webeid.json";
    assert_eq!(
        Browser::from_args(MANIFEST, FIREFOX_EXTENSION),
        Some(Browser::Firefox)
    );
    assert_eq!(
        Browser::from_args(EDGE_EXTENSION, "--parent-window=0"),
        Some(Browser::Edge)
    );
    assert_eq!(
        Browser::from_args("eu.webeid.json", FIREFOX_EXTENSION),
        None
    );
    assert_eq!(Browser::from_args(MANIFEST, "other"), None);
    assert_eq!(
        Browser::from_args(EDGE_EXTENSION, "--parent-window=1x"),
        None
    );
    assert_eq!(
        Browser::from_args("chrome-extension://other/", "--parent-window=0"),
        None
    );
    assert!(Browser::Firefox.accepts(r"WindowsApps\Mozilla.Firefox_1.0.0.0_arm64__n80bbvh6b1yt2\VFS\ProgramFiles\Firefox Package Root\firefox.exe"));
    assert!(Browser::Firefox.accepts(r"Mozilla Firefox\firefox.exe"));
    assert!(!Browser::Edge.accepts(r"Mozilla Firefox\firefox.exe"));
    assert!(Browser::Edge.accepts(r"Microsoft\Edge\Application\msedge.exe"));
    assert!(!Browser::Firefox.accepts(r"Temp\firefox.exe"));
    assert!(!Browser::Firefox.accepts(r"WindowsApps\Mozilla.Firefox_1.0.0.0_arm64__other\VFS\ProgramFiles\Firefox Package Root\firefox.exe"));
}
