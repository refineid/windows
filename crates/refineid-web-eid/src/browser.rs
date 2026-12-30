// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The browser enforces its extension allowlist. Check the launch convention
//! and require the same installed browser on both native messaging pipes.
//! Neither argv nor a PID attests to an extension or a web page. The holder
//! must approve the actual origin bound into the authentication request.
#![expect(
    unsafe_code,
    reason = "query metadata and liveness of borrowed native messaging pipes"
)]

use refineid_agent_pipe::identity::{ProcessIdentity, program_directories};
use std::path::Path;
use windows_sys::Win32::{
    Foundation::HANDLE,
    Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType},
    System::{
        Console::{GetStdHandle, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE},
        Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, PeekNamedPipe},
    },
};

const FIREFOX_EXTENSION: &str = "{e68418bc-f2b0-4459-a9ea-3e72b6751b07}";
const EDGE_EXTENSION: &str = "chrome-extension://gnmckgbandlkacikdndelhfghdejfido/";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Browser {
    Firefox,
    Edge,
}

impl Browser {
    fn from_args(first: &str, second: &str) -> Option<Self> {
        if second == FIREFOX_EXTENSION
            && Path::new(first).is_absolute()
            && Path::new(first).file_name()?.to_str()? == "eu.webeid.json"
        {
            return Some(Self::Firefox);
        }
        let window = second.strip_prefix("--parent-window=")?;
        if first == EDGE_EXTENSION
            && !window.is_empty()
            && window.bytes().all(|c| c.is_ascii_digit())
            && window.parse::<usize>().is_ok()
        {
            return Some(Self::Edge);
        }
        None
    }

    fn accepts(self, relative: &str) -> bool {
        match self {
            Self::Edge => relative.eq_ignore_ascii_case(r"Microsoft\Edge\Application\msedge.exe"),
            Self::Firefox => {
                if relative.eq_ignore_ascii_case(r"Mozilla Firefox\firefox.exe") {
                    return true;
                }
                let Some((package, exe)) = relative
                    .strip_prefix(r"WindowsApps\")
                    .and_then(|p| p.split_once('\\'))
                else {
                    return false;
                };
                package.starts_with("Mozilla.Firefox_")
                    && package.ends_with("__n80bbvh6b1yt2")
                    && exe
                        .eq_ignore_ascii_case(r"VFS\ProgramFiles\Firefox Package Root\firefox.exe")
            }
        }
    }

    fn running(self, pid: u32) -> bool {
        let (Ok(process), Ok(host)) = (ProcessIdentity::of(pid), ProcessIdentity::current()) else {
            return false;
        };
        process.same_user_and_session(&host)
            && program_directories().iter().any(|root| {
                process
                    .image
                    .strip_prefix(root)
                    .ok()
                    .and_then(Path::to_str)
                    .is_some_and(|path| self.accepts(path))
            })
    }
}

fn browser_pid(pipe: HANDLE, browser: Browser) -> Option<u32> {
    let mut server = 0;
    let mut client = 0;
    // SAFETY: standard handles are borrowed. Each call writes only
    // one process ID, and a failed lookup contributes no candidate.
    unsafe {
        if GetFileType(pipe) == FILE_TYPE_PIPE {
            if GetNamedPipeServerProcessId(pipe, &raw mut server) == 0 {
                server = 0;
            }
            if GetNamedPipeClientProcessId(pipe, &raw mut client) == 0 {
                client = 0;
            }
        }
    }
    [server, client]
        .into_iter()
        .find(|&pid| pid != 0 && browser.running(pid))
}

pub fn browser_channel() -> bool {
    let mut args = std::env::args_os().skip(1);
    let (Some(first), Some(second), None) = (args.next(), args.next(), args.next()) else {
        return false;
    };
    let (Some(first), Some(second)) = (first.to_str(), second.to_str()) else {
        return false;
    };
    let Some(browser) = Browser::from_args(first, second) else {
        return false;
    };
    // SAFETY: standard handles are process-owned. Never close them.
    let (input, output) = unsafe {
        (
            browser_pid(GetStdHandle(STD_INPUT_HANDLE), browser),
            browser_pid(GetStdHandle(STD_OUTPUT_HANDLE), browser),
        )
    };
    input.is_some() && input == output
}

pub fn connected() -> bool {
    // SAFETY: the browser owns the other end. This is a zero-byte probe.
    unsafe {
        PeekNamedPipe(
            GetStdHandle(STD_INPUT_HANDLE),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ) != 0
    }
}

#[cfg(test)]
mod tests;
