// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Shared Cargo build script for the native Windows executables and DLLs.

use std::env;
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use refineid_stamp::Stamp;

// rc.exe runs on the build host. Its .res output is architecture independent.
fn compiler() -> PathBuf {
    if let Some(rc) = env::var_os("RC") {
        return rc.into();
    }
    if !cfg!(windows) {
        return "llvm-rc".into();
    }
    if let Some(root) = env::var_os("ProgramFiles(x86)") {
        let bin = PathBuf::from(root).join(r"Windows Kits\10\bin");
        let host = match env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "x64",
            _ => "x86",
        };
        if let Ok(entries) = bin.read_dir()
            && let Some(rc) = entries
                .flatten()
                .map(|entry| entry.path().join(host).join("rc.exe"))
                .filter(|rc| rc.is_file())
                .max()
        {
            return rc;
        }
    }
    "rc.exe".into()
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=../refineid-stamp/driver-resource.rs");
    println!("cargo:rerun-if-changed=../refineid-stamp/driver-version.rc.in");
    println!("cargo:rerun-if-env-changed=RC");
    println!("cargo:rerun-if-env-changed=WINDRES");
    if env::var("CARGO_CFG_TARGET_OS")? != "windows" {
        return Ok(());
    }
    let stamp = Stamp::from_build_environment()?;
    let (year, month, day) = stamp.date();
    let time = stamp.time_of_day();
    let (name, description, kind, link) = match env::var("CARGO_PKG_NAME")?.as_str() {
        "refineid-minidriver" => (
            "refineid_minidriver.dll",
            "RefineID Card Module",
            "VFT_DLL",
            "cdylib",
        ),
        "refineid-windows-pkcs11" => (
            "refineid_pkcs11.dll",
            "RefineID PKCS#11 Module",
            "VFT_DLL",
            "cdylib",
        ),
        "refineid-windows-web-eid" => {
            println!("cargo:rustc-env=REFINEID_HOST_VERSION={stamp}");
            (
                "refineid-web-eid.exe",
                "RefineID Web eID",
                "VFT_APP",
                "bin=refineid-web-eid",
            )
        }
        "refineid-agent" => (
            "refineid-agent.exe",
            "RefineID Agent",
            "VFT_APP",
            "bin=refineid-agent",
        ),
        _ => return Err("unrecognized driver image".into()),
    };
    let dir = PathBuf::from(env::var_os("OUT_DIR").ok_or("missing Cargo output directory")?);
    let source = dir.join("version.rc");
    // No SDK headers needed. The language and code page agree with Translation.
    fs::write(
        &source,
        format!(
            include_str!("driver-version.rc.in"),
            year = year,
            month = month,
            day = day,
            time = time,
            kind = kind,
            description = description,
            name = name,
            stamp = stamp,
        ),
    )?;
    let (resource, status) = if env::var("CARGO_CFG_TARGET_ENV")? == "gnu" {
        // MinGW linkers need a COFF object for the target, not a raw .res.
        let arch = env::var("TARGET")?;
        let arch = arch
            .split('-')
            .next()
            .ok_or("missing target architecture")?;
        let windres =
            env::var_os("WINDRES").unwrap_or_else(|| format!("{arch}-w64-mingw32-windres").into());
        let object = dir.join("version.o");
        let status = Command::new(windres)
            .args(["-O", "coff", "-i"])
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .status()?;
        (object, status)
    } else {
        let resource = dir.join("version.res");
        let status = Command::new(compiler())
            .arg("/fo")
            .arg(&resource)
            .arg(&source)
            .status()?;
        (resource, status)
    };
    if !status.success() {
        return Err("cannot compile driver VERSIONINFO".into());
    }
    println!("cargo:rustc-link-arg-{link}={}", resource.display());
    Ok(())
}
