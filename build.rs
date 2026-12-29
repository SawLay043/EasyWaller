use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=icons/256x.png");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let profile = env::var("PROFILE").unwrap_or_default();

    if target_os == "windows" && target_env == "msvc" {
        let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());

        // Embed the custom app icon into the Windows .exe resource table.
        embed_windows_icon(&manifest_dir);

        // Embed requireAdministrator UAC manifest in release builds on Windows MSVC
        // so double-clicking easy-waller.exe automatically requests admin privileges.
        // Debug builds stay asInvoker so `cargo run` works from non-elevated terminals
        // (with an in-app "Relaunch as Admin" button).
        if profile == "release" {
            let manifest_path = manifest_dir.join("app.manifest");
            println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
            println!("cargo:rustc-link-arg=/MANIFESTUAC:NO");
            println!(
                "cargo:rustc-link-arg=/MANIFESTINPUT:{}",
                manifest_path.display()
            );
        }
    }
}

fn embed_windows_icon(manifest_dir: &Path) {
    let png_path = manifest_dir.join("icons").join("256x.png");
    let png_bytes = match fs::read(&png_path) {
        Ok(b) => b,
        Err(e) => {
            println!("cargo:warning=Could not read {}: {e}", png_path.display());
            return;
        }
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let ico_path = out_dir.join("app.ico");
    let rc_path = out_dir.join("app.rc");
    let res_path = out_dir.join("app.res");

    // Build a valid single-entry PNG-encoded 256x256 .ico file (supported since Windows Vista).
    let mut ico = Vec::with_capacity(22 + png_bytes.len());
    // ICONDIR: reserved (0), type (1 = ICO), count (1)
    ico.extend_from_slice(&[0, 0, 1, 0, 1, 0]);
    // ICONDIRENTRY: width=0 (256), height=0 (256), color_count=0, reserved=0
    ico.extend_from_slice(&[0, 0, 0, 0]);
    // planes=1, bit_count=32
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.extend_from_slice(&32u16.to_le_bytes());
    // bytes_in_res, image_offset (6 + 16 = 22)
    ico.extend_from_slice(&(png_bytes.len() as u32).to_le_bytes());
    ico.extend_from_slice(&22u32.to_le_bytes());
    ico.extend_from_slice(&png_bytes);

    if let Err(e) = fs::write(&ico_path, &ico) {
        println!("cargo:warning=Failed to write {}: {e}", ico_path.display());
        return;
    }

    if let Err(e) = fs::write(&rc_path, "1 ICON \"app.ico\"\n") {
        println!("cargo:warning=Failed to write {}: {e}", rc_path.display());
        return;
    }

    let Some(rc_exe) = find_rc_exe() else {
        println!("cargo:warning=Windows SDK rc.exe not found; skipping .exe icon resource");
        return;
    };

    let status = Command::new(&rc_exe)
        .current_dir(&out_dir)
        .args(["/nologo", "/fo"])
        .arg(&res_path)
        .arg(&rc_path)
        .status();

    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-arg={}", res_path.display());
        }
        Ok(s) => {
            println!("cargo:warning=rc.exe failed with status {s}; skipping .exe icon resource");
        }
        Err(e) => {
            println!("cargo:warning=Failed to execute rc.exe: {e}");
        }
    }
}

fn find_rc_exe() -> Option<PathBuf> {
    if Command::new("rc.exe")
        .arg("/?")
        .output()
        .is_ok()
    {
        return Some(PathBuf::from("rc.exe"));
    }

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut candidates: Vec<PathBuf> = fs::read_dir(kits_bin)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("x64").join("rc.exe"))
        .filter(|p| p.is_file())
        .collect();

    candidates.sort();
    candidates.pop()
}
