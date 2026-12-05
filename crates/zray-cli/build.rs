//! Windows VersionInfo + official Z-Ray icon for `zray.exe` — std-only,
//! no external build-dependencies.
//!
//! On Windows targets this compiles a generated `.rc` (VERSIONINFO strings
//! + `assets/zray.ico`) with the MSVC `rc.exe` (or MinGW `windres`) and
//! passes the resulting resource object to the linker. On every other
//! target the script is a no-op, so Linux/macOS builds stay untouched.

use std::env;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../assets/zray.ico");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let ico = manifest_dir
        .join("..")
        .join("..")
        .join("assets")
        .join("zray.ico");
    if !ico.is_file() {
        println!("cargo:warning=assets/zray.ico missing — skipping version resource");
        return;
    }
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let rc_file = out_dir.join("zray.rc");
    let version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into());
    let (maj, min, patch) = parse_triple(&version);
    let quad = format!("{maj},{min},{patch},0");
    let version_quad = format!("{maj}.{min}.{patch}.0");
    let ico_rc = ico.to_string_lossy().replace('/', "\\");

    let rc = format!(
        r#"
1 VERSIONINFO
 FILEVERSION {quad}
 PRODUCTVERSION {quad}
 FILEFLAGSMASK 0x3fL
 FILEFLAGS 0x0L
 FILEOS 0x40004L
 FILETYPE 0x1L
 FILESUBTYPE 0x0L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "Team Z-Lag\0"
      VALUE "FileDescription", "Z-Ray Antivirus & Z-Pulse Shield by Team Z-Lag\0"
      VALUE "FileVersion", "{version_quad}\0"
      VALUE "InternalName", "zray\0"
      VALUE "OriginalFilename", "zray.exe\0"
      VALUE "ProductName", "Z-Ray Antivirus & Z-Pulse Shield\0"
      VALUE "ProductVersion", "{version_quad}\0"
      VALUE "LegalCopyright", "Copyright (c) Team Z-Lag\0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END

1 ICON "{ico_rc}"
"#,
        quad = quad,
        version_quad = version_quad,
        ico_rc = ico_rc,
    );
    if let Err(e) = std::fs::write(&rc_file, rc) {
        println!("cargo:warning=cannot write zray.rc: {e}");
        return;
    }

    if target_env == "msvc" {
        let Some(rc_exe) = find_rc_exe() else {
            println!("cargo:warning=rc.exe not found — zray.exe has no embedded version resource");
            return;
        };
        let res = out_dir.join("zray.res");
        let status = std::process::Command::new(&rc_exe)
            .args(["/nologo"])
            .arg(format!("/fo{}", res.display()))
            .arg(&rc_file)
            .status();
        match status {
            Ok(s) if s.success() => {
                println!("cargo:rustc-link-arg-bins={}", res.display());
            }
            Ok(s) => println!("cargo:warning=rc.exe failed with {s}"),
            Err(e) => println!("cargo:warning=cannot run rc.exe: {e}"),
        }
    } else {
        // GNU toolchain: windres → COFF object.
        let Some(windres) = find_on_path("windres") else {
            println!("cargo:warning=windres not found — skipping version resource");
            return;
        };
        let obj = out_dir.join("zray.res.o");
        let status = std::process::Command::new(&windres)
            .args(["-O", "coff"])
            .arg(&rc_file)
            .arg("-o")
            .arg(&obj)
            .status();
        match status {
            Ok(s) if s.success() => {
                println!("cargo:rustc-link-arg-bins={}", obj.display());
            }
            Ok(s) => println!("cargo:warning=windres failed with {s}"),
            Err(e) => println!("cargo:warning=cannot run windres: {e}"),
        }
    }
}

fn parse_triple(v: &str) -> (u64, u64, u64) {
    let mut it = v.split('.');
    let maj = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let min = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let patch = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (maj, min, patch)
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        for candidate in [format!("{name}.exe"), name.to_string()] {
            let p = dir.join(&candidate);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Locate `rc.exe`: PATH, then Visual Studio, then the Windows SDK.
fn find_rc_exe() -> Option<PathBuf> {
    if let Some(p) = find_on_path("rc") {
        return Some(p);
    }
    let pf86 = env::var("ProgramFiles(x86)")
        .or_else(|_| env::var("ProgramFiles"))
        .ok();
    let pf = env::var("ProgramFiles").ok();
    let mut roots: Vec<PathBuf> = Vec::new();
    for base in pf86.into_iter().chain(pf) {
        roots.push(PathBuf::from(&base).join("Microsoft Visual Studio"));
        roots.push(
            PathBuf::from(&base)
                .join("Windows Kits")
                .join("10")
                .join("bin"),
        );
    }
    for root in roots {
        if let Some(found) = search_rc(&root, 0) {
            return Some(found);
        }
    }
    None
}

fn search_rc(dir: &Path, depth: usize) -> Option<PathBuf> {
    if depth > 10 {
        return None;
    }
    let direct = dir.join("rc.exe");
    if direct.is_file() {
        return Some(direct);
    }
    // Prune obviously huge trees.
    let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if matches!(name, "Help" | "Documentation" | "References" | "packages") {
        return None;
    }
    let entries = std::fs::read_dir(dir).ok()?;
    let mut subdirs: Vec<PathBuf> = Vec::new();
    for e in entries.flatten() {
        if e.path().is_dir() {
            subdirs.push(e.path());
        }
    }
    // Prefer Hostx64\x64 / x64 layouts first.
    subdirs.sort_by_key(|p| {
        let n = p.to_string_lossy().to_lowercase();
        if n.contains("hostx64") || n.ends_with("\\x64") || n.ends_with("/x64") {
            0
        } else {
            1
        }
    });
    for sub in subdirs {
        if let Some(found) = search_rc(&sub, depth + 1) {
            return Some(found);
        }
    }
    None
}
