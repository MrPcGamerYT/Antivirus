//! `zlag install` / `zlag uninstall` — native installer logic that lives
//! *inside* the binary (the NSIS script in `installer/` wraps the same
//! steps for double-click installs).
//!
//! Windows (no admin required):
//! * copy `zlag.exe` → `%LOCALAPPDATA%\Programs\ZLAGShield\`
//!   (falls back from `%ProgramFiles%\ZLAGShield` when elevated)
//! * Start Menu entry, `Scan with ZLAG Shield` context menu for files and
//!   folders, user `PATH` entry, HKCU uninstall entry.
//!
//! Linux/macOS (development parity):
//! * copy to `~/.local/bin/zlag` + a `.desktop` launcher.

use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;

fn exe_path() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("cannot locate current executable: {e}"))
}

/// Resolve the install directory, preferring Program Files when writable.
#[cfg(windows)]
fn target_dir(elevated_hint: bool) -> Result<(PathBuf, bool), String> {
    let program_files = std::env::var("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\Program Files"));
    let sys_candidate = program_files.join("ZLAGShield");
    if elevated_hint || can_write_dir(&sys_candidate) {
        if std::fs::create_dir_all(&sys_candidate).is_ok() && can_write_dir(&sys_candidate) {
            return Ok((sys_candidate, true));
        }
    }
    let local = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            std::env::var("USERPROFILE")
                .map(|h| PathBuf::from(h).join("AppData").join("Local"))
                .unwrap_or_else(|_| PathBuf::from("."))
        });
    let user_candidate = local.join("Programs").join("ZLAGShield");
    std::fs::create_dir_all(&user_candidate)
        .map_err(|e| format!("cannot create {}: {e}", user_candidate.display()))?;
    Ok((user_candidate, false))
}

#[cfg(windows)]
fn can_write_dir(dir: &Path) -> bool {
    if !dir.exists() {
        return false;
    }
    let probe = dir.join(".zlag-write-test");
    match std::fs::write(&probe, b"ok") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

#[cfg(not(windows))]
fn target_dir(_elevated_hint: bool) -> Result<(PathBuf, bool), String> {
    let bin = dirs_home()
        .join(".local")
        .join("bin");
    std::fs::create_dir_all(&bin).map_err(|e| format!("cannot create {}: {e}", bin.display()))?;
    Ok((bin, true))
}

fn dirs_home() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

/// Run `reg.exe` quietly (Windows only).
#[cfg(windows)]
fn reg(args: &[&str]) -> Result<(), String> {
    let out = Command::new("reg")
        .args(args)
        .output()
        .map_err(|e| format!("spawn reg.exe: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn install() -> Result<(), String> {
    let exe = exe_path()?;
    let (dir, system_wide) = target_dir(false)?;
    let installed_exe = dir.join(if cfg!(windows) { "zlag.exe" } else { "zlag" });

    if exe != installed_exe {
        std::fs::copy(&exe, &installed_exe)
            .map_err(|e| format!("copy to {}: {e}", installed_exe.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&installed_exe, std::fs::Permissions::from_mode(0o755));
        }
    }
    println!("✓ binary      : {}", installed_exe.display());
    println!(
        "  location    : {}",
        if system_wide {
            "system (Program Files / shared bin)"
        } else {
            "per-user (no admin required)"
        }
    );

    #[cfg(windows)]
    windows_post_install(&dir, &installed_exe)?;
    #[cfg(not(windows))]
    unix_post_install(&dir, &installed_exe)?;

    println!("\nInstalled. Try: zlag gui   ·   zlag scan <path>   ·   zlag shield");
    Ok(())
}

#[cfg(windows)]
fn windows_post_install(dir: &Path, installed_exe: &Path) -> Result<(), String> {
    let exe_s = installed_exe.display().to_string().replace('/', "\\");
    let quoted = format!("\"{exe_s}\"");

    // --- Context menu: Scan with ZLAG Shield (files + folders) ------------
    for class in [r"*\shell\ZLAGShield", r"Directory\shell\ZLAGShield"] {
        let _ = reg(&["ADD", class, "/ve", "/d", "Scan with ZLAG Shield", "/f"]);
        let _ = reg(&["ADD", class, "/v", "Icon", "/d", &quoted, "/f"]);
        let cmd = format!("{quoted} scan \"%1\"");
        let _ = reg(&["ADD", &format!("{class}\\command"), "/ve", "/d", &cmd, "/f"]);
    }
    println!("✓ context menu: Scan with ZLAG Shield (files & folders)");

    // --- Start Menu shortcut (robust .bat launcher — no COM needed) -------
    let start_menu = std::env::var("APPDATA")
        .map(|r| {
            PathBuf::from(r)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
        })
        .unwrap_or_else(|_| dir.to_path_buf());
    let _ = std::fs::create_dir_all(&start_menu);
    let launcher = start_menu.join("ZLAG Shield.bat");
    let bat = format!("@start \"ZLAG Shield\" \"{exe_s}\" gui\r\n");
    if std::fs::write(&launcher, bat).is_ok() {
        println!("✓ start menu  : {}", launcher.display());
    }

    // --- User PATH --------------------------------------------------------
    add_user_path(dir)?;

    // --- HKCU uninstall entry --------------------------------------------
    let uninst = format!("{quoted} uninstall");
    let _ = reg(&[
        "ADD",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZLAGShield",
        "/v",
        "DisplayName",
        "/d",
        "ZLAG Shield",
        "/f",
    ]);
    let _ = reg(&[
        "ADD",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZLAGShield",
        "/v",
        "DisplayVersion",
        "/d",
        env!("CARGO_PKG_VERSION"),
        "/f",
    ]);
    let _ = reg(&[
        "ADD",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZLAGShield",
        "/v",
        "Publisher",
        "/d",
        "ZLAG Team",
        "/f",
    ]);
    let _ = reg(&[
        "ADD",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZLAGShield",
        "/v",
        "InstallLocation",
        "/d",
        &dir.display().to_string(),
        "/f",
    ]);
    let _ = reg(&[
        "ADD",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZLAGShield",
        "/v",
        "UninstallString",
        "/d",
        &uninst,
        "/f",
    ]);
    println!("✓ uninstall   : Add/Remove Programs entry (HKCU)");
    Ok(())
}

#[cfg(windows)]
fn add_user_path(dir: &Path) -> Result<(), String> {
    let current = Command::new("reg")
        .args(["query", r"HKCU\Environment", "/v", "Path"])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .find(|l| l.contains("REG_"))
                .and_then(|l| l.split("REG_EXPAND_SZ").nth(1).or_else(|| l.split("REG_SZ").nth(1)))
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_default();
    let dir_s = dir.display().to_string().replace('/', "\\");
    if current.split(';').any(|p| p.eq_ignore_ascii_case(&dir_s)) {
        println!("✓ PATH        : already present");
        return Ok(());
    }
    let new_path = if current.is_empty() {
        dir_s
    } else {
        format!("{current};{dir_s}")
    };
    reg(&[
        "ADD",
        r"HKCU\Environment",
        "/v",
        "Path",
        "/t",
        "REG_EXPAND_SZ",
        "/d",
        &new_path,
        "/f",
    ])
    .map_err(|e| format!("PATH update: {e}"))?;
    println!("✓ PATH        : user PATH updated ({dir_s})");
    Ok(())
}

#[cfg(not(windows))]
fn unix_post_install(dir: &Path, installed_exe: &Path) -> Result<(), String> {
    // Desktop launcher
    let apps = dirs_home().join(".local").join("share").join("applications");
    std::fs::create_dir_all(&apps).map_err(|e| e.to_string())?;
    let desktop = apps.join("zlag-shield.desktop");
    let exe_s = installed_exe.display().to_string();
    let content = format!(
        "[Desktop Entry]\nType=Application\nName=ZLAG Shield\nComment=Explainable antivirus dashboard\nExec={exe_s} gui\nTerminal=false\nCategories=Security;\n"
    );
    std::fs::write(&desktop, content).map_err(|e| e.to_string())?;
    println!("✓ desktop     : {}", desktop.display());

    // Ensure ~/.local/bin is on PATH (best-effort note)
    let bin = dir.display().to_string();
    let on_path = std::env::var("PATH")
        .map(|p| p.split(':').any(|e| e == bin))
        .unwrap_or(false);
    if !on_path {
        println!("  note        : add {bin} to your PATH to run `zlag` from anywhere");
    }
    Ok(())
}

pub fn uninstall() -> Result<(), String> {
    let exe = exe_path()?;

    #[cfg(windows)]
    {
        // --- Remove context menu -----------------------------------------
        let _ = reg(&["DELETE", r"HKCU\Software\Classes\*\shell\ZLAGShield", "/f"]);
        let _ = reg(&["DELETE", r"HKCU\Software\Classes\Directory\shell\ZLAGShield", "/f"]);
        // --- Remove uninstall entry --------------------------------------
        let _ = reg(&["DELETE", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZLAGShield", "/f"]);
        // --- Remove Start Menu launcher -----------------------------------
        if let Ok(appdata) = std::env::var("APPDATA") {
            let launcher = PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("ZLAG Shield.bat");
            let _ = std::fs::remove_file(launcher);
        }
        // --- Remove PATH entry --------------------------------------------
        remove_user_path()?;
        println!("✓ removed     : context menu, Start Menu, PATH, uninstall entry");
    }

    #[cfg(not(windows))]
    {
        let _ = std::fs::remove_file(
            dirs_home()
                .join(".local")
                .join("share")
                .join("applications")
                .join("zlag-shield.desktop"),
        );
        println!("✓ removed     : desktop launcher");
    }

    // --- Remove the installed binary (wherever install() put it) ----------
    let mut candidates: Vec<PathBuf> = Vec::new();
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            candidates.push(
                PathBuf::from(local)
                    .join("Programs")
                    .join("ZLAGShield")
                    .join("zlag.exe"),
            );
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            candidates.push(PathBuf::from(pf).join("ZLAGShield").join("zlag.exe"));
        }
    }
    #[cfg(not(windows))]
    {
        candidates.push(dirs_home().join(".local").join("bin").join("zlag"));
    }

    let mut removed = false;
    for target in candidates {
        if !target.exists() || target == exe {
            continue;
        }
        match std::fs::remove_file(&target) {
            Ok(()) => {
                println!("✓ binary      : {} deleted", target.display());
                removed = true;
            }
            Err(e) => println!(
                "  binary      : could not delete {} ({e}) — remove it manually",
                target.display()
            ),
        }
        // Also drop the now-empty per-user install directory (best-effort).
        if let Some(parent) = target.parent() {
            let _ = std::fs::remove_dir(parent);
        }
    }
    if !removed && exe.exists() {
        let dir = exe.parent().unwrap_or(Path::new("."));
        if dir.join("zlag").exists() || dir.join("zlag.exe").exists() {
            println!(
                "  binary      : running from the install location {} — delete it after exiting",
                dir.display()
            );
        }
    }
    println!("ZLAG Shield uninstalled.");
    Ok(())
}

#[cfg(windows)]
fn remove_user_path() -> Result<(), String> {
    let current = Command::new("reg")
        .args(["query", r"HKCU\Environment", "/v", "Path"])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .find(|l| l.contains("REG_"))
                .and_then(|l| l.split("REG_EXPAND_SZ").nth(1).or_else(|| l.split("REG_SZ").nth(1)))
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_default();
    if current.is_empty() {
        return Ok(());
    }
    let filtered: Vec<&str> = current
        .split(';')
        .filter(|p| {
            let l = p.to_ascii_lowercase();
            !l.contains("zlagshield")
        })
        .collect();
    let new_path = filtered.join(";");
    reg(&[
        "ADD",
        r"HKCU\Environment",
        "/v",
        "Path",
        "/t",
        "REG_EXPAND_SZ",
        "/d",
        &new_path,
        "/f",
    ])
}
