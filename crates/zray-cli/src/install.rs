//! `zray install` / `zray uninstall` — native installer logic that lives
//! *inside* the binary (the NSIS script in `installer/` wraps the same
//! steps for double-click installs).
//!
//! Windows (no admin required):
//! * copy `zray.exe` → `%LOCALAPPDATA%\Programs\ZRay\`
//!   (falls back from `%ProgramFiles%\ZRay` when elevated)
//! * Start Menu entry, `Scan with Z-Ray` context menu for files and
//!   folders, user `PATH` entry, HKCU uninstall entry.
//!
//! Linux/macOS (development parity):
//! * copy to `~/.local/bin/zray` + a `.desktop` launcher.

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
    let sys_candidate = program_files.join("ZRay");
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
    let user_candidate = local.join("Programs").join("ZRay");
    std::fs::create_dir_all(&user_candidate)
        .map_err(|e| format!("cannot create {}: {e}", user_candidate.display()))?;
    Ok((user_candidate, false))
}

#[cfg(windows)]
fn can_write_dir(dir: &Path) -> bool {
    if !dir.exists() {
        return false;
    }
    let probe = dir.join(".zray-write-test");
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
    let bin = dirs_home().join(".local").join("bin");
    std::fs::create_dir_all(&bin).map_err(|e| format!("cannot create {}: {e}", bin.display()))?;
    Ok((bin, true))
}

#[cfg(not(windows))]
fn dirs_home() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

/// Run `reg.exe` quietly (Windows only).
#[cfg(windows)]
fn reg(args: &[&str]) -> Result<(), String> {
    let mut cmd = Command::new("reg");
    cmd.args(args);
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd.output().map_err(|e| format!("spawn reg.exe: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn install() -> Result<(), String> {
    let exe = exe_path()?;
    let (dir, system_wide) = target_dir(false)?;
    let installed_exe = dir.join(if cfg!(windows) { "zray.exe" } else { "zray" });

    if exe != installed_exe {
        std::fs::copy(&exe, &installed_exe)
            .map_err(|e| format!("copy to {}: {e}", installed_exe.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&installed_exe, std::fs::Permissions::from_mode(0o755));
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

    // Phase 5: register the vault + installed binary with the Windows
    // Security exclusion bridge (simulated off-Windows).
    for entry in zray_realtime::wsc::register_default_exclusions("install") {
        match entry.error {
            None => println!("  wsc sync  : {} → Defender exclusions", entry.path),
            Some(err) => println!("  wsc sync  : {} ({err})", entry.path),
        }
    }

    println!("\nInstalled. Try: zray gui   ·   zray scan <path>   ·   zray shield");
    Ok(())
}

/// Explorer context-menu registry writes: `(key, value_name, data)`.
/// FULL hive paths — `reg.exe` rejects a bare `*\shell\ZRay` key (the old
/// code discarded that error with `let _ =`, so no menu ever appeared).
/// Platform-neutral so Linux CI unit-tests the exact keys/commands that
/// Windows will receive.
#[cfg(any(windows, test))]
fn context_menu_writes(exe_s: &str) -> Vec<(String, String, String)> {
    let quoted = format!("\"{exe_s}\"");
    let icon = format!("{quoted},0");
    let ctx_label = "\u{1F6E1}\u{FE0F} Scan with Z-Ray X-Ray";
    let arch_label = "Scan Inside Archive with Z-Ray X-Ray";
    let bg_label = "\u{1F6E1}\u{FE0F} Scan Folder Here with Z-Ray X-Ray";
    let mut classes: Vec<(String, &'static str)> = vec![
        (r"*\shell\ZRay".to_string(), ctx_label),
        (r"Directory\shell\ZRay".to_string(), ctx_label),
        (r"Directory\Background\shell\ZRay".to_string(), bg_label),
    ];
    for ext in ["zip", "7z", "rar", "tar", "tgz", "gz"] {
        classes.push((format!(".{ext}\\shell\\ZRay"), arch_label));
    }
    let mut writes = Vec::new();
    for (class, label) in &classes {
        let key = format!(r"HKCU\Software\Classes\{class}");
        // Folder-background clicks hand us the containing folder (%V),
        // everything else the selected item (%1).
        let target = if class.contains("Background") {
            "%V"
        } else {
            "%1"
        };
        let cmd = format!("{quoted} scan --context-scan \"{target}\"");
        writes.push((key.clone(), String::new(), (*label).to_string()));
        writes.push((key.clone(), "Icon".to_string(), icon.clone()));
        writes.push((format!("{key}\\command"), String::new(), cmd));
    }
    writes
}

#[cfg(windows)]
fn windows_post_install(dir: &Path, installed_exe: &Path) -> Result<(), String> {
    let exe_s = installed_exe.display().to_string().replace('/', "\\");
    let quoted = format!("\"{exe_s}\"");

    // --- Explorer context menus (spec §3): files/folders + archives ------
    let mut menu_failures: Vec<String> = Vec::new();
    for (key, value_name, data) in context_menu_writes(&exe_s) {
        let res = if value_name.is_empty() {
            reg(&["ADD", &key, "/ve", "/d", &data, "/f"])
        } else {
            reg(&["ADD", &key, "/v", &value_name, "/d", &data, "/f"])
        };
        if let Err(e) = res {
            menu_failures.push(format!("{key}: {e}"));
        }
    }
    if menu_failures.is_empty() {
        println!("✓ context menu: files, folders, folder background, archives");
    } else {
        println!(
            "  note: some context-menu writes failed: {}",
            menu_failures.join("; ")
        );
    }

    // --- Auto-start the Z-Pulse tray shield at logon ---------------------
    let tray_cmd = format!("{quoted} tray");
    let _ = reg(&[
        "ADD",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        "/v",
        "ZRayPulse",
        "/d",
        &tray_cmd,
        "/f",
    ]);
    println!("✓ auto-start : Z-Pulse tray shield (HKCU Run\\ZRayPulse)");

    // --- Windows Security Center provider (Malwarebytes-style) -----------
    match zray_realtime::wsc::register_av_provider() {
        Ok(()) => println!(
            "✓ WSC         : registered as \"{}\" in Windows Security",
            zray_realtime::wsc::AV_DISPLAY_NAME
        ),
        Err(e) => println!(
            "  note        : Windows Security registration skipped ({e}) — run Setup as Administrator"
        ),
    }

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
    let launcher = start_menu.join("Z-Ray.bat");
    let bat = format!("@start \"Z-Ray\" \"{exe_s}\" gui\r\n");
    if std::fs::write(&launcher, bat).is_ok() {
        println!("✓ start menu  : {}", launcher.display());
    }

    // --- User PATH --------------------------------------------------------
    add_user_path(dir)?;

    // --- HKCU uninstall entry --------------------------------------------
    let uninst = format!("{quoted} uninstall");
    let _ = reg(&[
        "ADD",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZRay",
        "/v",
        "DisplayName",
        "/d",
        "Z-Ray",
        "/f",
    ]);
    let _ = reg(&[
        "ADD",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZRay",
        "/v",
        "DisplayVersion",
        "/d",
        env!("CARGO_PKG_VERSION"),
        "/f",
    ]);
    let _ = reg(&[
        "ADD",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZRay",
        "/v",
        "Publisher",
        "/d",
        "Team Z-Lag",
        "/f",
    ]);
    let _ = reg(&[
        "ADD",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZRay",
        "/v",
        "InstallLocation",
        "/d",
        &dir.display().to_string(),
        "/f",
    ]);
    let _ = reg(&[
        "ADD",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZRay",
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
    let mut cmd = Command::new("reg");
    cmd.args(["query", r"HKCU\Environment", "/v", "Path"]);
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let current = cmd
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .find(|l| l.contains("REG_"))
                .and_then(|l| {
                    l.split("REG_EXPAND_SZ")
                        .nth(1)
                        .or_else(|| l.split("REG_SZ").nth(1))
                })
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_default();
    let dir_s = dir.display().to_string().replace('/', "\\");
    if current.split(';').any(|p| p.eq_ignore_ascii_case(&dir_s)) {
        println!("✓ PATH        : already present");
        return Ok(());
    }
    let new_path = if current.is_empty() {
        dir_s.clone()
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
    let apps = dirs_home()
        .join(".local")
        .join("share")
        .join("applications");
    std::fs::create_dir_all(&apps).map_err(|e| e.to_string())?;
    let desktop = apps.join("zray.desktop");
    let exe_s = installed_exe.display().to_string();
    let content = format!(
        "[Desktop Entry]\nType=Application\nName=Z-Ray\nComment=Explainable antivirus dashboard\nExec={exe_s} gui\nTerminal=false\nCategories=Security;\n"
    );
    std::fs::write(&desktop, content).map_err(|e| e.to_string())?;
    println!("✓ desktop     : {}", desktop.display());

    // Ensure ~/.local/bin is on PATH (best-effort note)
    let bin = dir.display().to_string();
    let on_path = std::env::var("PATH")
        .map(|p| p.split(':').any(|e| e == bin))
        .unwrap_or(false);
    if !on_path {
        println!("  note        : add {bin} to your PATH to run `zray` from anywhere");
    }
    Ok(())
}

pub fn uninstall() -> Result<(), String> {
    let exe = exe_path()?;

    #[cfg(windows)]
    {
        // --- Windows Security Center provider entry ------------------------
        let _ = zray_realtime::wsc::unregister_av_provider();

        // --- Remove context menus (files, folders, archives) --------------
        let _ = reg(&["DELETE", r"HKCU\Software\Classes\*\shell\ZRay", "/f"]);
        let _ = reg(&[
            "DELETE",
            r"HKCU\Software\Classes\Directory\Background\shell\ZRay",
            "/f",
        ]);
        let _ = reg(&[
            "DELETE",
            r"HKCU\Software\Classes\Directory\shell\ZRay",
            "/f",
        ]);
        for ext in ["zip", "7z", "rar", "tar", "tgz", "gz"] {
            let key = format!(r"HKCU\Software\Classes\.{ext}\shell\ZRay");
            let _ = reg(&["DELETE", &key, "/f"]);
        }
        // --- Remove auto-start --------------------------------------------
        let _ = reg(&[
            "DELETE",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "ZRayPulse",
            "/f",
        ]);
        // --- Remove uninstall entry --------------------------------------
        let _ = reg(&[
            "DELETE",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZRay",
            "/f",
        ]);
        // --- Remove Start Menu launcher -----------------------------------
        if let Ok(appdata) = std::env::var("APPDATA") {
            let launcher = PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Z-Ray.bat");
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
                .join("zray.desktop"),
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
                    .join("ZRay")
                    .join("zray.exe"),
            );
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            candidates.push(PathBuf::from(pf).join("ZRay").join("zray.exe"));
        }
    }
    #[cfg(not(windows))]
    {
        candidates.push(dirs_home().join(".local").join("bin").join("zray"));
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
        if dir.join("zray").exists() || dir.join("zray.exe").exists() {
            println!(
                "  binary      : running from the install location {} — delete it after exiting",
                dir.display()
            );
        }
    }
    println!("Z-Ray uninstalled.");
    Ok(())
}

#[cfg(windows)]
fn remove_user_path() -> Result<(), String> {
    let mut cmd = Command::new("reg");
    cmd.args(["query", r"HKCU\Environment", "/v", "Path"]);
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let current = cmd
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .find(|l| l.contains("REG_"))
                .and_then(|l| {
                    l.split("REG_EXPAND_SZ")
                        .nth(1)
                        .or_else(|| l.split("REG_SZ").nth(1))
                })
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
            !l.contains("zray")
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

#[cfg(test)]
mod tests {
    use super::context_menu_writes;

    #[test]
    fn menu_writes_use_full_hive_paths() {
        // A bare relative key (`*\shell\ZRay`) is rejected by reg.exe —
        // exactly the bug that left the right-click menu missing.
        let writes = context_menu_writes(r"C:\Program Files\ZRay\zray.exe");
        assert!(!writes.is_empty());
        for (key, _, _) in &writes {
            assert!(
                key.starts_with(r"HKCU\Software\Classes\"),
                "relative registry key would be rejected by reg.exe: {key}"
            );
        }
    }

    #[test]
    fn menu_targets_and_commands_are_correct() {
        let writes = context_menu_writes(r"C:\ZRay\zray.exe");
        // Folder-background entry scans the containing folder (%V)…
        assert!(
            writes.iter().any(
                |(k, _, d)| k.contains(r"Directory\Background\shell\ZRay\command")
                    && d.contains("%V")
                    && d.contains("scan --context-scan")
            ),
            "background command wrong: {writes:?}"
        );
        // …selection entries scan the clicked item (%1).
        assert!(
            writes
                .iter()
                .any(|(k, _, d)| k.ends_with(r"*\shell\ZRay\command") && d.contains("%1")),
            "file command wrong: {writes:?}"
        );
        assert!(
            writes
                .iter()
                .any(|(k, _, d)| k.contains(r"Directory\shell\ZRay\command") && d.contains("%1")),
            "folder command wrong: {writes:?}"
        );
        // The executable is quoted so paths with spaces survive.
        let file_cmd = &writes
            .iter()
            .find(|(k, _, _)| k.ends_with(r"*\shell\ZRay\command"))
            .expect("file command entry")
            .2;
        assert!(file_cmd.starts_with('"'), "exe must be quoted: {file_cmd}");
        assert!(file_cmd.contains(r#""C:\ZRay\zray.exe""#));
        // Every menu class also writes an icon.
        assert!(writes
            .iter()
            .any(|(k, v, _)| v == "Icon" && k.contains(r"*\shell\ZRay")));
    }
}
