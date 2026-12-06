//! Built-in dual auto-updater: `zray update [--check | --apply]` plus the
//! dashboard `GET/POST /api/update` bridge, plus the background auto loop
//! (`spawn_auto_loop`) that checks on start + every 6 hours, installs a
//! SHA-256-verified release, and restarts — permission problems are
//! surfaced (elevated retry or a visible card), never silently skipped.
//!
//! 1. **Rules half** — hot-reload `custom-rules.json` into the running
//!    engine with zero restart (`reload_rules`).
//! 2. **Binary half** — query the GitHub Releases manifest, compare
//!    semver against `CARGO_PKG_VERSION`, fetch `SHA256SUMS.txt`, verify
//!    the downloaded asset with a built-in SHA-256, then atomically swap
//!    the running executable (Windows: `zray.exe` → `zray.exe.old` first).
//!
//! All verification helpers are pure functions covered by offline tests —
//! CI never needs external network access.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use serde::Serialize;

/// Repository the releases are published from (matches workspace metadata).
pub const REPO: &str = "MrPcGamerYT/Antivirus";

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4) — pure std, no extra crates
// ---------------------------------------------------------------------------

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// SHA-256 digest of `data` as lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks(4).enumerate().take(16) {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let x = w[i - 15];
            let y = w[i - 2];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        let (mut e, mut f, mut g, mut hh) = (h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|v| format!("{v:08x}")).collect()
}

/// Constant-time-ish digest comparison (case-insensitive hex).
pub fn verify_sha256(data: &[u8], expected_hex: &str) -> bool {
    let got = sha256_hex(data);
    got.len() == expected_hex.len()
        && got
            .bytes()
            .zip(expected_hex.bytes())
            .all(|(a, b)| a.eq_ignore_ascii_case(&b))
}

// ---------------------------------------------------------------------------
// Version + SHA256SUMS parsing (pure)
// ---------------------------------------------------------------------------

/// Parse `v1.2.3` / `1.2.3` / `1.2.3.4` → `(1,2,3)` (build metadata ignored).
pub fn parse_semver(s: &str) -> Option<(u64, u64, u64)> {
    let s = s.trim().trim_start_matches('v');
    let core = s.split(['-', '+']).next().unwrap_or("");
    let mut it = core.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next().unwrap_or("0").parse().ok()?;
    let patch = it.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

pub fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    Some(parse_semver(a)?.cmp(&parse_semver(b)?))
}

/// Find `hash  filename` in a `SHA256SUMS.txt` body (pure).
pub fn find_sums_entry(sums: &str, filename: &str) -> Option<String> {
    for line in sums.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?;
        let name = name.trim_start_matches('*'); // binary-mode marker
        if name == filename && hash.len() == 64 {
            return Some(hash.to_string());
        }
    }
    None
}

/// Asset this platform self-updates from.
pub fn target_asset_name() -> &'static str {
    #[cfg(windows)]
    {
        "zray-windows-x64.exe"
    }
    #[cfg(all(not(windows), target_os = "linux"))]
    {
        "zray-linux-x86_64"
    }
    #[cfg(all(not(windows), target_os = "macos"))]
    {
        // Universal binary published by release-build.yml's build-macos job.
        "zray-macos-universal"
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        "zray-linux-x86_64"
    }
}

// ---------------------------------------------------------------------------
// Transport — shell out to curl (or PowerShell) so we need no TLS crate
// ---------------------------------------------------------------------------

pub fn http_get(url: &str) -> Result<String, String> {
    // curl ships with Windows 10+ and every Linux/macOS dev box.
    let mut curl = std::process::Command::new("curl");
    curl.args(["-fsSL", "--max-time", "30", url]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        curl.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    if let Ok(out) = curl.output() {
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if !err.is_empty() {
            return Err(format!("curl failed for {url}: {err}"));
        }
    }
    #[cfg(windows)]
    {
        let script = format!("(Invoke-WebRequest -UseBasicParsing -Uri '{url}').Content");
        let mut ps = std::process::Command::new("powershell");
        ps.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
        {
            use std::os::windows::process::CommandExt;
            ps.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        if let Ok(out) = ps.output() {
            if out.status.success() {
                return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
            }
        }
    }
    Err(format!(
        "no HTTP helper available (curl/powershell) for {url}"
    ))
}

pub fn download_to(url: &str, dest: &Path) -> Result<(), String> {
    let mut curl = std::process::Command::new("curl");
    curl.args(["-fsSL", "--max-time", "300", "-o"])
        .arg(dest)
        .arg(url);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        curl.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = curl
        .output()
        .map_err(|e| format!("cannot launch curl: {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(dest);
        return Err(format!(
            "download failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Release manifest
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LatestRelease {
    pub tag: String,
    pub assets: Vec<ReleaseAsset>,
}

/// Like [`http_get`] but tolerates HTTP error statuses so JSON error
/// bodies (GitHub API `message` field) reach the parser.
pub fn http_get_lenient(url: &str) -> Result<String, String> {
    let mut curl = std::process::Command::new("curl");
    curl.args(["-sSL", "--max-time", "30", url]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        curl.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = curl
        .output()
        .map_err(|e| format!("cannot launch curl: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "curl failed for {url}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

pub fn fetch_latest() -> Result<LatestRelease, String> {
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let body = http_get_lenient(&url)?;
    let value: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("release manifest: {e}"))?;
    match value.get("message").and_then(|m| m.as_str()) {
        Some("Not Found") => return Err("no releases published yet".into()),
        Some(msg) => return Err(format!("GitHub API: {msg}")),
        None => {}
    }
    let tag = value
        .get("tag_name")
        .and_then(|t| t.as_str())
        .ok_or_else(|| "release manifest missing tag_name".to_string())?
        .to_string();
    let mut assets = Vec::new();
    if let Some(list) = value.get("assets").and_then(|a| a.as_array()) {
        for a in list {
            if let (Some(name), Some(url)) = (
                a.get("name").and_then(|n| n.as_str()),
                a.get("browser_download_url").and_then(|u| u.as_str()),
            ) {
                assets.push(ReleaseAsset {
                    name: name.to_string(),
                    url: url.to_string(),
                });
            }
        }
    }
    Ok(LatestRelease { tag, assets })
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheck {
    pub current: String,
    pub latest: Option<String>,
    pub update_available: bool,
    pub asset: Option<String>,
    pub repo: String,
    pub error: Option<String>,
    pub rules_indicators: usize,
    pub rules_hashes: usize,
    pub rules_path: String,
}

/// Non-blocking-ish status probe used by `zray update --check` and the
/// dashboard `GET /api/update` (network errors become `error`, not panics).
pub fn check() -> UpdateCheck {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let (ind, hashes, rules_path) = zray_engine::rules::summary();
    let mut out = UpdateCheck {
        current: current.clone(),
        latest: None,
        update_available: false,
        asset: None,
        repo: REPO.to_string(),
        error: None,
        rules_indicators: ind,
        rules_hashes: hashes,
        rules_path: rules_path.display().to_string(),
    };
    match fetch_latest() {
        Ok(rel) => {
            out.latest = Some(rel.tag.clone());
            out.update_available = matches!(
                compare_versions(&rel.tag, &current),
                Some(std::cmp::Ordering::Greater)
            );
            out.asset = rel
                .assets
                .iter()
                .find(|a| a.name == target_asset_name())
                .map(|a| a.name.clone());
            if out.asset.is_none() {
                out.error = Some(format!(
                    "release {} has no asset for this platform ({})",
                    rel.tag,
                    target_asset_name()
                ));
            }
        }
        Err(e) => out.error = Some(e),
    }
    out
}

// ---------------------------------------------------------------------------
// Apply: download → verify → atomic replace
// ---------------------------------------------------------------------------

/// Remove a leftover `zray.exe.old` / `zray.old` from a previous swap.
pub fn cleanup_old_binary() {
    if let Ok(exe) = std::env::current_exe() {
        let mut old = exe.as_os_str().to_os_string();
        old.push(".old");
        let _ = std::fs::remove_file(PathBuf::from(old));
    }
}

fn replace_binary(new_bytes_path: &Path, current: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        // Rename the running image aside (allowed on NTFS), then move the
        // verified bytes into place — mirrors the spec's zray.exe → .old.
        let mut old = current.as_os_str().to_os_string();
        old.push(".old");
        let old_path = PathBuf::from(old);
        let _ = std::fs::remove_file(&old_path);
        std::fs::rename(current, &old_path)
            .map_err(|e| format!("cannot rename running binary: {e}"))?;
        std::fs::rename(new_bytes_path, current)
            .or_else(|_| {
                std::fs::copy(new_bytes_path, current).map(|_| ())?;
                let _ = std::fs::remove_file(new_bytes_path);
                Ok::<(), std::io::Error>(())
            })
            .map_err(|e| {
                // A failed swap must never leave no binary behind — put the
                // original back before reporting the error.
                let _ = std::fs::rename(&old_path, current);
                format!("cannot write new binary: {e}")
            })?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        // Atomic rename over the running image (inode stays alive for us).
        std::fs::rename(new_bytes_path, current)
            .or_else(|_| {
                std::fs::copy(new_bytes_path, current).map(|_| ())?;
                let _ = std::fs::remove_file(new_bytes_path);
                Ok::<(), std::io::Error>(())
            })
            .map_err(|e| format!("cannot write new binary: {e}"))
    }
}

/// Why an apply failed. `Permission` keeps the verified download so an
/// elevated helper can finish the install (nothing is silently dropped).
pub enum ApplyError {
    Msg(String),
    Permission { msg: String, tmp: PathBuf },
}

/// Serialises every apply path (HTTP button, CLI, auto loop).
static APPLY_LOCK: Mutex<()> = Mutex::new(());

/// True when a swap failure smells like missing write permission on the
/// install directory (Program Files etc.).
pub fn is_permission_swap_msg(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    m.contains("access is denied")
        || m.contains("permission denied")
        || m.contains("os error 5")
        || m.contains("os error 13")
        || m.contains("read-only file system")
        || m.contains("cannot rename running binary")
        || m.contains("cannot write new binary")
}

/// Full self-update with typed errors (see [`apply`] for the plain form).
pub fn apply_ex() -> Result<String, ApplyError> {
    let _guard = APPLY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let current = env!("CARGO_PKG_VERSION");
    let rel = fetch_latest().map_err(ApplyError::Msg)?;
    match compare_versions(&rel.tag, current) {
        Some(std::cmp::Ordering::Less) | Some(std::cmp::Ordering::Equal) => {
            return Ok(format!(
                "already on {} — latest release is {}",
                current, rel.tag
            ));
        }
        _ => {}
    }
    let asset = rel
        .assets
        .iter()
        .find(|a| a.name == target_asset_name())
        .ok_or_else(|| format!("release {} lacks {}", rel.tag, target_asset_name()))
        .map_err(ApplyError::Msg)?
        .clone();
    let sums_asset = rel
        .assets
        .iter()
        .find(|a| a.name == "SHA256SUMS.txt")
        .cloned()
        .ok_or_else(|| "release is missing SHA256SUMS.txt".to_string())
        .map_err(ApplyError::Msg)?;

    let sums = http_get(&sums_asset.url).map_err(ApplyError::Msg)?;
    let expected = find_sums_entry(&sums, &asset.name)
        .ok_or_else(|| format!("SHA256SUMS.txt has no entry for {}", asset.name))
        .map_err(ApplyError::Msg)?;

    let tmp =
        std::env::temp_dir().join(format!("zray-update-{}-{}", std::process::id(), asset.name));
    download_to(&asset.url, &tmp).map_err(ApplyError::Msg)?;
    let bytes =
        std::fs::read(&tmp).map_err(|e| ApplyError::Msg(format!("cannot read download: {e}")))?;
    if !verify_sha256(&bytes, &expected) {
        let _ = std::fs::remove_file(&tmp);
        return Err(ApplyError::Msg(format!(
            "SHA-256 mismatch for {} — refusing to install (expected {}, got {})",
            asset.name,
            &expected[..16.min(expected.len())],
            &sha256_hex(&bytes)[..16]
        )));
    }
    let current_exe =
        std::env::current_exe().map_err(|e| ApplyError::Msg(format!("current exe: {e}")))?;
    if let Err(e) = replace_binary(&tmp, &current_exe) {
        if is_permission_swap_msg(&e) {
            return Err(ApplyError::Permission { msg: e, tmp });
        }
        let _ = std::fs::remove_file(&tmp);
        return Err(ApplyError::Msg(e));
    }
    Ok(format!(
        "updated {} → {} (SHA-256 verified, {} bytes)",
        current,
        rel.tag,
        bytes.len()
    ))
}

/// Full self-update. Returns a human-readable summary.
pub fn apply() -> Result<String, String> {
    apply_ex().map_err(|e| match e {
        ApplyError::Msg(m) | ApplyError::Permission { msg: m, .. } => m,
    })
}

// ---------------------------------------------------------------------------
// Auto loop: check → verify → swap → restart (visible, never a silent skip)
// ---------------------------------------------------------------------------

/// Start the once-per-process background updater (idempotent). Called from
/// `cmd_tray`, so every long-running UI process (gui, tray, desktop) gets it.
pub fn spawn_auto_loop() {
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("zray-updater".into())
        .spawn(|| {
            cleanup_old_binary();
            // Let the UI/shield come up first.
            std::thread::sleep(std::time::Duration::from_secs(12));
            loop {
                auto_update_once();
                std::thread::sleep(std::time::Duration::from_secs(6 * 3600));
            }
        });
    if let Err(e) = spawned {
        eprintln!("[zray-updater] cannot start auto-check thread: {e}");
    }
}

/// The relaunch command line = this process's own argv (preserves
/// `gui --port …`, `tray <paths…>`, or bare `zray.exe` desktop launch).
fn relaunch_args() -> Vec<String> {
    std::env::args().skip(1).collect()
}

fn notify_update(kind: zray_realtime::custom_notify::CardKind, title: &str, cause: &str) {
    let _ = zray_realtime::custom_notify::show(zray_realtime::custom_notify::CardSpec {
        kind,
        header: title.to_string(),
        path: format!("Z-Ray {} · self-updater", env!("CARGO_PKG_VERSION")),
        cause: cause.to_string(),
        micros: None,
        buttons: Vec::new(),
        hold_ms: 12_000,
        context: "updater".to_string(),
    });
}

/// One auto-update attempt (network errors + active scans just defer to
/// the next cycle; install problems are always reported).
fn auto_update_once() {
    // Restarting mid-scan would kill the job.
    if crate::scanmode::progress().is_some() {
        return;
    }
    let c = check();
    if let Some(e) = &c.error {
        eprintln!("[zray-updater] auto-check: {e}");
        return;
    }
    if !c.update_available {
        return;
    }
    let latest = c.latest.clone().unwrap_or_default();
    eprintln!(
        "[zray-updater] {} → {} available; installing",
        c.current, latest
    );
    match apply_ex() {
        Ok(msg) => {
            eprintln!("[zray-updater] {msg}");
            notify_update(
                zray_realtime::custom_notify::CardKind::Clean,
                "Z-RAY · UPDATE INSTALLED",
                &format!("{msg}. Restarting Z-Ray now…"),
            );
            match spawn_relaunch_waiter() {
                Ok(()) => finish_and_exit(),
                Err(e) => {
                    let m = format!(
                        "{msg}, but the automatic restart failed ({e}). Restart Z-Ray manually to finish."
                    );
                    eprintln!("[zray-updater] {m}");
                    notify_update(
                        zray_realtime::custom_notify::CardKind::Unlicensed,
                        "Z-RAY · UPDATE INSTALLED",
                        &m,
                    );
                }
            }
        }
        Err(ApplyError::Permission { msg, tmp }) => {
            eprintln!("[zray-updater] swap failed ({msg}); requesting an elevated install");
            #[cfg(windows)]
            {
                let exe = match std::env::current_exe() {
                    Ok(e) => e,
                    Err(e) => {
                        notify_update(
                            zray_realtime::custom_notify::CardKind::Unlicensed,
                            "Z-RAY · UPDATE NEEDS ADMIN",
                            &format!("Update downloaded, but current exe is unknown ({e})."),
                        );
                        return;
                    }
                };
                let args = relaunch_args();
                match spawn_elevated_install(std::process::id(), &tmp, &exe, &args) {
                    Ok(()) => {
                        notify_update(
                            zray_realtime::custom_notify::CardKind::Clean,
                            "Z-RAY · UPDATE INSTALLING",
                            "Administrator approval granted — Z-Ray will swap in the new build and restart.",
                        );
                        finish_and_exit();
                    }
                    Err(e) => {
                        let m = format!(
                            "Update downloaded, but installing it needs Administrator ({e}). Run Z-Ray Setup again or `zray update --apply` from an elevated terminal — this update is NOT skipped."
                        );
                        eprintln!("[zray-updater] {m}");
                        notify_update(
                            zray_realtime::custom_notify::CardKind::Unlicensed,
                            "Z-RAY · UPDATE NEEDS ADMIN",
                            &m,
                        );
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let _ = tmp;
                let m = format!(
                    "Update downloaded but install failed: {msg}. Re-run `zray update --apply` with write access to the install location — this update is NOT skipped."
                );
                eprintln!("[zray-updater] {m}");
                notify_update(
                    zray_realtime::custom_notify::CardKind::Unlicensed,
                    "Z-RAY · UPDATE FAILED",
                    &m,
                );
            }
        }
        Err(ApplyError::Msg(msg)) => {
            eprintln!("[zray-updater] update failed: {msg}");
            notify_update(
                zray_realtime::custom_notify::CardKind::Unlicensed,
                "Z-RAY · UPDATE FAILED",
                &msg,
            );
        }
    }
}

/// Spawn a detached waiter that starts the new build after this process
/// exits (the port and tray icon are released by then).
fn spawn_relaunch_waiter() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current exe: {e}"))?;
    spawn_waiter(std::process::id(), &exe, &relaunch_args())
}

fn spawn_waiter(pid: u32, exe: &Path, args: &[String]) -> Result<(), String> {
    #[cfg(windows)]
    {
        let script = waiter_ps(pid, exe, args);
        let path = std::env::temp_dir().join(format!("zray-relaunch-{pid}.ps1"));
        std::fs::write(&path, &script).map_err(|e| format!("write relaunch script: {e}"))?;
        let mut c = std::process::Command::new("powershell");
        c.args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&path);
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        c.spawn().map_err(|e| format!("spawn relaunch: {e}"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let script = waiter_sh(pid, exe, args);
        std::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn relaunch: {e}"))?;
        Ok(())
    }
}

/// Windows: finish a permission-blocked swap from an elevated helper
/// (UAC prompt). The helper waits for our exit, swaps, relaunches, and
/// deletes its own script.
#[cfg(windows)]
fn spawn_elevated_install(pid: u32, tmp: &Path, exe: &Path, args: &[String]) -> Result<(), String> {
    let inner = elevated_swap_ps(pid, exe, tmp, args);
    let inner_path = std::env::temp_dir().join(format!("zray-update-elev-{pid}.ps1"));
    std::fs::write(&inner_path, &inner).map_err(|e| format!("write install script: {e}"))?;
    let outer = format!(
        "Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',{})",
        ps_quote(&inner_path.display().to_string())
    );
    let mut c = std::process::Command::new("powershell");
    c.args(["-NoProfile", "-NonInteractive", "-Command", &outer]);
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = c.output().map_err(|e| format!("powershell: {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&inner_path);
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "elevation was declined".into()
        } else {
            err
        });
    }
    Ok(())
}

/// Graceful exit: close the tray first so no ghost icon remains, then let
/// the relaunch waiter take over.
fn finish_and_exit() {
    #[cfg(windows)]
    {
        zray_realtime::tray::request_close();
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    std::process::exit(0);
}

// --- pure script builders (unit-tested on every OS) ------------------------

/// PowerShell single-quote escaping.
#[cfg(any(windows, test))]
pub fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// POSIX sh double-quote escaping (char-driven — no escape soup).
#[cfg(any(not(windows), test))]
pub fn sh_quote(s: &str) -> String {
    let bs = '\\';
    let mut out = String::from("\"");
    for ch in s.chars() {
        if ch == bs || ch == '"' || ch == '$' || ch == '`' {
            out.push(bs);
        }
        out.push(ch);
    }
    out.push('"');
    out
}

#[cfg(any(windows, test))]
fn ps_arg_array(args: &[String]) -> String {
    args.iter()
        .map(|a| ps_quote(a))
        .collect::<Vec<_>>()
        .join(",")
}

/// Elevated helper: wait for `pid`, swap `tmp` over `exe`, relaunch with
/// `args`, delete itself. (Raw string: real newlines are legal there.)
#[cfg(any(windows, test))]
pub fn elevated_swap_ps(pid: u32, exe: &Path, tmp: &Path, args: &[String]) -> String {
    format!(
        r#"$p = {pid}
while (Get-Process -Id $p -ErrorAction SilentlyContinue) {{ Start-Sleep -Milliseconds 400 }}
$cur = {cur}
$src = {src}
$old = $cur + '.old'
if (Test-Path -LiteralPath $old) {{ Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue }}
if (Test-Path -LiteralPath $cur) {{ Move-Item -LiteralPath $cur -Destination $old -Force -ErrorAction SilentlyContinue }}
if (Test-Path -LiteralPath $src) {{ Move-Item -LiteralPath $src -Destination $cur -Force }}
$al = @({al})
if ($al.Count -gt 0) {{ Start-Process -FilePath $cur -ArgumentList $al -WorkingDirectory (Split-Path -Parent $cur) }} else {{ Start-Process -FilePath $cur -WorkingDirectory (Split-Path -Parent $cur) }}
Remove-Item -LiteralPath $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue
"#,
        pid = pid,
        cur = ps_quote(&exe.display().to_string()),
        src = ps_quote(&tmp.display().to_string()),
        al = ps_arg_array(args),
    )
}

/// Non-elevated relaunch waiter (after a successful in-place swap).
#[cfg(any(windows, test))]
pub fn waiter_ps(pid: u32, exe: &Path, args: &[String]) -> String {
    format!(
        r#"$p = {pid}
while (Get-Process -Id $p -ErrorAction SilentlyContinue) {{ Start-Sleep -Milliseconds 400 }}
$al = @({al})
$cur = {cur}
if ($al.Count -gt 0) {{ Start-Process -FilePath $cur -ArgumentList $al -WorkingDirectory (Split-Path -Parent $cur) }} else {{ Start-Process -FilePath $cur -WorkingDirectory (Split-Path -Parent $cur) }}
Remove-Item -LiteralPath $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue
"#,
        pid = pid,
        cur = ps_quote(&exe.display().to_string()),
        al = ps_arg_array(args),
    )
}

/// POSIX relaunch waiter.
#[cfg(any(not(windows), test))]
pub fn waiter_sh(pid: u32, exe: &Path, args: &[String]) -> String {
    let dir = exe
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| ".".into());
    let mut s = format!("while kill -0 {pid} 2>/dev/null; do sleep 0.4; done; ");
    s.push_str(&format!(
        "cd {} && exec {}",
        sh_quote(&dir),
        sh_quote(&exe.display().to_string())
    ));
    for a in args {
        s.push(' ');
        s.push_str(&sh_quote(a));
    }
    s
}

// ---------------------------------------------------------------------------
// Rules half of the updater (hot reload, zero restart)
// ---------------------------------------------------------------------------

/// Re-read `custom-rules.json` from disk into the live engine.
pub fn reload_rules() -> Result<usize, String> {
    zray_engine::rules::load_default_file().map_err(|e| e.to_string())
}

/// Called once at process start so scans see community rules immediately.
pub fn bootstrap_rules() {
    match zray_engine::rules::load_default_file() {
        Ok(n) if n > 0 => eprintln!("loaded {n} custom rule(s) from custom-rules.json"),
        Ok(_) => {}
        Err(e) => eprintln!("custom-rules.json: {e}"),
    }
    // Best-effort cleanup of a previous Windows self-update swap.
    cleanup_old_binary();
}

// ---------------------------------------------------------------------------
// Offline tests (no network — CI safe)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_empty() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sha256_abc() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha256_two_blocks() {
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_million_a() {
        let data = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256_hex(&data),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn semver_parse_and_compare() {
        assert_eq!(parse_semver("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_semver("0.3.0"), Some((0, 3, 0)));
        assert_eq!(parse_semver("v0.3.0-rc.1"), Some((0, 3, 0)));
        assert_eq!(parse_semver("garbage"), None);
        assert_eq!(
            compare_versions("v0.4.0", "0.3.0"),
            Some(std::cmp::Ordering::Greater)
        );
        assert_eq!(
            compare_versions("0.3.0", "0.3.0"),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            compare_versions("0.2.0", "0.3.0"),
            Some(std::cmp::Ordering::Less)
        );
    }

    #[test]
    fn sums_table_lookup() {
        let h1 = "a".repeat(64);
        let h2 = "b".repeat(64);
        let h3 = "c".repeat(64);
        let sums = format!(
            "{h1}  ZRay-Setup-x86_64.exe\n{h2} *zray-linux-x86_64\n{h3}  zray-windows-x64.exe\n"
        );
        assert_eq!(
            find_sums_entry(&sums, "zray-linux-x86_64").as_deref(),
            Some(h2.as_str())
        );
        assert_eq!(
            find_sums_entry(&sums, "zray-windows-x64.exe").as_deref(),
            Some(h3.as_str())
        );
        assert_eq!(
            find_sums_entry(&sums, "ZRay-Setup-x86_64.exe").as_deref(),
            Some(h1.as_str())
        );
        assert_eq!(find_sums_entry(&sums, "missing.bin"), None);
    }

    #[test]
    fn simulated_update_verification_roundtrip() {
        // Offline stand-in for the full download→verify path: the "asset"
        // is this byte string, its digest lands in a fake SHA256SUMS.txt,
        // and verify_sha256 must accept the right hash and reject a wrong
        // one — exactly what `apply()` does before touching the binary.
        let asset_bytes = b"fake zray binary payload for updater test";
        let good = sha256_hex(asset_bytes);
        let sums = format!("{good}  zray-windows-x64.exe\n");
        let expected = find_sums_entry(&sums, "zray-windows-x64.exe").expect("entry");
        assert!(verify_sha256(asset_bytes, &expected));
        assert!(verify_sha256(asset_bytes, &expected.to_uppercase()));
        assert!(!verify_sha256(asset_bytes, &"0".repeat(64)));
        assert!(!verify_sha256(b"tampered", &expected));
    }

    #[test]
    fn rules_file_load_and_scan() {
        let _gate = crate::temp_gate::lock();
        let dir = std::env::temp_dir().join(format!("zray-rules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("custom-rules.json");
        let text = r#"{"version":1,"indicators":[
            {"id":"t.1","pattern":"ZRAY_UPDATER_TEST_MARK",
             "verdict":"SuspiciousPacked","label":"updater roundtrip"}]}"#;
        std::fs::write(&path, text).expect("write fixture");
        assert!(path.is_file());
        // Load from the same path (simulates `update --reload-rules`).
        let n2 = zray_engine::rules::load_file(&path).expect("load");
        assert_eq!(n2, 1);
        let report = zray_engine::scan_bytes(None, b"contains ZRAY_UPDATER_TEST_MARK inside");
        assert_eq!(
            report.verdict,
            zray_engine::report::ThreatVerdict::SuspiciousPacked
        );
        zray_engine::rules::clear();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn asset_name_matches_platform() {
        let name = target_asset_name();
        assert!(name.starts_with("zray-"));
        #[cfg(windows)]
        assert_eq!(name, "zray-windows-x64.exe");
        #[cfg(all(not(windows), target_os = "linux"))]
        assert_eq!(name, "zray-linux-x86_64");
    }

    #[test]
    fn swap_permission_classification() {
        assert!(is_permission_swap_msg(
            "cannot rename running binary: Access is denied (os error 5)"
        ));
        assert!(is_permission_swap_msg(
            "cannot write new binary: Permission denied (os error 13)"
        ));
        assert!(!is_permission_swap_msg(
            "SHA-256 mismatch for zray.exe — refusing to install"
        ));
        assert!(!is_permission_swap_msg(
            "release v1.2.3 lacks zray-windows-x64.exe"
        ));
    }

    #[test]
    fn shell_quoting_roundtrip_shape() {
        assert_eq!(ps_quote("o'brien"), "'o''brien'");
        assert!(ps_quote("plain").starts_with("'"));
        let sq = sh_quote("a b");
        assert!(sq.starts_with("") && sq.ends_with("") && sq.contains("a b"));
        let dollar = sh_quote("cost $5");
        assert!(dollar.starts_with("") && dollar.contains("cost"));
        assert!(dollar.contains("\\$"), "dollar must be escaped: {dollar}");
    }

    #[test]
    fn relaunch_scripts_are_self_contained() {
        let args = vec!["gui".to_string(), "--port".to_string(), "7878".to_string()];
        let exe = Path::new(r"C:\Program Files\ZRay\zray.exe");
        let tmp = Path::new(r"C:\Users\z\AppData\Local\Temp\zray-update-9\zray-windows-x64.exe");

        let elev = elevated_swap_ps(4242, exe, tmp, &args);
        assert!(elev.contains("$p = 4242"));
        assert!(elev.contains("Get-Process"));
        assert!(elev.contains("zray-windows-x64.exe"));
        assert!(elev.contains("Move-Item"));
        assert!(elev.contains("'--port'"));
        assert!(elev.contains("zray.exe"));

        let wait = waiter_ps(77, exe, &args);
        assert!(wait.contains("$p = 77"));
        assert!(wait.contains("Start-Process"));
        assert!(wait.contains("'gui'"));

        let sh = waiter_sh(9, Path::new("/opt/zray/zray"), &args);
        assert!(sh.contains("kill -0 9"));
        assert!(sh.contains("/opt/zray/zray"));
        assert!(sh.contains("exec"));
        assert!(sh.contains("--port"));
    }
}
