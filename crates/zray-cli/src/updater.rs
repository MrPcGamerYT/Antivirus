//! Built-in dual auto-updater: `zray update [--check | --apply]` plus the
//! dashboard `GET/POST /api/update` bridge.
//!
//! 1. **Rules half** — hot-reload `custom-rules.json` into the running
//!    engine with zero restart (`reload_rules` / `save_rules`).
//! 2. **Binary half** — query the GitHub Releases manifest, compare
//!    semver against `CARGO_PKG_VERSION`, fetch `SHA256SUMS.txt`, verify
//!    the downloaded asset with a built-in SHA-256, then atomically swap
//!    the running executable (Windows: `zray.exe` → `zray.exe.old` first).
//!
//! All verification helpers are pure functions covered by offline tests —
//! CI never needs external network access.

use std::io::Write;
use std::path::{Path, PathBuf};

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
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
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
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        "zray-linux-x86_64"
    }
}

// ---------------------------------------------------------------------------
// Transport — shell out to curl (or PowerShell) so we need no TLS crate
// ---------------------------------------------------------------------------

pub fn http_get(url: &str) -> Result<String, String> {
    // curl ships with Windows 10+ and every Linux/macOS dev box.
    if let Ok(out) = std::process::Command::new("curl")
        .args(["-fsSL", "--max-time", "30", url])
        .output()
    {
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
        let script = format!(
            "(Invoke-WebRequest -UseBasicParsing -Uri '{url}').Content"
        );
        if let Ok(out) = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
        {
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
    let out = std::process::Command::new("curl")
        .args(["-fsSL", "--max-time", "300", "-o"])
        .arg(dest)
        .arg(url)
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
    let out = std::process::Command::new("curl")
        .args(["-sSL", "--max-time", "30", url])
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
            .map_err(|e| format!("cannot write new binary: {e}"))?;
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

/// Full self-update. Returns a human-readable summary.
pub fn apply() -> Result<String, String> {
    let current = env!("CARGO_PKG_VERSION");
    let rel = fetch_latest()?;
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
        .ok_or_else(|| format!("release {} lacks {}", rel.tag, target_asset_name()))?
        .clone();
    let sums_asset = rel
        .assets
        .iter()
        .find(|a| a.name == "SHA256SUMS.txt")
        .cloned()
        .ok_or_else(|| "release is missing SHA256SUMS.txt".to_string())?;

    let sums = http_get(&sums_asset.url)?;
    let expected = find_sums_entry(&sums, &asset.name)
        .ok_or_else(|| format!("SHA256SUMS.txt has no entry for {}", asset.name))?;

    let tmp = std::env::temp_dir().join(format!(
        "zray-update-{}-{}",
        std::process::id(),
        asset.name
    ));
    download_to(&asset.url, &tmp)?;
    let bytes = std::fs::read(&tmp).map_err(|e| format!("cannot read download: {e}"))?;
    if !verify_sha256(&bytes, &expected) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "SHA-256 mismatch for {} — refusing to install (expected {}, got {})",
            asset.name,
            &expected[..16.min(expected.len())],
            &sha256_hex(&bytes)[..16]
        ));
    }
    let current_exe = std::env::current_exe().map_err(|e| format!("current exe: {e}"))?;
    replace_binary(&tmp, &current_exe)?;
    Ok(format!(
        "updated {} → {} (SHA-256 verified, {} bytes)",
        current,
        rel.tag,
        bytes.len()
    ))
}

// ---------------------------------------------------------------------------
// Rules half of the updater (hot reload, zero restart)
// ---------------------------------------------------------------------------

/// Re-read `custom-rules.json` from disk into the live engine.
pub fn reload_rules() -> Result<usize, String> {
    zray_engine::rules::load_default_file().map_err(|e| e.to_string())
}

/// Persist `text` as the rules file and hot-load it. Returns rule count.
pub fn save_rules(text: &str) -> Result<usize, String> {
    save_rules_to(&zray_engine::rules::default_rules_path(), text)
}

pub fn save_rules_to(path: &Path, text: &str) -> Result<usize, String> {
    // Validate before touching disk.
    let count = zray_engine::rules::load_json(text).map_err(|e| e.to_string())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = std::fs::File::create(&tmp).map_err(|e| format!("write rules: {e}"))?;
        f.write_all(text.as_bytes())
            .map_err(|e| format!("write rules: {e}"))?;
        f.flush().map_err(|e| format!("write rules: {e}"))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("replace rules file: {e}"))?;
    Ok(count)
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
    fn rules_save_reload_roundtrip() {
        let dir = std::env::temp_dir().join(format!("zray-rules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("custom-rules.json");
        let text = r#"{"version":1,"indicators":[
            {"id":"t.1","pattern":"ZRAY_UPDATER_TEST_MARK",
             "verdict":"SuspiciousPacked","label":"updater roundtrip"}]}"#;
        let n = save_rules_to(&path, text).expect("save");
        assert_eq!(n, 1);
        assert!(path.is_file());
        // Reload from the same path (simulates `update --reload-rules`).
        let n2 = zray_engine::rules::load_file(&path).expect("reload");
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

}
