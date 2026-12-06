//! # ZRay Quarantine Vault
//!
//! Secure, reversible quarantine:
//! * Files are neutralized with a reversible XOR (`0x5A`) mask and stored as
//!   `<uuid>.locked` plus a human-readable `<uuid>.meta.json`.
//! * Storage lives under `%ProgramData%\ZRay\Quarantine\` on Windows
//!   (NTFS ACLs: Administrators & SYSTEM only) with a cross-platform
//!   configurable fallback for testing (`ZRAY_VAULT_DIR`).
//! * `restore_file` reverses the mask, verifies the Blake3 integrity hash
//!   and recreates missing parent directories; whitelisting is the separate
//!   `whitelist_file` action (hash trusted, entry stays in the vault).
//! * `purge_file` zero-fills (shreds) the neutralized bytes before deletion.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use zray_engine::report::{ScanReport, ThreatVerdict};

const NEUTRALIZE_MASK: u8 = 0x5A;
const LOCKED_EXT: &str = "locked";
const META_EXT: &str = "meta.json";

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("failed to access '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("quarantine item '{0}' was not found")]
    NotFound(String),
    #[error("invalid quarantine id '{0}'")]
    InvalidId(String),
    #[error("a file already exists at the original location '{0}'")]
    AlreadyExists(PathBuf),
    #[error("integrity check failed for '{id}': stored hash {expected}, actual {actual}")]
    IntegrityMismatch {
        id: String,
        expected: String,
        actual: String,
    },
    #[error("metadata for '{0}' is corrupt: {1}")]
    CorruptMeta(String, String),
    #[error("quarantine operation failed: {0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, VaultError>;

/// Metadata persisted next to every neutralized file.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct QuarantineMeta {
    pub quarantine_id: String,
    pub original_path: PathBuf,
    pub file_name: String,
    pub detection_verdict: ThreatVerdict,
    pub plain_text_reason: String,
    /// ISO-8601 UTC timestamp.
    pub timestamp: String,
    /// Full Blake3 hex digest of the original (pre-neutralization) bytes.
    pub file_hash: String,
    pub file_size_bytes: u64,
}

/// Row shown by `zray quarantine list`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct QuarantineItem {
    pub quarantine_id: String,
    pub original_path: PathBuf,
    pub file_name: String,
    pub detection_verdict: ThreatVerdict,
    pub plain_text_reason: String,
    pub timestamp: String,
    pub file_hash: String,
    pub file_size_bytes: u64,
}

impl From<QuarantineMeta> for QuarantineItem {
    fn from(m: QuarantineMeta) -> Self {
        QuarantineItem {
            quarantine_id: m.quarantine_id,
            original_path: m.original_path,
            file_name: m.file_name,
            detection_verdict: m.detection_verdict,
            plain_text_reason: m.plain_text_reason,
            timestamp: m.timestamp,
            file_hash: m.file_hash,
            file_size_bytes: m.file_size_bytes,
        }
    }
}

/// Platform default vault root:
/// `ZRAY_VAULT_DIR` → `%ProgramData%\ZRay\Quarantine` (Windows) →
/// `$XDG_DATA_HOME/zrayav/Quarantine` → `~/.zrayav/Quarantine` →
/// `$TMP/zrayav-Quarantine`.
pub fn default_vault_root() -> PathBuf {
    if let Ok(dir) = std::env::var("ZRAY_VAULT_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(pd) = std::env::var("PROGRAMDATA") {
            return PathBuf::from(pd).join("ZRay").join("Quarantine");
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("zray").join("Quarantine");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home)
                .join(".cache")
                .join("zray")
                .join("Quarantine");
        }
    }
    std::env::temp_dir().join("zray-Quarantine")
}

/// Format the current time as ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
fn now_iso8601() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let millis = now.subsec_millis();

    // Howard Hinnant's civil-from-days algorithm
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let (h, m, s) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{d:02}T{h:02}:{m:02}:{s:02}.{millis:03}Z")
}

fn io_err(path: &Path, source: std::io::Error) -> VaultError {
    VaultError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Restrictive permissions: `0700` dirs / `0600` files on Unix; on Windows
/// apply an Admin+SYSTEM-only DACL via `icacls` (best effort).
fn harden_path(path: &Path, is_dir: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if is_dir { 0o700 } else { 0o600 };
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(windows)]
    {
        let _ = is_dir;
        // NTFS ACL: remove inherited ACEs, grant only Administrators + SYSTEM.
        let mut cmd = std::process::Command::new("icacls");
        cmd.arg(path)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg("*S-1-5-32-544:F")
            .arg("*S-1-5-18:F");
        if is_dir {
            cmd.arg("/T").arg("/C");
        }
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let _ = cmd.status();
    }
}

/// Terminate processes that currently hold the target file open (best effort).
///
/// Unix: inspects `/proc/[pid]/fd` and SIGKILLs foreign holders.
/// Windows: terminates processes whose main image path equals the target
/// (executables being replaced while running).
fn terminate_locking_processes(target: &Path) {
    let Ok(canonical) = fs::canonicalize(target) else {
        return;
    };

    #[cfg(unix)]
    {
        let self_pid = std::process::id();
        let proc_dir = match fs::read_dir("/proc") {
            Ok(d) => d,
            Err(_) => return,
        };
        for entry in proc_dir.flatten() {
            let pid: u32 = match entry.file_name().to_str().and_then(|s| s.parse().ok()) {
                Some(p) => p,
                None => continue,
            };
            if pid == self_pid {
                continue;
            }
            let fd_dir = entry.path().join("fd");
            let fds = match fs::read_dir(&fd_dir) {
                Ok(d) => d,
                Err(_) => continue,
            };
            let mut locks_target = false;
            for fd in fds.flatten() {
                if let Ok(link) = fs::read_link(fd.path()) {
                    if let Ok(resolved) = fs::canonicalize(&link) {
                        if resolved == canonical {
                            locks_target = true;
                            break;
                        }
                    }
                    if link == canonical {
                        locks_target = true;
                        break;
                    }
                }
            }
            if locks_target {
                // SAFETY: pid was validated as u32 and is not our own process.
                unsafe {
                    libc::kill(pid as libc::pid_t, libc::SIGKILL);
                }
            }
        }
    }

    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{CloseHandle, FALSE};
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        use windows::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        };

        let target_str = canonical.to_string_lossy().to_lowercase();
        unsafe {
            let snap = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
                Ok(h) => h,
                Err(_) => return,
            };
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut entry).is_ok() {
                loop {
                    let exe = String::from_utf16_lossy(&entry.szExeFile);
                    if exe.eq_ignore_ascii_case(
                        &canonical.file_name().unwrap_or_default().to_string_lossy(),
                    ) {
                        // Check full image path before killing
                        let pid = entry.th32ProcessID;
                        if let Ok(handle) =
                            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)
                        {
                            let mut buf = [0u16; 1024];
                            let mut size = buf.len() as u32;
                            let ok = windows::Win32::System::Threading::QueryFullProcessImageNameW(
                                handle,
                                windows::Win32::System::Threading::PROCESS_NAME_WIN32,
                                windows::core::PWSTR(buf.as_mut_ptr()),
                                &mut size,
                            );
                            let full = if ok.is_ok() {
                                String::from_utf16_lossy(&buf[..size as usize]).to_lowercase()
                            } else {
                                String::new()
                            };
                            let _ = CloseHandle(handle);
                            if full == target_str {
                                if let Ok(h2) = OpenProcess(PROCESS_TERMINATE, FALSE, pid) {
                                    let _ = TerminateProcess(h2, 1);
                                    let _ = CloseHandle(h2);
                                }
                            }
                        }
                    }
                    if Process32NextW(snap, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
    }
}

/// The quarantine vault.
#[derive(Debug, Clone)]
pub struct Vault {
    root: PathBuf,
}

impl Vault {
    /// Open (creating as needed) a vault rooted at `root`.
    pub fn at(root: impl Into<PathBuf>) -> Result<Vault> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|e| io_err(&root, e))?;
        harden_path(&root, true);
        Ok(Vault { root })
    }

    /// Vault at the platform default location.
    pub fn open_default() -> Result<Vault> {
        Vault::at(default_vault_root())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn locked_path(&self, id: &str) -> PathBuf {
        self.root.join(format!("{id}.{LOCKED_EXT}"))
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.root.join(format!("{id}.{META_EXT}"))
    }

    /// Neutralize and move `file_path` into the vault.
    ///
    /// Returns the assigned quarantine id (UUID v4).
    pub fn isolate_file(&self, file_path: &Path, report: &ScanReport) -> Result<String> {
        // 1) Kill any process currently locking the file.
        terminate_locking_processes(file_path);

        // 2) Stream the original: XOR-neutralize into the vault while hashing.
        let mut source = File::open(file_path).map_err(|e| io_err(file_path, e))?;
        let id = uuid::Uuid::new_v4().to_string();
        let locked = self.locked_path(&id);
        let meta = self.meta_path(&id);

        let mut locked_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&locked)
            .map_err(|e| io_err(&locked, e))?;

        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; 128 * 1024];
        let mut size: u64 = 0;
        loop {
            let n = source.read(&mut buf).map_err(|e| io_err(file_path, e))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            for b in &mut buf[..n] {
                *b ^= NEUTRALIZE_MASK;
            }
            locked_file
                .write_all(&buf[..n])
                .map_err(|e| io_err(&locked, e))?;
            size += n as u64;
        }
        locked_file.sync_all().map_err(|e| io_err(&locked, e))?;
        harden_path(&locked, false);

        // 3) Write companion metadata.
        let meta_struct = QuarantineMeta {
            quarantine_id: id.clone(),
            original_path: file_path.to_path_buf(),
            file_name: file_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| id.clone()),
            detection_verdict: report.verdict,
            plain_text_reason: report.exact_cause_summary.clone(),
            timestamp: now_iso8601(),
            file_hash: hasher.finalize().to_hex().to_string(),
            file_size_bytes: size,
        };
        let json = serde_json::to_string_pretty(&meta_struct)
            .map_err(|e| VaultError::Other(e.to_string()))?;
        fs::write(&meta, json).map_err(|e| io_err(&meta, e))?;
        harden_path(&meta, false);

        // 4) Remove the original — if this fails, roll back the vault files so
        //    the file is never duplicated in two places.
        if let Err(e) = fs::remove_file(file_path) {
            let _ = fs::remove_file(&locked);
            let _ = fs::remove_file(&meta);
            return Err(io_err(file_path, e));
        }

        Ok(id)
    }

    /// List every quarantined item (bad entries are skipped, not fatal).
    pub fn list_quarantined(&self) -> Result<Vec<QuarantineItem>> {
        let rd = fs::read_dir(&self.root).map_err(|e| io_err(&self.root, e))?;
        let mut items = Vec::new();
        for entry in rd.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Some(id) = name.strip_suffix(&format!(".{META_EXT}")) else {
                continue;
            };
            let raw = match fs::read_to_string(entry.path()) {
                Ok(r) => r,
                Err(_) => continue,
            };
            match serde_json::from_str::<QuarantineMeta>(&raw) {
                Ok(meta) if meta.quarantine_id == id => items.push(QuarantineItem::from(meta)),
                _ => continue, // corrupt meta: skip, keep the rest usable
            }
        }
        items.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
        Ok(items)
    }

    fn load_meta(&self, id: &str) -> Result<QuarantineMeta> {
        validate_id(id)?;
        let path = self.meta_path(id);
        let raw = fs::read_to_string(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                VaultError::NotFound(id.to_string())
            } else {
                io_err(&path, e)
            }
        })?;
        serde_json::from_str::<QuarantineMeta>(&raw)
            .map_err(|e| VaultError::CorruptMeta(id.to_string(), e.to_string()))
    }

    /// Reverse neutralization and restore the file to `original_path`,
    /// The hash whitelist is a separate action (`whitelist_file`).
    pub fn restore_file(&self, id: &str) -> Result<PathBuf> {
        let meta = self.load_meta(id)?;
        let locked = self.locked_path(id);
        if !locked.exists() {
            return Err(VaultError::NotFound(id.to_string()));
        }

        let original = &meta.original_path;
        if original.exists() {
            return Err(VaultError::AlreadyExists(original.clone()));
        }
        if let Some(parent) = original.parent() {
            fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
        }

        // Stream: de-mask → temp file in the destination directory → verify →
        // atomic rename. A hash mismatch aborts and removes the temp file.
        let mut src = File::open(&locked).map_err(|e| io_err(&locked, e))?;
        let tmp = original.with_extension("zray-restore-tmp");
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| io_err(&tmp, e))?;

        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; 128 * 1024];
        loop {
            let n = src.read(&mut buf).map_err(|e| io_err(&locked, e))?;
            if n == 0 {
                break;
            }
            // De-mask first, then hash the restored (original) bytes.
            for b in &mut buf[..n] {
                *b ^= NEUTRALIZE_MASK;
            }
            hasher.update(&buf[..n]);
            dst.write_all(&buf[..n]).map_err(|e| io_err(&tmp, e))?;
        }
        dst.sync_all().map_err(|e| io_err(&tmp, e))?;
        drop(dst);

        let actual = hasher.finalize().to_hex().to_string();
        if actual != meta.file_hash {
            let _ = fs::remove_file(&tmp);
            return Err(VaultError::IntegrityMismatch {
                id: id.to_string(),
                expected: meta.file_hash.clone(),
                actual,
            });
        }

        fs::rename(&tmp, original).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            io_err(original, e)
        })?;
        harden_path(original, false);

        // Remove vault copies only after a fully verified restore.
        fs::remove_file(&locked).map_err(|e| io_err(&locked, e))?;
        let meta_path = self.meta_path(id);
        fs::remove_file(&meta_path).map_err(|e| io_err(&meta_path, e))?;

        Ok(original.clone())
    }

    /// Whitelist the quarantined file's Blake3 hash WITHOUT restoring it:
    /// future scans skip it while the entry stays in the vault. Samples the
    /// de-masked head/tail exactly like `zray_cache::partial_hash_file`
    /// does for the restored original, so the keys match.
    pub fn whitelist_file(&self, id: &str) -> Result<String> {
        let meta = self.load_meta(id)?;
        let locked = self.locked_path(id);
        if !locked.exists() {
            return Err(VaultError::NotFound(id.to_string()));
        }
        let partial = masked_partial_hash(&locked)?;
        {
            let mut cache = zray_cache::lock_global();
            cache.whitelist_restored(&partial, &meta.file_hash, meta.file_size_bytes);
            if let Err(e) = cache.flush_if_dirty() {
                // Non-fatal: whitelist stays in memory for this session.
                let _ = e;
            }
        }
        Ok(partial)
    }

    /// Zero-fill (shred) the neutralized bytes, then delete both vault files.
    pub fn purge_file(&self, id: &str) -> Result<()> {
        let _meta = self.load_meta(id)?; // validates id + existence
        let locked = self.locked_path(id);

        // Shred: overwrite the on-disk neutralized bytes with zeros.
        let len = fs::metadata(&locked).map_err(|e| io_err(&locked, e))?.len();
        {
            let mut f = OpenOptions::new()
                .write(true)
                .open(&locked)
                .map_err(|e| io_err(&locked, e))?;
            let zeros = vec![0u8; 128 * 1024];
            let mut remaining = len;
            while remaining > 0 {
                let chunk = remaining.min(zeros.len() as u64) as usize;
                f.write_all(&zeros[..chunk])
                    .map_err(|e| io_err(&locked, e))?;
                remaining -= chunk as u64;
            }
            f.sync_all().map_err(|e| io_err(&locked, e))?;
        }

        fs::remove_file(&locked).map_err(|e| io_err(&locked, e))?;
        let meta_path = self.meta_path(id);
        fs::remove_file(&meta_path).map_err(|e| io_err(&meta_path, e))?;
        Ok(())
    }
}

/// Reject anything that is not a plain UUID-shaped id (blocks path traversal).
fn validate_id(id: &str) -> Result<()> {
    let ok = id.len() == 36
        && id.chars().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        });
    if ok {
        Ok(())
    } else {
        Err(VaultError::InvalidId(id.to_string()))
    }
}

// --- Spec-exact free functions operating on the default vault ----------------

/// `isolate_file(file_path, report) -> Result<QuarantineId>` (default vault).
pub fn isolate_file(file_path: &Path, report: &ScanReport) -> Result<String> {
    Vault::open_default()?.isolate_file(file_path, report)
}

/// `list_quarantined() -> Result<Vec<QuarantineItem>>` (default vault).
pub fn list_quarantined() -> Result<Vec<QuarantineItem>> {
    Vault::open_default()?.list_quarantined()
}

/// `restore_file(quarantine_id) -> Result<PathBuf>` (default vault).
pub fn restore_file(quarantine_id: &str) -> Result<PathBuf> {
    Vault::open_default()?.restore_file(quarantine_id)
}

/// `whitelist_file(quarantine_id) -> Result<PartialHash>` (default vault).
pub fn whitelist_file(quarantine_id: &str) -> Result<String> {
    Vault::open_default()?.whitelist_file(quarantine_id)
}

/// `purge_file(quarantine_id) -> Result<()>` (default vault).
pub fn purge_file(quarantine_id: &str) -> Result<()> {
    Vault::open_default()?.purge_file(quarantine_id)
}

/// Blake3 head/tail sample of the DE-MASKED vault bytes — identical layout
/// to `zray_cache::partial_hash_file` over the restored original.
fn masked_partial_hash(path: &Path) -> Result<String> {
    use zray_cache::{PARTIAL_HEAD, PARTIAL_TAIL};
    let mut file = File::open(path).map_err(|e| io_err(path, e))?;
    let len = file.metadata().map_err(|e| io_err(path, e))?.len();
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];

    // Head sample (de-masked on the fly)
    let mut remaining = len.min(PARTIAL_HEAD);
    while remaining > 0 {
        let chunk = remaining.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..chunk]).map_err(|e| io_err(path, e))?;
        if n == 0 {
            break;
        }
        for b in &mut buf[..n] {
            *b ^= NEUTRALIZE_MASK;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }

    // Tail sample (skip for tiny files already fully covered by the head)
    if len > PARTIAL_HEAD {
        let tail_start = len.saturating_sub(PARTIAL_TAIL);
        file.seek(SeekFrom::Start(tail_start))
            .map_err(|e| io_err(path, e))?;
        let mut remaining = len - tail_start;
        while remaining > 0 {
            let chunk = remaining.min(buf.len() as u64) as usize;
            let n = file.read(&mut buf[..chunk]).map_err(|e| io_err(path, e))?;
            if n == 0 {
                break;
            }
            for b in &mut buf[..n] {
                *b ^= NEUTRALIZE_MASK;
            }
            hasher.update(&buf[..n]);
            remaining -= n as u64;
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zray_engine::report::ThreatVerdict;

    fn test_report(reason: &str) -> ScanReport {
        ScanReport {
            target_path: None,
            file_size: 0,
            blake3_hash: "0".repeat(64),
            file_format: zray_engine::report::FileFormat::RawBinary,
            verdict: ThreatVerdict::MaliciousThreat,
            exact_cause_summary: reason.to_string(),
            detected_behaviors: vec!["test".to_string()],
            matched_profiles: Vec::new(),
            network_indicators: Vec::new(),
            pe_metadata: None,
            script_metadata: None,
            archive_metadata: None,
            scan_duration_microseconds: 1,
            served_from_cache: false,
        }
    }

    fn temp_root(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("zray-vault-test-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn isolate_list_restore_purge_roundtrip() {
        let root = temp_root("roundtrip");
        let vault = Vault::at(&root).expect("vault");

        // Original file outside the vault
        let workdir = temp_root("work");
        fs::create_dir_all(&workdir).unwrap();
        let victim = workdir.join("malware.exe");
        let payload = b"MZ\x90\x00 fake malware bytes for quarantine test";
        fs::write(&victim, payload).unwrap();

        let report = test_report("CRITICAL THREAT: simulated stealer.");
        let id = vault.isolate_file(&victim, &report).expect("isolate");
        assert!(!victim.exists(), "original must be removed");
        assert!(vault.locked_path(&id).exists());
        assert!(vault.meta_path(&id).exists());

        // Neutralized bytes must differ from the original
        let locked_bytes = fs::read(vault.locked_path(&id)).unwrap();
        assert_ne!(&locked_bytes[..], &payload[..]);
        // ...and de-mask must reproduce the original
        let demasked: Vec<u8> = locked_bytes.iter().map(|b| b ^ NEUTRALIZE_MASK).collect();
        assert_eq!(&demasked[..], &payload[..]);

        // List shows a plain-English reason
        let items = vault.list_quarantined().expect("list");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].quarantine_id, id);
        assert!(items[0].plain_text_reason.contains("CRITICAL THREAT"));
        assert_eq!(items[0].original_path, victim);

        // Whitelist is its own action (entry stays quarantined for now)
        vault.whitelist_file(&id).expect("whitelist");

        // Restore brings the exact bytes back
        let restored = vault.restore_file(&id).expect("restore");
        assert_eq!(restored, victim);
        assert_eq!(fs::read(&victim).unwrap(), payload);
        assert!(!vault.locked_path(&id).exists());
        assert!(!vault.meta_path(&id).exists());
        // The separately-recorded whitelist key matches the restored file
        let partial = zray_cache::partial_hash_file(&victim).unwrap();
        assert!(zray_cache::lock_global().is_whitelisted(&partial));

        // Purge path: re-isolate then shred
        let id2 = vault.isolate_file(&victim, &report).expect("isolate 2");
        vault.purge_file(&id2).expect("purge");
        assert!(!vault.locked_path(&id2).exists());
        assert!(!vault.meta_path(&id2).exists());
        assert!(vault.list_quarantined().unwrap().is_empty());

        let _ = fs::remove_dir_all(&workdir);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn restore_recreates_missing_parent_dirs() {
        let root = temp_root("parents");
        let vault = Vault::at(&root).expect("vault");
        let workdir = temp_root("deep");
        let victim = workdir.join("a").join("b").join("c").join("tool.bat");
        fs::create_dir_all(victim.parent().unwrap()).unwrap();
        fs::write(&victim, b"@echo off\r\necho hi\r\n").unwrap();

        let id = vault
            .isolate_file(&victim, &test_report("notice"))
            .expect("isolate");
        // Wipe the whole tree the file lived in
        fs::remove_dir_all(&workdir).unwrap();
        let restored = vault.restore_file(&id).expect("restore");
        assert!(restored.exists());
        assert_eq!(fs::read(&restored).unwrap(), b"@echo off\r\necho hi\r\n");

        let _ = fs::remove_dir_all(&workdir);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_path_traversal_ids() {
        let root = temp_root("traversal");
        let vault = Vault::at(&root).expect("vault");
        assert!(matches!(
            vault.restore_file("../../etc/passwd"),
            Err(VaultError::InvalidId(_))
        ));
        assert!(matches!(
            vault.purge_file("not-a-uuid"),
            Err(VaultError::InvalidId(_))
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn iso8601_timestamp_shape() {
        let ts = now_iso8601();
        // 2026-12-04T12:00:00.000Z shape: 24 chars + '.mmmZ'
        assert_eq!(ts.len(), 24, "unexpected length: {ts}");
        assert!(ts.contains('T') && ts.ends_with('Z'), "{ts}");
        let year: u32 = ts[..4].parse().expect("year");
        assert!((1970..=9999).contains(&year));
    }
}
