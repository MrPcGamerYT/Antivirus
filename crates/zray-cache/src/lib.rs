//! # ZRay Scan Cache
//!
//! Ultra-fast scan deduplication keyed by `(file_size, mtime_ns,
//! blake3_partial_hash)`:
//!
//! * **Lookup cost** for an unchanged file is a hash-map probe — well under
//!   50&nbsp;µs, with no re-read of file contents beyond the small partial-hash
//!   sample (first 1&nbsp;MiB + last 64&nbsp;KiB, streamed from the OS page
//!   cache).
//! * **Disk persistence** so restarts keep the cache warm (JSON, atomic
//!   write + rename).
//! * **Blake3 whitelist**: `zray-vault` registers restored files here so
//!   the real-time shield never re-quarantines a file the user explicitly
//!   restored (no infinite scan loops).

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;
use thiserror::Error;
use zray_engine::report::{FileFormat, ScanReport, ThreatVerdict};

/// Head sample size for the partial hash (bytes).
pub const PARTIAL_HEAD: u64 = 1024 * 1024;
/// Tail sample size for the partial hash (bytes).
pub const PARTIAL_TAIL: u64 = 64 * 1024;
/// Maximum in-memory entries before arbitrary eviction keeps RAM bounded.
const MAX_ENTRIES: usize = 4096;
const DISK_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum CacheError {
    #[error("failed to access file '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cache file '{0}' is corrupt and was reset")]
    Corrupt(PathBuf),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, CacheError>;

/// Cache index key: file identity without touching the file's contents twice.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct CacheKey {
    pub file_size: u64,
    /// Nanosecond-precision modification time (negative before the epoch).
    pub mtime_ns: i64,
    /// Blake3 hex digest of the sampled head + tail regions.
    pub partial_hash: String,
}

impl CacheKey {
    /// Build a key from on-disk metadata plus a streamed partial hash.
    pub fn for_path(path: &Path) -> Result<CacheKey> {
        let meta = fs::metadata(path).map_err(|e| CacheError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        Ok(CacheKey {
            file_size: meta.len(),
            mtime_ns,
            partial_hash: partial_hash_file(path)?,
        })
    }
}

/// Blake3 over the first [`PARTIAL_HEAD`] and last [`PARTIAL_TAIL`] bytes.
pub fn partial_hash_file(path: &Path) -> Result<String> {
    // Refuse non-regular files BEFORE opening: opening a FIFO blocks forever.
    let meta = std::fs::metadata(path).map_err(|e| CacheError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    if !meta.is_file() {
        return Err(CacheError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::InvalidInput),
        });
    }
    let mut file = File::open(path).map_err(|e| CacheError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    let len = file
        .metadata()
        .map_err(|e| CacheError::Io {
            path: path.to_path_buf(),
            source: e,
        })?
        .len();

    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];

    // Head sample
    let head_len = len.min(PARTIAL_HEAD);
    let mut remaining = head_len;
    while remaining > 0 {
        let chunk = remaining.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..chunk]).map_err(|e| CacheError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }

    // Tail sample (skip for tiny files already fully covered by the head)
    if len > PARTIAL_HEAD {
        let tail_start = len.saturating_sub(PARTIAL_TAIL);
        file.seek(SeekFrom::Start(tail_start))
            .map_err(|e| CacheError::Io {
                path: path.to_path_buf(),
                source: e,
            })?;
        let mut remaining = len - tail_start;
        while remaining > 0 {
            let chunk = remaining.min(buf.len() as u64) as usize;
            let n = file.read(&mut buf[..chunk]).map_err(|e| CacheError::Io {
                path: path.to_path_buf(),
                source: e,
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            remaining -= n as u64;
        }
    }

    Ok(hasher.finalize().to_hex().to_string())
}

/// Partial hash directly over an in-memory slice (used by tests / vault).
pub fn partial_hash_bytes(bytes: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    let head_len = (bytes.len() as u64).min(PARTIAL_HEAD) as usize;
    hasher.update(&bytes[..head_len]);
    if (bytes.len() as u64) > PARTIAL_HEAD {
        let tail_start = (bytes.len() as u64 - PARTIAL_TAIL) as usize;
        hasher.update(&bytes[tail_start..]);
    }
    hasher.finalize().to_hex().to_string()
}

/// A whitelisted (user-restored) file entry.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WhitelistEntry {
    pub partial_hash: String,
    pub blake3_full: String,
    pub file_size: u64,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct PersistedCache {
    version: u32,
    entries: Vec<(CacheKey, ScanReport)>,
    whitelist: Vec<WhitelistEntry>,
}

/// In-memory + disk-persisted scan report cache.
#[derive(Debug)]
pub struct ScanCache {
    entries: HashMap<CacheKey, ScanReport>,
    insertion_order: VecDeque<CacheKey>,
    whitelist: HashMap<String, WhitelistEntry>,
    disk_path: PathBuf,
    dirty: bool,
}

impl ScanCache {
    /// Open (or create) a cache persisted at `disk_path`.
    pub fn open(disk_path: PathBuf) -> ScanCache {
        let mut cache = ScanCache {
            entries: HashMap::new(),
            insertion_order: VecDeque::new(),
            whitelist: HashMap::new(),
            disk_path,
            dirty: false,
        };
        cache.load_from_disk();
        cache
    }

    fn load_from_disk(&mut self) {
        let Ok(raw) = fs::read_to_string(&self.disk_path) else {
            return; // no cache yet — start cold
        };
        match serde_json::from_str::<PersistedCache>(&raw) {
            Ok(persisted) if persisted.version == DISK_FORMAT_VERSION => {
                for (k, v) in persisted.entries {
                    self.push_entry(k, v);
                }
                for w in persisted.whitelist {
                    self.whitelist.insert(w.partial_hash.clone(), w);
                }
                self.dirty = false;
            }
            _ => {
                // Corrupt cache: reset rather than fail scans.
                let _ = fs::remove_file(&self.disk_path);
                self.dirty = false;
            }
        }
    }

    fn push_entry(&mut self, key: CacheKey, report: ScanReport) {
        if self.entries.insert(key.clone(), report).is_none() {
            self.insertion_order.push_back(key);
        }
        while self.entries.len() > MAX_ENTRIES {
            if let Some(old) = self.insertion_order.pop_front() {
                self.entries.remove(&old);
            } else {
                break;
            }
        }
    }

    /// Return a cached report for an unchanged file (`served_from_cache = true`).
    pub fn lookup(&self, key: &CacheKey) -> Option<ScanReport> {
        self.entries.get(key).map(|r| {
            let mut r = r.clone();
            r.served_from_cache = true;
            r
        })
    }

    /// Store a fresh report.
    pub fn insert(&mut self, key: CacheKey, report: ScanReport) {
        self.push_entry(key, report);
        self.dirty = true;
    }

    /// Is this partial hash on the user's restore whitelist?
    pub fn is_whitelisted(&self, partial_hash: &str) -> bool {
        self.whitelist.contains_key(partial_hash)
    }

    /// Whitelist a restored file so the shield will not re-quarantine it.
    pub fn whitelist_restored(&mut self, partial_hash: &str, blake3_full: &str, file_size: u64) {
        self.whitelist.insert(
            partial_hash.to_string(),
            WhitelistEntry {
                partial_hash: partial_hash.to_string(),
                blake3_full: blake3_full.to_string(),
                file_size,
            },
        );
        self.dirty = true;
    }

    /// Build the benign report served for whitelisted files.
    pub fn whitelisted_report(&self, path: &Path, entry: &WhitelistEntry) -> ScanReport {
        ScanReport {
            target_path: Some(path.to_path_buf()),
            file_size: entry.file_size,
            blake3_hash: entry.blake3_full.clone(),
            file_format: FileFormat::RawBinary,
            verdict: ThreatVerdict::Clean,
            exact_cause_summary: format!(
                "User-restored file — whitelisted by ZRay (Blake3 {}). \
                 Skipped automatically so restored files are never re-scanned or \
                 re-quarantined.",
                entry.blake3_full
            ),
            detected_behaviors: vec!["Whitelisted by user restore (zray-cache)".to_string()],
            matched_profiles: Vec::new(),
            network_indicators: Vec::new(),
            pe_metadata: None,
            script_metadata: None,
            archive_metadata: None,
            scan_duration_microseconds: 0,
            served_from_cache: true,
        }
    }

    /// Persist to disk atomically (temp file + rename) when dirty.
    pub fn save(&mut self) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }
        if let Some(parent) = self.disk_path.parent() {
            fs::create_dir_all(parent).map_err(|e| CacheError::Io {
                path: parent.to_path_buf(),
                source: e,
            })?;
        }
        let persisted = PersistedCache {
            version: DISK_FORMAT_VERSION,
            entries: self
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            whitelist: self.whitelist.values().cloned().collect(),
        };
        let json = serde_json::to_string(&persisted)?;
        let tmp = self.disk_path.with_extension("tmp");
        fs::write(&tmp, json).map_err(|e| CacheError::Io {
            path: tmp.clone(),
            source: e,
        })?;
        fs::rename(&tmp, &self.disk_path).map_err(|e| CacheError::Io {
            path: self.disk_path.clone(),
            source: e,
        })?;
        self.dirty = false;
        Ok(())
    }

    /// Save only when something changed (cheap no-op otherwise).
    pub fn flush_if_dirty(&mut self) -> Result<()> {
        if self.dirty {
            self.save()
        } else {
            Ok(())
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn whitelisted_count(&self) -> usize {
        self.whitelist.len()
    }

    pub fn disk_path(&self) -> &Path {
        &self.disk_path
    }
}

/// Platform default location for the persisted cache.
pub fn default_disk_path() -> PathBuf {
    if let Ok(dir) = std::env::var("ZRAY_STATE_DIR") {
        return PathBuf::from(dir).join("zray.cache.json");
    }
    #[cfg(windows)]
    {
        // Spec: cache & config live in %LOCALAPPDATA%\ZRay
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("ZRay").join("zray.cache.json");
        }
        if let Ok(pd) = std::env::var("PROGRAMDATA") {
            return PathBuf::from(pd).join("ZRay").join("zray.cache.json");
        }
    }
    // Spec: ~/.cache/zray on unix (XDG_CACHE_HOME aware)
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("zray").join("zray.cache.json");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home)
                .join(".cache")
                .join("zray")
                .join("zray.cache.json");
        }
    }
    std::env::temp_dir().join("zray.cache.json")
}

/// Process-wide shared cache (used by the CLI, shield, and vault whitelist).
pub fn global() -> &'static Mutex<ScanCache> {
    static GLOBAL: OnceLock<Mutex<ScanCache>> = OnceLock::new();
    GLOBAL.get_or_init(|| Mutex::new(ScanCache::open(default_disk_path())))
}

/// Lock the global cache without panicking on a poisoned mutex.
pub fn lock_global() -> std::sync::MutexGuard<'static, ScanCache> {
    global().lock().unwrap_or_else(|e| e.into_inner())
}

/// Full scan pipeline with cache + whitelist interception:
/// whitelist hit → benign cached report; cache hit → stored report;
/// otherwise run `zray-engine` and store the fresh result.
pub fn scan_with_cache(path: &Path) -> std::result::Result<ScanReport, CacheError> {
    let key = CacheKey::for_path(path)?;

    // 1) Whitelist check — restored files never re-enter the engine.
    {
        let mut cache = lock_global();
        if let Some(entry) = cache.whitelist.get(&key.partial_hash).cloned() {
            let report = cache.whitelisted_report(path, &entry);
            cache.insert(key, report.clone());
            return Ok(report);
        }
        // 2) Ordinary cache hit — <50µs, no engine run.
        if let Some(report) = cache.lookup(&key) {
            return Ok(report);
        }
    }

    // 3) Fresh scan through the engine.
    let report = zray_engine::scan_file(path).map_err(|e| match e {
        zray_engine::error::EngineError::Io { path, source } => CacheError::Io { path, source },
        zray_engine::error::EngineError::MemoryMap { path, source } => {
            CacheError::Io { path, source }
        }
        zray_engine::error::EngineError::NotRegularFile(p) => CacheError::Io {
            path: p,
            source: std::io::Error::from(std::io::ErrorKind::InvalidInput),
        },
        zray_engine::error::EngineError::PatternEngine(msg) => CacheError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::other(msg),
        },
    })?;

    let mut cache = lock_global();
    cache.insert(key, report.clone());
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zray_engine::report::ThreatVerdict;

    fn temp_cache() -> (ScanCache, PathBuf) {
        // Unique per call: every test in this binary runs on its own thread
        // (same PID), and a shared cache.json made save/load race on Windows.
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("zray-cache-test-{}-{}", std::process::id(), n));
        let _ = fs::create_dir_all(&dir);
        let disk = dir.join("cache.json");
        let _ = fs::remove_file(&disk);
        (ScanCache::open(disk.clone()), disk)
    }

    #[test]
    fn insert_lookup_roundtrip() {
        let (mut cache, _disk) = temp_cache();
        let report = zray_engine::scan_bytes(None, b"hello world");
        let key = CacheKey {
            file_size: 11,
            mtime_ns: 42,
            partial_hash: partial_hash_bytes(b"hello world"),
        };
        assert!(cache.lookup(&key).is_none());
        cache.insert(key.clone(), report);
        let hit = cache.lookup(&key).expect("cache hit");
        assert!(hit.served_from_cache);
    }

    #[test]
    fn partial_hash_samples_head_and_tail() {
        let mut big = vec![0u8; (PARTIAL_HEAD + PARTIAL_TAIL + 1024) as usize];
        big[0] = 1;
        big[(PARTIAL_HEAD as usize) + 100] = 2; // middle byte must NOT affect hash
        let h1 = partial_hash_bytes(&big);
        big[(PARTIAL_HEAD as usize) + 100] = 3;
        assert_eq!(h1, partial_hash_bytes(&big), "middle bytes must be ignored");

        let mut other = big.clone();
        other[5] = 9; // head byte must affect hash
        assert_ne!(h1, partial_hash_bytes(&other));
    }

    #[test]
    fn whitelist_prevents_rescan() {
        let (mut cache, _disk) = temp_cache();
        let bytes = b"suspicious-looking content that would otherwise be scanned";
        let partial = partial_hash_bytes(bytes);
        assert!(!cache.is_whitelisted(&partial));
        cache.whitelist_restored(&partial, "deadbeef", bytes.len() as u64);
        assert!(cache.is_whitelisted(&partial));
        let entry = cache.whitelist.get(&partial).cloned().unwrap();
        let report = cache.whitelisted_report(Path::new("/tmp/x"), &entry);
        assert_eq!(report.verdict, ThreatVerdict::Clean);
        assert!(report.served_from_cache);
        assert!(report.exact_cause_summary.contains("whitelisted"));
    }

    #[test]
    fn save_load_roundtrip() {
        let (mut cache, disk) = temp_cache();
        let report = zray_engine::scan_bytes(None, b"persist me");
        let key = CacheKey {
            file_size: 10,
            mtime_ns: 7,
            partial_hash: partial_hash_bytes(b"persist me"),
        };
        cache.insert(key.clone(), report);
        cache.whitelist_restored("abc123", "fullhash", 99);
        cache.save().expect("save");

        let reloaded = ScanCache::open(disk);
        assert_eq!(reloaded.len(), 1);
        assert!(reloaded.lookup(&key).is_some());
        assert!(reloaded.is_whitelisted("abc123"));
    }

    #[test]
    fn corrupt_cache_resets_gracefully() {
        let (mut cache, disk) = temp_cache();
        fs::write(&disk, "{not json!").unwrap();
        let reloaded = ScanCache::open(disk.clone());
        assert!(reloaded.is_empty());
        // and it can still save afterwards
        let mut cache2 = reloaded;
        let report = zray_engine::scan_bytes(None, b"x");
        cache2.insert(
            CacheKey {
                file_size: 1,
                mtime_ns: 0,
                partial_hash: partial_hash_bytes(b"x"),
            },
            report,
        );
        cache2.save().expect("save after reset");
        let _ = cache.save();
        assert!(disk.exists());
    }

    #[test]
    fn key_for_path_detects_changes() {
        let dir = std::env::temp_dir().join(format!("zray-key-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("sample.bin");
        fs::write(&f, b"version one").unwrap();
        let k1 = CacheKey::for_path(&f).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));
        fs::write(&f, b"version two!").unwrap();
        let k2 = CacheKey::for_path(&f).unwrap();
        assert_ne!(k1.partial_hash, k2.partial_hash);
        let _ = fs::remove_file(&f);
    }
}
