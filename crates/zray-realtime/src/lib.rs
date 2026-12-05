//! # ZRay Real-Time Shield
//!
//! * [`start_shield`] — low-CPU filesystem interceptor built on `notify`
//!   (inotify / ReadDirectoryChangesW) with debouncing and a single
//!   background scanner thread that throttles itself so file copies and games
//!   are never slowed down.
//! * [`process`] — active process & loaded-module inspector (`zray scan-memory`).
//! * [`wsc`] — Windows Security Center (`root\SecurityCenter2`) sync + AMSI.
//! * [`custom_notify`] — borderless Cyber-HUD notification window (no toasts)
//!   (`[View Reason]`, `[Quarantine]`, `[Allow]`).

pub mod custom_notify;
pub mod process;
pub mod registry_sentry;
pub mod tray;
pub mod wsc;

use notify::Watcher;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use zray_engine::report::{ScanReport, ThreatVerdict};

#[derive(Debug, Error)]
pub enum ShieldError {
    #[error("failed to watch '{path}': {source}")]
    Watch {
        path: PathBuf,
        #[source]
        source: notify::Error,
    },
    #[error("path '{0}' does not exist")]
    MissingPath(PathBuf),
    #[error("shield internal error: {0}")]
    Internal(String),
}

#[derive(Debug, Clone)]
pub enum ShieldEvent {
    /// A file was created, modified, or removed on disk.
    FileSystem { path: PathBuf, kind: &'static str },
    /// A file finished scanning.
    Scanned { path: PathBuf, report: ScanReport },
    /// A confirmed threat was isolated into the quarantine vault.
    ThreatQuarantined {
        path: PathBuf,
        quarantine_id: String,
        summary: String,
    },
    /// A notice-level file (unlicensed app / optimizer) was explained.
    NoticeExplained {
        path: PathBuf,
        verdict: ThreatVerdict,
        summary: String,
    },
    /// Non-fatal error (unreadable file, vanished path, ...).
    Error {
        path: Option<PathBuf>,
        message: String,
    },
}

#[derive(Debug, Clone)]
pub struct ShieldConfig {
    /// Roots to watch recursively.
    pub paths: Vec<PathBuf>,
    /// Debounce window: events are coalesced for this long before scanning.
    pub debounce: Duration,
    /// Minimum gap between scan batches (throttle / cooldown).
    pub min_batch_interval: Duration,
    /// Files larger than this are skipped (protects RAM and latency).
    pub max_file_bytes: u64,
    /// Automatically isolate `MaliciousThreat` files into the vault.
    pub auto_quarantine: bool,
    /// Directory name substrings never watched/scanned (e.g. the vault itself).
    pub ignore_dir_names: Vec<String>,
    /// Hard cap on files processed per batch.
    pub max_files_per_batch: usize,
    /// Shared pause flag (Z-Pulse tray toggles the shield through it).
    pub pause_flag: Option<Arc<AtomicBool>>,
}

impl Default for ShieldConfig {
    fn default() -> Self {
        ShieldConfig {
            paths: Vec::new(),
            debounce: Duration::from_millis(150),
            min_batch_interval: Duration::from_millis(400),
            max_file_bytes: 128 * 1024 * 1024,
            auto_quarantine: true,
            ignore_dir_names: vec![
                "Quarantine".to_string(),
                ".git".to_string(),
                "target".to_string(),
                "node_modules".to_string(),
            ],
            max_files_per_batch: 64,
            pause_flag: None,
        }
    }
}

pub struct ShieldHandle {
    stop: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    watcher_join: Option<std::thread::JoinHandle<()>>,
    scanner_join: Option<std::thread::JoinHandle<()>>,
}

impl ShieldHandle {
    /// Pause (Z-Pulse toggle): stop scanning while keeping the watcher alive.
    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    /// Shared pause flag (wired to the Z-Pulse tray control).
    pub fn paused_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.paused)
    }

    /// Stop the shield and wait for both threads to finish.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.watcher_join.take() {
            let _ = h.join();
        }
        if let Some(h) = self.scanner_join.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ShieldHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Threads observe `stop` within one debounce tick; do not block Drop
        // (shield threads are daemons by design).
    }
}

fn is_ignored(path: &std::path::Path, cfg: &ShieldConfig) -> bool {
    // Never watch/scan Z-Ray's own executable (it contains EICAR and
    // AMSI test material by design) or anything inside the quarantine vault.
    if process::is_self_image(path) || process::is_vault_path(path) {
        return true;
    }
    path.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        cfg.ignore_dir_names
            .iter()
            .any(|ig| s.contains(ig.as_str()))
    })
}

/// Start the real-time filesystem shield.
///
/// Architecture (kept intentionally tiny for <1% CPU overhead):
/// ```text
/// notify watcher thread ──path events──▶ debounced batch channel
///                                              │
///                                       scanner thread
///                              (cache-aware scans + optional quarantine)
/// ```
// ---------------------------------------------------------------------------
// Zero-CPU anti-ransomware canary traps
// ---------------------------------------------------------------------------

/// Decoy file deployed into every watched directory. Ransomware encrypts
/// everything it sees — touching this file trips the alarm.
pub const CANARY_NAME: &str = "!000_ZRay_Canary.docx";

fn canary_bytes() -> Vec<u8> {
    // A real (tiny, stored) ZIP so it looks like a docx to recursive
    // encryptors that probe file headers before copying.
    zray_engine::archive::build_zip_store(&[
        (
            "[Content_Types].xml",
            b"<Types/>" as &[u8],
        ),
        (
            "word/document.xml",
            b"<w:document>ZRay decoy canary - if this file changes, mass encryption is in progress.</w:document>" as &[u8],
        ),
    ])
}

fn deploy_canary_in(dir: &std::path::Path) {
    let canary = dir.join(CANARY_NAME);
    if !canary.exists() {
        let _ = std::fs::write(&canary, canary_bytes());
    }
}

/// Deploy decoys into every watched directory (best-effort).
pub fn deploy_canaries(paths: &[PathBuf]) {
    for p in paths {
        if p.is_dir() {
            deploy_canary_in(p);
        } else if let Some(parent) = p.parent() {
            deploy_canary_in(parent);
        }
    }
}

fn is_canary(path: &std::path::Path) -> bool {
    path.file_name().and_then(|n| n.to_str()) == Some(CANARY_NAME)
}

/// True when the canary no longer matches its pristine content (or is
/// gone entirely) — i.e. something is encrypting/deleting files.
fn canary_tampered(path: &std::path::Path) -> bool {
    match std::fs::read(path) {
        Ok(bytes) => bytes != canary_bytes(),
        Err(_) => true, // deleted counts as tampering
    }
}

/// High-priority ransomware alert: isolate the tampered canary as
/// evidence, re-arm a fresh decoy, and notify.
fn handle_canary_trip<F: Fn(ShieldEvent)>(canary: &std::path::Path, on_event: &F) {
    let dir_display = canary
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| ".".to_string());
    let mut cause = format!(
        "Ransomware canary triggered: decoy \"{CANARY_NAME}\" in {dir_display} was \
         modified or deleted — this is the signature of mass file encryption starting \
         across the folder. The tampered canary has been isolated as evidence."
    );
    let quarantine_id = if canary.exists() {
        match std::fs::read(canary) {
            Ok(bytes) => {
                let mut report = zray_engine::scan_bytes(Some(canary.to_path_buf()), &bytes);
                report.verdict = ThreatVerdict::MaliciousThreat;
                report.exact_cause_summary = cause.clone();
                match zray_vault::isolate_file(canary, &report) {
                    Ok(id) => id,
                    Err(e) => {
                        cause.push_str(&format!(" isolation failed: {e}."));
                        "ISOLATION-FAILED".to_string()
                    }
                }
            }
            Err(e) => {
                cause.push_str(&format!(" evidence read failed: {e}."));
                "EVIDENCE-READ-FAILED".to_string()
            }
        }
    } else {
        "DELETED-BEFORE-ISOLATION".to_string()
    };
    // Re-arm BEFORE notifying so the trap is live again immediately.
    if let Some(dir) = canary.parent() {
        deploy_canary_in(dir);
    }
    on_event(ShieldEvent::ThreatQuarantined {
        path: canary.to_path_buf(),
        quarantine_id,
        summary: cause,
    });
}

pub fn start_shield<F>(cfg: ShieldConfig, on_event: F) -> Result<ShieldHandle, ShieldError>
where
    F: Fn(ShieldEvent) + Send + 'static,
{
    if cfg.paths.is_empty() {
        return Err(ShieldError::Internal("no watch paths provided".to_string()));
    }
    for p in &cfg.paths {
        if !p.exists() {
            return Err(ShieldError::MissingPath(p.clone()));
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    let paused = cfg
        .pause_flag
        .clone()
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let (event_tx, event_rx) = mpsc::channel::<ShieldEvent>();

    // Anti-ransomware canary traps: deployed before the watcher starts so
    // the decoys themselves never generate events.
    deploy_canaries(&cfg.paths);

    // --- Watcher thread ---------------------------------------------------
    // `notify` delivers OS events over an mpsc channel; we only forward paths,
    // keeping the watcher thread free of any scan work.
    let (raw_tx, raw_rx) = mpsc::channel::<notify::Result<notify::Event>>();
    let mut watcher = notify::recommended_watcher(raw_tx)
        .map_err(|e| ShieldError::Internal(format!("failed to create watcher: {e}")))?;
    for p in &cfg.paths {
        watcher
            .watch(p, notify::RecursiveMode::Recursive)
            .map_err(|e| ShieldError::Watch {
                path: p.clone(),
                source: e,
            })?;
    }

    let watcher_stop = Arc::clone(&stop);
    let watch_cfg = cfg.clone();
    let watcher_join = std::thread::Builder::new()
        .name("zray-watch".into())
        .spawn(move || {
            // Keep the watcher alive inside this thread.
            let _watcher = watcher;
            while !watcher_stop.load(Ordering::Relaxed) {
                match raw_rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(Ok(event)) => {
                        for path in event.paths {
                            if is_ignored(&path, &watch_cfg) {
                                continue;
                            }
                            let kind: &'static str = match event.kind {
                                notify::EventKind::Create(_) => "created",
                                notify::EventKind::Modify(_) => "modified",
                                notify::EventKind::Remove(_) => "removed",
                                notify::EventKind::Any => "changed",
                                _ => continue,
                            };
                            if event_tx
                                .send(ShieldEvent::FileSystem { path, kind })
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                    Ok(Err(_)) => {} // transient OS notification error: ignore
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        })
        .map_err(|e| ShieldError::Internal(format!("spawn watcher: {e}")))?;

    // --- Scanner thread ---------------------------------------------------
    let scan_stop = Arc::clone(&stop);
    let scan_paused = Arc::clone(&paused);
    let scanner_join = std::thread::Builder::new()
        .name("zray-scan".into())
        .spawn(move || {
            let mut pending: HashMap<PathBuf, &'static str> = HashMap::new();
            let mut last_batch = Instant::now()
                .checked_sub(cfg.min_batch_interval)
                .unwrap_or_else(Instant::now);

            loop {
                if scan_stop.load(Ordering::Relaxed) {
                    break;
                }

                // Debounced receive: coalesce bursts (copy operations, builds).
                let remember = |pending: &mut HashMap<PathBuf, &'static str>,
                                path: PathBuf,
                                kind: &'static str| {
                    // A later "created" must not mask an earlier "modified"
                    // (fs::write emits Create+Modify for one path).
                    match pending.get(&path) {
                        Some(existing) if *existing != "created" => {}
                        _ => {
                            pending.insert(path, kind);
                        }
                    }
                };
                match event_rx.recv_timeout(cfg.debounce) {
                    Ok(ShieldEvent::FileSystem { path, kind }) => {
                        remember(&mut pending, path, kind);
                        // Drain any further burst events without waiting again.
                        while pending.len() < cfg.max_files_per_batch {
                            match event_rx.try_recv() {
                                Ok(ShieldEvent::FileSystem { path, kind }) => {
                                    remember(&mut pending, path, kind);
                                }
                                _ => break,
                            }
                        }
                    }
                    Ok(other) => {
                        // Non-filesystem events are not produced by the watcher.
                        let _ = other;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }

                if pending.is_empty() {
                    continue;
                }
                if scan_paused.load(Ordering::Relaxed) {
                    // Z-Pulse pause: drop work but keep the watcher warm so
                    // resuming is instant (no re-scan backlog).
                    pending.clear();
                    continue;
                }
                if last_batch.elapsed() < cfg.min_batch_interval {
                    continue; // throttle: never spin faster than the cooldown
                }
                last_batch = Instant::now();

                let batch: Vec<(PathBuf, &'static str)> = pending.drain().collect();
                for (path, kind) in batch.into_iter().take(cfg.max_files_per_batch) {
                    if scan_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    // Canary trap: any non-create touch of the decoy is a
                    // high-priority ransomware alert (never a normal scan).
                    if is_canary(&path) {
                        if kind != "created" && canary_tampered(&path) {
                            handle_canary_trip(&path, &on_event);
                        }
                        continue;
                    }
                    process_path(&path, &cfg, &on_event);
                }
            }
        })
        .map_err(|e| ShieldError::Internal(format!("spawn scanner: {e}")))?;

    Ok(ShieldHandle {
        stop,
        paused,
        watcher_join: Some(watcher_join),
        scanner_join: Some(scanner_join),
    })
}

fn process_path<F: Fn(ShieldEvent)>(path: &std::path::Path, cfg: &ShieldConfig, on_event: &F) {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(_) => {
            // File vanished between event and scan (common during copies).
            return;
        }
    };
    if meta.is_dir() {
        return;
    }
    if meta.len() > cfg.max_file_bytes {
        on_event(ShieldEvent::Error {
            path: Some(path.to_path_buf()),
            message: format!(
                "skipped: {} bytes exceeds shield limit of {} bytes",
                meta.len(),
                cfg.max_file_bytes
            ),
        });
        return;
    }

    let report = match zray_cache::scan_with_cache(path) {
        Ok(r) => r,
        Err(e) => {
            on_event(ShieldEvent::Error {
                path: Some(path.to_path_buf()),
                message: e.to_string(),
            });
            return;
        }
    };

    match report.verdict {
        ThreatVerdict::MaliciousThreat => {
            if cfg.auto_quarantine {
                match zray_vault::isolate_file(path, &report) {
                    Ok(id) => {
                        on_event(ShieldEvent::ThreatQuarantined {
                            path: path.to_path_buf(),
                            quarantine_id: id.clone(),
                            summary: report.exact_cause_summary.clone(),
                        });
                        on_event(ShieldEvent::Scanned {
                            path: path.to_path_buf(),
                            report,
                        });
                        let _ = id;
                        return;
                    }
                    Err(e) => {
                        on_event(ShieldEvent::Error {
                            path: Some(path.to_path_buf()),
                            message: format!("quarantine failed: {e}"),
                        });
                    }
                }
            }
            on_event(ShieldEvent::Scanned {
                path: path.to_path_buf(),
                report,
            });
        }
        ThreatVerdict::NoticeUnlicensedApp
        | ThreatVerdict::NoticeSystemOptimizer
        | ThreatVerdict::SuspiciousPacked => {
            on_event(ShieldEvent::NoticeExplained {
                path: path.to_path_buf(),
                verdict: report.verdict,
                summary: report.exact_cause_summary.clone(),
            });
            on_event(ShieldEvent::Scanned {
                path: path.to_path_buf(),
                report,
            });
        }
        _ => {
            on_event(ShieldEvent::Scanned {
                path: path.to_path_buf(),
                report,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::Receiver;

    fn wait_for_scan(rx: &Receiver<ShieldEvent>, secs: u64) -> Vec<ShieldEvent> {
        let deadline = Instant::now() + Duration::from_secs(secs);
        let mut out = Vec::new();
        while Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(ev) => {
                    let done = matches!(ev, ShieldEvent::Scanned { .. });
                    out.push(ev);
                    if done {
                        break;
                    }
                }
                Err(_) => continue,
            }
        }
        out
    }

    #[test]
    fn shield_detects_new_threat_file() {
        let watch = std::env::temp_dir().join(format!("zray-shield-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&watch);
        std::fs::create_dir_all(&watch).unwrap();
        // macOS FSEvents reports fully-resolved paths (/var -> /private/var);
        // watch from the resolved root so event paths compare equal.
        let watch = match watch.canonicalize() {
            Ok(real) => real,
            Err(_) => watch,
        };

        let cfg = ShieldConfig {
            paths: vec![watch.clone()],
            debounce: Duration::from_millis(50),
            min_batch_interval: Duration::from_millis(50),
            ..ShieldConfig::default()
        };

        let (tx, rx) = mpsc::channel::<ShieldEvent>();
        let handle = start_shield(cfg, move |ev| {
            let _ = tx.send(ev);
        })
        .expect("start shield");

        // Give the inotify watcher a moment to arm.
        std::thread::sleep(Duration::from_millis(150));

        // Drop an EICAR test file into the watched directory.
        let eicar = watch.join("eicar.txt");
        std::fs::write(&eicar, zray_engine::signatures::EICAR).unwrap();

        let events = wait_for_scan(&rx, 8);
        let threat = events.iter().find_map(|e| match e {
            ShieldEvent::ThreatQuarantined {
                path,
                quarantine_id,
                ..
            } => Some((path.clone(), quarantine_id.clone())),
            _ => None,
        });
        assert!(
            threat.is_some(),
            "expected quarantine event, got: {events:?}"
        );
        let (qpath, qid) = threat.unwrap();
        assert_eq!(qpath, eicar);
        assert!(!eicar.exists(), "threat file must be moved to vault");

        // Verify it is really in the vault and listable.
        let items = zray_vault::list_quarantined().expect("list");
        assert!(items.iter().any(|i| i.quarantine_id == qid));

        // Cleanup
        let _ = zray_vault::purge_file(&qid);
        handle.stop();
        let _ = std::fs::remove_dir_all(&watch);
    }

    #[test]
    fn canary_trip_is_high_priority_ransomware_alert() {
        let watch = std::env::temp_dir().join(format!("zray-canary-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&watch);
        std::fs::create_dir_all(&watch).expect("create watch dir");
        let dir = watch;
        let cfg = ShieldConfig {
            paths: vec![dir.clone()],
            debounce: Duration::from_millis(50),
            min_batch_interval: Duration::from_millis(50),
            ..Default::default()
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = start_shield(cfg, move |ev| {
            let _ = tx.send(ev);
        })
        .expect("shield starts");

        // Canary deployed at startup.
        let canary = dir.join(CANARY_NAME);
        let mut deployed = false;
        for _ in 0..60 {
            if canary.exists() {
                deployed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(deployed, "canary must be deployed in the watched directory");

        // Simulate ransomware encrypting the decoy.
        std::fs::write(&canary, b"ENCRYPTED-AT-0xDEAD by ransomware").expect("write");

        // High-priority alert must arrive promptly.
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        let mut trip = None;
        while std::time::Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(ShieldEvent::ThreatQuarantined { summary, .. })
                    if summary.to_lowercase().contains("canary") =>
                {
                    trip = Some(summary);
                    break;
                }
                Ok(_) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        handle.stop();
        let summary = trip.expect("canary trip must emit ThreatQuarantined");
        assert!(summary.to_lowercase().contains("ransomware"), "{summary}");

        // Trap re-armed with a fresh decoy.
        assert!(canary.exists(), "fresh canary re-deployed after the trip");
        assert_eq!(
            std::fs::read(&canary).expect("read"),
            canary_bytes(),
            "re-deployed canary is pristine"
        );
    }

    #[test]
    fn shield_ignores_vault_directory() {
        assert!(is_ignored(
            std::path::Path::new("/data/ZRay/Quarantine/x.locked"),
            &ShieldConfig::default()
        ));
        assert!(!is_ignored(
            std::path::Path::new("/data/downloads/file.exe"),
            &ShieldConfig::default()
        ));
    }
}
