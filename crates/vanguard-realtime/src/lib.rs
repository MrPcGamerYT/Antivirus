//! # VanguardAV Real-Time Shield
//!
//! * [`start_shield`] — low-CPU filesystem interceptor built on `notify`
//!   (inotify / ReadDirectoryChangesW) with debouncing and a single
//!   background scanner thread that throttles itself so file copies and games
//!   are never slowed down.
//! * [`process`] — active process & loaded-module inspector (`vanguard scan-memory`).
//! * [`wsc`] — Windows Security Center (`root\SecurityCenter2`) sync + AMSI.
//! * [`toast`] — native Windows toast alerts with actionable buttons
//!   (`[View Reason]`, `[Quarantine]`, `[Allow]`).

pub mod process;
pub mod toast;
pub mod wsc;

use notify::Watcher;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use thiserror::Error;
use vanguard_engine::report::{ScanReport, ThreatVerdict};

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
    FileSystem {
        path: PathBuf,
        kind: &'static str,
    },
    /// A file finished scanning.
    Scanned {
        path: PathBuf,
        report: ScanReport,
    },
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
        }
    }
}

pub struct ShieldHandle {
    stop: Arc<AtomicBool>,
    watcher_join: Option<JoinHandle<()>>,
    scanner_join: Option<JoinHandle<()>>,
}

impl ShieldHandle {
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
    // Never watch/scan VanguardAV's own executable (it contains EICAR and
    // AMSI test material by design).
    if process::is_self_image(path) {
        return true;
    }
    path.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        cfg.ignore_dir_names.iter().any(|ig| s.contains(ig.as_str()))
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
pub fn start_shield<F>(cfg: ShieldConfig, on_event: F) -> Result<ShieldHandle, ShieldError>
where
    F: Fn(ShieldEvent) + Send + 'static,
{
    if cfg.paths.is_empty() {
        return Err(ShieldError::Internal(
            "no watch paths provided".to_string(),
        ));
    }
    for p in &cfg.paths {
        if !p.exists() {
            return Err(ShieldError::MissingPath(p.clone()));
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    let (event_tx, event_rx) = mpsc::channel::<ShieldEvent>();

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
        .name("vanguard-watch".into())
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
                            if event_tx.send(ShieldEvent::FileSystem { path, kind }).is_err() {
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
    let scanner_join = std::thread::Builder::new()
        .name("vanguard-scan".into())
        .spawn(move || {
            let mut pending: HashSet<PathBuf> = HashSet::new();
            let mut last_batch = Instant::now()
                .checked_sub(cfg.min_batch_interval)
                .unwrap_or_else(Instant::now);

            loop {
                if scan_stop.load(Ordering::Relaxed) {
                    break;
                }

                // Debounced receive: coalesce bursts (copy operations, builds).
                match event_rx.recv_timeout(cfg.debounce) {
                    Ok(ShieldEvent::FileSystem { path, .. }) => {
                        pending.insert(path);
                        // Drain any further burst events without waiting again.
                        while pending.len() < cfg.max_files_per_batch {
                            match event_rx.try_recv() {
                                Ok(ShieldEvent::FileSystem { path, .. }) => {
                                    pending.insert(path);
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
                if last_batch.elapsed() < cfg.min_batch_interval {
                    continue; // throttle: never spin faster than the cooldown
                }
                last_batch = Instant::now();

                let batch: Vec<PathBuf> = pending.drain().collect();
                for path in batch.into_iter().take(cfg.max_files_per_batch) {
                    if scan_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    process_path(&path, &cfg, &on_event);
                }
            }
        })
        .map_err(|e| ShieldError::Internal(format!("spawn scanner: {e}")))?;

    Ok(ShieldHandle {
        stop,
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

    let report = match vanguard_cache::scan_with_cache(path) {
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
                match vanguard_vault::isolate_file(path, &report) {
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
        let watch = std::env::temp_dir().join(format!("vanguard-shield-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&watch);
        std::fs::create_dir_all(&watch).unwrap();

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
        std::fs::write(&eicar, vanguard_engine::signatures::EICAR).unwrap();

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
        let items = vanguard_vault::list_quarantined().expect("list");
        assert!(items.iter().any(|i| i.quarantine_id == qid));

        // Cleanup
        let _ = vanguard_vault::purge_file(&qid);
        handle.stop();
        let _ = std::fs::remove_dir_all(&watch);
    }

    #[test]
    fn shield_ignores_vault_directory() {
        assert!(is_ignored(
            std::path::Path::new("/data/VanguardAV/Quarantine/x.locked"),
            &ShieldConfig::default()
        ));
        assert!(!is_ignored(
            std::path::Path::new("/data/downloads/file.exe"),
            &ShieldConfig::default()
        ));
    }
}
