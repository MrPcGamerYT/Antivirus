//! `zray` — ZRay command-line interface.
//!
//! Commands:
//! * `zray scan <path>` — explainable file/directory scan
//! * `zray scan-memory` — audit running processes & loaded modules
//! * `zray shield` — low-overhead real-time protection
//! * `zray test-verdicts` — prove the 4-profile verdict matrix in memory
//! * `zray quarantine list|restore|delete` — vault controls
//!
//! Exit codes: `0` safe (incl. notices), `1` detection found, `3` runtime error
//! (`2` is reserved by clap for usage errors).

// Phase 5 §1.1: pure-GUI subsystem — Windows NEVER flashes a CMD window for
// `zray.exe` / `zlag.exe`. Test builds keep the console for cargo-test output.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

mod gui;
mod install;
mod native_chromium;
mod scanmode;
mod updater;

/// Test-only gate serializing every test that reads or mutates the
/// process-global `TMPDIR` (macOS `std::env::temp_dir()` reads it). Without
/// it, one test's zone cleanup can delete another test's freshly written
/// temp files mid-flight (seen as a flaky `path.is_file()` on macOS CI).
#[cfg(test)]
pub(crate) mod temp_gate {
    use std::sync::{Mutex, MutexGuard};

    pub fn lock() -> MutexGuard<'static, ()> {
        static GATE: Mutex<()> = Mutex::new(());
        GATE.lock().unwrap_or_else(|e| e.into_inner())
    }
}

use clap::{Parser, Subcommand};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use zray_engine::report::{ScanReport, ThreatVerdict};
use zray_realtime::custom_notify;
use zray_realtime::tray::{PulseControl, TrayState};

#[derive(Parser)]
#[command(
    name = "zray",
    version,
    about = "ZRay — ultra-fast, fully explainable antivirus engine",
    long_about = "ZRay separates Intent from Capabilities: open-source apps, \
unlicensed patchers and registry optimizers are explained precisely instead of \
falsely flagged, while trojanized cracks, stealers, ransomware, RATs and miners \
are caught as MaliciousThreat with a plain-English exact cause."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a file or directory and print a rich, color-coded explainable breakdown
    Scan {
        /// File or directory to scan (default mode); with --all it is the root
        path: Option<PathBuf>,
        /// Emit machine-readable JSON instead of the colored report
        #[arg(long)]
        json: bool,
        /// Suppress per-file output (only print the summary)
        #[arg(long)]
        quiet: bool,
        /// ⚡ Smart Scan: live processes → persistence → high-risk drop zones
        #[arg(long)]
        smart: bool,
        /// 🌐 All Scan: full recursive sweep of [path] (default: system root)
        #[arg(long)]
        all: bool,
        /// Explorer right-click mode: scan, Cyber-HUD popup, open dashboard
        #[arg(long)]
        context_scan: Option<PathBuf>,
    },
    /// Audit all running processes and their loaded modules for hidden threats
    ScanMemory {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Start the ultra-lightweight real-time background protection
    Shield {
        /// Directories to watch (recursive). Defaults to the current directory.
        paths: Vec<PathBuf>,
        /// Report detections but do not auto-quarantine
        #[arg(long)]
        report_only: bool,
        /// Debounce window in milliseconds (events are coalesced this long)
        #[arg(long, default_value_t = 150)]
        debounce_ms: u64,
        /// Minimum interval between scan batches in milliseconds (throttle)
        #[arg(long, default_value_t = 400)]
        interval_ms: u64,
    },
    /// Generate simulated payloads in memory and prove the verdict matrix works
    TestVerdicts,
    /// Open the dark-mode WebUI dashboard (drag & drop scanner, vault, processes)
    Gui {
        /// TCP port for the local dashboard
        #[arg(long, default_value_t = 7878)]
        port: u16,
        /// Do not auto-open the default browser
        #[arg(long)]
        no_open: bool,
    },
    /// Start the Z-Pulse animated tray + real-time shield (auto-start entry)
    Tray {
        /// Directories to watch (default: Downloads / Desktop / Documents)
        paths: Vec<PathBuf>,
    },
    /// Install Z-Ray (binary, PATH, context menu, Start Menu, uninstall entry)
    Install,
    /// Remove Z-Ray and every trace it added
    Uninstall,
    /// Inspect and manage the secure quarantine vault
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },
    /// Dual auto-updater: GitHub release binary + custom-rules.json hot reload
    Update {
        /// Query the latest release and compare versions (default)
        #[arg(long)]
        check: bool,
        /// Download, SHA-256 verify and atomically replace this binary
        #[arg(long)]
        apply: bool,
        /// Re-read custom-rules.json into the running engine design (rules
        /// are re-read by every fresh process anyway; this prints the result)
        #[arg(long)]
        reload_rules: bool,
    },
}

#[derive(Subcommand)]
enum QuarantineAction {
    /// Display all isolated files with their original location and reason
    List {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Restore a file safely and whitelist its hash (no re-scan loop)
    Restore {
        /// Quarantine id (UUID from `quarantine list`)
        id: String,
    },
    /// Permanently delete: zero-fill (shred) the neutralized bytes
    Delete {
        /// Quarantine id (UUID from `quarantine list`)
        id: String,
    },
}

// ---------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------

struct Colors {
    on: bool,
}

impl Colors {
    fn detect() -> Colors {
        let on = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        Colors { on }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.on {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn bold(&self, t: &str) -> String {
        self.paint("1", t)
    }
    fn green(&self, t: &str) -> String {
        self.paint("32", t)
    }
    fn yellow(&self, t: &str) -> String {
        self.paint("33", t)
    }
    fn red(&self, t: &str) -> String {
        self.paint("31", t)
    }
    fn cyan(&self, t: &str) -> String {
        self.paint("36", t)
    }
    fn dim(&self, t: &str) -> String {
        self.paint("2", t)
    }
}

fn verdict_line(c: &Colors, verdict: ThreatVerdict) -> String {
    match verdict {
        ThreatVerdict::Clean => c.green(&format!("● {}", verdict.label())),
        ThreatVerdict::CleanOpenSource => c.green(&format!("● {}", verdict.label())),
        ThreatVerdict::NoticeUnlicensedApp => c.yellow(&format!("● {}", verdict.label())),
        ThreatVerdict::NoticeSystemOptimizer => c.yellow(&format!("● {}", verdict.label())),
        ThreatVerdict::SuspiciousPacked => c.yellow(&format!("● {}", verdict.label())),
        ThreatVerdict::MaliciousThreat => c.red(&format!("● {}", verdict.label())),
    }
}

fn print_report(c: &Colors, r: &ScanReport) {
    let path = r
        .target_path
        .as_deref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "<in-memory payload>".to_string());

    println!("{} {}", c.bold(&path), c.dim(&format!("({})", r.file_size)));
    println!("  verdict     : {}", verdict_line(c, r.verdict));
    println!(
        "  format      : {}{}",
        r.file_format,
        if r.served_from_cache {
            c.dim("  [cache hit <50µs]")
        } else {
            String::new()
        }
    );
    println!("  cause       : {}", r.exact_cause_summary);
    if !r.detected_behaviors.is_empty() {
        println!("  behaviors   :");
        for b in &r.detected_behaviors {
            println!("    • {b}");
        }
    }
    if !r.network_indicators.is_empty() {
        println!("  network     : {}", r.network_indicators.join(", "));
    }
    if let Some(pe) = &r.pe_metadata {
        let sig = if pe.authenticode_signed {
            format!(
                "signed{}",
                pe.signer_subject
                    .as_deref()
                    .map(|s| format!(" by {s}"))
                    .unwrap_or_default()
            )
        } else {
            "unsigned".to_string()
        };
        println!(
            "  pe          : {} | {} | {:.2} bits/byte peak entropy | {} imports | {}",
            if pe.is_64bit { "PE32+" } else { "PE32" },
            sig,
            pe.max_section_entropy,
            pe.imported_symbol_count,
            if pe.detected_toolchains.is_empty() {
                String::new()
            } else {
                format!("toolchains: {}", pe.detected_toolchains.join(", "))
            }
        );
    }
    if let Some(sm) = &r.script_metadata {
        println!(
            "  script      : {} | {} Base64 layer(s) decoded | {} fragment(s) deobfuscated",
            sm.script_type, sm.decoded_base64_layers, sm.deobfuscated_fragments
        );
    }
    println!("  scanned in  : {}µs\n", r.scan_duration_microseconds);
}

#[derive(Default)]
struct Tally {
    clean: usize,
    clean_opensource: usize,
    notices: usize,
    packed: usize,
    threats: usize,
    total: usize,
}

impl Tally {
    fn count(&mut self, v: ThreatVerdict) {
        self.total += 1;
        match v {
            ThreatVerdict::Clean => self.clean += 1,
            ThreatVerdict::CleanOpenSource => self.clean_opensource += 1,
            ThreatVerdict::NoticeUnlicensedApp | ThreatVerdict::NoticeSystemOptimizer => {
                self.notices += 1
            }
            ThreatVerdict::SuspiciousPacked => self.packed += 1,
            ThreatVerdict::MaliciousThreat => self.threats += 1,
        }
    }

    fn exit_code(&self) -> i32 {
        if self.threats > 0 || self.packed > 0 {
            1
        } else {
            0
        }
    }

    fn summary(&self, c: &Colors) -> String {
        let mut parts = vec![format!("{} scanned", self.total)];
        if self.clean > 0 {
            parts.push(c.green(&format!("{} clean", self.clean)));
        }
        if self.clean_opensource > 0 {
            parts.push(c.green(&format!("{} open-source", self.clean_opensource)));
        }
        if self.notices > 0 {
            parts.push(c.yellow(&format!("{} notice(s)", self.notices)));
        }
        if self.packed > 0 {
            parts.push(c.yellow(&format!("{} packed", self.packed)));
        }
        if self.threats > 0 {
            parts.push(c.red(&format!("{} THREAT(S)", self.threats)));
        }
        parts.join(" · ")
    }
}

fn is_skippable_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "target" | "node_modules" | ".zrayav" | "Quarantine"
    )
}

fn collect_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if root.is_file() {
        out.push(root.to_path_buf());
        return out;
    }
    for entry in walkdir::WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| {
            !(e.file_type().is_dir() && e.file_name().to_str().is_some_and(is_skippable_dir))
        })
        .flatten()
    {
        if entry.file_type().is_file() && !zray_realtime::process::is_self_image(entry.path()) {
            out.push(entry.path().to_path_buf());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

fn cmd_scan(path: &PathBuf, json: bool, quiet: bool) -> i32 {
    let c = Colors::detect();
    if !path.exists() {
        eprintln!("{}: path does not exist", path.display());
        return 3;
    }
    let files = collect_files(path);
    if files.is_empty() {
        eprintln!("no files found under {}", path.display());
        return 3;
    }

    let mut tally = Tally::default();
    let mut reports: Vec<ScanReport> = Vec::new();

    for f in &files {
        match zray_cache::scan_with_cache(f) {
            Ok(report) => {
                tally.count(report.verdict);
                if !json && !quiet {
                    print_report(&c, &report);
                }
                reports.push(report);
            }
            Err(e) => {
                if !json {
                    eprintln!("{} {}", c.yellow("skip:"), e);
                }
            }
        }
    }

    if json {
        match serde_json::to_string_pretty(&reports) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("json error: {e}");
                return 3;
            }
        }
    } else {
        println!("── {} ──", c.bold("summary"));
        println!("  {}", tally.summary(&c));
    }

    let _ = zray_cache::lock_global().flush_if_dirty();
    tally.exit_code()
}

fn cmd_scan_memory(json: bool) -> i32 {
    let c = Colors::detect();
    let results = zray_realtime::process::scan_running_processes();

    if json {
        // Flatten for JSON: pid, name, verdict, findings (ScanReport kept whole)
        #[derive(serde::Serialize)]
        struct Row {
            pid: u32,
            process_name: String,
            image_path: Option<PathBuf>,
            verdict: ThreatVerdict,
            findings: Vec<String>,
            scanned_files: usize,
        }
        let rows: Vec<Row> = results
            .iter()
            .map(|r| Row {
                pid: r.pid,
                process_name: r.process_name.clone(),
                image_path: r.image_path.clone(),
                verdict: r.verdict,
                findings: r.findings.clone(),
                scanned_files: r.scanned_files,
            })
            .collect();
        match serde_json::to_string_pretty(&rows) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("json error: {e}");
                return 3;
            }
        }
        return if results
            .iter()
            .any(|r| r.verdict == ThreatVerdict::MaliciousThreat)
        {
            1
        } else {
            0
        };
    }

    println!(
        "{}",
        c.bold(&format!(
            "memory sweep: {} process(es) inspected",
            results.len()
        ))
    );
    let mut worst = ThreatVerdict::Clean;
    let rank = |v: ThreatVerdict| match v {
        ThreatVerdict::MaliciousThreat => 5,
        ThreatVerdict::SuspiciousPacked => 4,
        ThreatVerdict::NoticeUnlicensedApp => 3,
        ThreatVerdict::NoticeSystemOptimizer => 2,
        ThreatVerdict::CleanOpenSource => 1,
        ThreatVerdict::Clean => 0,
    };
    for r in &results {
        if rank(r.verdict) > rank(worst) {
            worst = r.verdict;
        }
        let interesting = r.verdict != ThreatVerdict::Clean
            || r.findings
                .iter()
                .any(|f| !f.contains("could not scan") && !f.contains("unavailable"));
        if !interesting {
            continue;
        }
        let marker = match r.verdict {
            ThreatVerdict::MaliciousThreat => c.red("●"),
            v if v.is_safe() => c.yellow("○"),
            _ => c.yellow("●"),
        };
        println!(
            "  {marker} [{:>6}] {} — {}",
            r.pid,
            r.process_name,
            r.verdict.label()
        );
        if let Some(img) = &r.image_path {
            println!("           {}", c.dim(&format!("image: {}", img.display())));
        }
        for f in &r.findings {
            println!("           • {f}");
        }
    }
    println!(
        "\n{}",
        c.dim("○ = informational anomaly, ● = verdict escalation")
    );
    if rank(worst) >= 5 {
        1
    } else {
        0
    }
}

fn cmd_shield(paths: Vec<PathBuf>, report_only: bool, debounce_ms: u64, interval_ms: u64) -> i32 {
    let c = Colors::detect();
    let paths = if paths.is_empty() {
        vec![std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))]
    } else {
        paths
    };

    let cfg = zray_realtime::ShieldConfig {
        paths: paths.clone(),
        debounce: Duration::from_millis(debounce_ms),
        min_batch_interval: Duration::from_millis(interval_ms),
        auto_quarantine: !report_only,
        ..Default::default()
    };

    println!("{}", c.bold("ZRay shield"));
    for p in &paths {
        println!("  watching  : {}", p.display());
    }
    println!(
        "  mode      : {}",
        if report_only {
            "report-only (no auto-quarantine)"
        } else {
            "auto-quarantine"
        }
    );
    println!(
        "  wsc       : {}",
        zray_realtime::wsc::coexistence_summary()
    );
    // Phase 5: auto-register the vault + this binary with the WSC bridge.
    for entry in zray_realtime::wsc::register_default_exclusions("shield") {
        match entry.error {
            None => println!("  wsc sync  : {} → Defender exclusions", entry.path),
            Some(err) => println!("  wsc sync  : {} ({err})", entry.path),
        }
    }
    println!("{}", c.dim("press Ctrl+C to stop"));

    // Live installer & registry sentry (Windows: real key diff + installer
    // detection; elsewhere: simulated feeds via `zray gui`).
    zray_realtime::registry_sentry::start_platform_watch();

    static SHUTDOWN: AtomicBool = AtomicBool::new(false);
    #[cfg(unix)]
    extern "C" fn on_sigint(_sig: libc::c_int) {
        SHUTDOWN.store(true, Ordering::SeqCst);
    }
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGINT, on_sigint as libc::sighandler_t);
    }
    #[cfg(windows)]
    let _ = &SHUTDOWN;

    let color = std::sync::Arc::new(Colors::detect());
    let scanned = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let threats = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let color_h = std::sync::Arc::clone(&color);
    let scanned_h = std::sync::Arc::clone(&scanned);
    let threats_h = std::sync::Arc::clone(&threats);
    let handle = match zray_realtime::start_shield(cfg, move |ev| match ev {
        zray_realtime::ShieldEvent::Scanned { .. } => {
            // Clean results stay silent — the shield must feel lightweight.
            scanned_h.fetch_add(1, Ordering::Relaxed);
        }
        zray_realtime::ShieldEvent::ThreatQuarantined {
            path,
            quarantine_id,
            summary,
        } => {
            threats_h.fetch_add(1, Ordering::Relaxed);
            println!("{} {}", color_h.red("[THREAT]"), path.display());
            println!("          {summary}");
            println!("          quarantined as {quarantine_id}");
            let _ = custom_notify::notify_threat(&path, &summary, &quarantine_id);
        }
        zray_realtime::ShieldEvent::NoticeExplained {
            path,
            verdict,
            summary,
        } => {
            println!(
                "{} {} — {}",
                color_h.yellow("[NOTICE]"),
                path.display(),
                verdict.label()
            );
            println!("          {summary}");
            let _ = custom_notify::notify_notice(&path, verdict, &summary);
        }
        zray_realtime::ShieldEvent::Error { path, message } => {
            if let Some(p) = path {
                println!("{} {}: {message}", color_h.dim("[skip]"), p.display());
            } else {
                println!("{} {message}", color_h.dim("[skip]"));
            }
        }
        zray_realtime::ShieldEvent::FileSystem { path, kind } => {
            // Installer lifecycle: attribute created files to the active
            // registry-sentry session (no-op when no installer is running).
            if kind == "created" {
                let _ =
                    zray_realtime::registry_sentry::note_file_created(&path.display().to_string());
            }
        }
    }) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("failed to start shield: {e}");
            return 3;
        }
    };

    while !SHUTDOWN.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
        // Consume Cyber-HUD button presses (Windows popup / preview).
        for action in custom_notify::take_pending_actions() {
            use custom_notify::CardAction;
            match action.action {
                CardAction::Quarantined => {
                    println!(
                        "{} user acknowledged quarantine {}",
                        color.cyan("[hud]"),
                        action.context
                    );
                }
                CardAction::Shred => {
                    println!(
                        "{} user requested shred of {}",
                        color.red("[hud]"),
                        action.context
                    );
                }
                CardAction::RestoreAllow | CardAction::AllowWhitelist => {
                    println!(
                        "{} user allowed {} (whitelist applies via quarantine restore)",
                        color.green("[hud]"),
                        action.context
                    );
                    // Phase 5: bridge the trusted file into Windows Security.
                    match zray_realtime::wsc::sync_action(action.action, &action.context) {
                        Some(entry) => match entry.error {
                            None => println!(
                                "{} synced {} → Windows Security exclusions",
                                color.green("[hud]"),
                                entry.path
                            ),
                            Some(err) => println!(
                                "{} Windows Security sync failed: {err}",
                                color.red("[hud]")
                            ),
                        },
                        None => {}
                    }
                }
                CardAction::TrustOptimizer => {
                    println!(
                        "{} user trusts optimizer {}",
                        color.green("[hud]"),
                        action.context
                    );
                    match zray_realtime::wsc::sync_action(action.action, &action.context) {
                        Some(entry) => match entry.error {
                            None => println!(
                                "{} synced {} → Windows Security exclusions",
                                color.green("[hud]"),
                                entry.path
                            ),
                            Some(err) => println!(
                                "{} Windows Security sync failed: {err}",
                                color.red("[hud]")
                            ),
                        },
                        None => {}
                    }
                }
                CardAction::Quarantine => {
                    println!(
                        "{} user requested quarantine of {}",
                        color.red("[hud]"),
                        action.context
                    );
                }
                CardAction::OpenFull => {
                    println!("{} opening Z-Ray dashboard…", color.cyan("[hud]"));
                }
                CardAction::UndoRegistryKey => {
                    let detail = action
                        .context
                        .parse::<u64>()
                        .ok()
                        .and_then(|id| zray_realtime::registry_sentry::revert(id).ok());
                    match detail {
                        Some(d) => println!("{} {d}", color.cyan("[hud]")),
                        None => println!("{} undo failed", color.red("[hud]")),
                    }
                }
                CardAction::AllowInstall => {
                    let detail =
                        action.context.parse::<u64>().ok().and_then(|id| {
                            zray_realtime::registry_sentry::allow_installer(id).ok()
                        });
                    match detail {
                        Some(d) => println!("{} {d}", color.green("[hud]")),
                        None => println!("{} allow failed", color.red("[hud]")),
                    }
                }
                CardAction::UndoInstallerChanges => {
                    let detail = action
                        .context
                        .parse::<u64>()
                        .ok()
                        .and_then(|id| zray_realtime::registry_sentry::undo_session(id).ok());
                    match detail {
                        Some(d) => println!("{} {d}", color.cyan("[hud]")),
                        None => println!("{} undo failed", color.red("[hud]")),
                    }
                }
                CardAction::AbortInstaller => {
                    let detail =
                        action.context.parse::<u64>().ok().and_then(|id| {
                            zray_realtime::registry_sentry::abort_installer(id).ok()
                        });
                    match detail {
                        Some(d) => println!("{} {d}", color.red("[hud]")),
                        None => println!("{} abort failed", color.red("[hud]")),
                    }
                }
            }
        }
    }

    handle.stop();
    let _ = zray_cache::lock_global().flush_if_dirty();
    println!(
        "\n{} — {} file(s) scanned, {} threat(s) quarantined",
        c.bold("shield stopped"),
        scanned.load(Ordering::Relaxed),
        threats.load(Ordering::Relaxed)
    );
    0
}

pub(crate) struct SelfTestResult {
    pub name: &'static str,
    pub expected: ThreatVerdict,
    pub got: ThreatVerdict,
    pub pass: bool,
    pub cause: String,
    pub report: ScanReport,
}

/// The 12 in-memory payloads that prove the 4-profile True-Cause matrix.
pub(crate) fn run_selftest() -> Vec<SelfTestResult> {
    use zray_engine::sim;

    let cases: Vec<(&'static str, Vec<u8>, Option<PathBuf>, ThreatVerdict)> = vec![
        (
            "Open-Source binary (unsigned Rust)",
            sim::sim_open_source_binary(),
            None,
            ThreatVerdict::CleanOpenSource,
        ),
        (
            "Unlicensed Patcher / KMS activator",
            sim::sim_unlicensed_patcher(),
            Some(PathBuf::from("activator.bat")),
            ThreatVerdict::NoticeUnlicensedApp,
        ),
        (
            "Registry Optimizer / Tweaker",
            sim::sim_registry_optimizer(),
            Some(PathBuf::from("tweak.ps1")),
            ThreatVerdict::NoticeSystemOptimizer,
        ),
        (
            "Trojanized Crack (patcher + hidden stealer)",
            sim::sim_trojanized_crack(),
            Some(PathBuf::from("game_crack.bat")),
            ThreatVerdict::MaliciousThreat,
        ),
        (
            "EICAR standard test signature",
            sim::sim_eicar(),
            Some(PathBuf::from("eicar.com")),
            ThreatVerdict::MaliciousThreat,
        ),
        (
            "Ransomware behavior chain",
            sim::sim_ransomware(),
            Some(PathBuf::from("encrypt.ps1")),
            ThreatVerdict::MaliciousThreat,
        ),
        (
            "Cryptominer (stratum pool)",
            sim::sim_cryptominer(),
            Some(PathBuf::from("mine.bat")),
            ThreatVerdict::MaliciousThreat,
        ),
        (
            "Benign text document",
            sim::sim_benign_text(),
            None,
            ThreatVerdict::Clean,
        ),
        (
            "ZIP Archive: unlicensed patcher + hidden trojan",
            sim::sim_zip_bundle(),
            Some(PathBuf::from("bundle.zip")),
            ThreatVerdict::MaliciousThreat,
        ),
        (
            "Zip Bomb (decompression ratio shield)",
            sim::sim_zip_bomb(),
            Some(PathBuf::from("innocent.zip")),
            ThreatVerdict::MaliciousThreat,
        ),
        (
            "Unicode RLO + .LNK Shortcut Bomb",
            sim::sim_lnk_bomb(),
            Some(PathBuf::from("invoice\u{202E}fdp.lnk")),
            ThreatVerdict::MaliciousThreat,
        ),
        (
            "Discord Webhook Password Stealer",
            sim::sim_webhook_stealer(),
            Some(PathBuf::from("update.ps1")),
            ThreatVerdict::MaliciousThreat,
        ),
    ];

    cases
        .into_iter()
        .map(|(name, payload, path, expected)| {
            let report = zray_engine::scan_bytes(path, &payload);
            SelfTestResult {
                name,
                expected,
                got: report.verdict,
                pass: report.verdict == expected,
                cause: report.exact_cause_summary.clone(),
                report,
            }
        })
        .collect()
}

fn cmd_test_verdicts() -> i32 {
    let c = Colors::detect();
    println!(
        "\n{}\n",
        c.bold("Z-Ray test-verdicts — simulated payloads, real engine")
    );

    let results = run_selftest();
    let mut failures = 0usize;
    for r in &results {
        if !r.pass {
            failures += 1;
        }
        let badge = if r.pass {
            c.green("PASS")
        } else {
            c.red("FAIL")
        };
        println!("[{badge}] {}", r.name);
        println!("        got: {}", verdict_line(&c, r.got));
        if !r.pass {
            println!("        expected: {}", r.expected.label());
        }
        println!("        cause: {}", r.cause);
        if let Some(arc) = &r.report.archive_metadata {
            println!(
                "        archive: {} — {} entr{}{}",
                arc.format,
                arc.entries.len(),
                if arc.entries.len() == 1 { "y" } else { "ies" },
                if arc.bomb_detected {
                    " — BOMB SHIELD"
                } else {
                    ""
                }
            );
            for e in arc.entries.iter().take(8) {
                let short = if e.cause.len() > 90 {
                    format!("{}…", &e.cause[..90])
                } else {
                    e.cause.clone()
                };
                println!("          → {} [{}] {}", e.name, e.verdict.label(), short);
            }
        }
        if !r.report.detected_behaviors.is_empty() {
            for b in r.report.detected_behaviors.iter().take(8) {
                println!("          • {b}");
            }
        }
        println!();
    }

    if failures == 0 {
        println!(
            "{}",
            c.green(&format!(
                "all {} verdicts matched the 4-profile True-Cause matrix",
                results.len()
            ))
        );
        0
    } else {
        eprintln!("{}", c.red(&format!("{failures} verdict(s) did not match")));
        1
    }
}

fn default_tray_roots() -> Vec<PathBuf> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let mut roots: Vec<PathBuf> = ["Downloads", "Desktop", "Documents"]
        .iter()
        .map(|d| home.join(d))
        .filter(|p| p.is_dir())
        .collect();
    if roots.is_empty() {
        // Never fall back to the cwd — a repo/test-workspace cwd would get
        // watched (and its signature-string fixtures quarantined). Create
        // and watch ~/Downloads instead.
        let dl = home.join("Downloads");
        let _ = std::fs::create_dir_all(&dl);
        if dl.is_dir() {
            roots.push(dl);
        }
    }
    roots
}

/// Start the Z-Pulse animated tray + real-time shield on a side thread
/// (desktop entry and `zray gui`). When the tray loop ends normally —
/// the `❌ Exit Z-Ray` menu item — the whole desktop app exits so no
/// headless server is left behind. A shield start failure (code 3) only
/// logs: the dashboard keeps running.
fn start_zpulse_tray() {
    if let Err(e) = std::thread::Builder::new()
        .name("zray-tray".into())
        .spawn(|| {
            let code = cmd_tray(Vec::new());
            if code == 0 {
                std::process::exit(0);
            }
        })
    {
        eprintln!("zray tray thread: {e}");
    }
}

/// Double-click entry (`zray.exe` with no arguments): hide the console,
/// start the Z-Pulse animated tray + shield, then serve the dashboard and
/// open the native main window (Phase 5 §1.2).
#[cfg(windows)]
fn desktop_launch() -> i32 {
    native_chromium::hide_console_window();
    start_zpulse_tray();
    match gui::run(7878, true) {
        Ok(()) => 0,
        Err(e) => {
            // Another instance already serving? Focus its native window.
            if native_chromium::focus_existing_main_window() {
                return 0;
            }
            native_chromium::show_desktop_error(&format!("Z-Ray failed to start:\n{e:#}"));
            3
        }
    }
}

/// `zray tray` — Z-Pulse animated tray icon + shield in one process.
fn cmd_tray(paths: Vec<PathBuf>) -> i32 {
    // Background auto-update: check on start + every 6 h, install verified
    // releases, restart — permission problems surface as cards, not skips.
    updater::spawn_auto_loop();
    let c = Colors::detect();
    let roots = if paths.is_empty() {
        default_tray_roots()
    } else {
        paths
    };

    // One control object drives both the callback and the tray UI.
    let control: Arc<PulseControl> = Arc::new(PulseControl::new());
    let cfg = zray_realtime::ShieldConfig {
        paths: roots.clone(),
        pause_flag: Some(Arc::clone(&control.paused)),
        ..Default::default()
    };

    let color = Colors::detect();
    let control_cb = Arc::clone(&control);
    let shield = match zray_realtime::start_shield(cfg, move |ev| match ev {
        zray_realtime::ShieldEvent::FileSystem { .. } => {
            if control_cb.state() == TrayState::IdleProtected {
                control_cb.set_state(TrayState::Scanning);
            }
        }
        zray_realtime::ShieldEvent::Scanned { .. } => {
            if control_cb.state() == TrayState::Scanning {
                control_cb.set_state(TrayState::IdleProtected);
            }
        }
        zray_realtime::ShieldEvent::ThreatQuarantined {
            path,
            quarantine_id,
            summary,
        } => {
            control_cb
                .threats
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            control_cb.set_state(TrayState::ThreatAlert);
            println!("{} {} — {summary}", color.red("[THREAT]"), path.display());
            let _ = custom_notify::notify_threat(&path, &summary, &quarantine_id);
        }
        zray_realtime::ShieldEvent::NoticeExplained {
            path,
            verdict,
            summary,
        } => {
            control_cb.set_state(TrayState::NoticeModifier);
            println!(
                "{} {} — {}",
                color.yellow("[NOTICE]"),
                path.display(),
                verdict.label()
            );
            let _ = custom_notify::notify_notice(&path, verdict, &summary);
        }
        zray_realtime::ShieldEvent::Error { path, message } => {
            if let Some(p) = path {
                println!("{} {}: {message}", color.dim("[skip]"), p.display());
            }
        }
    }) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("failed to start Z-Pulse shield: {e}");
            return 3;
        }
    };

    println!(
        "{} Z-Pulse shield active on: {}",
        c.bold("Z-Ray tray"),
        roots
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );

    // Tray icon = the real Z-Ray app icon (written once to temp).
    #[cfg(windows)]
    {
        let icon_path = std::env::temp_dir().join("zray-tray-icon.ico");
        if std::fs::write(&icon_path, crate::native_chromium::ICON_BYTES).is_ok() {
            zray_realtime::tray::set_app_icon_file(icon_path);
        }
    }
    match zray_realtime::tray::run(Arc::clone(&control)) {
        Ok(()) => {}
        Err(zray_realtime::tray::TrayError::UnsupportedPlatform) => {
            println!(
                "{} tray icon is Windows-only — Z-Pulse shield running until Ctrl+C",
                c.dim("note:")
            );
            static TRAY_STOP: AtomicBool = AtomicBool::new(false);
            #[cfg(unix)]
            extern "C" fn on_sigint(_sig: libc::c_int) {
                TRAY_STOP.store(true, Ordering::SeqCst);
            }
            #[cfg(unix)]
            unsafe {
                libc::signal(libc::SIGINT, on_sigint as libc::sighandler_t);
            }
            while !TRAY_STOP.load(Ordering::SeqCst) && !control.exit.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        Err(e) => {
            eprintln!("tray failed: {e}");
            shield.stop();
            return 3;
        }
    }

    shield.stop();
    let _ = zray_cache::lock_global().flush_if_dirty();
    println!("{} Z-Pulse shield stopped", c.dim("zray:"));
    0
}

fn cmd_quarantine_list(json: bool) -> i32 {
    let c = Colors::detect();
    let items = match zray_vault::list_quarantined() {
        Ok(i) => i,
        Err(e) => {
            eprintln!("failed to list vault: {e}");
            return 3;
        }
    };
    if json {
        match serde_json::to_string_pretty(&items) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("json error: {e}");
                return 3;
            }
        }
        return 0;
    }
    if items.is_empty() {
        println!("{}", c.dim("vault is empty — no quarantined files"));
        return 0;
    }
    println!(
        "{}",
        c.bold(&format!("quarantine vault — {} item(s)", items.len()))
    );
    for item in &items {
        println!(
            "  {} {}",
            c.yellow(&item.quarantine_id),
            c.bold(&item.file_name)
        );
        println!("      original : {}", item.original_path.display());
        println!("      when     : {}", item.timestamp);
        println!("      verdict  : {}", item.detection_verdict.label());
        println!("      reason   : {}", item.plain_text_reason);
        println!(
            "      size     : {} bytes  blake3: {}",
            item.file_size_bytes,
            &item.file_hash[..item.file_hash.len().min(16)]
        );
        println!();
    }
    0
}

fn cmd_quarantine_restore(id: &str) -> i32 {
    let c = Colors::detect();
    match zray_vault::restore_file(id) {
        Ok(path) => {
            println!("{} restored {}", c.green("✓"), path.display());
            println!(
                "{}",
                c.dim("its Blake3 hash is whitelisted — the shield will not re-scan it")
            );
            // Phase 5: restored files are also bridged into Windows Security.
            if let Ok(entry) =
                zray_realtime::wsc::sync_trust_path(&path.display().to_string(), "restore")
            {
                match entry.error {
                    None => println!("{}", c.dim("synced → Windows Security exclusions")),
                    Some(err) => println!("{}", c.dim(&format!("Defender sync: {err}"))),
                }
            }
            0
        }
        Err(e) => {
            eprintln!("restore failed: {e}");
            3
        }
    }
}

fn cmd_quarantine_delete(id: &str) -> i32 {
    let c = Colors::detect();
    match zray_vault::purge_file(id) {
        Ok(()) => {
            println!("{} shredded and deleted {id}", c.green("✓"));
            0
        }
        Err(e) => {
            eprintln!("delete failed: {e}");
            3
        }
    }
}

// ---------------------------------------------------------------------------

fn default_all_root() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/")
    }
}

fn print_outcome_summary(c: &Colors, outcome: &scanmode::ScanOutcome) {
    println!(
        "── {} ──",
        c.bold(&format!("{} scan summary", outcome.mode))
    );
    println!(
        "  {} files in {:.1}s ({:.0}/s) · cache hits {} · threats {} · notices {} · clean {}{}",
        outcome.files_scanned,
        outcome.elapsed_secs,
        if outcome.elapsed_secs > 0.001 {
            outcome.files_scanned as f64 / outcome.elapsed_secs
        } else {
            0.0
        },
        outcome.cache_hits,
        outcome.threats_found,
        outcome.notices_found,
        outcome.clean_found,
        if outcome.cancelled {
            " · CANCELLED"
        } else {
            ""
        }
    );
    if !outcome.findings.is_empty() {
        println!("  {}", c.red("findings:"));
        for f in outcome.findings.iter().take(32) {
            println!("    • {f}");
        }
        if outcome.findings.len() > 32 {
            println!("    … and {} more", outcome.findings.len() - 32);
        }
    }
}

fn cmd_smart(json: bool, quiet: bool) -> i32 {
    let c = Colors::detect();
    if !json && !quiet {
        println!("{}", c.bold("⚡ Z-Ray Smart Scan"));
        println!("  1/3 live process & memory sweep · 2/3 startup & persistence · 3/3 drop zones");
    }
    let job = match scanmode::start_smart() {
        Ok(j) => j,
        Err(e) => {
            eprintln!("{e}");
            return 3;
        }
    };
    let outcome = scanmode::wait_for(&job, quiet || json);
    if json {
        match serde_json::to_string_pretty(&outcome.json) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("json error: {e}");
                return 3;
            }
        }
    } else if !quiet {
        print_outcome_summary(&c, &outcome);
    }
    outcome.exit_code
}

fn cmd_all(root: PathBuf, json: bool, quiet: bool) -> i32 {
    let c = Colors::detect();
    if !json && !quiet {
        println!("{} {}", c.bold("🌐 Z-Ray All Scan"), root.display());
    }
    let job = match scanmode::start_all(root) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("{e}");
            return 3;
        }
    };
    let outcome = scanmode::wait_for(&job, quiet || json);
    if json {
        match serde_json::to_string_pretty(&outcome.json) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("json error: {e}");
                return 3;
            }
        }
    } else if !quiet {
        print_outcome_summary(&c, &outcome);
    }
    outcome.exit_code
}

/// Explorer right-click runs have no console — every outcome must be a
/// visible popup card, or the menu looks broken ("I clicked and nothing
/// happened").
fn show_context_card(path: &Path, cause: &str) {
    let path_s = path.display().to_string();
    let spec = zray_realtime::custom_notify::CardSpec::for_verdict(
        ThreatVerdict::Clean,
        &path_s,
        cause,
        None,
        &path_s,
    );
    let hold = spec.hold_ms.min(8_000);
    let _ = zray_realtime::custom_notify::show(spec);
    std::thread::sleep(Duration::from_millis(hold));
}

/// `scan --context-scan <path>` — Explorer right-click entry point:
/// real scan → Cyber-HUD popup with action buttons → dashboard deep X-Ray.
fn cmd_context_scan(path: &PathBuf, json: bool, quiet: bool) -> i32 {
    let c = Colors::detect();
    if !path.exists() {
        eprintln!("{}: path does not exist", path.display());
        show_context_card(path, "Path does not exist — nothing to scan");
        return 3;
    }

    let mut tally = Tally::default();
    let mut reports: Vec<ScanReport> = Vec::new();
    let files = collect_files(path);
    if files.is_empty() {
        eprintln!("no files found under {}", path.display());
        show_context_card(path, "No readable files at this path — nothing to scan");
        return 3;
    }
    let mut skipped = 0usize;
    for f in &files {
        match zray_cache::scan_with_cache(f) {
            Ok(report) => {
                tally.count(report.verdict);
                if !json && !quiet {
                    print_report(&c, &report);
                }
                reports.push(report);
            }
            Err(e) => {
                skipped += 1;
                if !json {
                    eprintln!("{} {}", c.yellow("skip:"), e);
                }
            }
        }
    }
    if reports.is_empty() {
        // Every file was locked / access-denied: SAY so with a card —
        // never return silently from a right-click.
        show_context_card(
            path,
            &format!(
                "All {n} files were locked or access denied — nothing readable to scan",
                n = files.len()
            ),
        );
        return 3;
    }
    if skipped > 0 && !json && !quiet {
        println!(
            "{} {skipped} of {} files skipped (locked or access denied)",
            c.yellow("note:"),
            files.len()
        );
    }

    // Worst report drives the notification card.
    let primary = zray_engine::worst_verdict(reports.iter())
        .and_then(|_| {
            reports
                .iter()
                .max_by_key(|r| match r.verdict {
                    ThreatVerdict::MaliciousThreat => 5,
                    ThreatVerdict::SuspiciousPacked => 4,
                    ThreatVerdict::NoticeUnlicensedApp | ThreatVerdict::NoticeSystemOptimizer => 3,
                    ThreatVerdict::CleanOpenSource => 2,
                    ThreatVerdict::Clean => 1,
                })
                .cloned()
        })
        .unwrap_or_else(|| reports[0].clone());

    // Cyber-HUD notification with [buttons] (real Win32 popup on Windows).
    let actions = scanmode::notify_and_wait(&primary, path, 15_000);
    scanmode::apply_actions(&actions, &primary, path);

    // Open / focus the dashboard deep X-Ray view for this target.
    scanmode::open_deep_view(path, 7878);

    if json {
        match serde_json::to_string_pretty(&reports) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("json error: {e}");
                return 3;
            }
        }
    } else if !quiet {
        println!("── {} ──", c.bold("context X-Ray"));
        println!("  {}", tally.summary(&c));
        println!("  dashboard: deep view opened for {}", path.display());
    }
    tally.exit_code()
}

fn cmd_update(check_flag: bool, apply_flag: bool, reload_rules_flag: bool) -> i32 {
    if reload_rules_flag {
        match updater::reload_rules() {
            Ok(n) => {
                println!("reloaded {n} custom rule(s) from custom-rules.json");
                return 0;
            }
            Err(e) => {
                eprintln!("reload failed: {e}");
                return 3;
            }
        }
    }
    if apply_flag {
        match updater::apply() {
            Ok(msg) => {
                println!("{msg}");
                return 0;
            }
            Err(e) => {
                eprintln!("update failed: {e}");
                return 3;
            }
        }
    }
    let _ = check_flag; // --check is the default action
    let c = updater::check();
    println!(
        "current {} · latest {} · asset {}",
        c.current,
        c.latest.as_deref().unwrap_or("—"),
        c.asset.as_deref().unwrap_or("—")
    );
    println!(
        "custom rules: {} indicator(s), {} hash(es) — {}",
        c.rules_indicators, c.rules_hashes, c.rules_path
    );
    if let Some(err) = &c.error {
        if c.latest.is_none() {
            if err.contains("no releases") {
                println!("no releases published yet — nothing to check");
                return 0;
            }
            eprintln!("release query: {err}");
            return 3;
        }
        eprintln!("note: {err}");
    }
    if c.update_available {
        println!("update available → run `zray update --apply`");
    } else if c.latest.is_some() {
        println!("up to date ✓");
    }
    0
}

fn main() {
    // Phase 5 §1.1: re-attach to the caller's console so CLI commands
    // (`zray scan …`) still print when running as a windows-subsystem binary.
    #[cfg(windows)]
    unsafe {
        extern "system" {
            fn AttachConsole(pid: u32) -> i32;
            fn CreateFileW(
                name: *const u16,
                access: u32,
                share: u32,
                sec: *mut std::ffi::c_void,
                disp: u32,
                flags: u32,
                tmpl: isize,
            ) -> isize;
            fn SetStdHandle(std: u32, handle: isize) -> i32;
        }
        const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
        if AttachConsole(ATTACH_PARENT_PROCESS) != 0 {
            // Console attached: bind stdio to CONOUT$ so println!/eprintln!
            // reach the parent terminal (GUI-subsystem processes start with
            // NULL standard handles).
            let name: Vec<u16> = "CONOUT$\0".encode_utf16().collect();
            let h = CreateFileW(
                name.as_ptr(),
                0x4000_0000,
                0x0000_0002,
                std::ptr::null_mut(),
                3,
                0,
                0,
            );
            if h != 0 && h != -1 {
                const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5; // (DWORD)-11
                const STD_ERROR_HANDLE: u32 = 0xFFFF_FFF4; // (DWORD)-12
                let _ = SetStdHandle(STD_OUTPUT_HANDLE, h);
                let _ = SetStdHandle(STD_ERROR_HANDLE, h);
            }
        }
    }
    updater::bootstrap_rules();
    // Phase 5 desktop entry: double-clicking `zray.exe` (no arguments)
    // hides the console, starts the Z-Pulse tray + shield, and opens the
    // native embedded-WebView2 main window — never an external browser.
    #[cfg(windows)]
    {
        if std::env::args_os().len() <= 1 {
            std::process::exit(desktop_launch());
        }
    }
    let cli = Cli::parse();
    let code = match cli.command {
        Commands::Scan {
            path,
            json,
            quiet,
            smart,
            all,
            context_scan,
        } => {
            if let Some(target) = context_scan {
                cmd_context_scan(&target, json, quiet)
            } else if smart {
                cmd_smart(json, quiet)
            } else if all {
                let root = path.unwrap_or_else(default_all_root);
                cmd_all(root, json, quiet)
            } else {
                match path {
                    Some(p) => cmd_scan(&p, json, quiet),
                    None => {
                        eprintln!("usage: zray scan <path> | --smart | --all [root] | --context-scan <path>");
                        2
                    }
                }
            }
        }
        Commands::ScanMemory { json } => cmd_scan_memory(json),
        Commands::Shield {
            paths,
            report_only,
            debounce_ms,
            interval_ms,
        } => cmd_shield(paths, report_only, debounce_ms, interval_ms),
        Commands::TestVerdicts => cmd_test_verdicts(),
        Commands::Gui { port, no_open } => {
            // Phase 5 §1.2: `zray gui` = UI server + Z-Pulse tray & shield
            // + Registry Sentry + (unless --no-open) the main native window.
            start_zpulse_tray();
            match gui::run(port, !no_open) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("dashboard failed: {e:#}");
                    3
                }
            }
        }
        Commands::Tray { paths } => cmd_tray(paths),
        Commands::Update {
            check,
            apply,
            reload_rules,
        } => cmd_update(check, apply, reload_rules),
        Commands::Install => match install::install() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("install failed: {e}");
                3
            }
        },
        Commands::Uninstall => match install::uninstall() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("uninstall failed: {e}");
                3
            }
        },
        Commands::Quarantine { action } => match action {
            QuarantineAction::List { json } => cmd_quarantine_list(json),
            QuarantineAction::Restore { id } => cmd_quarantine_restore(&id),
            QuarantineAction::Delete { id } => cmd_quarantine_delete(&id),
        },
    };
    std::process::exit(code);
}
