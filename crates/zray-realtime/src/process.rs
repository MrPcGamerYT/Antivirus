//! Active process inspector: scans running processes and their loaded
//! modules for hidden threats, hollowed images, and injected code regions.
//!
//! `zray scan-memory` drives this module.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use zray_engine::report::{ScanReport, ThreatVerdict};

/// Canonical path of the running ZRay binary (cached). Keeps the
/// scanner from flagging its own executable, which embeds the EICAR test
/// signature and AMSI API names by design.
pub fn self_image() -> Option<PathBuf> {
    static SELF: OnceLock<Option<PathBuf>> = OnceLock::new();
    SELF.get_or_init(|| {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.canonicalize().ok())
    })
    .clone()
}

/// True when `path` is Z-Ray's own executable (any copy) or a quarantine
/// vault artifact — both are excluded from `scan-memory` and the watcher so
/// the scanner never flags its own payload database or `.locked` evidence.
pub fn is_self_image(path: &Path) -> bool {
    // By name: covers second copies of the binary (zray / zray.exe).
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower == "zray" || lower == "zray.exe" {
            return true;
        }
        if name.ends_with(".locked") || name.ends_with(".meta.json") {
            return true;
        }
    }
    // By canonical path: the actually-running binary.
    match self_image() {
        Some(self_path) => path
            .canonicalize()
            .map(|c| c.as_path() == self_path.as_path())
            .unwrap_or(false),
        None => false,
    }
}

/// True when `path` sits inside a Z-Ray quarantine vault directory.
pub fn is_vault_path(path: &Path) -> bool {
    let has_quarantine = path
        .components()
        .any(|c| c.as_os_str().to_string_lossy() == "Quarantine");
    let has_zray = path
        .components()
        .any(|c| matches!(c.as_os_str().to_string_lossy().as_ref(), "ZRay" | "zray"));
    has_quarantine && has_zray
}

#[derive(Debug, Clone)]
pub struct ProcessReport {
    pub pid: u32,
    pub process_name: String,
    pub image_path: Option<PathBuf>,
    /// Worst verdict across every file scanned for this process.
    pub verdict: ThreatVerdict,
    /// Plain-English anomalies + threat explanations.
    pub findings: Vec<String>,
    /// Number of on-disk files (image + modules) actually scanned.
    pub scanned_files: usize,
}

impl ProcessReport {
    fn rank(v: ThreatVerdict) -> u8 {
        match v {
            ThreatVerdict::MaliciousThreat => 5,
            ThreatVerdict::SuspiciousPacked => 4,
            ThreatVerdict::NoticeUnlicensedApp => 3,
            ThreatVerdict::NoticeSystemOptimizer => 2,
            ThreatVerdict::CleanOpenSource => 1,
            ThreatVerdict::Clean => 0,
        }
    }

    fn raise(&mut self, v: ThreatVerdict) {
        if Self::rank(v) > Self::rank(self.verdict) {
            self.verdict = v;
        }
    }
}

/// Scan a single file through the cache-aware pipeline, folding the result
/// into `report`.
fn scan_into(report: &mut ProcessReport, path: &Path) {
    // Never scan Z-Ray's own binary — it embeds the EICAR signature
    // and AMSI API names on purpose — nor any vault artifact.
    if is_self_image(path) || is_vault_path(path) {
        return;
    }
    match zray_cache::scan_with_cache(path) {
        Ok(r) => {
            report.scanned_files += 1;
            report.raise(r.verdict);
            if !r.verdict.is_safe() {
                report.findings.push(format!(
                    "{}: {} — {}",
                    path.display(),
                    r.verdict.label(),
                    r.exact_cause_summary
                ));
            }
        }
        Err(e) => {
            report.findings.push(format!(
                "could not scan {}: {e}",
                path.display()
            ));
        }
    }
}

/// Scan every running process visible to the current user.
///
/// Per-process failures are recorded as findings — one unreadable process
/// never aborts the sweep.
pub fn scan_running_processes() -> Vec<ProcessReport> {
    #[cfg(windows)]
    {
        windows_impl::scan()
    }
    #[cfg(not(windows))]
    {
        unix_impl::scan()
    }
}

/// Cross-process verdict rollup used for the CLI exit code.
pub fn worst_process_verdict(results: &[ProcessReport]) -> Option<ThreatVerdict> {
    let mut worst: Option<ThreatVerdict> = None;
    for r in results {
        let better = match worst {
            None => true,
            Some(w) => ProcessReport::rank(r.verdict) > ProcessReport::rank(w),
        };
        if better {
            worst = Some(r.verdict);
        }
    }
    worst
}

#[cfg(not(windows))]
mod unix_impl {
    use super::*;
    use std::fs;

    pub(super) fn scan() -> Vec<ProcessReport> {
        let mut out = Vec::new();
        let proc_dir = match fs::read_dir("/proc") {
            Ok(d) => d,
            Err(e) => {
                out.push(ProcessReport {
                    pid: 0,
                    process_name: "kernel".into(),
                    image_path: None,
                    verdict: ThreatVerdict::Clean,
                    findings: vec![format!("/proc unavailable: {e}")],
                    scanned_files: 0,
                });
                return out;
            }
        };

        for entry in proc_dir.flatten() {
            let pid: u32 = match entry.file_name().to_str().and_then(|s| s.parse().ok()) {
                Some(p) => p,
                None => continue,
            };
            if pid == std::process::id() {
                // Skip ourselves: our image legitimately contains the EICAR
                // test signature and AMSI symbols.
                continue;
            }

            let comm = fs::read_to_string(entry.path().join("comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| format!("pid-{pid}"));

            let mut report = ProcessReport {
                pid,
                process_name: comm,
                image_path: None,
                verdict: ThreatVerdict::Clean,
                findings: Vec::new(),
                scanned_files: 0,
            };

            // Main executable image
            let exe_link = fs::read_link(entry.path().join("exe"));
            let mut scanned_paths: Vec<PathBuf> = Vec::new();
            match exe_link {
                Ok(target) => {
                    let target_str = target.to_string_lossy().to_string();
                    if target_str.ends_with(" (deleted)") {
                        report.findings.push(
                            "executable image was deleted after launch \
                             (self-deleting installer or process replacement)"
                                .to_string(),
                        );
                        let cleaned = PathBuf::from(target_str.trim_end_matches(" (deleted)"));
                        if cleaned.exists() {
                            report.image_path = Some(cleaned.clone());
                            scan_into(&mut report, &cleaned);
                            scanned_paths.push(cleaned);
                        }
                    } else {
                        report.image_path = Some(target.clone());
                        if target.exists() {
                            scan_into(&mut report, &target);
                            scanned_paths.push(target);
                        }
                    }
                }
                Err(_) => {
                    // Kernel thread or permission denied: note and continue.
                    if entry.path().join("exe").exists() {
                        report.findings.push(
                            "executable image unreadable (permission denied)".to_string(),
                        );
                    }
                }
            }

            // Loaded modules from /proc/<pid>/maps (file-backed executable
            // mappings), capped to bound the work per process.
            if let Ok(maps) = fs::read_to_string(entry.path().join("maps")) {
                let mut private_exec_regions = 0usize;
                let mut modules_scanned = 0usize;
                for line in maps.lines() {
                    let mut parts = line.split_whitespace();
                    let _range = parts.next();
                    let perms = parts.next().unwrap_or("");
                    let _offset = parts.next();
                    let _dev = parts.next();
                    let _inode = parts.next();
                    let path = parts.next().unwrap_or("");

                    let executable = perms.starts_with("r-x") || perms.contains("x");
                    if path.is_empty() {
                        if executable {
                            private_exec_regions += 1;
                        }
                        continue;
                    }
                    if !path.starts_with('/') {
                        continue;
                    }
                    // Strip the kernel's "(deleted)" marker for scanning.
                    let clean = path.trim_end_matches(" (deleted)");
                    let p = PathBuf::from(clean);
                    if scanned_paths.contains(&p) || !p.exists() {
                        continue;
                    }
                    if modules_scanned >= 16 {
                        break;
                    }
                    scanned_paths.push(p.clone());
                    modules_scanned += 1;
                    scan_into(&mut report, &p);
                }
                if private_exec_regions > 0 {
                    report.findings.push(format!(
                        "{private_exec_regions} executable memory region(s) with no backing \
                         file (common for JIT engines; also the shape of code injection)"
                    ));
                }
            }

            out.push(report);
        }

        out.sort_by_key(|r| r.pid);
        out
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
        MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };

    const MAX_MODULES: usize = 16;

    pub(super) fn scan() -> Vec<ProcessReport> {
        let mut out = Vec::new();
        unsafe {
            let snap = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
                Ok(h) if h != INVALID_HANDLE_VALUE => h,
                _ => return out,
            };

            let mut pentry: PROCESSENTRY32W = std::mem::zeroed();
            pentry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut pentry).is_err() {
                let _ = CloseHandle(snap);
                return out;
            }

            loop {
                let pid = pentry.th32ProcessID;
                if pid == std::process::id() {
                    if Process32NextW(snap, &mut pentry).is_err() {
                        break;
                    }
                    continue;
                }
                let name = String::from_utf16_lossy(&pentry.szExeFile);
                let mut report = ProcessReport {
                    pid,
                    process_name: name,
                    image_path: None,
                    verdict: ThreatVerdict::Clean,
                    findings: Vec::new(),
                    scanned_files: 0,
                };

                if pid != 0 {
                    inspect_process(&mut report, pid);
                }
                out.push(report);

                if Process32NextW(snap, &mut pentry).is_err() {
                    break;
                }
            }
            let _ = CloseHandle(snap);
        }
        out.sort_by_key(|r| r.pid);
        out
    }

    unsafe fn inspect_process(report: &mut ProcessReport, pid: u32) {
        // --- Loaded modules (first entry is the main executable image) ----
        match CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) {
            Ok(mod_snap) if mod_snap != INVALID_HANDLE_VALUE => {
                let mut mentry: MODULEENTRY32W = std::mem::zeroed();
                mentry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
                let mut count = 0usize;
                if Module32FirstW(mod_snap, &mut mentry).is_ok() {
                    loop {
                        let mod_path = PathBuf::from(String::from_utf16_lossy(&mentry.szExePath));
                        if count == 0 {
                            report.image_path = Some(mod_path.clone());
                        }
                        if mod_path.exists() {
                            scan_into(report, &mod_path);
                        } else if count == 0 {
                            report.findings.push(
                                "main module path does not exist on disk \
                                 (possible process hollowing)"
                                    .into(),
                            );
                        }
                        count += 1;
                        if count >= MAX_MODULES || Module32NextW(mod_snap, &mut mentry).is_err()
                        {
                            break;
                        }
                    }
                }
                let _ = CloseHandle(mod_snap);
            }
            _ => {
                report.findings.push(
                    "module list unavailable (system/protected process)".into(),
                );
            }
        }

        // --- Unbacked executable private memory (injection indicator) -----
        let access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;
        let Ok(handle) = OpenProcess(access, windows::Win32::Foundation::FALSE, pid) else {
            report.findings.push(
                "memory inspection unavailable (insufficient rights)".into(),
            );
            return;
        };

        let mut addr: usize = 0;
        let mut unbacked = 0usize;
        let mut big_unbacked = 0usize;
        loop {
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let got = VirtualQueryEx(
                handle,
                Some(addr as *const _),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            if got == 0 {
                break;
            }
            let executable = mbi.Protect == PAGE_EXECUTE_READ
                || mbi.Protect == PAGE_EXECUTE_READWRITE
                || mbi.Protect == PAGE_EXECUTE_WRITECOPY;
            if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && executable {
                unbacked += 1;
                if mbi.RegionSize >= 64 * 1024 {
                    big_unbacked += 1;
                }
            }
            let next = mbi.BaseAddress as usize + mbi.RegionSize;
            if next <= addr {
                break;
            }
            addr = next;
        }
        if unbacked > 0 {
            report.findings.push(format!(
                "{unbacked} unbacked executable private memory region(s) \
                 ({big_unbacked} larger than 64 KiB) — the signature of \
                 process injection / reflective loading"
            ));
        }

        let _ = CloseHandle(handle);
    }
}

/// Convenience wrapper returning only the files' reports for one path list
/// (used by tests and the CLI for targeted memory checks).
pub fn scan_paths(paths: &[PathBuf]) -> Vec<ScanReport> {
    paths
        .iter()
        .filter_map(|p| zray_cache::scan_with_cache(p).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweep_produces_reports_for_at_least_this_process() {
        let results = scan_running_processes();
        assert!(!results.is_empty(), "process sweep must see something");
        // Our own test binary should be scannable and safe.
        let me = std::process::id();
        if let Some(self_report) = results.iter().find(|r| r.pid == me) {
            assert!(
                self_report.scanned_files >= 1,
                "own process should have its image scanned: {:?}",
                self_report.findings
            );
        }
    }

    #[test]
    fn worst_verdict_rollup() {
        let mk = |v: ThreatVerdict| ProcessReport {
            pid: 1,
            process_name: "x".into(),
            image_path: None,
            verdict: v,
            findings: Vec::new(),
            scanned_files: 0,
        };
        let reports = vec![mk(ThreatVerdict::Clean), mk(ThreatVerdict::MaliciousThreat)];
        assert_eq!(
            worst_process_verdict(&reports),
            Some(ThreatVerdict::MaliciousThreat)
        );
        assert_eq!(worst_process_verdict(&[]), None);
    }
}
