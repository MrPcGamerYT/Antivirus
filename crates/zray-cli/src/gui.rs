//! `zray gui` — zero-dependency dark-mode WebUI dashboard on a local TCP
//! port (default `127.0.0.1:7878` semantics; binds `0.0.0.0` so container
//! previews work, with an Origin check that only accepts same-origin or
//! local requests).
//!
//! Single embedded HTML/CSS/JS page — no Electron, no framework, keeps the
//! whole product under a few MB.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::native_chromium;

const MAX_HEADER: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024 * 1024; // upload cap: 64 MB

struct AppState {
    started: Instant,
    scans: AtomicUsize,
    last_scan: Mutex<Option<Value>>,
    /// Serialises `POST /api/update action=apply` self-updates.
    update_lock: Mutex<()>,
}

pub fn run(port: u16, open_browser: bool) -> anyhow::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port)).map_err(|e| {
        anyhow::anyhow!("cannot bind dashboard on port {port}: {e} (is another zray gui running?)")
    })?;
    let state = Arc::new(AppState {
        started: Instant::now(),
        scans: AtomicUsize::new(0),
        last_scan: Mutex::new(None),
        update_lock: Mutex::new(()),
    });

    let url = format!("http://127.0.0.1:{port}/");
    println!("Z-Ray dashboard → {url}");
    println!("  drag & drop files, scan paths, manage the vault");
    native_chromium::set_port(port);
    // Notification cards render in-process on Windows (GDI Cyber-HUD in
    // zray-realtime) — Phase 5: no external browser mini-windows.
    if open_browser {
        native_chromium::launch_main_window(port);
    }

    // Live installer & registry sentry (Windows: real key diff + installer
    // detection; elsewhere: the 🔔 Simulate button drives the same pipeline).
    zray_realtime::registry_sentry::start_platform_watch();

    // Drain Cyber-HUD button presses so installer cards work under `zray gui`
    // (shield / smart-scan drain their own loops in their processes).
    let _ = std::thread::Builder::new()
        .name("zray-hud-drain".into())
        .spawn(|| loop {
            std::thread::sleep(Duration::from_millis(250));
            for action in zray_realtime::custom_notify::take_pending_actions() {
                use zray_realtime::custom_notify::CardAction;
                let detail = match action.action {
                    CardAction::AllowInstall => action
                        .context
                        .parse::<u64>()
                        .ok()
                        .and_then(|id| zray_realtime::registry_sentry::allow_installer(id).ok()),
                    CardAction::UndoInstallerChanges => action
                        .context
                        .parse::<u64>()
                        .ok()
                        .and_then(|id| zray_realtime::registry_sentry::undo_session(id).ok()),
                    CardAction::AbortInstaller => action
                        .context
                        .parse::<u64>()
                        .ok()
                        .and_then(|id| zray_realtime::registry_sentry::abort_installer(id).ok()),
                    CardAction::OpenFull => None,
                    CardAction::UndoRegistryKey => action
                        .context
                        .parse::<u64>()
                        .ok()
                        .and_then(|id| zray_realtime::registry_sentry::revert(id).ok()),
                    other => {
                        println!(
                            "[hud] {other:?} (context: {}) — file actions need `zray shield`",
                            action.context
                        );
                        None
                    }
                };
                if let Some(d) = detail {
                    println!("[hud] {d}");
                }
            }
        });

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let state = Arc::clone(&state);
        std::thread::spawn(move || {
            let _ = handle_connection(stream, &state);
        });
    }
    Ok(())
}

/// Open the dashboard URL. Phase 5: Windows never spawns an external
/// browser (the native WebView2 window owns the UI) — print the URL for
/// CLI flows instead; other platforms use the OS default opener.
pub(crate) fn open_browser_url(url: &str) {
    #[cfg(target_os = "windows")]
    println!("Z-Ray dashboard → {url}");
    #[cfg(not(target_os = "windows"))]
    open_default_browser_inner(url);
}

#[cfg(target_os = "windows")]
pub(crate) fn open_default_browser_inner(url: &str) {
    // Zero external browsers: the in-process native window is the UI.
    println!("Z-Ray dashboard → {url}");
}

#[cfg(not(target_os = "windows"))]
pub(crate) fn open_default_browser_inner(url: &str) {
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    #[cfg(not(any(windows, unix)))]
    let _ = url;
    #[cfg(any(windows, unix))]
    {
        let _ = cmd.arg(url).spawn();
    }
}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1
// ---------------------------------------------------------------------------

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Origin check: allow missing Origin (curl/same-origin navigations),
    /// same-host Origin (the dashboard itself), or any localhost Origin.
    /// Blocks drive-by attacks from other websites.
    fn origin_allowed(&self) -> bool {
        let Some(origin) = self.header("origin") else {
            return true;
        };
        if origin == "null" {
            return true;
        }
        let host = self.header("host").unwrap_or("");
        // https://host:port or http://host:port
        if let Some(rest) = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
        {
            if rest == host {
                return true;
            }
            let origin_host = rest.split('/').next().unwrap_or("");
            let origin_host = origin_host.split(':').next().unwrap_or("");
            if origin_host == "localhost" || origin_host == "127.0.0.1" {
                return true;
            }
        }
        false
    }
}

fn read_request(stream: &mut TcpStream) -> std::io::Result<Request> {
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    // Read headers
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HEADER {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "headers too large",
            ));
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let content_length: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    if content_length > MAX_BODY {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "body too large",
        ));
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Ok(Request {
        method,
        path,
        headers,
        body,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn respond(stream: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\
         Connection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn respond_json(stream: &mut TcpStream, status: &str, value: &Value) {
    match serde_json::to_vec(value) {
        Ok(bytes) => respond(stream, status, "application/json; charset=utf-8", &bytes),
        Err(e) => respond(
            stream,
            "500 Internal Server Error",
            "application/json",
            format!("{{\"error\":\"json: {e}\"}}").as_bytes(),
        ),
    }
}

fn handle_connection(mut stream: TcpStream, state: &AppState) -> std::io::Result<()> {
    let req = read_request(&mut stream)?;

    // ---- API routes (+ the native notification page) ---------------------
    if req.path.starts_with("/api/") || req.path == "/notify-popup" {
        if req.method == "POST" && !req.origin_allowed() {
            respond_json(
                &mut stream,
                "403 Forbidden",
                &json!({"error": "origin rejected"}),
            );
            return Ok(());
        }
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/status") => {
                let vault_count = zray_vault::list_quarantined().map(|v| v.len()).unwrap_or(0);
                let last = state.last_scan.lock().map(|g| g.clone()).unwrap_or(None);
                let status = json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "product": "Z-Ray",
                    "uptime_secs": state.started.elapsed().as_secs(),
                    "scans": state.scans.load(Ordering::Relaxed),
                    "vault_count": vault_count,
                    "wsc": zray_realtime::wsc::coexistence_summary(),
                    "last_scan": last,
                    "canary": zray_realtime::CANARY_NAME,
                });
                respond_json(&mut stream, "200 OK", &status);
            }
            ("POST", "/api/scan") => {
                let parsed: Value =
                    serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({"path": ""}));
                let path = parsed
                    .get("path")
                    .and_then(|p| p.as_str())
                    .unwrap_or("")
                    .to_string();
                if path.trim().is_empty() {
                    respond_json(
                        &mut stream,
                        "400 Bad Request",
                        &json!({"error": "missing path"}),
                    );
                    return Ok(());
                }
                let report = zray_cache::scan_with_cache(std::path::Path::new(&path));
                match report {
                    Ok(r) => {
                        state.scans.fetch_add(1, Ordering::Relaxed);
                        let value = serde_json::to_value(&r)
                            .unwrap_or_else(|e| json!({"error": e.to_string()}));
                        if let Ok(mut slot) = state.last_scan.lock() {
                            *slot = Some(json!({
                                "path": r.target_path.as_deref().map(|p| p.display().to_string()).unwrap_or_else(|| "<memory>".into()),
                                "verdict": r.verdict.label(),
                                "micros": r.scan_duration_microseconds,
                                "cached": r.served_from_cache,
                            }));
                        }
                        respond_json(&mut stream, "200 OK", &value);
                    }
                    Err(e) => respond_json(&mut stream, "200 OK", &json!({"error": e.to_string()})),
                }
            }
            ("POST", "/api/upload") => {
                let filename = req
                    .header("x-filename")
                    .map(percent_decode)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "dropped.bin".to_string());
                let report =
                    zray_engine::scan_bytes(Some(std::path::PathBuf::from(&filename)), &req.body);
                state.scans.fetch_add(1, Ordering::Relaxed);
                let value = serde_json::to_value(&report)
                    .unwrap_or_else(|e| json!({"error": e.to_string()}));
                if let Ok(mut slot) = state.last_scan.lock() {
                    *slot = Some(json!({
                        "path": filename,
                        "verdict": report.verdict.label(),
                        "micros": report.scan_duration_microseconds,
                        "cached": false,
                    }));
                }
                respond_json(&mut stream, "200 OK", &value);
            }
            ("GET", "/api/vault") => match zray_vault::list_quarantined() {
                Ok(items) => {
                    let value = serde_json::to_value(&items)
                        .unwrap_or_else(|e| json!({"error": e.to_string()}));
                    respond_json(&mut stream, "200 OK", &value);
                }
                Err(e) => respond_json(&mut stream, "200 OK", &json!({"error": e.to_string()})),
            },
            ("POST", "/api/vault/restore")
            | ("POST", "/api/vault/whitelist")
            | ("POST", "/api/vault/shred") => {
                let parsed: Value =
                    serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({"id": ""}));
                let id = parsed.get("id").and_then(|i| i.as_str()).unwrap_or("");
                if id.is_empty() {
                    respond_json(
                        &mut stream,
                        "400 Bad Request",
                        &json!({"error": "missing id"}),
                    );
                    return Ok(());
                }
                let result = if req.path.ends_with("restore") {
                    zray_vault::restore_file(id).map(|p| {
                        // Phase 5: restored files are re-whitelisted into the
                        // Windows Security exclusion bridge as well.
                        let text = p.display().to_string();
                        let _ = zray_realtime::wsc::sync_trust_path(&text, "restore");
                        text
                    })
                } else if req.path.ends_with("whitelist") {
                    zray_vault::whitelist_file(id).map(|h| format!("whitelisted {h}"))
                } else {
                    zray_vault::purge_file(id).map(|_| "shredded".to_string())
                };
                match result {
                    Ok(detail) => respond_json(
                        &mut stream,
                        "200 OK",
                        &json!({"ok": true, "detail": detail}),
                    ),
                    Err(e) => respond_json(
                        &mut stream,
                        "200 OK",
                        &json!({"ok": false, "error": e.to_string()}),
                    ),
                }
            }
            ("GET", "/notify-popup") => {
                respond(
                    &mut stream,
                    "200 OK",
                    "text/html; charset=utf-8",
                    native_chromium::NOTIFY_POPUP_HTML.as_bytes(),
                );
            }
            ("GET", "/api/notify/last") => {
                respond_json(&mut stream, "200 OK", &native_chromium::notify_last_json());
            }
            ("POST", "/api/notify/close") => {
                respond_json(
                    &mut stream,
                    "200 OK",
                    &native_chromium::close_notification(),
                );
            }
            ("POST", "/api/notify/action") => {
                let parsed: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
                let name = parsed.get("action").and_then(|a| a.as_str()).unwrap_or("");
                let context = parsed.get("context").and_then(|c| c.as_str()).unwrap_or("");
                use zray_realtime::custom_notify::CardAction;
                let mapped = match name {
                    "Quarantine" => Some(CardAction::Quarantine),
                    "AllowWhitelist" => Some(CardAction::AllowWhitelist),
                    "TrustOptimizer" => Some(CardAction::TrustOptimizer),
                    "UndoRegistryKey" => Some(CardAction::UndoRegistryKey),
                    "AllowInstall" => Some(CardAction::AllowInstall),
                    "UndoInstallerChanges" => Some(CardAction::UndoInstallerChanges),
                    "AbortInstaller" => Some(CardAction::AbortInstaller),
                    "OpenFull" => Some(CardAction::OpenFull),
                    "Shred" => Some(CardAction::Shred),
                    "RestoreAllow" => Some(CardAction::RestoreAllow),
                    "Quarantined" => Some(CardAction::Quarantined),
                    _ => None,
                };
                match mapped {
                    Some(action) => {
                        // Phase 5: Allow / Trust immediately bridge the card's
                        // file into Windows Security exclusions and return the
                        // spec confirmation badge.
                        let detail = match action {
                            CardAction::AllowWhitelist
                            | CardAction::TrustOptimizer
                            | CardAction::RestoreAllow => {
                                match zray_realtime::wsc::sync_action(action, context) {
                                    Some(entry) => match entry.error {
                                        None => {
                                            "Whitelisted in Z-Ray & Synced to Windows Security Exclusions"
                                                .to_string()
                                        }
                                        Some(e) => format!(
                                            "Whitelisted in Z-Ray — Windows Security sync failed: {e}"
                                        ),
                                    },
                                    None => "Whitelisted in Z-Ray".to_string(),
                                }
                            }
                            _ => String::new(),
                        };
                        zray_realtime::custom_notify::push_action(action, context);
                        if detail.is_empty() {
                            respond_json(&mut stream, "200 OK", &json!({ "ok": true }));
                        } else {
                            respond_json(
                                &mut stream,
                                "200 OK",
                                &json!({ "ok": true, "detail": detail }),
                            );
                        }
                    }
                    None => respond_json(
                        &mut stream,
                        "400 Bad Request",
                        &json!({ "ok": false, "error": format!("unknown action: {name}") }),
                    ),
                }
            }
            ("GET", "/api/registry/state") => {
                let snap = zray_realtime::registry_sentry::snapshot();
                let value = serde_json::to_value(&snap)
                    .unwrap_or_else(|e| json!({ "error": e.to_string() }));
                respond_json(&mut stream, "200 OK", &value);
            }
            ("GET", "/api/registry/events") => {
                let snap = zray_realtime::registry_sentry::snapshot();
                respond_json(&mut stream, "200 OK", &json!({ "events": snap.events }));
            }
            ("GET", "/api/registry/sessions") => {
                let snap = zray_realtime::registry_sentry::snapshot();
                respond_json(&mut stream, "200 OK", &json!({ "sessions": snap.sessions }));
            }
            ("POST", "/api/registry/revert") | ("POST", "/api/registry/trust") => {
                let parsed: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
                let id = parsed.get("id").and_then(|i| i.as_u64()).unwrap_or(0);
                let result = if req.path.ends_with("revert") {
                    zray_realtime::registry_sentry::revert(id)
                } else {
                    zray_realtime::registry_sentry::trust_event(id)
                };
                match result {
                    Ok(detail) => {
                        // Phase 5: trusting a registry/optimizer event also
                        // bridges its process into Windows Security exclusions.
                        if req.path.ends_with("trust") {
                            let _ = zray_realtime::wsc::sync_action(
                                zray_realtime::custom_notify::CardAction::TrustOptimizer,
                                &id.to_string(),
                            );
                        }
                        respond_json(
                            &mut stream,
                            "200 OK",
                            &json!({ "ok": true, "detail": detail }),
                        )
                    }
                    Err(e) => {
                        respond_json(&mut stream, "200 OK", &json!({ "ok": false, "error": e }))
                    }
                }
            }
            ("POST", "/api/registry/allow")
            | ("POST", "/api/registry/undo")
            | ("POST", "/api/registry/abort") => {
                let parsed: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
                let id = parsed.get("session").and_then(|i| i.as_u64()).unwrap_or(0);
                let result = if req.path.ends_with("allow") {
                    zray_realtime::registry_sentry::allow_installer(id)
                } else if req.path.ends_with("undo") {
                    zray_realtime::registry_sentry::undo_session(id)
                } else {
                    zray_realtime::registry_sentry::abort_installer(id)
                };
                match result {
                    Ok(detail) => respond_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "ok": true, "detail": detail }),
                    ),
                    Err(e) => {
                        respond_json(&mut stream, "200 OK", &json!({ "ok": false, "error": e }))
                    }
                }
            }
            ("POST", "/api/registry/simulate/optimizer") => {
                match zray_realtime::registry_sentry::simulate_optimizer_tweaks() {
                    Ok(v) => respond_json(&mut stream, "200 OK", &v),
                    Err(e) => {
                        respond_json(&mut stream, "200 OK", &json!({ "ok": false, "error": e }))
                    }
                }
            }
            ("POST", "/api/registry/simulate/installer") => {
                match zray_realtime::registry_sentry::simulate_installer() {
                    Ok(v) => respond_json(&mut stream, "200 OK", &v),
                    Err(e) => {
                        respond_json(&mut stream, "200 OK", &json!({ "ok": false, "error": e }))
                    }
                }
            }
            ("POST", "/api/registry/simulate/trojanized")
            | ("POST", "/api/registry/simulate/hijack") => {
                match zray_realtime::registry_sentry::simulate_hijack() {
                    Ok(v) => respond_json(&mut stream, "200 OK", &v),
                    Err(e) => {
                        respond_json(&mut stream, "200 OK", &json!({ "ok": false, "error": e }))
                    }
                }
            }
            ("GET", "/api/sentry") => {
                let snap = zray_realtime::registry_sentry::snapshot();
                let value = serde_json::to_value(&snap)
                    .unwrap_or_else(|e| json!({ "error": e.to_string() }));
                respond_json(&mut stream, "200 OK", &value);
            }
            ("GET", "/api/wsc/status") => {
                let report = zray_realtime::wsc::status();
                let value = serde_json::to_value(&report)
                    .unwrap_or_else(|e| json!({ "error": e.to_string() }));
                respond_json(&mut stream, "200 OK", &value);
            }
            ("POST", "/api/wsc/mode") => {
                let parsed: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
                let raw = parsed.get("mode").and_then(|m| m.as_str()).unwrap_or("");
                let mode = match raw {
                    "coexistence" | "coexistence_mode" | "smart" => {
                        Some(zray_realtime::wsc::SyncMode::CoexistenceMode)
                    }
                    "primary" | "primary_standalone" | "primary_standalone_mode" | "standalone" => {
                        Some(zray_realtime::wsc::SyncMode::PrimaryStandaloneMode)
                    }
                    _ => None,
                };
                match mode {
                    Some(mode) => match zray_realtime::wsc::set_mode(mode) {
                        Ok(report) => {
                            let value = serde_json::to_value(&report)
                                .unwrap_or_else(|e| json!({ "error": e.to_string() }));
                            respond_json(&mut stream, "200 OK", &value);
                        }
                        Err(e) => respond_json(
                            &mut stream,
                            "200 OK",
                            &json!({ "ok": false, "error": e.to_string() }),
                        ),
                    },
                    None => respond_json(
                        &mut stream,
                        "400 Bad Request",
                        &json!({ "ok": false, "error": format!("unknown mode: {raw}") }),
                    ),
                }
            }
            ("POST", "/api/wsc/exclude") => {
                let parsed: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
                let path = parsed.get("path").and_then(|p| p.as_str()).unwrap_or("");
                if path.trim().is_empty() {
                    respond_json(
                        &mut stream,
                        "400 Bad Request",
                        &json!({ "ok": false, "error": "missing path" }),
                    );
                    return Ok(());
                }
                let remove = parsed
                    .get("remove")
                    .and_then(|r| r.as_bool())
                    .unwrap_or(false);
                let outcome = if remove {
                    zray_realtime::wsc::remove_defender_exclusion(path)
                        .map(|detail| json!({ "ok": true, "detail": detail }))
                } else {
                    zray_realtime::wsc::sync_defender_exclusion(path).map(|entry| {
                        match &entry.error {
                            None => json!({
                                "ok": true,
                                "detail": "Whitelisted in Z-Ray & Synced to Windows Security Exclusions",
                                "exclusion": entry,
                            }),
                            Some(e) => json!({
                                "ok": false,
                                "error": format!("Windows Security sync failed: {e}"),
                                "exclusion": entry,
                            }),
                        }
                    })
                };
                match outcome {
                    Ok(value) => respond_json(&mut stream, "200 OK", &value),
                    Err(e) => respond_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "ok": false, "error": e.to_string() }),
                    ),
                }
            }
            ("POST", "/api/sentry/revert") => {
                let parsed: Value =
                    serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({ "id": 0 }));
                match parsed.get("id").and_then(|i| i.as_u64()) {
                    None => respond_json(
                        &mut stream,
                        "400 Bad Request",
                        &json!({ "error": "missing id" }),
                    ),
                    Some(id) => match zray_realtime::registry_sentry::revert(id) {
                        Ok(detail) => respond_json(
                            &mut stream,
                            "200 OK",
                            &json!({ "ok": true, "detail": detail }),
                        ),
                        Err(e) => {
                            respond_json(&mut stream, "200 OK", &json!({ "ok": false, "error": e }))
                        }
                    },
                }
            }
            ("POST", "/api/sentry/simulate") => {
                match zray_realtime::registry_sentry::simulate_optimizer_tweaks() {
                    Ok(v) => respond_json(&mut stream, "200 OK", &v),
                    Err(e) => {
                        respond_json(&mut stream, "200 OK", &json!({ "ok": false, "error": e }))
                    }
                }
            }
            ("POST", "/api/processes") => {
                #[derive(serde::Serialize)]
                struct Row {
                    pid: u32,
                    process_name: String,
                    image_path: Option<std::path::PathBuf>,
                    verdict: zray_engine::report::ThreatVerdict,
                    findings: Vec<String>,
                    scanned_files: usize,
                }
                let rows: Vec<Row> = zray_realtime::process::scan_running_processes()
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
                let value =
                    serde_json::to_value(&rows).unwrap_or_else(|e| json!({"error": e.to_string()}));
                respond_json(&mut stream, "200 OK", &value);
            }

            ("POST", "/api/scan/smart") => match crate::scanmode::start_smart() {
                Ok(job) => {
                    respond_json(&mut stream, "200 OK", &json!({"ok": true, "id": job.id()}))
                }
                Err(e) => respond_json(&mut stream, "200 OK", &json!({"ok": false, "error": e})),
            },
            ("POST", "/api/scan/all") => {
                let parsed: Value =
                    serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({"root": "/"}));
                let root = parsed
                    .get("root")
                    .and_then(|r| r.as_str())
                    .unwrap_or("/")
                    .to_string();
                match crate::scanmode::start_all(std::path::PathBuf::from(root)) {
                    Ok(job) => {
                        respond_json(&mut stream, "200 OK", &json!({"ok": true, "id": job.id()}))
                    }
                    Err(e) => {
                        respond_json(&mut stream, "200 OK", &json!({"ok": false, "error": e}))
                    }
                }
            }
            ("GET", "/api/scan/progress") => match crate::scanmode::progress() {
                Some(p) => {
                    let value =
                        serde_json::to_value(p).unwrap_or_else(|e| json!({"error": e.to_string()}));
                    respond_json(&mut stream, "200 OK", &value);
                }
                None => respond_json(&mut stream, "200 OK", &json!({"running": false})),
            },
            ("POST", "/api/scan/cancel") => respond_json(
                &mut stream,
                "200 OK",
                &json!({"ok": crate::scanmode::cancel()}),
            ),
            ("GET", "/api/update") => {
                let check = crate::updater::check();
                let value =
                    serde_json::to_value(check).unwrap_or_else(|e| json!({"error": e.to_string()}));
                respond_json(&mut stream, "200 OK", &value);
            }
            ("POST", "/api/update") => {
                let parsed: Value = serde_json::from_slice(&req.body)
                    .unwrap_or_else(|_| json!({"action": "check"}));
                let action = parsed
                    .get("action")
                    .and_then(|a| a.as_str())
                    .unwrap_or("check");
                match action {
                    "check" => {
                        let value = serde_json::to_value(crate::updater::check())
                            .unwrap_or_else(|e| json!({"error": e.to_string()}));
                        respond_json(&mut stream, "200 OK", &value);
                    }
                    "apply" => {
                        let _guard = state.update_lock.lock();
                        match crate::updater::apply() {
                            Ok(msg) => respond_json(
                                &mut stream,
                                "200 OK",
                                &json!({"ok": true, "message": msg}),
                            ),
                            Err(e) => respond_json(
                                &mut stream,
                                "200 OK",
                                &json!({"ok": false, "error": e}),
                            ),
                        }
                    }
                    other => respond_json(
                        &mut stream,
                        "400 Bad Request",
                        &json!({"error": format!("unknown action {other}")}),
                    ),
                }
            }
            _ => respond_json(
                &mut stream,
                "404 Not Found",
                &json!({"error": "unknown api"}),
            ),
        }
        return Ok(());
    }

    // ---- Brand assets: 512 PNG master / real ICO / vector logo ----------
    let route = req.path.split('?').next().unwrap_or(&req.path).to_string();
    if req.method == "GET" {
        match route.as_str() {
            "/icon.png" => {
                respond(&mut stream, "200 OK", "image/png", ICON_PNG);
                return Ok(());
            }
            "/favicon.ico" => {
                respond(&mut stream, "200 OK", "image/x-icon", ICON_ICO);
                return Ok(());
            }
            "/logo.svg" | "/favicon.svg" => {
                respond(&mut stream, "200 OK", "image/svg+xml", ICON_SVG);
                return Ok(());
            }
            _ => {}
        }
    }

    // ---- Dashboard page --------------------------------------------------
    if req.method == "GET" && (route == "/" || route == "/index.html") {
        respond(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            PAGE.as_bytes(),
        );
        return Ok(());
    }
    respond(&mut stream, "404 Not Found", "text/plain", b"not found");
    Ok(())
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// The dashboard (single embedded page)
// ---------------------------------------------------------------------------

static ICON_PNG: &[u8] = include_bytes!("../../../assets/zray.png");
static ICON_ICO: &[u8] = include_bytes!("../../../assets/zray.ico");
static ICON_SVG: &[u8] = include_bytes!("../../../assets/zray.svg");

static PAGE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Z-Ray — Z-Pulse Command Center</title>
<link rel="icon" type="image/png" sizes="512x512" href="/icon.png"/>
<link rel="icon" type="image/x-icon" sizes="any" href="/favicon.ico"/>
<link rel="icon" type="image/svg+xml" href="/logo.svg"/>
<style>
:root{--bg:#070A12;--panel:#0C1220;--line:#1B2540;--txt:#D7E1F5;--dim:#7C8DB0;
--accent:#00F5D4;--accent2:#00BBF9;--danger:#FF3B5C;--gold:#F5A623;--ok:#10B981}
*{box-sizing:border-box;margin:0;padding:0}
body{background:radial-gradient(1200px 700px at 80% -10%,#0E1A33 0%,var(--bg) 55%);
color:var(--txt);font:14px/1.45 "Segoe UI",system-ui,sans-serif;display:grid;
grid-template-columns:224px 1fr;min-height:100vh}
aside{background:rgba(9,13,24,.92);border-right:1px solid var(--line);padding:16px 12px;
position:sticky;top:0;height:100vh;display:flex;flex-direction:column;gap:14px}
.brand{display:flex;gap:10px;align-items:center}
.brand svg{width:38px;height:38px}
.brand b{display:block;font-size:16px;letter-spacing:.5px}
.brand span{font-size:11px;color:var(--accent)}
nav{display:flex;flex-direction:column;gap:4px}
nav button svg{width:15px;height:15px;stroke:currentColor;fill:none;
  stroke-width:2;stroke-linecap:round;stroke-linejoin:round;
  vertical-align:-3px;margin-right:7px}
nav button{background:none;border:1px solid transparent;color:var(--dim);text-align:left;
padding:9px 10px;border-radius:9px;cursor:pointer;font-size:13.5px}
nav button:hover{background:#101830;color:var(--txt)}
nav button.on{background:linear-gradient(90deg,rgba(0,245,212,.12),rgba(0,187,249,.06));
border-color:#1E3A5F;color:var(--accent)}
.sidefoot{margin-top:auto;font-size:11px;color:var(--dim);border-top:1px solid var(--line);padding-top:10px}
main{padding:0 26px 40px}
header{display:flex;align-items:center;gap:14px;padding:16px 0 14px;border-bottom:1px solid var(--line);
margin-bottom:18px;flex-wrap:wrap}
header .logo{width:44px;height:44px}
header h1{font-size:18px;font-weight:650}
header h1 span{color:var(--dim);font-weight:400;font-size:13px}
.pulse{display:flex;align-items:center;gap:7px;background:#0B1426;border:1px solid var(--line);
padding:5px 11px;border-radius:99px;font-size:12px;color:var(--accent)}
.pulse i{width:9px;height:9px;border-radius:50%;background:var(--accent);animation:zp 1.4s infinite}
.pulse.scan i{background:var(--accent2);animation:zp .5s infinite}
.pulse.alert i{background:var(--danger);animation:zp .3s infinite}
.pulse.paused i{background:#64748B;animation:none}
@keyframes zp{0%{box-shadow:0 0 0 0 rgba(0,245,212,.55)}70%{box-shadow:0 0 0 9px rgba(0,245,212,0)}100%{box-shadow:0 0 0 0 rgba(0,245,212,0)}}
.chips{margin-left:auto;display:flex;gap:8px;flex-wrap:wrap}
.chip{background:#0B1426;border:1px solid var(--line);border-radius:8px;padding:4px 9px;font-size:11.5px;color:var(--dim)}
.panel{display:none;animation:fade .18s ease}
.panel.on{display:block}
@keyframes fade{from{opacity:0;transform:translateY(3px)}to{opacity:1}}
h2{font-size:15px;margin-bottom:4px}
.sub{color:var(--dim);font-size:12.5px;margin-bottom:14px}
.grid{display:grid;gap:14px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px}
.drop{border:2px dashed #2C3856;border-radius:14px;padding:26px;text-align:center;color:var(--dim);
transition:.15s;cursor:pointer}
.drop.hot{border-color:var(--accent);color:var(--accent);background:rgba(0,245,212,.05)}
.row{display:flex;gap:8px;margin-top:12px;flex-wrap:wrap}
input,textarea{background:#0A1020;border:1px solid var(--line);color:var(--txt);border-radius:9px;
padding:9px 11px;font:13px inherit;min-width:0}
input:focus,textarea:focus{outline:none;border-color:#24507A}
textarea{width:100%;min-height:150px;font-family:ui-monospace,monospace;font-size:12px}
button{background:linear-gradient(135deg,#083B44,#0A4A66);border:1px solid #17556A;color:#B9FFF4;
border-radius:9px;padding:9px 14px;cursor:pointer;font-size:13px}
button:hover{border-color:var(--accent);color:#fff}
button.ghost{background:#0C1526;border-color:var(--line);color:var(--dim)}
button.danger{background:#3A1020;border-color:#7A2038;color:#FFB3C0}
button:disabled{opacity:.5;cursor:not-allowed}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-top:14px}
.stat{background:#0A1020;border:1px solid var(--line);border-radius:10px;padding:10px}
.stat b{display:block;font-size:17px;color:var(--accent)}
.stat span{font-size:11px;color:var(--dim)}
.bar{height:14px;background:#0A1020;border:1px solid var(--line);border-radius:99px;overflow:hidden;position:relative}
.bar i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--accent),var(--accent2));
transition:width .3s}
.bar em{position:absolute;inset:0;text-align:center;font-size:10px;line-height:14px;color:#DFF9FF;font-style:normal}
.findings{margin-top:10px;font-size:12.5px;color:#FFC9D4;white-space:pre-wrap;word-break:break-word}
.result{margin-top:14px;background:#0A1020;border:1px solid var(--line);border-radius:12px;padding:14px;
white-space:pre-wrap;word-break:break-word;font-size:12.5px;max-height:420px;overflow:auto}
.v{font-weight:700}
.v.MaliciousThreat{color:var(--danger)}.v.SuspiciousPacked{color:#FF7A93}
.v.NoticeUnlicensedApp,.v.NoticeSystemOptimizer{color:var(--gold)}
.v.Clean,.v.CleanOpenSource{color:var(--ok)}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
th{color:var(--dim);font-weight:600;font-size:11.5px}
pre{background:#0A1020;border:1px solid var(--line);border-radius:10px;padding:12px;overflow:auto;
font-size:12px;white-space:pre-wrap;word-break:break-word}
.muted{color:var(--dim)}
.ok{color:var(--ok)}.err{color:var(--danger)}
</style>
</head>
<body>
<aside>
  <div class="brand">
    <img src="/icon.png" alt="" width="38" height="38"/>
    <div><b>Z-Ray</b><span>Z-Pulse Shield</span></div>
  </div>
  <nav id="nav">
    <button data-p="overview" class="on"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 11 12 4l8 7v8a1.5 1.5 0 0 1-1.5 1.5H14v-6h-4v6H5.5A1.5 1.5 0 0 1 4 19z"/></svg>Overview</button>
    <button data-p="smart"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M13 2 5 13.5h6L10.5 22 19 10.5h-6z"/></svg>Smart Scan</button>
    <button data-p="all"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3.5 9h17M3.5 15h17M12 3c2.8 2.6 2.8 15.4 0 18M12 3c-2.8 2.6-2.8 15.4 0 18"/></svg>All Scan</button>
    <button data-p="vault"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3.5" y="4.5" width="17" height="15" rx="2"/><circle cx="12" cy="12" r="3.5"/><path d="M12 8.5V6M12 18v-2.5M8.5 12H6M18 12h-2.5"/></svg>Quarantine Vault</button>
    <button data-p="sentry"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7.5 12 3l8 4.5v9L12 21l-8-4.5z"/><path d="M4 7.5 12 12l8-4.5M12 12v9"/></svg>Installer &amp; Registry Sentry</button>
    <button data-p="procs"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="1.5"/><path d="M10 2.5v4M14 2.5v4M10 17.5v4M14 17.5v4M2.5 10h4M2.5 14h4M17.5 10h4M17.5 14h4"/></svg>Process Inspector</button>
    <button data-p="update"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5v11m0 0 4-4m-4 4-4-4M4.5 20h15"/></svg>Updater &amp; Rules</button>
    <button data-p="wsc"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>Security Sync</button>
  </nav>
  <div class="sidefoot" id="sidefoot">Z-Ray · by Team Z-Lag<br/>Zero Lag. Zero False Positives.</div>
</aside>
<main>
<header>
  <img class="logo" src="/icon.png" alt="Z-Ray" width="44" height="44"/>
  <h1>Z-Ray <span>· Cyber Command Center</span></h1>
  <div class="pulse" id="pulse"><i></i><span id="pulseTxt">Z-Pulse: idle</span></div>
  <div class="chips">
    <span class="chip" id="uptime">up —</span>
    <span class="chip" id="scans">0 scans</span>
    <span class="chip" id="wsc">WSC —</span>
    <span class="chip" id="canary">canary —</span>
    <span class="chip" id="ver">v—</span>
  </div>
</header>

<!-- ======================= OVERVIEW ======================= -->
<section class="panel on" id="p-overview">
  <h2>Overview — drag &amp; drop X-Ray</h2>
  <div class="sub">Drop any file (archives are X-Rayed entry-by-entry in RAM) or type a path.</div>
  <div class="card">
    <div class="drop" id="drop">drag &amp; drop any file here — .zip / .7z / .rar / .tar.gz are opened in RAM</div>
    <div class="row">
      <input id="path" placeholder="/path/to/file-or-folder  (Enter to scan)" style="flex:1"/>
      <button onclick="scanPath()">⚡ Scan</button>
    </div>
    <div id="result"></div>
  </div>
  <div class="stats">
    <div class="stat"><b id="sScans">0</b><span>scans served</span></div>
    <div class="stat"><b id="sLast">—</b><span>last verdict</span></div>
    <div class="stat"><b id="sVault">0</b><span>quarantined</span></div>
    <div class="stat"><b id="sRules">0</b><span>community rules</span></div>
  </div>
</section>

<!-- ======================= SMART SCAN ======================= -->
<section class="panel" id="p-smart">
  <h2>⚡ Smart Scan</h2>
  <div class="sub">Stage 1: live process &amp; memory-hollowing sweep · Stage 2: startup/persistence
    (Run keys, Startup folders, scheduled tasks/cron) · Stage 3: high-risk drop zones
    (Downloads, Desktop, TEMP, local bins — archives X-Rayed inside).</div>
  <div class="card">
    <div class="row" style="margin-top:0">
      <button id="btnSmart" onclick="startScan('smart')">▶ Run Smart Scan</button>
      <button class="danger" onclick="cancelScan()">✕ Cancel</button>
    </div>
    <div class="stats">
      <div class="stat"><b class="js-files">0</b><span>files scanned</span></div>
      <div class="stat"><b class="js-fps">0/s</b><span>files per second</span></div>
      <div class="stat"><b class="js-cache">0</b><span>cache hits (47µs skips)</span></div>
      <div class="stat"><b class="js-threats">0</b><span>threats</span></div>
      <div class="stat"><b class="js-notices">0</b><span>notices</span></div>
      <div class="stat"><b class="js-elapsed">0s</b><span>elapsed</span></div>
    </div>
    <div class="row"><div class="bar" style="flex:1"><i class="js-bar"></i><em class="js-pct">0%</em></div></div>
    <div class="sub" style="margin:8px 0 0"><span class="js-stage">idle</span> · <span class="js-cur">—</span></div>
    <div class="findings js-findings"></div>
  </div>
</section>

<!-- ======================= ALL SCAN ======================= -->
<section class="panel" id="p-all">
  <h2>🌐 All Scan</h2>
  <div class="sub">Full recursive sweep with bounded parallelism, virtual-fs skipping
    (/proc /sys /dev /run), cache-backed instant re-scans, and in-RAM archive X-Ray.</div>
  <div class="card">
    <div class="row" style="margin-top:0">
      <input id="allRoot" value="/" style="flex:1" placeholder="root path (e.g. C:\ or /home)"/>
      <button id="btnAll" onclick="startScan('all')">▶ Run All Scan</button>
      <button class="danger" onclick="cancelScan()">✕ Cancel</button>
    </div>
    <div class="stats">
      <div class="stat"><b class="js-files">0</b><span>files scanned</span></div>
      <div class="stat"><b class="js-fps">0/s</b><span>files per second</span></div>
      <div class="stat"><b class="js-cache">0</b><span>cache hits</span></div>
      <div class="stat"><b class="js-threats">0</b><span>threats</span></div>
      <div class="stat"><b class="js-notices">0</b><span>notices</span></div>
      <div class="stat"><b class="js-elapsed">0s</b><span>elapsed</span></div>
    </div>
    <div class="row"><div class="bar" style="flex:1"><i class="js-bar"></i><em class="js-pct">0%</em></div></div>
    <div class="sub" style="margin:8px 0 0"><span class="js-stage">idle</span> · <span class="js-cur">—</span></div>
    <div class="findings js-findings"></div>
  </div>
</section>

<!-- ======================= VAULT ======================= -->
<section class="panel" id="p-vault">
  <h2>🗄 Quarantine Vault</h2>
  <div class="sub">Isolated files are moved to the ZRay vault — restore &amp; whitelist brings them
    back without ever being re-flagged.</div>
  <div class="card">
    <div class="row" style="margin-top:0">
      <button onclick="bulkRestore()">↩ Restore selected</button>
      <button class="danger" onclick="bulkDelete()">🗑 Delete selected</button>
      <span class="sub" id="vMsg" style="margin:0"></span>
    </div>
    <table id="vaultTable" style="margin-top:10px"><thead><tr>
      <th title="select all"><input type="checkbox" id="vAll" onchange="vaultAll(this)"/></th>
      <th>ID</th><th>Original path</th><th>Reason</th><th></th></tr></thead>
      <tbody><tr><td colspan="5" class="muted">loading…</td></tr></tbody></table>
  </div>
</section>

<!-- ======================= PROCESSES ======================= -->
<section class="panel" id="p-procs">
  <h2>🧠 Process Inspector</h2>
  <div class="sub">Every running process and loaded module, audited against the True-Cause matrix.</div>
  <div class="card">
    <div class="row" style="margin-top:0"><button onclick="scanProcs()">↻ Re-audit processes</button></div>
    <table id="procTable" style="margin-top:10px"><thead><tr><th>PID</th><th>Name</th><th>Path</th><th>Verdict</th><th>Findings</th></tr></thead>
      <tbody><tr><td colspan="5" class="muted">press re-audit</td></tr></tbody></table>
  </div>
</section>

<!-- ======================= UPDATE ======================= -->
<section class="panel" id="p-update">
  <h2>⬆ Dual Auto-Updater</h2>
  <div class="sub">GitHub release binary — SHA-256 verified, atomic swap,
    zero restart.</div>
  <div class="grid" style="grid-template-columns:1fr">
    <div class="card">
      <h2 style="font-size:13.5px">Engine binary</h2>
      <div class="stats" style="grid-template-columns:1fr 1fr">
        <div class="stat"><b id="uCur">—</b><span>installed</span></div>
        <div class="stat"><b id="uLatest">—</b><span>latest release</span></div>
      </div>
      <div class="sub" style="margin-top:8px" id="uAsset">asset —</div>
      <div class="sub" id="uErr"></div>
      <div class="row" style="margin-top:0">
        <button onclick="upd('check')">↻ Check now</button>
        <button onclick="upd('apply')">⬇ Download &amp; verify (SHA-256)</button>
      </div>
      <div class="sub" id="uMsg" style="margin-top:8px"></div>
    </div>
  </div>
</section>

<!-- ======================= INSTALLER & REGISTRY SENTRY ======================= -->
<section class="panel" id="p-sentry">
  <h2>📦 Registry &amp; Installer Sentry</h2>
  <div class="sub">Live chronological registry translation stream — every write classified
    (🟢 startup · 🟡 license patch · 🔵 optimizer tweak · 🔴 hostile hijack) with one-click
    revert, installer lifecycle sessions, and the native Chromium notification preview.</div>
  <div class="card">
    <div class="row" style="margin-top:0">
      <button onclick="regSim('optimizer')">Simulate Optimizer Tweaks</button>
      <button onclick="regSim('installer')">Simulate Installer</button>
      <button onclick="regSim('trojanized')">Simulate Trojanized Optimizer</button>
      <button onclick="openNotifyPreview()">Open /notify-popup Preview</button>
      <span class="sub" id="seMsg" style="margin:0"></span>
    </div>
    <div class="sub" id="seSummary" style="margin-top:8px"></div>
    <table id="seTable" style="margin-top:10px"><thead><tr>
      <th>When</th><th>Badge</th><th>Process</th><th>Key / value</th><th>Change</th>
      <th>Translation</th><th></th></tr></thead>
      <tbody><tr><td colspan="7" class="muted">no registry activity yet — press simulate</td></tr></tbody></table>
  </div>
</section>

<section class="panel" id="p-wsc">
  <h2>🛡️ Windows Security Sync</h2>
  <div class="sub">Two-way bridge to Microsoft Windows Security — Malwarebytes-style coexistence: Z-Ray's trusted files are synced into Official Windows Defender Exclusions so Defender never false-deletes a crack, mod, or optimizer you trusted.</div>
  <div class="card">
    <div class="row" style="margin-top:0">
      <b id="wscLine" style="color:var(--ok)">—</b>
      <span class="sp"></span>
      <button class="mini" onclick="loadWsc()">↻ Refresh</button>
    </div>
    <div class="sub" id="wscDetail" style="margin-top:4px">—</div>
    <div class="row" style="margin-top:8px">
      <button class="mini on" id="wscModeC" style="min-height:38px" onclick="setWscMode('coexistence')">🤝 Smart Coexistence Mode</button>
      <button class="mini" id="wscModeP" style="min-height:38px" onclick="setWscMode('primary')">⚡ Primary Standalone Mode</button>
    </div>
    <div class="sub" id="wscNote" style="margin-top:4px"></div>
    <div id="wscAvs" style="margin-top:8px"></div>
  </div>
  <div class="card">
    <div class="row" style="margin-top:0">
      <b>Windows Defender Exclusions</b>
      <span class="sp"></span>
      <input id="wscPath" style="flex:1;min-width:180px" placeholder="C:\path\to\trusted-file.exe">
      <button class="mini" onclick="wscExclude()">+ Sync</button>
    </div>
    <div id="wscExcl" class="sub" style="margin-top:4px">—</div>
  </div>
</section>

<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function jget(u){const r=await fetch(u);return r.json();}
async function jpost(u,body,headers){const r=await fetch(u,{method:'POST',
  headers:Object.assign({'Content-Type':'application/json'},headers||{}),
  body:body===undefined?'{}':(typeof body==='string'?body:JSON.stringify(body))});
  return r.json();}

/* ---------- navigation ---------- */
document.getElementById('nav').addEventListener('click',e=>{
  const b=e.target.closest('button'); if(!b) return;
  document.querySelectorAll('nav button').forEach(x=>x.classList.remove('on'));
  b.classList.add('on');
  document.querySelectorAll('.panel').forEach(p=>p.classList.remove('on'));
  $('p-'+b.dataset.p).classList.add('on');
  if(b.dataset.p==='vault')loadVault();
  if(b.dataset.p==='sentry')loadSentry();
  if(b.dataset.p==='update')loadUpdate();
  if(b.dataset.p==='wsc')loadWsc();
});

/* ---------- status / Z-Pulse ---------- */
function setPulse(mode,txt){const p=$('pulse');p.className='pulse'+(mode?' '+mode:'');
  $('pulseTxt').textContent=txt;}
async function refresh(){
  const s=await jget('/api/status');
  $('uptime').textContent='up '+s.uptime_secs+'s';
  $('scans').textContent=s.scans+' scans';
  $('sScans').textContent=s.scans;
  $('wsc').textContent='Security Center: '+s.wsc;
  $('canary').textContent='canary: '+s.canary;
  $('ver').textContent='v'+s.version;
  $('sidefoot').innerHTML='Z-Ray v'+s.version+' · by Team Z-Lag<br/>Zero Lag. Zero False Positives.';
  if(s.last_scan){$('sLast').textContent=s.last_scan.verdict;
    $('sLast').className='v '+s.last_scan.verdict;}
  const pr=await jget('/api/scan/progress');
  if(pr&&pr.running){renderProgress(pr);
    setPulse(pr.mode==='smart'?'scan':'scan','Z-Pulse: scanning '+pr.mode+' — '+Math.round(pr.percent)+'%');}
  $('sVault').textContent=(await jget('/api/vault')).length;
  loadVault();loadSentry();}

/* ---------- single-path scan + drag&drop ---------- */
function renderReport(r){
  if(r.error){$('result').innerHTML='<div class="result err">'+esc(r.error)+'</div>';return;}
  const lines=[];
  lines.push('target    : '+(r.target_path||'<memory>'));
  lines.push('verdict   : <span class="v '+r.verdict+'">'+esc(r.verdict)+'</span>');
  lines.push('cause     : '+esc(r.exact_cause_summary));
  if(r.detected_behaviors&&r.detected_behaviors.length){
    lines.push('behaviors :');r.detected_behaviors.forEach(b=>lines.push('  • '+esc(b)));}
  if(r.network_indicators&&r.network_indicators.length){
    lines.push('network   : '+r.network_indicators.map(esc).join(', '));}
  if(r.archive_metadata){
    lines.push('archive   : '+esc(r.archive_metadata.format)+' · '+
      r.archive_metadata.entries.length+' entries'+
      (r.archive_metadata.bomb_detected?' · BOMB SHIELD':''));
    (r.archive_metadata.entries||[]).forEach(e=>{
      lines.push('  → '+esc(e.name)+' ['+esc(e.verdict)+'] '+esc(e.cause));});}
  lines.push('hash      : '+(r.blake3_hash||'').slice(0,32)+'…');
  lines.push('scanned in : '+r.scan_duration_microseconds+'µs'+
    (r.served_from_cache?' (cache hit ✓)':''));
  $('result').innerHTML='<div class="result">'+lines.join('\n')+'</div>';}
async function scanPath(){
  const p=$('path').value.trim(); if(!p){return;}
  $('result').innerHTML='<div class="result muted">X-Raying '+esc(p)+' …</div>';
  renderReport(await jpost('/api/scan',{path:p}));}
async function upload(name,bytes){
  $('result').innerHTML='<div class="result muted">scanning dropped file…</div>';
  const r=await fetch('/api/upload',{method:'POST',
    headers:{'Content-Type':'application/octet-stream','x-filename':encodeURIComponent(name)},
    body:bytes});
  renderReport(await r.json());}
const drop=$('drop');
drop.addEventListener('dragover',e=>{e.preventDefault();drop.classList.add('hot');});
drop.addEventListener('dragleave',()=>drop.classList.remove('hot'));
drop.addEventListener('drop',async e=>{e.preventDefault();drop.classList.remove('hot');
  const f=e.dataTransfer.files[0]; if(!f)return;
  upload(f.name,await f.arrayBuffer());});
$('path').addEventListener('keydown',e=>{if(e.key==='Enter')scanPath();});

/* ---------- smart / all scans + live progress ---------- */
async function startScan(kind){
  const body=kind==='all'?{root:$('allRoot').value.trim()||'/'}:{};
  const r=await jpost('/api/scan/'+kind,body);
  if(!r.ok){alert('cannot start: '+r.error);return;}
  document.querySelectorAll('.js-findings').forEach(e=>e.textContent='');
  setPulse('scan','Z-Pulse: scanning '+kind+'…');
  pollProgress();}
let pollTimer=null;
async function pollProgress(){
  if(pollTimer)return;
  const tick=async()=>{
    const p=await jget('/api/scan/progress');
    if(p&&p.running){renderProgress(p);
      setPulse('scan','Z-Pulse: '+p.stage+' — '+Math.round(p.percent)+'%');}
    else{clearInterval(pollTimer);pollTimer=null;
      if(p&&p.id){renderProgress(Object.assign({},p,{running:false}));
        setPulse('','Z-Pulse: idle');refresh();}
      else setPulse('','Z-Pulse: idle');}};
  pollTimer=setInterval(tick,700); tick();}
function renderProgress(p){
  document.querySelectorAll('.js-files').forEach(e=>e.textContent=p.files_scanned);
  document.querySelectorAll('.js-fps').forEach(e=>e.textContent=Math.round(p.files_per_sec)+'/s');
  document.querySelectorAll('.js-cache').forEach(e=>e.textContent=p.cache_hits);
  document.querySelectorAll('.js-threats').forEach(e=>e.textContent=p.threats_found);
  document.querySelectorAll('.js-notices').forEach(e=>e.textContent=p.notices_found);
  document.querySelectorAll('.js-elapsed').forEach(e=>e.textContent=p.elapsed_secs.toFixed(1)+'s');
  document.querySelectorAll('.js-bar').forEach(e=>e.style.width=p.percent.toFixed(1)+'%');
  document.querySelectorAll('.js-pct').forEach(e=>e.textContent=p.percent.toFixed(1)+'%');
  document.querySelectorAll('.js-stage').forEach(e=>e.textContent=p.stage+(p.running?'':' · done'));
  document.querySelectorAll('.js-cur').forEach(e=>e.textContent=p.current_path||'—');
  document.querySelectorAll('.js-findings').forEach(e=>{
    e.textContent=(p.findings||[]).join('\n');});}
async function cancelScan(){await jpost('/api/scan/cancel',{});}

/* ---------- vault ---------- */
let vaultItems=[],vaultDetailId=null;
async function loadVault(){
  const v=await jget('/api/vault');
  if(!Array.isArray(v))return;
  vaultItems=v;renderVault();}
function renderVault(){
  const tb=$('vaultTable').querySelector('tbody');
  const all=$('vAll'); if(all)all.checked=false;
  if(!vaultItems.length){tb.innerHTML='<tr><td colspan="5" class="muted">vault is empty — nothing quarantined</td></tr>';
    $('vMsg').textContent='';return;}
  let html='';
  vaultItems.forEach(it=>{
    const id=it.quarantine_id,v=esc(it.detection_verdict||'—');
    html+='<tr><td><input type="checkbox" class="vChk" value="'+esc(id)+'" onchange="vaultCount()"/></td>'+
      '<td>'+esc(id)+'</td><td>'+esc(it.original_path)+'</td>'+
      '<td><span class="v '+v+'">'+v+'</span> '+esc(it.plain_text_reason||'—')+'</td><td>'+
      '<button class="mini ghost" onclick="restore(\''+esc(id)+'\')">Restore</button> '+
      '<button class="mini ghost" onclick="whitelist(\''+esc(id)+'\')">Whitelist</button> '+
      '<button class="mini danger" onclick="shred(\''+esc(id)+'\')">Delete</button> '+
      '<button class="mini ghost" onclick="vaultDetail(\''+esc(id)+'\')">Details</button></td></tr>';
    if(vaultDetailId===id){
      html+='<tr><td colspan="5"><div class="result">'+[
        'verdict   : <span class="v '+v+'">'+v+'</span>',
        'cause     : '+esc(it.plain_text_reason||'—'),
        'when      : '+esc(it.timestamp||'—'),
        'hash      : '+esc(it.file_hash||'—'),
        'size      : '+(it.file_size_bytes!=null?it.file_size_bytes+' bytes':'—'),
        'file name : '+esc(it.file_name||'—'),
        'target    : '+esc(it.original_path)
      ].join('\n')+'</div></td></tr>';}
  });
  tb.innerHTML=html;
  $('vMsg').textContent='';}
function vaultDetail(id){vaultDetailId=(vaultDetailId===id?null:id);renderVault();}
async function restore(id){
  const r=await jpost('/api/vault/restore',{id});
  alert(r.ok?('restored: '+r.detail):('failed: '+(r.error||'')));
  loadVault();refresh();}
async function whitelist(id){
  const r=await jpost('/api/vault/whitelist',{id});
  alert(r.ok?('whitelisted — future scans skip it (still in vault)'):('failed: '+(r.error||'')));
  loadVault();}
async function shred(id){
  if(!confirm('Permanently shred this quarantined file?'))return;
  const r=await jpost('/api/vault/shred',{id});
  alert(r.ok?'shredded':('failed: '+(r.error||'')));
  loadVault();refresh();}
function vaultIds(){return Array.from(document.querySelectorAll('.vChk:checked')).map(c=>c.value);}
function vaultCount(){const n=vaultIds().length;$('vMsg').textContent=n?(n+' selected'):'';}
function vaultAll(cb){document.querySelectorAll('.vChk').forEach(c=>c.checked=cb.checked);vaultCount();}
async function bulkRestore(){
  const ids=vaultIds();
  if(!ids.length){$('vMsg').textContent='nothing selected';return;}
  let ok=0;for(const id of ids){const r=await jpost('/api/vault/restore',{id});if(r.ok)ok++;}
  $('vMsg').textContent='restored '+ok+'/'+ids.length;
  loadVault();refresh();}
async function bulkDelete(){
  const ids=vaultIds();
  if(!ids.length){$('vMsg').textContent='nothing selected';return;}
  if(!confirm('Permanently delete (shred) '+ids.length+' quarantined file(s)?'))return;
  let ok=0;for(const id of ids){const r=await jpost('/api/vault/shred',{id});if(r.ok)ok++;}
  $('vMsg').textContent='deleted '+ok+'/'+ids.length;
  loadVault();refresh();}

/* ---------- processes ---------- */
async function scanProcs(){
  const rows=await jpost('/api/processes',{});
  const tb=$('procTable').querySelector('tbody');
  if(!Array.isArray(rows)){tb.innerHTML='<tr><td colspan="5" class="err">error</td></tr>';return;}
  tb.innerHTML=rows.map(r=>'<tr><td>'+r.pid+'</td><td>'+esc(r.process_name)+'</td><td>'+
    esc(r.image_path||'—')+'</td><td class="v '+r.verdict+'">'+esc(r.verdict)+'</td><td>'+
    esc((r.findings||[]).join('; ')||'—')+'</td></tr>').join('')||
    '<tr><td colspan="5" class="muted">no processes readable</td></tr>';}

/* ---------- windows security sync ---------- */
let WSC_EXCL=[];
async function loadWsc(){
  const s=await jget('/api/wsc/status');
  $('wscLine').textContent=s.status_line||'—';
  const coex=String(s.mode||'').startsWith('coexistence');
  $('wscModeC').classList.toggle('on',coex);
  $('wscModeP').classList.toggle('on',!coex);
  $('wscNote').textContent=s.mode_note?String(s.mode_note):'';
  const d=s.defender||{};
  let line='Defender: ';
  if(!d.available)line+='unavailable'+(d.error?' · '+d.error:'');
  else{
    line+=(d.realtime_protection===true?'🟢 real-time on':d.realtime_protection===false?'🔴 real-time off':'real-time n/a');
    if(d.tamper_protection!==null&&d.tamper_protection!==undefined)line+=d.tamper_protection?' · tamper protected':' · tamper off';
    if(d.engine_version)line+=' · engine '+d.engine_version;
    if(d.signature_version)line+=' · sig '+d.signature_version;
    if(d.error)line+=' · '+d.error;
  }
  line+=s.amsi_ok?' · 🟢 AMSI provider ready':' · AMSI: n/a';
  if(s.simulated)line='🟡 simulated (non-Windows) — '+line;
  $('wscDetail').textContent=line;
  const avs=(s.av_products||[]).map(p=>{
    const hex='0x'+((p.product_state>>>0).toString(16));
    const on=(p.product_state&0x1000)!==0,defs=(p.product_state&1)===0;
    let txt=hex+' · '+(on?'running':'disabled')+' · '+(defs?'definitions current':'definitions out of date');
    if(p.display_name==='Z-Ray AV')txt+=' · Z-Ray provider active';
    return '<div class="row" style="padding:3px 0">🛡️ <b>'+esc(p.display_name)+'</b><span class="sp"></span><span class="mono sub">'+esc(txt)+'</span></div>';
  }).join('');
  $('wscAvs').innerHTML=avs||'<span class="sub">no antivirus products reported</span>';
  WSC_EXCL=(s.exclusions||[]).map(e=>e.path);
  $('wscExcl').innerHTML=WSC_EXCL.length?WSC_EXCL.map((p,i)=>{
    const e=(s.exclusions||[])[i];
    const when=e.synced_at?new Date(e.synced_at*1000).toLocaleString():'';
    let badge;
    if(e.applied)badge='<span style="color:var(--ok)">🟢 in Defender</span>';
    else if(e.error)badge='<span style="color:var(--bad)">🔴 '+esc(e.error)+'</span>';
    else badge='<span style="color:var(--warn)">🟡 recorded'+(s.simulated?' (simulated)':'')+'</span>';
    return '<div class="row" style="padding:3px 0"><span class="mono" style="flex:1;word-break:break-all">'+esc(p)+'</span><span class="sub">'+esc(e.source)+' · '+esc(when)+'</span>'+badge+' <button class="mini" onclick="wscRemove('+i+')">remove</button></div>';
  }).join(''):'<span class="sub">no files synced yet — Allow/Trust a card, restore from the vault, or add a path above</span>';
}
async function setWscMode(m){
  const r=await jpost('/api/wsc/mode',{mode:m});
  if(r&&r.error)alert(r.error);
  loadWsc();
}
async function wscExclude(){
  const input=$('wscPath');const path=(input.value||'').trim();
  if(!path)return;
  const r=await jpost('/api/wsc/exclude',{path:path});
  if(r&&r.ok)input.value='';
  alert(r?(r.detail||r.error||'done'):'sync failed');
  loadWsc();
}
async function wscRemove(i){
  const p=WSC_EXCL[i];if(!p)return;
  const r=await jpost('/api/wsc/exclude',{path:p,remove:true});
  if(r&&r.error)alert(r.error);
  loadWsc();
}

/* ---------- updater & rules ---------- */
async function loadUpdate(){
  const c=await jget('/api/update');
  $('uCur').textContent=c.current;
  $('uLatest').textContent=c.latest||'—';
  $('uAsset').textContent='asset '+(c.asset||'—')+' · repo '+c.repo;
  $('uErr').textContent=c.error?('note: '+c.error):'';
  $('uErr').className='sub '+(c.error?'err':'');}
async function upd(action){
  $('uMsg').textContent=action==='apply'?'downloading, SHA-256 verifying, swapping…':'checking…';
  const r=await jpost('/api/update',{action});
  if(action==='check'){loadUpdate();
    $('uMsg').textContent=r.update_available?('update available: '+r.latest):
      (r.error?('note: '+r.error):'up to date ✓');}
  else{$('uMsg').textContent=r.ok?('\u2705 '+r.message):('failed: '+r.error);
    if(r.ok)loadUpdate();}}
/* ---------- installer & registry sentry ---------- */
const SE_BADGE={startup:['🟢','startup'],license:['🟡','license'],
  optimizer:['🔵','optimizer'],hostile:['🔴','hostile'],other:['⚪','other']};
async function loadSentry(){
  const s=await jget('/api/registry/state');
  if(!s||!Array.isArray(s.events))return;
  const tb=$('seTable').querySelector('tbody');
  const sum=$('seSummary');
  if(s.sessions&&s.sessions.length){
    const a=s.sessions[0];
    sum.innerHTML='🧰 session #'+a.id+' · '+esc(a.process_path)+
      ' <span class="sub">(pid '+a.pid+')</span> — '+
      (a.event_ids?a.event_ids.length:0)+' registry change(s), '+
      (a.files?a.files.length:0)+' file(s) · state: '+esc(a.state);
  } else sum.textContent='';
  if(!s.events.length){
    tb.innerHTML='<tr><td colspan="7" class="muted">no registry activity yet — press simulate</td></tr>';return;}
  let html='';
  s.events.forEach(e=>{
    const b=SE_BADGE[e.explanation.badge]||SE_BADGE.other;
    const when=new Date(e.timestamp_ms).toLocaleTimeString();
    const kv=esc(e.key_path)+(e.value_name?('\\'+esc(e.value_name)):'');
    const ch=esc(e.old_data||'∅')+' → '+esc(e.new_data||'∅');
    const rev=e.reverted?'<span class="sub">reverted'+(e.auto_blocked?' · auto-blocked':'')+'</span>':
      '<button class="mini ghost" onclick="sentryRevert('+e.id+')">↩ Revert</button>';
    html+='<tr><td>'+when+'</td><td>'+b[0]+' <span class="sub">'+b[1]+'</span></td>'+
      '<td>'+esc(e.process_path)+(e.pid?' <span class="sub">pid '+e.pid+'</span>':'')+'</td>'+
      '<td style="word-break:break-all">'+kv+'</td><td>'+ch+'</td>'+
      '<td>'+esc(e.explanation.summary)+'</td><td>'+rev+'</td></tr>';
  });
  tb.innerHTML=html;
  $('seMsg').textContent='';}
async function sentryRevert(id){
  const r=await jpost('/api/registry/revert',{id});
  $('seMsg').textContent=r.ok?('✓ '+r.detail):('revert failed: '+(r.error||''));
  loadSentry();}
async function regSim(kind){
  $('seMsg').textContent='simulating '+kind+'…';
  const r=await jpost('/api/registry/simulate/'+kind);
  $('seMsg').textContent=r.ok?(('✓ '+(r.summary||('simulated '+kind+' — '+
    (r.events?r.events.length:0)+' event(s)')))):('simulate failed: '+(r.error||''));
  loadSentry();}
function openNotifyPreview(){window.open('/notify-popup','zray-notify');}

/* ---------- deep X-Ray link (?file=) ---------- */
(function(){
  const f=new URLSearchParams(location.search).get('file');
  if(f){$('path').value=f;scanPath();}
})();
refresh();setInterval(refresh,15000);loadVault();
</script>
</body>
</html>"##;
