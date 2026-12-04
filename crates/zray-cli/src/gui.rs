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
    println!("  drag & drop files, scan paths, manage the vault, run self-tests");
    if open_browser {
        open_default_browser_inner(&url);
    }

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let state = Arc::clone(&state);
        std::thread::spawn(move || {
            let _ = handle_connection(stream, &state);
        });
    }
    Ok(())
}

pub(crate) fn open_browser_url(url: &str) {
    open_default_browser_inner(url)
}

fn open_default_browser_inner(url: &str) {
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/c", "start", ""]);
        c
    };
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
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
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

    // ---- API routes ------------------------------------------------------
    if req.path.starts_with("/api/") {
        if req.method == "POST" && !req.origin_allowed() {
            respond_json(&mut stream, "403 Forbidden", &json!({"error": "origin rejected"}));
            return Ok(());
        }
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/status") => {
                let vault_count = zray_vault::list_quarantined()
                    .map(|v| v.len())
                    .unwrap_or(0);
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
                let parsed: Value = serde_json::from_slice(&req.body)
                    .unwrap_or_else(|_| json!({"path": ""}));
                let path = parsed
                    .get("path")
                    .and_then(|p| p.as_str())
                    .unwrap_or("")
                    .to_string();
                if path.trim().is_empty() {
                    respond_json(&mut stream, "400 Bad Request", &json!({"error": "missing path"}));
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
            ("POST", "/api/vault/restore") | ("POST", "/api/vault/shred") => {
                let parsed: Value = serde_json::from_slice(&req.body)
                    .unwrap_or_else(|_| json!({"id": ""}));
                let id = parsed.get("id").and_then(|i| i.as_str()).unwrap_or("");
                if id.is_empty() {
                    respond_json(&mut stream, "400 Bad Request", &json!({"error": "missing id"}));
                    return Ok(());
                }
                let result = if req.path.ends_with("restore") {
                    zray_vault::restore_file(id).map(|p| p.display().to_string())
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
                let value = serde_json::to_value(&rows)
                    .unwrap_or_else(|e| json!({"error": e.to_string()}));
                respond_json(&mut stream, "200 OK", &value);
            }
            ("POST", "/api/notify-preview") => {
                // `kind=threat|unlicensed|optimizer|clean` via query or body.
                let mut kind = "threat".to_string();
                let raw = {
                    let b = String::from_utf8_lossy(&req.body).to_string();
                    if b.contains('=') {
                        b
                    } else {
                        req.path.split('?').nth(1).unwrap_or("").to_string()
                    }
                };
                if let Some(k) = raw.split('&').find_map(|kv| {
                    let mut it = kv.splitn(2, '=');
                    match (it.next(), it.next()) {
                        (Some("kind"), Some(v)) => Some(v.to_string()),
                        _ => None,
                    }
                }) {
                    kind = k;
                }
                let verdict = match kind.as_str() {
                    "unlicensed" => zray_engine::report::ThreatVerdict::NoticeUnlicensedApp,
                    "optimizer" => zray_engine::report::ThreatVerdict::NoticeSystemOptimizer,
                    "clean" => zray_engine::report::ThreatVerdict::Clean,
                    _ => zray_engine::report::ThreatVerdict::MaliciousThreat,
                };
                let rendered = zray_realtime::custom_notify::demo()
                    .map(|_| {
                        // Cross-platform renderer output (on Windows the real
                        // Cyber-HUD window pops up instead).
                        let spec = zray_realtime::custom_notify::CardSpec::for_verdict(
                            verdict,
                            "C:\\Users\\you\\Downloads\\fake_crack.bat",
                            "Pretends to be a patcher, but secretly extracts browser passwords to a Discord Webhook.",
                            None,
                            "demo",
                        );
                        let anim =
                            zray_realtime::custom_notify::CardAnimator::new(spec.hold_ms);
                        zray_realtime::custom_notify::render_console(&spec, &anim)
                    })
                    .map_err(|e| e.to_string());
                match rendered {
                    Ok(text) => respond_json(
                        &mut stream,
                        "200 OK",
                        &json!({"ok": true, "rendered": text}),
                    ),
                    Err(e) => respond_json(&mut stream, "200 OK", &json!({"ok": false, "error": e})),
                }
            }
            ("POST", "/api/selftest") => {
                let results = crate::run_selftest();
                let passed = results.iter().filter(|r| r.pass).count();
                let value = json!({
                    "passed": passed,
                    "total": results.len(),
                    "results": results.iter().map(|r| json!({
                        "name": r.name,
                        "expected": r.expected.label(),
                        "got": r.got.label(),
                        "pass": r.pass,
                        "cause": r.cause,
                    })).collect::<Vec<_>>(),
                });
                respond_json(&mut stream, "200 OK", &value);
            }
            ("POST", "/api/scan/smart") => match crate::scanmode::start_smart() {
                Ok(job) => respond_json(
                    &mut stream,
                    "200 OK",
                    &json!({"ok": true, "id": job.id()}),
                ),
                Err(e) => respond_json(&mut stream, "200 OK", &json!({"ok": false, "error": e})),
            },
            ("POST", "/api/scan/all") => {
                let parsed: Value = serde_json::from_slice(&req.body)
                    .unwrap_or_else(|_| json!({"root": "/"}));
                let root = parsed
                    .get("root")
                    .and_then(|r| r.as_str())
                    .unwrap_or("/")
                    .to_string();
                match crate::scanmode::start_all(std::path::PathBuf::from(root)) {
                    Ok(job) => respond_json(
                        &mut stream,
                        "200 OK",
                        &json!({"ok": true, "id": job.id()}),
                    ),
                    Err(e) => {
                        respond_json(&mut stream, "200 OK", &json!({"ok": false, "error": e}))
                    }
                }
            }
            ("GET", "/api/scan/progress") => match crate::scanmode::progress() {
                Some(p) => {
                    let value = serde_json::to_value(p)
                        .unwrap_or_else(|e| json!({"error": e.to_string()}));
                    respond_json(&mut stream, "200 OK", &value);
                }
                None => respond_json(&mut stream, "200 OK", &json!({"running": false})),
            },
            ("POST", "/api/scan/cancel") => respond_json(
                &mut stream,
                "200 OK",
                &json!({"ok": crate::scanmode::cancel()}),
            ),
            ("GET", "/api/rules") => {
                let path = zray_engine::rules::default_rules_path();
                let (text, exists) = match std::fs::read_to_string(&path) {
                    Ok(t) => (t, true),
                    Err(_) => (
                        "{\n  \"version\": 1,\n  \"indicators\": [],\n  \"hashes\": []\n}\n"
                            .to_string(),
                        false,
                    ),
                };
                respond_json(
                    &mut stream,
                    "200 OK",
                    &json!({
                        "path": path.display().to_string(),
                        "exists": exists,
                        "text": text,
                    }),
                );
            }
            ("GET", "/api/update") => {
                let check = crate::updater::check();
                let value = serde_json::to_value(check)
                    .unwrap_or_else(|e| json!({"error": e.to_string()}));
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
                    "save-rules" => {
                        let rules = parsed.get("rules").and_then(|r| r.as_str()).unwrap_or("");
                        match crate::updater::save_rules(rules) {
                            Ok(n) => respond_json(
                                &mut stream,
                                "200 OK",
                                &json!({
                                    "ok": true,
                                    "count": n,
                                    "path": zray_engine::rules::default_rules_path()
                                        .display().to_string(),
                                }),
                            ),
                            Err(e) => respond_json(
                                &mut stream,
                                "200 OK",
                                &json!({"ok": false, "error": e}),
                            ),
                        }
                    }
                    "reload-rules" => match crate::updater::reload_rules() {
                        Ok(n) => respond_json(
                            &mut stream,
                            "200 OK",
                            &json!({"ok": true, "count": n}),
                        ),
                        Err(e) => respond_json(
                            &mut stream,
                            "200 OK",
                            &json!({"ok": false, "error": e}),
                        ),
                    },
                    other => respond_json(
                        &mut stream,
                        "400 Bad Request",
                        &json!({"error": format!("unknown action {other}")}),
                    ),
                }
            }
            _ => respond_json(&mut stream, "404 Not Found", &json!({"error": "unknown api"})),
        }
        return Ok(());
    }

    // ---- Brand assets: animated logo + favicon ---------------------------
    let route = req.path.split('?').next().unwrap_or(&req.path).to_string();
    if req.method == "GET"
        && matches!(route.as_str(), "/favicon.svg" | "/favicon.ico" | "/logo.svg")
    {
        respond(&mut stream, "200 OK", "image/svg+xml", FAVICON_SVG.as_bytes());
        return Ok(());
    }

    // ---- Dashboard page --------------------------------------------------
    if req.method == "GET" && (route == "/" || route == "/index.html") {
        respond(&mut stream, "200 OK", "text/html; charset=utf-8", PAGE.as_bytes());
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

static FAVICON_SVG: &str = r##"<!DOCTYPE svg SYSTEM "about:legacy-compat">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="neon" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#00F5D4"/><stop offset="1" stop-color="#00BBF9"/>
    </linearGradient>
    <linearGradient id="beam" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#00BBF9" stop-opacity="0"/>
      <stop offset="0.5" stop-color="#9FF7FF" stop-opacity="1"/>
      <stop offset="1" stop-color="#00F5D4" stop-opacity="0"/>
    </linearGradient>
    <clipPath id="hexclip"><path d="M32 3 57 17.5 57 46.5 32 61 7 46.5 7 17.5Z"/></clipPath>
  </defs>
  <path d="M32 3 57 17.5 57 46.5 32 61 7 46.5 7 17.5Z" fill="#070A12"/>
  <g clip-path="url(#hexclip)">
    <circle cx="32" cy="32" r="8" fill="none" stroke="#00BBF9" stroke-width="1" opacity="0.35"/>
    <circle cx="32" cy="32" r="14" fill="none" stroke="#00BBF9" stroke-width="1" opacity="0.22"/>
    <circle cx="32" cy="32" r="20" fill="none" stroke="#00BBF9" stroke-width="1" opacity="0.12"/>
    <path d="M22 20 H43 L24 44 H45" fill="none" stroke="url(#neon)" stroke-width="5"
          stroke-linecap="round" stroke-linejoin="round"/>
    <rect x="-64" y="30.2" width="64" height="3.2" fill="url(#beam)">
      <animate attributeName="x" values="-64;64" dur="2.6s" repeatCount="indefinite"/>
    </rect>
  </g>
  <path d="M32 3 57 17.5 57 46.5 32 61 7 46.5 7 17.5Z" fill="none"
        stroke="url(#neon)" stroke-width="3" stroke-linejoin="round"/>
</svg>"##;

static PAGE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Z-Ray — Z-Pulse Command Center</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg"/>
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
    <svg viewBox="0 0 64 64" aria-hidden="true">
      <defs><linearGradient id="n" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stop-color="#00F5D4"/><stop offset="1" stop-color="#00BBF9"/></linearGradient>
        <clipPath id="c"><path d="M32 3 57 17.5 57 46.5 32 61 7 46.5 7 17.5Z"/></clipPath></defs>
      <path d="M32 3 57 17.5 57 46.5 32 61 7 46.5 7 17.5Z" fill="#070A12"/>
      <g clip-path="url(#c)">
        <circle cx="32" cy="32" r="9" fill="none" stroke="#00BBF9" opacity=".3"/>
        <path d="M22 20 H43 L24 44 H45" fill="none" stroke="url(#n)" stroke-width="5"
              stroke-linecap="round" stroke-linejoin="round"/>
        <rect x="-64" y="30.2" width="64" height="3.2" fill="#9FF7FF" opacity=".85">
          <animate attributeName="x" values="-64;64" dur="2.6s" repeatCount="indefinite"/></rect>
      </g>
      <path d="M32 3 57 17.5 57 46.5 32 61 7 46.5 7 17.5Z" fill="none" stroke="url(#n)"
            stroke-width="3" stroke-linejoin="round"/>
    </svg>
    <div><b>Z-Ray</b><span>Z-Pulse Shield</span></div>
  </div>
  <nav id="nav">
    <button data-p="overview" class="on">⌂ Overview</button>
    <button data-p="smart">⚡ Smart Scan</button>
    <button data-p="all">🌐 All Scan</button>
    <button data-p="vault">🗄 Quarantine Vault</button>
    <button data-p="procs">🧠 Process Inspector</button>
    <button data-p="alerts">🔔 Notification Lab</button>
    <button data-p="update">⬆ Updater &amp; Rules</button>
    <button data-p="selftest">🧪 X-Ray Self-Test</button>
  </nav>
  <div class="sidefoot" id="sidefoot">Z-Ray · by Team Z-Lag<br/>Zero Lag. Zero False Positives.</div>
</aside>
<main>
<header>
  <svg class="logo" viewBox="0 0 64 64" aria-label="Z-Ray logo">
    <defs><linearGradient id="hn" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#00F5D4"/><stop offset="1" stop-color="#00BBF9"/></linearGradient>
      <linearGradient id="hb" x1="0" y1="0" x2="1" y2="0">
        <stop offset="0" stop-color="#00BBF9" stop-opacity="0"/>
        <stop offset=".5" stop-color="#9FF7FF" stop-opacity="1"/>
        <stop offset="1" stop-color="#00F5D4" stop-opacity="0"/></linearGradient>
      <clipPath id="hc"><path d="M32 3 57 17.5 57 46.5 32 61 7 46.5 7 17.5Z"/></clipPath></defs>
    <path d="M32 3 57 17.5 57 46.5 32 61 7 46.5 7 17.5Z" fill="#070A12"/>
    <g clip-path="url(#hc)">
      <circle cx="32" cy="32" r="8" fill="none" stroke="#00BBF9" stroke-width="1" opacity=".35"/>
      <circle cx="32" cy="32" r="14" fill="none" stroke="#00BBF9" stroke-width="1" opacity=".22"/>
      <circle cx="32" cy="32" r="20" fill="none" stroke="#00BBF9" stroke-width="1" opacity=".12"/>
      <path d="M22 20 H43 L24 44 H45" fill="none" stroke="url(#hn)" stroke-width="5"
            stroke-linecap="round" stroke-linejoin="round"/>
      <rect x="-64" y="30.2" width="64" height="3.2" fill="url(#hb)">
        <animate attributeName="x" values="-64;64" dur="2.6s" repeatCount="indefinite"/></rect>
    </g>
    <path d="M32 3 57 17.5 57 46.5 32 61 7 46.5 7 17.5Z" fill="none" stroke="url(#hn)"
          stroke-width="3" stroke-linejoin="round"/>
  </svg>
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
    <table id="vaultTable"><thead><tr><th>ID</th><th>Original path</th><th>Reason</th><th></th></tr></thead>
      <tbody><tr><td colspan="4" class="muted">loading…</td></tr></tbody></table>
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

<!-- ======================= ALERTS ======================= -->
<section class="panel" id="p-alerts">
  <h2>🔔 Notification Lab — custom Cyber-HUD</h2>
  <div class="sub">These are the real custom notifications (never Windows toasts): borderless,
    focus-stealing-free, hover-pause countdown, color-coded per verdict.</div>
  <div class="card">
    <div class="row" style="margin-top:0">
      <button onclick="preview('threat')">Threat card</button>
      <button onclick="preview('unlicensed')">Unlicensed card</button>
      <button onclick="preview('optimizer')">Optimizer card</button>
      <button onclick="preview('clean')">Clean card</button>
    </div>
    <div class="result" id="notifyPreview" style="display:none"></div>
    <div class="sub" id="notifyInfo" style="margin-top:8px"></div>
  </div>
</section>

<!-- ======================= UPDATE ======================= -->
<section class="panel" id="p-update">
  <h2>⬆ Dual Auto-Updater</h2>
  <div class="sub">Half 1: GitHub release binary (SHA-256 verified, atomic swap).
    Half 2: <code>custom-rules.json</code> hot-reload into the live engine — zero restart.</div>
  <div class="grid" style="grid-template-columns:1fr 1fr">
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
    <div class="card">
      <h2 style="font-size:13.5px">Community rules — custom-rules.json</h2>
      <div class="sub" id="rInfo">—</div>
      <textarea id="rules" spellcheck="false" placeholder='{"version":1,"indicators":[],"hashes":[]}'></textarea>
      <div class="row" style="margin-top:0">
        <button onclick="saveRules()">💾 Save &amp; hot-reload</button>
        <button class="ghost" onclick="reloadRules()">↻ Reload from disk</button>
        <button class="ghost" onclick="loadRules()">⇩ Load current</button>
      </div>
      <div class="sub" id="rMsg" style="margin-top:8px"></div>
    </div>
  </div>
</section>

<!-- ======================= SELF-TEST ======================= -->
<section class="panel" id="p-selftest">
  <h2>🧪 X-Ray Self-Test — 12 in-memory payloads</h2>
  <div class="sub">Generates real simulated malware families in RAM and asserts every verdict
    of the True-Cause matrix (zero disk writes, zero false positives).</div>
  <div class="card">
    <div class="row" style="margin-top:0"><button onclick="selftest()">▶ Run 12 payload tests</button></div>
    <pre id="stOut" style="margin-top:10px">not run yet</pre>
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
  if(b.dataset.p==='update')loadUpdate();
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
  loadVault();}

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
async function loadVault(){
  const v=await jget('/api/vault');
  if(!Array.isArray(v))return;
  const tb=$('vaultTable').querySelector('tbody');
  if(!v.length){tb.innerHTML='<tr><td colspan="4" class="muted">vault is empty — nothing quarantined</td></tr>';return;}
  tb.innerHTML=v.map(it=>'<tr><td>'+esc(it.quarantine_id)+'</td><td>'+esc(it.original_path)+
    '</td><td>'+esc(it.reason||'—')+'</td><td>'+
    '<button class="mini ghost" onclick="restore(\''+esc(it.quarantine_id)+'\')">Restore &amp; whitelist</button> '+
    '<button class="mini danger" onclick="shred(\''+esc(it.quarantine_id)+'\')">Shred</button></td></tr>').join('');}
async function restore(id){
  const r=await jpost('/api/vault/restore',{id});
  alert(r.ok?('restored: '+r.detail):('failed: '+(r.error||'')));
  loadVault();refresh();}
async function shred(id){
  if(!confirm('Permanently shred this quarantined file?'))return;
  const r=await jpost('/api/vault/shred',{id});
  alert(r.ok?'shredded':('failed: '+(r.error||'')));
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

/* ---------- notification lab ---------- */
async function preview(kind){
  const r=await jpost('/api/notify-preview','kind='+kind,{'Content-Type':'application/x-www-form-urlencoded'});
  $('notifyInfo').textContent=r.ok?'card shown (hover pauses the countdown)':'failed';
  if(r.rendered){const el=$('notifyPreview');el.textContent=r.rendered;el.style.display='block';}}

/* ---------- updater & rules ---------- */
async function loadUpdate(){
  const c=await jget('/api/update');
  $('uCur').textContent=c.current;
  $('uLatest').textContent=c.latest||'—';
  $('uAsset').textContent='asset '+(c.asset||'—')+' · repo '+c.repo;
  $('uErr').textContent=c.error?('note: '+c.error):'';
  $('uErr').className='sub '+(c.error?'err':'');
  $('rInfo').textContent=c.rules_indicators+' indicator(s), '+c.rules_hashes+' hash(es) — '+c.rules_path;
  if(!$('rules').value.trim())loadRules();}
async function upd(action){
  $('uMsg').textContent=action==='apply'?'downloading, SHA-256 verifying, swapping…':'checking…';
  const r=await jpost('/api/update',{action});
  if(action==='check'){loadUpdate();
    $('uMsg').textContent=r.update_available?('update available: '+r.latest):
      (r.error?('note: '+r.error):'up to date ✓');}
  else{$('uMsg').textContent=r.ok?('\u2705 '+r.message):('failed: '+r.error);
    if(r.ok)loadUpdate();}}
async function loadRules(){
  const r=await jget('/api/rules');
  $('rules').value=r.text||'{\n  "version": 1,\n  "indicators": [],\n  "hashes": []\n}';
  $('rMsg').textContent=r.exists?('loaded current file → '+r.path):
    ('no file yet — template shown → '+r.path);
  $('rMsg').className='sub muted';}
async function saveRules(){
  const text=$('rules').value;
  const r=await jpost('/api/update',{action:'save-rules',rules:text});
  $('rMsg').textContent=r.ok?('saved & hot-loaded '+r.count+' rule(s) → '+r.path):
    ('rejected: '+r.error);
  $('rMsg').className='sub '+(r.ok?'ok':'err');
  if(r.ok)loadUpdate();}
async function reloadRules(){
  const r=await jpost('/api/update',{action:'reload-rules'});
  $('rMsg').textContent=r.ok?('reloaded '+r.count+' rule(s)'):('failed: '+r.error);
  $('rMsg').className='sub '+(r.ok?'ok':'err');
  if(r.ok)loadUpdate();}

/* ---------- self-test ---------- */
async function selftest(){
  $('stOut').textContent='running 12 in-memory payloads…';
  const r=await jpost('/api/selftest',{});
  $('stOut').textContent=(r.results||[]).map(x=>(x.ok?'✓':'✗')+' '+x.name+
    (x.ok?'':('  → got '+x.actual+' want '+x.expected))).join('\n')+
    '\n\n'+(r.summary||JSON.stringify(r));}

/* ---------- deep X-Ray link (?file=) ---------- */
(function(){
  const f=new URLSearchParams(location.search).get('file');
  if(f){$('path').value=f;scanPath();}
})();
refresh();setInterval(refresh,15000);loadVault();
</script>
</body>
</html>"##;
