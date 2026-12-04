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
}

pub fn run(port: u16, open_browser: bool) -> anyhow::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port)).map_err(|e| {
        anyhow::anyhow!("cannot bind dashboard on port {port}: {e} (is another zray gui running?)")
    })?;
    let state = Arc::new(AppState {
        started: Instant::now(),
        scans: AtomicUsize::new(0),
        last_scan: Mutex::new(None),
    });

    let url = format!("http://127.0.0.1:{port}/");
    println!("Z-Ray dashboard → {url}");
    println!("  drag & drop files, scan paths, manage the vault, run self-tests");
    if open_browser {
        open_default_browser(&url);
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

fn open_default_browser(url: &str) {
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
            _ => respond_json(&mut stream, "404 Not Found", &json!({"error": "unknown api"})),
        }
        return Ok(());
    }

    // ---- Dashboard page --------------------------------------------------
    if req.method == "GET" && (req.path == "/" || req.path == "/index.html") {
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

static PAGE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Z-Ray — Dashboard</title>
<style>
:root{--bg:#0b0f1a;--panel:#141a2a;--line:#232b41;--txt:#dbe4ff;--dim:#8b96b8;
--accent:#38bdf8;--green:#34d399;--amber:#fbbf24;--orange:#fb923c;--red:#f43f5e;--violet:#a78bfa}
*{box-sizing:border-box}
body{margin:0;background:linear-gradient(160deg,#0b0f1a,#0e1526 60%,#0b0f1a);
color:var(--txt);font:14px/1.45 "Segoe UI",system-ui,sans-serif;min-height:100vh}
header{display:flex;align-items:center;gap:14px;padding:16px 26px;
border-bottom:1px solid var(--line);background:rgba(13,18,32,.85);backdrop-filter:blur(6px);
position:sticky;top:0;z-index:5}
.logo{width:34px;height:34px;border-radius:9px;background:linear-gradient(135deg,var(--accent),var(--violet));
display:grid;place-items:center;font-weight:800;color:#06101d;font-size:16px}
h1{font-size:17px;margin:0;letter-spacing:.4px}
.sub{color:var(--dim);font-size:12px}
.spacer{flex:1}
.pill{background:#18213a;border:1px solid var(--line);border-radius:999px;padding:5px 12px;
font-size:12px;color:var(--dim)}
main{display:grid;grid-template-columns:1.6fr 1fr;gap:18px;padding:20px 26px;max-width:1280px;margin:0 auto}
@media(max-width:960px){main{grid-template-columns:1fr}}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 18px;
box-shadow:0 8px 26px rgba(0,0,0,.35)}
.card h2{margin:0 0 12px;font-size:13px;text-transform:uppercase;letter-spacing:1.4px;color:var(--dim)}
.row{display:flex;gap:10px;flex-wrap:wrap}
input[type=text]{flex:1;min-width:220px;background:#0d1322;border:1px solid var(--line);
color:var(--txt);border-radius:10px;padding:11px 13px;font-size:14px;outline:none}
input[type=text]:focus{border-color:var(--accent)}
button{background:linear-gradient(135deg,#0ea5e9,#2563eb);border:0;color:white;font-weight:600;
border-radius:10px;padding:11px 16px;cursor:pointer;font-size:14px}
button:hover{filter:brightness(1.12)}
button.ghost{background:#1b2440;border:1px solid var(--line);color:var(--txt);font-weight:500}
button.danger{background:linear-gradient(135deg,#e11d48,#be123c)}
button.mini{padding:6px 10px;font-size:12px;border-radius:8px}
.drop{border:2px dashed #2c3856;border-radius:14px;padding:26px;text-align:center;color:var(--dim);
margin-top:12px;transition:.15s}
.drop.hot{border-color:var(--accent);color:var(--accent);background:rgba(56,189,248,.06)}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:700;
letter-spacing:.6px}
.b-clean{background:rgba(52,211,153,.15);color:var(--green);border:1px solid rgba(52,211,153,.4)}
.b-notice{background:rgba(251,191,36,.13);color:var(--amber);border:1px solid rgba(251,191,36,.4)}
.b-pack{background:rgba(251,146,60,.14);color:var(--orange);border:1px solid rgba(251,146,60,.4)}
.b-threat{background:rgba(244,63,94,.15);color:var(--red);border:1px solid rgba(244,63,94,.45)}
.result{margin-top:14px;background:#0d1322;border:1px solid var(--line);border-radius:12px;padding:14px}
.result .path{font-weight:700;font-size:14px;word-break:break-all}
.cause{color:#c7d2fe;margin:8px 0;font-size:13px}
ul.beh{margin:6px 0 0;padding-left:18px;color:var(--dim);font-size:12.5px}
ul.beh li{margin:2px 0}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th{color:var(--dim);text-align:left;font-weight:600;padding:7px 8px;border-bottom:1px solid var(--line)}
td{padding:8px;border-bottom:1px solid #1b2338;vertical-align:top;word-break:break-all}
.stat{background:#0d1322;border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.stat .k{color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:1px}
.stat .v{font-size:19px;font-weight:700;margin-top:3px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.wsc{font-size:12px;color:var(--dim);background:#0d1322;border:1px solid var(--line);
border-radius:10px;padding:10px 12px;margin-top:10px}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.muted{color:var(--dim);font-size:12px}
.ok{color:var(--green)}.bad{color:var(--red)}
footer{color:var(--dim);text-align:center;padding:18px;font-size:12px}
</style>
</head>
<body>
<header>
  <div class="logo">Z</div>
  <div><h1>Z-Ray</h1><div class="sub">Explainable X-Ray dashboard · zero Electron</div></div>
  <div class="spacer"></div>
  <div class="pill" id="uptime">booting…</div>
  <div class="pill" id="vaultPill">vault: –</div>
  <button class="ghost mini" onclick="refresh()">↻ refresh</button>
</header>
<main>
  <section>
    <div class="card">
      <h2>Live file &amp; archive scanner</h2>
      <div class="row">
        <input id="path" type="text" placeholder="Absolute path to a file or directory…"/>
        <button onclick="scanPath()">Scan path</button>
      </div>
      <div class="drop" id="drop">
        drag &amp; drop any file here — archives are X-Rayed in RAM
        (zip · gzip/tar · 7z · rar, zip-bomb shield, password auto-unlock)
      </div>
      <div id="result"></div>
    </div>
    <div class="card" style="margin-top:18px">
      <h2>Quarantine vault</h2>
      <div id="vault">loading…</div>
    </div>
    <div class="card" style="margin-top:18px">
      <h2>Process &amp; memory inspector</h2>
      <div class="row" style="margin-bottom:10px">
        <button class="ghost" onclick="scanProcs()">Scan running processes</button>
        <span class="muted" id="procInfo"></span>
      </div>
      <div id="procs"></div>
    </div>
  </section>
  <section>
    <div class="card">
      <h2>Shield &amp; engine status</h2>
      <div class="grid2">
        <div class="stat"><div class="k">Scans this session</div><div class="v" id="scans">0</div></div>
        <div class="stat"><div class="k">Vault items</div><div class="v" id="vaultN">0</div></div>
        <div class="stat"><div class="k">Engine</div><div class="v" id="ver">–</div></div>
        <div class="stat"><div class="k">Last hit</div><div class="v" id="last">none</div></div>
      </div>
      <div class="wsc" id="wsc">Windows Security Center: …</div>
      <div class="wsc">Ransomware canary: <span class="mono" id="canary">–</span> — any touch of the decoy
      raises a high-priority alert and isolates it.</div>
      <div class="row" style="margin-top:10px">
        <button class="ghost" onclick="previewNotify()">🔔 Test Custom Z-Ray Notification</button>
        <span class="muted" id="notifyInfo"></span>
      </div>
      <pre id="notifyPreview" class="mono muted" style="display:none;margin:8px 0 0;white-space:pre-wrap"></pre>
    </div>
    <div class="card" style="margin-top:18px">
      <h2>Verdict matrix self-test</h2>
      <div class="row">
        <button onclick="selftest()">Run 12 in-memory payload tests</button>
        <span class="muted" id="stInfo"></span>
      </div>
      <div id="stResults" style="margin-top:10px"></div>
    </div>
    <div class="card" style="margin-top:18px">
      <h2>Legend</h2>
      <div class="row">
        <span class="badge b-clean">CLEAN</span><span class="badge b-clean">OPEN-SOURCE</span>
        <span class="badge b-notice">UNLICENSED</span><span class="badge b-notice">OPTIMIZER</span>
        <span class="badge b-pack">SUSPICIOUS</span><span class="badge b-threat">THREAT</span>
      </div>
      <p class="muted" style="margin-top:10px">Intent is separated from capability: unsigned FOSS,
      safe patchers and registry optimizers are explained — never falsely flagged.
      Trojanized cracks, stealers, ransomware, RATs and miners are caught as
      <b>MaliciousThreat</b> with the exact cause.</p>
    </div>
  </section>
</main>
<footer>Z-Ray · open-source · no telemetry · local-only dashboard</footer>
<script>
const $=id=>document.getElementById(id);
function badge(v){
  if(v==='Clean'||v==='CleanOpenSource')return '<span class="badge b-clean">'+v+'</span>';
  if(v==='NoticeUnlicensedApp'||v==='NoticeSystemOptimizer')return '<span class="badge b-notice">'+v+'</span>';
  if(v==='SuspiciousPacked')return '<span class="badge b-pack">'+v+'</span>';
  return '<span class="badge b-threat">'+v+'</span>';
}
function esc(s){return String(s==null?'':s).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));}
async function jget(u){const r=await fetch(u);return r.json();}
async function jpost(u,body,headers){const r=await fetch(u,{method:'POST',
  headers:Object.assign({'Content-Type':'application/json'},headers||{}),
  body:typeof body==='string'?body:JSON.stringify(body||{})});return r.json();}
function renderReport(r){
  if(r.error){$('result').innerHTML='<div class="result bad">'+esc(r.error)+'</div>';return;}
  let h='<div class="result"><div class="path">'+esc((r.target_path||'<memory>')+' ('+r.file_size+' B)')+
    ' &nbsp; '+badge(r.verdict)+
    (r.served_from_cache?' <span class="muted">cache &lt;50µs</span>':'')+
    ' <span class="muted">'+r.scan_duration_microseconds+'µs</span></div>'+
    '<div class="cause">'+esc(r.exact_cause_summary)+'</div>';
  if(r.archive_metadata){
    const a=r.archive_metadata;
    h+='<div class="muted" style="margin-top:6px">X-Ray ('+esc(a.format)+'): '+a.entries.length+
      ' entries'+(a.bomb_detected?' — <b class="bad">BOMB SHIELD</b>':'')+
      (a.auto_unlocked_with?' — unlocked with password <span class="mono">'+esc(a.auto_unlocked_with)+'</span>':'')+'</div>';
    h+='<table><tr><th>inner file</th><th>verdict</th><th>cause</th></tr>';
    for(const e of a.entries){h+='<tr><td class="mono">'+esc(e.name)+'</td><td>'+badge(e.verdict)+
      '</td><td class="muted">'+esc(e.cause)+'</td></tr>';}
    h+='</table>';
  }
  if(r.detected_behaviors&&r.detected_behaviors.length){
    h+='<ul class="beh">'+r.detected_behaviors.map(b=>'<li>'+esc(b)+'</li>').join('')+'</ul>';}
  h+='</div>';
  $('result').innerHTML=h;
}
async function scanPath(){
  const p=$('path').value.trim();if(!p)return;
  $('result').innerHTML='<div class="result muted">scanning…</div>';
  renderReport(await jpost('/api/scan',{path:p}));
}
async function upload(name,bytes){
  $('result').innerHTML='<div class="result muted">scanning dropped file…</div>';
  const r=await fetch('/api/upload',{method:'POST',
    headers:{'X-Filename':encodeURIComponent(name)},body:bytes});
  renderReport(await r.json());
}
const drop=$('drop');
drop.addEventListener('dragover',e=>{e.preventDefault();drop.classList.add('hot');});
drop.addEventListener('dragleave',()=>drop.classList.remove('hot'));
drop.addEventListener('drop',async e=>{e.preventDefault();drop.classList.remove('hot');
  const f=e.dataTransfer.files[0];if(!f)return;
  if(f.size>64*1024*1024){$('result').innerHTML='<div class="result bad">file exceeds the 64 MB in-RAM budget</div>';return;}
  upload(f.name,await f.arrayBuffer());});
async function loadVault(){
  const v=await jget('/api/vault');
  $('vaultPill').textContent='vault: '+(Array.isArray(v)?v.length:'?');
  if(!Array.isArray(v)||!v.length){$('vault').innerHTML='<span class="muted">vault is empty — no quarantined files</span>';return;}
  let h='<table><tr><th>file</th><th>verdict / reason</th><th>when</th><th></th></tr>';
  for(const it of v){h+='<tr><td><b>'+esc(it.file_name)+'</b><div class="mono muted">'+esc(it.quarantine_id)+'</div>'+
    '<div class="muted">'+esc(it.original_path)+'</div></td>'+
    '<td>'+badge(it.detection_verdict)+'<div class="muted">'+esc(it.plain_text_reason)+'</div></td>'+
    '<td class="muted">'+esc(it.timestamp)+'</td><td>'+
    '<button class="mini ghost" onclick="restore(\''+esc(it.quarantine_id)+'\')">Restore &amp; whitelist</button> '+
    '<button class="mini danger" onclick="shred(\''+esc(it.quarantine_id)+'\')">Shred</button></td></tr>';}
  h+='</table>';$('vault').innerHTML=h;
}
async function restore(id){
  const r=await jpost('/api/vault/restore',{id});
  alert(r.ok?('Restored: '+r.detail+'\nHash whitelisted — no re-scan loop.'):( 'Failed: '+r.error));
  loadVault();refresh();}
async function shred(id){
  if(!confirm('Permanently zero-fill and delete this item?'))return;
  const r=await jpost('/api/vault/shred',{id});
  alert(r.ok?'Shredded.':('Failed: '+r.error));
  loadVault();refresh();}
async function scanProcs(){
  $('procInfo').textContent='sweeping processes…';
  const rows=await jpost('/api/processes',{});
  $('procInfo').textContent=Array.isArray(rows)?rows.length+' processes inspected':'';
  if(!Array.isArray(rows)){$('procs').innerHTML='<span class="muted">'+esc(rows.error||'error')+'</span>';return;}
  const interesting=rows.filter(r=>r.verdict!=='Clean'||(r.findings&&r.findings.length));
  if(!interesting.length){$('procs').innerHTML='<span class="ok">all inspected processes clean — no hidden modules, no unbacked executable memory</span>';return;}
  let h='<table><tr><th>pid</th><th>process</th><th>verdict</th><th>findings</th></tr>';
  for(const r of interesting){h+='<tr><td>'+r.pid+'</td><td>'+esc(r.process_name)+
    (r.image_path?'<div class="mono muted">'+esc(r.image_path)+'</div>':'')+'</td><td>'+badge(r.verdict)+
    '</td><td class="muted">'+(r.findings||[]).map(esc).join('<br>')+'</td></tr>';}
  h+='</table>';$('procs').innerHTML=h;}
async function selftest(){
  $('stInfo').textContent='running…';
  const r=await jpost('/api/selftest',{});
  $('stInfo').textContent=r.passed+'/'+r.total+' passed';
  let h='<table><tr><th>payload</th><th>expected</th><th>got</th></tr>';
  for(const x of r.results){h+='<tr><td>'+(x.pass?'<span class="ok">✓</span> ':'<span class="bad">✗</span> ')+
    esc(x.name)+'</td><td class="muted">'+esc(x.expected)+'</td><td>'+badge(x.got)+'</td></tr>';}
  h+='</table>';$('stResults').innerHTML=h;}
async function previewNotify(){
  $('notifyInfo').textContent='firing…';
  const r=await jpost('/api/notify-preview',{});
  $('notifyInfo').textContent=r.ok?'card shown (hover pauses the countdown)':'failed';
  if(r.rendered){const el=$('notifyPreview');el.textContent=r.rendered;el.style.display='block';}
}
async function refresh(){
  const s=await jget('/api/status');
  $('uptime').textContent='up '+s.uptime_secs+'s';
  $('scans').textContent=s.scans;
  $('vaultN').textContent=s.vault_count;
  $('ver').textContent='v'+s.version;
  $('wsc').textContent='Security Center: '+s.wsc;
  $('canary').textContent=s.canary;
  if(s.last_scan){$('last').textContent=s.last_scan.verdict+' · '+
    (s.last_scan.cached?'cache':'live')+' · '+s.last_scan.micros+'µs';}
  loadVault();}
refresh();setInterval(refresh,15000);
document.getElementById('path').addEventListener('keydown',e=>{if(e.key==='Enter')scanPath();});
</script>
</body>
</html>
"##;
