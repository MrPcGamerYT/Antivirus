//! Native Chromium window manager — hosts Z-Ray's UI in standalone
//! `--app` mode windows (Microsoft Edge / Google Chrome / Brave) with
//! Win32 HWND hooks on Windows.
//!
//! * **Main window** (`zray gui`): `--app=http://127.0.0.1:7878
//!   --window-size=1200,780 --new-window` on an isolated profile
//!   (`%LOCALAPPDATA%\ZRay\ChromiumProfile`) — no tabs, no URL bar, no
//!   bookmarks bar. The HWND gets `DWMWA_USE_IMMERSIVE_DARK_MODE` and the
//!   `assets/zray.ico` icon via `WM_SETICON`.
//! * **Notification mini-window**: `--app=…/notify-popup?id=…` at
//!   `430x245`, bottom-right above the taskbar (`SPI_GETWORKAREA`),
//!   borderless topmost `WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE` overlay that
//!   never steals focus from fullscreen games.
//! * **Linux / CI**: clean server-only fallback — every route keeps
//!   working; the browser preview opens normally.
//!
//! The binary stays ~2 MB: no embedded browser DLLs, just `Command` spawns
//! of the Chromium already installed on the machine.

use serde_json::{json, Value};
use std::sync::atomic::{AtomicU16, Ordering};
#[cfg(windows)]
use std::sync::{Mutex, OnceLock};

/// Main native window size (spec).
pub const MAIN_W: i32 = 1200;
/// Main native window size (spec).
pub const MAIN_H: i32 = 780;
/// Notification mini-window size (spec).
pub const POPUP_W: i32 = 430;
/// Notification mini-window size (spec).
pub const POPUP_H: i32 = 245;

/// `document.title` of the main dashboard page — HWND lookup token.
#[cfg(windows)]
pub const MAIN_WINDOW_TITLE: &str = "Z-Ray — Z-Pulse Command Center";
/// `document.title` of `/notify-popup` — HWND lookup token.
#[cfg(windows)]
pub const NOTIFY_WINDOW_TITLE: &str = "Z-Ray Notification";

/// Embedded app icon (served to WM_SETICON via a materialized file).
#[cfg(windows)]
const ICON_BYTES: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../assets/zray.ico"
));

fn port_cell() -> &'static AtomicU16 {
    static PORT: AtomicU16 = AtomicU16::new(0);
    &PORT
}

/// Remember the dashboard port (called by `zray gui` at startup).
pub fn set_port(port: u16) {
    port_cell().store(port, Ordering::Relaxed);
}

/// Dashboard port registered by `zray gui` (0 = not running here).
pub fn port() -> u16 {
    port_cell().load(Ordering::Relaxed)
}

#[cfg(windows)]
fn hwnd_slot(main: bool) -> &'static Mutex<Option<isize>> {
    static MAIN: OnceLock<Mutex<Option<isize>>> = OnceLock::new();
    static POPUP: OnceLock<Mutex<Option<isize>>> = OnceLock::new();
    if main {
        MAIN.get_or_init(|| Mutex::new(None))
    } else {
        POPUP.get_or_init(|| Mutex::new(None))
    }
}

/// Launch the main Z-Ray native desktop window (Windows) or open the
/// default browser (Linux / fallback). Returns the dashboard URL.
pub fn launch_main_window(port: u16) -> String {
    set_port(port);
    let url = format!("http://127.0.0.1:{port}/");
    #[cfg(windows)]
    {
        if win::launch_app(&url, MAIN_W, MAIN_H, true) {
            return url;
        }
    }
    #[cfg(not(windows))]
    {
        println!("  window    : {MAIN_W}x{MAIN_H} (native Chromium app window on Windows)");
    }
    crate::gui::open_default_browser_inner(&url);
    url
}

/// Spawn (or reuse) the native Chromium notification mini-window for the
/// latest card. Registered as the `zray-realtime` native spawner by
/// `zray gui`; returns `Err` so callers fall back to the GDI Cyber-HUD.
pub fn spawn_notification_window() -> Result<(), String> {
    let port = port();
    if port == 0 {
        return Err("dashboard port not registered".to_string());
    }
    #[cfg(windows)]
    {
        // A live popup polls `/api/notify/last` — just publish the card.
        if let Some(hwnd) = *hwnd_slot(false).lock().unwrap_or_else(|e| e.into_inner()) {
            if unsafe { win::is_window(hwnd) } {
                return Ok(());
            }
        }
        let id = zray_realtime::custom_notify::last_card()
            .map(|(seq, _)| seq)
            .unwrap_or(0);
        let url = format!("http://127.0.0.1:{port}/notify-popup?id={id}");
        if win::launch_app(&url, POPUP_W, POPUP_H, false) {
            return Ok(());
        }
        return Err("no Chromium runtime found for the notification window".to_string());
    }
    #[cfg(not(windows))]
    {
        Err(format!(
            "native {POPUP_W}x{POPUP_H} popup requires Windows — open /notify-popup as a preview"
        ))
    }
}

/// Close the native notification mini-window (idempotent).
pub fn close_notification() -> Value {
    #[cfg(windows)]
    {
        let slot = hwnd_slot(false);
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hwnd) = guard.take() {
            if unsafe { win::is_window(hwnd) } {
                unsafe { win::post_wm_close(hwnd) };
                return json!({ "ok": true, "closed": true });
            }
        }
        return json!({ "ok": true, "closed": false });
    }
    #[cfg(not(windows))]
    {
        json!({ "ok": true, "closed": false })
    }
}

/// JSON for `/api/notify/last` — the card the popup / mirror should render.
pub fn notify_last_json() -> Value {
    match zray_realtime::custom_notify::last_card() {
        None => json!({ "seq": 0 }),
        Some((seq, spec)) => {
            let kind = format!("{:?}", spec.kind).to_lowercase();
            let buttons: Vec<Value> = spec
                .buttons
                .iter()
                .map(|b| {
                    json!({
                        "label": b.label,
                        "action": format!("{:?}", b.action),
                    })
                })
                .collect();
            json!({
                "seq": seq,
                "kind": kind,
                "accent": spec.kind.accent(),
                "header": spec.header,
                "path": spec.path,
                "cause": spec.cause,
                "hold_ms": spec.hold_ms,
                "context": spec.context,
                "buttons": buttons,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Windows implementation
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win {
    use super::{MAIN_WINDOW_TITLE, NOTIFY_WINDOW_TITLE};
    use std::cell::RefCell;
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::process::Command;

    #[repr(C)]
    #[derive(Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(
            lpenumfunc: Option<extern "system" fn(isize, isize) -> i32>,
            lparam: isize,
        ) -> i32;
        fn GetWindowLongPtrW(hwnd: isize, nIndex: i32) -> isize;
        fn GetWindowTextW(hwnd: isize, lpstring: *mut u16, nmaxcount: i32) -> i32;
        fn GetWindowTextLengthW(hwnd: isize) -> i32;
        fn IsWindow(hwnd: isize) -> i32;
        fn SetWindowLongPtrW(hwnd: isize, nIndex: i32, dwnewlong: isize) -> isize;
        fn SetWindowPos(
            hwnd: isize,
            hwndinsertafter: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            uflags: u32,
        ) -> i32;
        fn SendMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
        fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
        fn SystemParametersInfoW(
            uiaction: u32,
            uiparam: u32,
            pvparam: *mut Rect,
            fwinini: u32,
        ) -> i32;
        fn LoadImageW(
            hinst: isize,
            lpcwname: *const u16,
            utype: u32,
            cx: i32,
            cy: i32,
            fuload: u32,
        ) -> isize;
        fn GetSystemMetrics(nindex: i32) -> i32;
    }

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: isize,
            dwattribute: u32,
            pvattribute: *const c_void,
            cbattribute: u32,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: usize,
            lpsubkey: *const u16,
            uloptions: u32,
            regsam: u32,
            phkresult: *mut usize,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: usize,
            lpvaluename: *const u16,
            lpreserved: *mut u32,
            lptype: *mut u32,
            lpdata: *mut u8,
            lpcbdata: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: usize) -> i32;
    }

    const GWL_STYLE: i32 = -16;
    const GWL_EXSTYLE: i32 = -20;
    const WS_CAPTION: isize = 0x00C0_0000;
    const WS_SYSMENU: isize = 0x0008_0000;
    const WS_THICKFRAME: isize = 0x0004_0000;
    const WS_MINIMIZEBOX: isize = 0x0002_0000;
    const WS_MAXIMIZEBOX: isize = 0x0001_0000;
    const WS_POPUP: isize = 0x8000_0000;
    const WS_VISIBLE: isize = 0x1000_0000;
    const WS_EX_TOPMOST: isize = 0x0000_0008;
    const WS_EX_TOOLWINDOW: isize = 0x0000_0080;
    const WS_EX_NOACTIVATE: isize = 0x0800_0000;
    const WS_EX_APPWINDOW: isize = 0x0004_0000;
    const HWND_TOPMOST: isize = -1;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    const SWP_SHOWWINDOW: u32 = 0x0040;
    const WM_SETICON: u32 = 0x007F;
    const WM_CLOSE: u32 = 0x0010;
    const SPI_GETWORKAREA: u32 = 0x0030;
    const IMAGE_ICON: u32 = 1;
    const LR_LOADFROMFILE: u32 = 0x0010;
    const LR_DEFAULTSIZE: u32 = 0x0040;
    const KEY_READ: u32 = 0x20019;
    const KEY_WOW64_64KEY: u32 = 0x200;
    const SM_CXSCREEN: i32 = 0;
    const SM_CYSCREEN: i32 = 1;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(super) unsafe fn is_window(hwnd: isize) -> bool {
        IsWindow(hwnd) != 0
    }

    pub(super) unsafe fn post_wm_close(hwnd: isize) {
        let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }

    // ---- Chromium runtime discovery ---------------------------------------

    fn env_dir(name: &str) -> Option<PathBuf> {
        std::env::var_os(name).map(PathBuf::from)
    }

    /// Registry `App Paths` lookup (HKLM, default value = full path).
    fn app_paths(exe: &str) -> Option<PathBuf> {
        const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
        let sub = wide(&format!(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe}"
        ));
        let mut hkey: usize = 0;
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                sub.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut hkey,
            )
        };
        if rc != 0 {
            return None;
        }
        let mut ty: u32 = 0;
        let mut len: u32 = 0;
        let empty = wide("");
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                empty.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                std::ptr::null_mut(),
                &mut len,
            )
        };
        if rc != 0 || len == 0 || len > 4096 || ty != 1 {
            unsafe { RegCloseKey(hkey) };
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                empty.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if rc != 0 {
            return None;
        }
        buf.truncate(len as usize);
        let units: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16_lossy(&units);
        let s = s.trim_end_matches('\0').to_string();
        if s.is_empty() {
            None
        } else {
            Some(PathBuf::from(s))
        }
    }

    /// First installed Chromium runtime: Edge → Chrome → Brave (file paths,
    /// then App Paths), per the Phase 4 discovery order.
    pub(super) fn find_browser() -> Option<PathBuf> {
        let pf86 = env_dir("ProgramFiles(x86)");
        let pf = env_dir("ProgramFiles");
        let local = env_dir("LOCALAPPDATA");
        let mut file_candidates: Vec<PathBuf> = Vec::new();
        let mut push = |base: &Option<PathBuf>, rel: &str| {
            if let Some(b) = base {
                file_candidates.push(b.join(rel));
            }
        };
        for rel in [
            r"Microsoft\Edge\Application\msedge.exe",
            r"Google\Chrome\Application\chrome.exe",
            r"BraveSoftware\Brave-Browser\Application\brave.exe",
        ] {
            push(&pf86, rel);
            push(&pf, rel);
            push(&local, rel);
        }
        for cand in file_candidates {
            if cand.is_file() {
                return Some(cand);
            }
        }
        for exe in ["msedge.exe", "chrome.exe", "brave.exe"] {
            if let Some(p) = app_paths(exe) {
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        None
    }

    // ---- launch + HWND hooks ----------------------------------------------

    thread_local! {
        static FIND_TOKEN: std::cell::RefCell<String> = RefCell::new(String::new());
        static FOUND: RefCell<Vec<isize>> = RefCell::new(Vec::new());
    }

    extern "system" fn enum_cb(hwnd: isize, _lparam: isize) -> i32 {
        unsafe {
            let len = GetWindowTextLengthW(hwnd);
            if len > 0 && len < 512 {
                let mut buf = vec![0u16; len as usize + 1];
                let got = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
                if got > 0 {
                    let title = String::from_utf16_lossy(&buf[..got as usize]);
                    FIND_TOKEN.with(|t| {
                        if title.contains(t.borrow().as_str()) {
                            FOUND.with(|f| f.borrow_mut().push(hwnd));
                        }
                    });
                }
            }
        }
        1 // continue enumeration
    }

    fn find_window(token: &str) -> Option<isize> {
        FIND_TOKEN.with(|t| *t.borrow_mut() = token.to_string());
        FOUND.with(|f| f.borrow_mut().clear());
        unsafe {
            EnumWindows(Some(enum_cb), 0);
        }
        FOUND.with(|f| f.borrow().first().copied())
    }

    /// Materialize the embedded icon so `LoadImageW(LR_LOADFROMFILE)` can
    /// read it (best-effort; IO failures just skip the icon).
    fn ensure_icon_file() -> Option<PathBuf> {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| std::env::temp_dir().into())?;
        let dir = base.join("ZRay");
        std::fs::create_dir_all(&dir).ok()?;
        let path = dir.join("zray.ico");
        let same = std::fs::read(&path)
            .map(|cur| cur.as_slice() == super::ICON_BYTES)
            .unwrap_or(false);
        if !same {
            std::fs::write(&path, super::ICON_BYTES).ok()?;
        }
        Some(path)
    }

    unsafe fn apply_dark_mode(hwnd: isize) {
        // DWMWA_USE_IMMERSIVE_DARK_MODE:20 (Win10 20H1+), fallback19.
        let yes: i32 = 1;
        for attr in [20u32, 19u32] {
            let rc = DwmSetWindowAttribute(
                hwnd,
                attr,
                &yes as *const i32 as *const c_void,
                std::mem::size_of::<i32>() as u32,
            );
            if rc == 0 {
                break;
            }
        }
    }

    unsafe fn apply_icon(hwnd: isize) {
        let Some(path) = ensure_icon_file() else {
            return;
        };
        let wide_path = wide(&path.display().to_string());
        let hicon = LoadImageW(
            0,
            wide_path.as_ptr(),
            IMAGE_ICON,
            0,
            0,
            LR_LOADFROMFILE | LR_DEFAULTSIZE,
        );
        if hicon != 0 {
            SendMessageW(hwnd, WM_SETICON, 1, hicon); // ICON_BIG
            SendMessageW(hwnd, WM_SETICON, 0, hicon); // ICON_SMALL
        }
    }

    /// Strip titlebar/borders and float the popup bottom-right above the
    /// taskbar, topmost and non-activating (never steals game focus).
    unsafe fn style_popup(hwnd: isize) {
        SetWindowLongPtrW(hwnd, GWL_STYLE, WS_POPUP | WS_VISIBLE);
        let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        SetWindowLongPtrW(
            hwnd,
            GWL_EXSTYLE,
            (ex & !WS_EX_APPWINDOW) | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        );
        let mut work = Rect::default();
        let ok = SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut work, 0);
        let (x, y) = if ok != 0 {
            (
                work.right - super::POPUP_W - 10,
                work.bottom - super::POPUP_H - 10,
            )
        } else {
            (
                GetSystemMetrics(SM_CXSCREEN) - super::POPUP_W - 10,
                GetSystemMetrics(SM_CYSCREEN) - super::POPUP_H - 10,
            )
        };
        SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            x,
            y,
            super::POPUP_W,
            super::POPUP_H,
            SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_FRAMECHANGED,
        );
    }

    /// Main window: keep the native frame (original Z-Ray aesthetic), apply
    /// dark mode + custom icon, centered on the primary monitor.
    unsafe fn style_main(hwnd: isize) {
        apply_dark_mode(hwnd);
        apply_icon(hwnd);
        // Keep a resizable native frame with working min/max boxes (additive
        // so WS_VISIBLE and friends are never cleared).
        let cur = GetWindowLongPtrW(hwnd, GWL_STYLE);
        SetWindowLongPtrW(
            hwnd,
            GWL_STYLE,
            cur | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_CAPTION | WS_SYSMENU,
        );
        SetWindowPos(
            hwnd,
            0,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
    }

    /// Launch `url` in Chromium app mode and (async) hook its HWND.
    /// `main` selects title token + hook set. Returns false when no
    /// Chromium runtime is installed (caller falls back).
    pub(super) fn launch_app(url: &str, w: i32, h: i32, main: bool) -> bool {
        let Some(exe) = find_browser() else {
            return false;
        };
        let profile = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("ZRay")
            .join("ChromiumProfile");
        let mut cmd = Command::new(&exe);
        cmd.arg(format!("--app={url}"))
            .arg(format!("--window-size={w},{h}"))
            .arg("--new-window")
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg("--no-first-run")
            .arg("--no-default-browser-check");
        if main {
            // Center the main window on the primary monitor.
            unsafe {
                let x = (GetSystemMetrics(SM_CXSCREEN) - w).div_euclid(2);
                let y = (GetSystemMetrics(SM_CYSCREEN) - h).div_euclid(2);
                cmd.arg(format!("--window-position={x},{y}"));
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        if cmd.spawn().is_err() {
            return false;
        }

        let token = if main {
            MAIN_WINDOW_TITLE
        } else {
            NOTIFY_WINDOW_TITLE
        };
        let token = token.to_string();
        let _ = std::thread::Builder::new()
            .name("zray-chromium-hook".into())
            .spawn(move || {
                // The app window appears asynchronously — poll for it.
                for _ in 0..100 {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    if let Some(hwnd) = find_window(&token) {
                        unsafe {
                            if main {
                                style_main(hwnd);
                            } else {
                                style_popup(hwnd);
                            }
                        }
                        let slot = super::hwnd_slot(main);
                        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(hwnd);
                        return;
                    }
                }
            });
        true
    }
}

// ---------------------------------------------------------------------------
// Native notification mini-window page (served at /notify-popup)
// ---------------------------------------------------------------------------

/// Z-Ray's native dark notification card — same aesthetic as the dashboard:
/// glowing `/icon.png` shield, exact-cause box, four live action buttons,
/// 60 FPS slide-in and a hover-paused countdown bar.
pub const NOTIFY_POPUP_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Z-Ray Notification</title>
<link rel="icon" type="image/png" sizes="512x512" href="/icon.png"/>
<style>
:root{--bg:#070A12;--panel:#0C1220;--line:#1B2540;--txt:#D7E1F5;--dim:#7C8DB0;
--accent:#00F5D4;--accent2:#00BBF9;--danger:#FF3B5C;--gold:#F5A623;--ok:#10B981}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%}
body{background:radial-gradient(620px 420px at 85% -15%,#0E1A33 0%,var(--bg) 62%);
color:var(--txt);font:13px/1.45 "Segoe UI",system-ui,sans-serif;overflow:hidden;
display:flex;padding:8px}
#card{flex:1;display:flex;flex-direction:column;gap:8px;background:rgba(12,18,32,.97);
border:1px solid var(--line);border-radius:14px;padding:12px 14px 15px;
box-shadow:0 18px 50px rgba(0,0,0,.6),0 0 26px rgba(0,245,212,.07);
position:relative;transform:translateY(-18px);opacity:0;
transition:transform .2s ease-out,opacity .2s ease-out}
#card.in{transform:translateY(0);opacity:1}
#card.out{opacity:0;transition:opacity .25s ease-in}
.top{display:flex;align-items:center;gap:9px}
.shield{width:38px;height:38px;border-radius:10px;
filter:drop-shadow(0 0 8px rgba(0,245,212,.5));animation:glow 2.2s infinite ease-in-out}
@keyframes glow{0%,100%{filter:drop-shadow(0 0 5px rgba(0,245,212,.3))}
50%{filter:drop-shadow(0 0 14px rgba(0,187,249,.8))}}
.badge{font-size:10px;letter-spacing:.8px;color:var(--accent);border:1px solid #1E3A5F;
background:#0B1426;padding:3px 8px;border-radius:99px;white-space:nowrap}
.sp{flex:1}
#pill{font-size:11px;color:var(--dim);border:1px solid var(--line);background:#0B1426;
padding:3px 9px;border-radius:99px;font-variant-numeric:tabular-nums}
.x{width:26px;height:26px;border-radius:8px;border:1px solid var(--line);background:#101830;
color:var(--dim);cursor:pointer;font-size:13px}
.x:hover{color:var(--txt);border-color:#2A3B66}
#hdr{font-size:14px;font-weight:700}
#path{font-size:10.5px;color:var(--dim);word-break:break-all}
#cause{border-left:3px solid var(--accent);background:#0A1120;border-radius:0 10px 10px 0;
padding:8px 10px;color:#BFD0EE;font-size:12.5px;max-height:72px;overflow:auto}
.btns{display:flex;flex-wrap:wrap;gap:6px;margin-top:auto}
.btns button{flex:1 1 44%;border:1px solid #1E3A5F;
background:linear-gradient(180deg,#101B33,#0C1424);color:var(--txt);padding:7px 8px;
border-radius:9px;cursor:pointer;font-size:11.5px}
.btns button:hover{border-color:var(--accent);color:var(--accent)}
#st{font-size:10.5px;color:var(--dim);min-height:13px}
#bar{position:absolute;left:0;bottom:0;height:3px;width:100%;
border-radius:0 0 14px 14px;overflow:hidden;background:#0A1120}
#bar i{display:block;height:100%;width:100%;
background:linear-gradient(90deg,var(--accent),var(--accent2))}
</style>
</head>
<body>
<div id="card">
  <div class="top">
    <img class="shield" src="/icon.png" alt="Z-Ray"/>
    <span class="badge">Z-RAY · BY TEAM Z-LAG</span>
    <span class="sp"></span>
    <span id="pill">8s</span>
    <button class="x" id="xbt" title="close">✕</button>
  </div>
  <div id="hdr">…</div>
  <div id="path"></div>
  <div id="cause">…</div>
  <div class="btns" id="btns"></div>
  <div id="st"></div>
  <div id="bar"><i id="fill"></i></div>
</div>
<script>
const $=id=>document.getElementById(id);
let card=null,seq=0,hold=8000,remain=8000,paused=false,last=0,done=false,raf=null;
const DEMO={seq:-1,kind:'threat',accent:'#FF3B5C',
 header:'⚡ Z-RAY ALERT: THREAT INTERCEPTED',
 path:'C:\\Users\\you\\Downloads\\fake_crack.bat',
 cause:'Pretends to be a patcher, but secretly extracts browser passwords to a Discord Webhook.',
 hold_ms:15000,context:'demo',buttons:[
 {label:'✅ Allow / Trust',action:'AllowWhitelist'},
 {label:'↩️ Undo Registry Key',action:'UndoRegistryKey'},
 {label:'🗄️ Quarantine',action:'Quarantine'},
 {label:'🔎 Open Full Z-Ray',action:'OpenFull'}]};
async function post(u,b){try{const r=await fetch(u,{method:'POST',
 headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});
 return await r.json()}catch(e){return {ok:false,error:String(e)}}}
async function pull(){try{
 const d=await(await fetch('/api/notify/last')).json();
 if(d.seq&&d.seq!==seq)render(d);
 else if(!seq&&!card)render(DEMO);
 }catch(e){}}
function render(c){
 card=c;if(c.seq>0)seq=c.seq;hold=c.hold_ms||8000;remain=hold;done=false;paused=false;
 $('hdr').textContent=c.header||'';
 $('hdr').style.color=c.accent||'var(--accent)';
 $('card').style.borderColor=c.accent||'var(--line)';
 $('path').textContent=c.path||'';
 $('cause').textContent=c.cause||'';
 $('pill').textContent=Math.max(1,Math.round(hold/1000))+'s';
 $('st').textContent='';
 const bt=$('btns');bt.innerHTML='';
 (c.buttons||[]).forEach(b=>{const el=document.createElement('button');
  el.textContent=b.label;el.onclick=()=>act(b.action);bt.appendChild(el)});
 const el=$('card');el.classList.remove('in','out');
 requestAnimationFrame(()=>requestAnimationFrame(()=>el.classList.add('in')));
 last=performance.now();if(!raf)raf=requestAnimationFrame(tick);}
function tick(now){
 if(!card){raf=null;return}
 const dt=now-last;last=now;
 if(!paused&&!done)remain-=dt;
 $('fill').style.width=Math.max(0,remain/hold*100)+'%';
 if(remain<=0&&!done){done=true;dismiss()}
 raf=requestAnimationFrame(tick);}
function dismiss(){
 $('card').classList.add('out');
 post('/api/notify/close',{});
 setTimeout(()=>{try{window.close()}catch(e){}},350);}
async function act(a){
 const ctx=(card&&card.context)||'';
 const n=Number(ctx)||0;let r;
 if(a==='AllowInstall')r=await post('/api/registry/allow',{session:n});
 else if(a==='UndoInstallerChanges')r=await post('/api/registry/undo',{session:n});
 else if(a==='AbortInstaller')r=await post('/api/registry/abort',{session:n});
 else if(a==='TrustOptimizer')r=await post('/api/registry/trust',{id:n});
 else if(a==='UndoRegistryKey')r=await post('/api/registry/revert',{id:n});
 else if(a==='OpenFull'){window.open('/','zrayMain');post('/api/notify/close',{});return}
 else r=await post('/api/notify/action',{action:a,context:ctx});
 $('st').textContent=(r&&r.ok)?('✓ '+(r.detail||'done')):('✕ '+((r&&r.error)||'failed'));}
$('xbt').onclick=dismiss;
$('card').onmouseenter=()=>paused=true;
$('card').onmouseleave=()=>paused=false;
pull();setInterval(pull,700);
</script>
</body>
</html>"##;
