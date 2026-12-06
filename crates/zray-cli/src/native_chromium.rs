//! Standalone native desktop host — a true in-process Win32 window with an
//! embedded WebView2 controller (Microsoft Edge runtime loaded from
//! `EmbeddedBrowserWebView.dll`). No external browser is ever spawned.
//!
//! * **Main window** (`zray gui` / double-click `zray.exe`): frameless
//!   `"ZRayNativeWindow"` (1200x780) with a GDI titlebar (`─ □ ✕` hit-test
//!   zones), DWM dark mode + `DWMWA_WINDOW_CORNER_PREFERENCE` rounding, and
//!   the dashboard hosted in-process via raw COM
//!   (`CreateWebViewEnvironmentWithOptionsInternal` →
//!   `CreateCoreWebView2Controller` → `Navigate`, `put_Bounds` on `WM_SIZE`).
//!   While WebView2 initializes — or when the runtime is absent (Server
//!   Core) — a double-buffered GDI dark canvas shows live status with
//!   clickable `[Retry WebView2]` / `[Copy Dashboard URL]` buttons. The
//!   window ALWAYS opens and NEVER falls back to `msedge/chrome --app`.
//! * **Notifications**: the borderless Cyber-HUD card (GDI, hover-pause
//!   countdown, hit-tested buttons) lives in `zray-realtime::custom_notify`;
//!   this module keeps the HTML preview served at `/notify-popup`.
//! * **Linux / CI**: clean server-only stub — every route keeps working.

use serde_json::{json, Value};
use std::sync::atomic::{AtomicU16, Ordering};

/// Main native window size (spec).
#[cfg(windows)]
pub const MAIN_W: i32 = 1400;
/// Main native window size (spec).
#[cfg(windows)]
pub const MAIN_H: i32 = 900;

/// Title of the main native desktop window (also the focus-lookup token).
#[cfg(windows)]
pub const MAIN_WINDOW_TITLE: &str = "Z-Ray — Z-Pulse Command Center";

/// Embedded app icon (materialized for `WM_SETICON` + the GDI canvas).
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

/// Open the main native desktop window hosting `http://127.0.0.1:{port}/`
/// in-process (embedded WebView2). Never spawns an external browser; on
/// non-Windows this is a headless no-op that returns the dashboard URL.
pub fn launch_main_window(port: u16) -> String {
    let url = format!("http://127.0.0.1:{port}/");
    #[cfg(windows)]
    win::spawn_main_window(port);
    #[cfg(not(windows))]
    println!("[zray] headless host: dashboard at {url}");
    url
}

/// Close the native notification card (the GDI Cyber-HUD window in
/// `zray-realtime`). Reports whether a card was actually open.
pub fn close_notification() -> Value {
    #[cfg(windows)]
    {
        json!({ "closed": zray_realtime::custom_notify::close_cards() })
    }
    #[cfg(not(windows))]
    {
        json!({ "closed": false })
    }
}

/// Hide the console window (double-click `zray.exe` entry point).
#[cfg(windows)]
pub fn hide_console_window() {
    win::hide_console();
}

/// Focus an already-running main window (second double-click).
#[cfg(windows)]
pub fn focus_existing_main_window() -> bool {
    win::focus_existing()
}

/// Modal error box for desktop-entry failures (console is hidden).
#[cfg(windows)]
pub fn show_desktop_error(msg: &str) {
    win::error_box(msg);
}

/// HTML titlebar window controls (`/api/window/{minimize,maximize,close,drag}`)
/// — acts on whichever main window is live (standalone `--app` Chromium or
/// the native shell). Phase 5 §3.
pub fn window_command(cmd: &str) -> bool {
    #[cfg(windows)]
    {
        return win::window_command(cmd);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
        false
    }
}

// ---------------------------------------------------------------------------
// Notification JSON + HTML preview (HTTP fallback renderer)
// ---------------------------------------------------------------------------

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
// Windows implementation — frameless Win32 window + in-process WebView2
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win {
    use super::{ICON_BYTES, MAIN_H, MAIN_W, MAIN_WINDOW_TITLE};
    use std::ffi::c_void;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    // ------------------------------ structs ------------------------------

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct WndClassExW {
        cb_size: u32,
        style: u32,
        wnd_proc: usize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: isize,
        h_icon: isize,
        h_cursor: isize,
        hbr_background: isize,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: isize,
    }

    #[repr(C)]
    struct PaintStruct {
        hdc: isize,
        f_erase: i32,
        rc_paint: Rect,
        f_restore: i32,
        f_inc_update: i32,
        rgb_reserved: [u8; 32],
    }

    #[repr(C)]
    struct Msg {
        hwnd: isize,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: Point,
    }

    #[repr(C)]
    struct MinMaxInfo {
        pt_reserved: Point,
        pt_max_size: Point,
        pt_max_position: Point,
        pt_min_track_size: Point,
        pt_max_track_size: Point,
    }

    #[repr(C)]
    struct TrackMouseEv {
        cb_size: u32,
        dw_flags: u32,
        hwnd_track: isize,
        dw_hover_time: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels: i32,
        bi_y_pels: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq)]
    struct Guid {
        d1: u32,
        d2: u16,
        d3: u16,
        d4: [u8; 8],
    }

    // -------------------------------- FFI --------------------------------

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassExW(cls: *const WndClassExW) -> u16;
        fn CreateWindowExW(
            ex: u32,
            class: *const u16,
            title: *const u16,
            style: u32,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            parent: isize,
            menu: isize,
            inst: isize,
            param: *mut c_void,
        ) -> isize;
        fn DefWindowProcW(hwnd: isize, msg: u32, w: usize, l: isize) -> isize;
        fn ShowWindow(hwnd: isize, cmd: i32) -> i32;
        fn UpdateWindow(hwnd: isize) -> i32;
        fn PostQuitMessage(code: i32);
        fn GetMessageW(msg: *mut Msg, hwnd: isize, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> isize;
        fn BeginPaint(hwnd: isize, ps: *mut PaintStruct) -> isize;
        fn EndPaint(hwnd: isize, ps: *const PaintStruct) -> i32;
        fn FillRect(hdc: isize, rc: *const Rect, brush: isize) -> i32;
        fn DrawTextW(hdc: isize, text: *const u16, count: i32, rc: *mut Rect, fmt: u32) -> i32;
        fn SetTextColor(hdc: isize, color: u32) -> u32;
        fn SetBkMode(hdc: isize, mode: i32) -> i32;
        fn InvalidateRect(hwnd: isize, rc: *const Rect, erase: i32) -> i32;
        fn GetClientRect(hwnd: isize, rc: *mut Rect) -> i32;
        fn LoadCursorW(inst: isize, name: *const u16) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, idx: i32, val: isize) -> isize;
        fn GetWindowLongPtrW(hwnd: isize, idx: i32) -> isize;
        fn SystemParametersInfoW(action: u32, param: u32, pv: *mut c_void, ini: u32) -> i32;
        fn GetSystemMetrics(idx: i32) -> i32;
        fn SendMessageW(hwnd: isize, msg: u32, w: usize, l: isize) -> isize;
        fn LoadImageW(
            inst: isize,
            name: *const u16,
            typ: u32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> isize;
        fn DrawIconEx(
            hdc: isize,
            x: i32,
            y: i32,
            icon: isize,
            w: i32,
            h: i32,
            step: u32,
            flip: isize,
            flags: u32,
        ) -> i32;
        fn SetForegroundWindow(hwnd: isize) -> i32;
        fn EnumWindows(cb: Option<extern "system" fn(isize, isize) -> i32>, lparam: isize) -> i32;
        fn GetWindowTextW(hwnd: isize, buf: *mut u16, max: i32) -> i32;
        fn GetWindowTextLengthW(hwnd: isize) -> i32;
        fn IsWindowVisible(hwnd: isize) -> i32;
        fn IsWindow(hwnd: isize) -> i32;
        fn ReleaseCapture() -> i32;
        fn SetWindowPos(
            hwnd: isize,
            insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
        fn IsZoomed(hwnd: isize) -> i32;
        fn TrackMouseEvent(ev: *mut TrackMouseEv) -> i32;
        fn OpenClipboard(owner: isize) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(fmt: u32, mem: isize) -> isize;
        fn MessageBoxW(owner: isize, text: *const u16, cap: *const u16, typ: u32) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: isize) -> isize;
        fn CreateDIBSection(
            hdc: isize,
            bmi: *const BitmapInfoHeader,
            usage: u32,
            bits: *mut *mut c_void,
            section: isize,
            offset: u32,
        ) -> isize;
        fn SelectObject(hdc: isize, obj: isize) -> isize;
        fn BitBlt(
            dst: isize,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            src: isize,
            sx: i32,
            sy: i32,
            rop: u32,
        ) -> i32;
        fn DeleteDC(hdc: isize) -> i32;
        fn DeleteObject(obj: isize) -> i32;
        fn CreateSolidBrush(color: u32) -> isize;
        fn CreatePen(style: i32, width: i32, color: u32) -> isize;
        fn RoundRect(hdc: isize, x1: i32, y1: i32, x2: i32, y2: i32, rw: i32, rh: i32) -> i32;
        fn CreateFontW(
            h: i32,
            w: i32,
            esc: i32,
            orient: i32,
            weight: i32,
            italic: u32,
            underline: u32,
            strike: u32,
            charset: u32,
            out_prec: u32,
            clip_prec: u32,
            quality: u32,
            pitch: u32,
            face: *const u16,
        ) -> isize;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> isize;
        fn LoadLibraryW(path: *const u16) -> isize;
        fn GetProcAddress(module: isize, name: *const u8) -> isize;
        fn GetConsoleWindow() -> isize;
        fn GlobalAlloc(flags: u32, bytes: usize) -> isize;
        fn GlobalLock(mem: isize) -> *mut c_void;
        fn GlobalUnlock(mem: isize) -> i32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(reserved: *mut c_void, coinit: u32) -> i32;
        fn CoUninitialize();
    }

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(hwnd: isize, attr: u32, value: *const c_void, size: u32) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: usize,
            subkey: *const u16,
            opts: u32,
            sam: u32,
            out: *mut usize,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: usize,
            name: *const u16,
            reserved: *mut u32,
            typ: *mut u32,
            data: *mut u8,
            len: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: usize) -> i32;
    }

    // ------------------------------- consts ------------------------------

    const CLASS_NAME: &str = "ZRayNativeWindow";
    const GWLP_USERDATA: i32 = -21;
    const GWL_STYLE: i32 = -16;
    const GWL_EXSTYLE: i32 = -20;

    const WS_POPUP: u32 = 0x8000_0000;
    const WS_THICKFRAME: u32 = 0x0004_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_MINIMIZEBOX: u32 = 0x0002_0000;
    const WS_MAXIMIZEBOX: u32 = 0x0001_0000;
    const WS_SYSMENU: u32 = 0x0008_0000;
    const WS_EX_APPWINDOW: u32 = 0x0004_0000;

    const SW_HIDE: i32 = 0;
    const SW_SHOW: i32 = 5;
    const SW_MINIMIZE: i32 = 6;
    const SW_RESTORE: i32 = 9;
    const SW_MAXIMIZE: i32 = 3;

    const WM_DESTROY: u32 = 0x0002;
    const WM_SIZE: u32 = 0x0005;
    const WM_PAINT: u32 = 0x000F;
    const WM_ERASEBKGND: u32 = 0x0014;
    const WM_GETMINMAXINFO: u32 = 0x0024;
    const WM_SETICON: u32 = 0x007F;
    const WM_NCHITTEST: u32 = 0x0084;
    const WM_SYSCOMMAND: u32 = 0x0112;
    const WM_MOUSEMOVE: u32 = 0x0200;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_MOUSELEAVE: u32 = 0x02A3;

    const HTCLIENT: isize = 1;
    const HTCAPTION: isize = 2;
    const HTLEFT: isize = 10;
    const HTRIGHT: isize = 11;
    const HTTOP: isize = 12;
    const HTTOPLEFT: isize = 13;
    const HTTOPRIGHT: isize = 14;
    const HTBOTTOM: isize = 15;
    const HTBOTTOMLEFT: isize = 16;
    const HTBOTTOMRIGHT: isize = 17;

    const SC_CLOSE: usize = 0xF060;
    const SC_KEYMENU: usize = 0xF010;

    const SPI_GETWORKAREA: u32 = 0x0030;
    const SM_CXSCREEN: i32 = 0;
    const SM_CYSCREEN: i32 = 1;

    const IMAGE_ICON: u32 = 1;
    const LR_LOADFROMFILE: u32 = 0x0010;
    const LR_DEFAULTSIZE: u32 = 0x0040;
    const LR_SHARED: u32 = 0x8000;
    const DI_NORMAL: u32 = 0x0003;

    const KEY_READ: u32 = 0x20019;
    const KEY_WOW64_32KEY: u32 = 0x0200;
    const KEY_WOW64_64KEY: u32 = 0x0100;
    const REG_SZ: u32 = 1;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const WM_NCLBUTTONDOWN: u32 = 0x00A1;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    const SWP_SHOWWINDOW: u32 = 0x0040;

    /// Custom titlebar height (webview bounds start below it).
    const TB_H: i32 = 36;
    /// Titlebar button width (`─` / `□` / `✕` zones).
    const BTN_W: i32 = 46;

    const TRANSPARENT: i32 = 1;
    const SRCCOPY: u32 = 0x00CC_0020;
    const DIB_RGB_COLORS: u32 = 0;
    const GMEM_MOVEABLE: u32 = 0x0002;
    const CF_TEXT: u32 = 1;
    const MB_OK: u32 = 0x0000;
    const MB_ICONERROR: u32 = 0x0010;
    const TME_LEAVE: u32 = 0x0002;

    const PS_SOLID: i32 = 0;

    const DEFAULT_CHARSET: u32 = 1;
    const OUT_DEFAULT_PRECIS: u32 = 0;
    const CLIP_DEFAULT_PRECIS: u32 = 0;
    const CLEARTYPE_QUALITY: u32 = 5;
    const DEFAULT_PITCH: u32 = 0;
    const FF_DONTCARE: u32 = 0;
    const FW_SEMIBOLD: i32 = 600;

    /// `DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX`
    const DT_CENTER_C: u32 = 0x0001 | 0x0010 | 0x2000 | 0x8000 | 0x0800;
    /// `DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX`
    const DT_TITLE: u32 = 0x0010 | 0x2000 | 0x8000 | 0x0800;

    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_USE_IMMERSIVE_DARK_MODE_OLD: u32 = 19;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_ROUND: u32 = 2;

    // ------------------------------- colors ------------------------------

    const fn rgb(r: u8, g: u8, b: u8) -> u32 {
        r as u32 | ((g as u32) << 8) | ((b as u32) << 16)
    }

    const COL_BG: u32 = rgb(10, 16, 32); // #0A1020
    const COL_TITLEBAR: u32 = rgb(13, 21, 38); // #0D1526
    const COL_LINE: u32 = rgb(30, 41, 59); // #1E293B
    const COL_TEXT: u32 = rgb(226, 232, 240); // #E2E8F0
    const COL_DIM: u32 = rgb(100, 116, 139); // #64748B
    const COL_ACCENT: u32 = rgb(56, 189, 248); // #38BDF8
    const COL_RED: u32 = rgb(239, 68, 68); // #EF4444
    const COL_BTN: u32 = rgb(30, 41, 59); // #1E293B
    const COL_BTN_HOVER: u32 = rgb(51, 65, 85); // #334155
    const COL_CLOSE_HOVER: u32 = rgb(220, 38, 38); // #DC2626

    // ------------------------------- helpers -----------------------------

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn client_size(hwnd: isize) -> (i32, i32) {
        let mut rc = Rect::default();
        unsafe {
            GetClientRect(hwnd, &mut rc);
        }
        (rc.right, rc.bottom)
    }

    fn work_area() -> (i32, i32) {
        let mut rc = Rect::default();
        let ok = unsafe {
            SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut rc as *mut Rect as *mut c_void, 0)
        };
        if ok == 0 {
            (unsafe { GetSystemMetrics(SM_CXSCREEN) }, unsafe {
                GetSystemMetrics(SM_CYSCREEN)
            })
        } else {
            (rc.right - rc.left, rc.bottom - rc.top)
        }
    }

    /// Materialize the embedded `.ico` for `LoadImageW`.
    fn ensure_icon_file() -> Option<PathBuf> {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| std::env::temp_dir().into())?;
        let dir = base.join("ZRay");
        std::fs::create_dir_all(&dir).ok()?;
        let path = dir.join("zray.ico");
        let same = std::fs::read(&path)
            .map(|cur| cur.as_slice() == ICON_BYTES)
            .unwrap_or(false);
        if !same {
            std::fs::write(&path, ICON_BYTES).ok()?;
        }
        Some(path)
    }

    unsafe fn load_shared_icon() -> isize {
        let Some(path) = ensure_icon_file() else {
            return 0;
        };
        let wp = wide(&path.display().to_string());
        LoadImageW(
            0,
            wp.as_ptr(),
            IMAGE_ICON,
            0,
            0,
            LR_LOADFROMFILE | LR_DEFAULTSIZE | LR_SHARED,
        )
    }

    unsafe fn apply_dark_mode(hwnd: isize) {
        let yes: i32 = 1;
        for attr in [
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            DWMWA_USE_IMMERSIVE_DARK_MODE_OLD,
        ] {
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
        let pref: u32 = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &pref as *const u32 as *const c_void,
            std::mem::size_of::<u32>() as u32,
        );
    }

    // --------------------------- WebView2 discovery -----------------------

    /// Stable WebView2 channel GUID (EdgeUpdate `Clients` key).
    const WV2_GUID: &str = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";

    fn arch_dir() -> &'static str {
        if cfg!(target_arch = "aarch64") {
            "arm64"
        } else if cfg!(target_arch = "x86") {
            "x86"
        } else {
            "x64"
        }
    }

    /// Probe the known layouts under an install/version folder.
    fn dll_in(dir: &Path) -> Option<PathBuf> {
        let arch = arch_dir();
        let cands = [
            dir.join("EBWebView")
                .join(arch)
                .join("EmbeddedBrowserWebView.dll"),
            dir.join(arch).join("EmbeddedBrowserWebView.dll"),
            dir.join("EmbeddedBrowserWebView.dll"),
        ];
        cands.into_iter().find(|p| p.is_file())
    }

    /// Highest-versioned child folder containing the client DLL.
    fn glob_app_dll(app_root: &Path) -> Option<PathBuf> {
        let rd = std::fs::read_dir(app_root).ok()?;
        let mut dirs: Vec<PathBuf> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        dirs.reverse();
        dirs.iter().find_map(|d| dll_in(d))
    }

    unsafe fn reg_sz(hive: usize, subkey: &str, value: &str, view: u32) -> Option<String> {
        let sk = wide(subkey);
        let mut h: usize = 0;
        if RegOpenKeyExW(hive, sk.as_ptr(), 0, KEY_READ | view, &mut h) != 0 {
            return None;
        }
        let vn = wide(value);
        let mut typ: u32 = 0;
        let mut len: u32 = 0;
        let mut rc = RegQueryValueExW(
            h,
            vn.as_ptr(),
            std::ptr::null_mut(),
            &mut typ,
            std::ptr::null_mut(),
            &mut len,
        );
        if rc != 0 || typ != REG_SZ || len == 0 {
            RegCloseKey(h);
            return None;
        }
        let mut buf = vec![0u16; (len as usize / 2 + 1) as usize];
        let mut len2 = len;
        rc = RegQueryValueExW(
            h,
            vn.as_ptr(),
            std::ptr::null_mut(),
            &mut typ,
            buf.as_mut_ptr() as *mut u8,
            &mut len2,
        );
        RegCloseKey(h);
        if rc != 0 || typ != REG_SZ {
            return None;
        }
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..n]))
    }

    /// Locate `EmbeddedBrowserWebView.dll`: EdgeUpdate registry clients /
    /// client-state keys (HKLM + HKCU, 32-bit view) then the well-known
    /// `Microsoft\EdgeWebView\Application\*` install folders.
    fn find_webview2_dll() -> Option<PathBuf> {
        const HKLM: usize = 0x8000_0002;
        const HKCU: usize = 0x8000_0001;
        let subkeys = [
            format!("SOFTWARE\\Microsoft\\EdgeUpdate\\Clients\\{WV2_GUID}"),
            format!("SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\Clients\\{WV2_GUID}"),
            format!("SOFTWARE\\Microsoft\\EdgeUpdate\\ClientState\\{WV2_GUID}"),
            format!("SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\ClientState\\{WV2_GUID}"),
        ];
        for hive in [HKLM, HKCU] {
            for (i, sub) in subkeys.iter().enumerate() {
                let view = if i % 2 == 0 { KEY_WOW64_32KEY } else { 0 };
                if let Some(val) = unsafe { reg_sz(hive, sub, "EBWebView", view) } {
                    let p = PathBuf::from(val);
                    if let Some(d) = dll_in(&p) {
                        return Some(d);
                    }
                    if p.is_dir() {
                        if let Some(d) = glob_app_dll(&p) {
                            return Some(d);
                        }
                    }
                }
            }
        }
        for var in ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"] {
            if let Some(root) = std::env::var_os(var) {
                let app = PathBuf::from(root)
                    .join("Microsoft")
                    .join("EdgeWebView")
                    .join("Application");
                if let Some(d) = glob_app_dll(&app) {
                    return Some(d);
                }
            }
        }
        None
    }

    fn user_data_dir() -> String {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("ZRay")
            .join("ChromiumProfile")
            .display()
            .to_string()
    }

    // ---------------- UI engines: Electron shell → Chromium ----------------

    /// HWND of the external `--app` window (0 = none).
    static EXTERNAL_HWND: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);
    /// HWND of the native shell window (0 = not created yet).
    static NATIVE_HWND: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);

    fn env_dir(name: &str) -> Option<PathBuf> {
        std::env::var_os(name).map(PathBuf::from)
    }

    /// Registry `App Paths` lookup (HKLM, default value = full path).
    fn app_paths(exe: &str) -> Option<PathBuf> {
        let sub = wide(&format!(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe}"
        ));
        let mut hkey: usize = 0;
        let rc = unsafe {
            RegOpenKeyExW(
                0x8000_0002,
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
        if rc != 0 || len == 0 || len > 4096 || ty != REG_SZ {
            unsafe {
                RegCloseKey(hkey);
            }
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
        unsafe {
            RegCloseKey(hkey);
        }
        if rc != 0 {
            return None;
        }
        buf.truncate(len as usize);
        let units: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16_lossy(&units);
        let p = PathBuf::from(s.trim_matches('\0'));
        if p.is_file() {
            Some(p)
        } else {
            None
        }
    }

    /// Bundled Electron shell (`<base>/ui/electron.exe`) — the FIRST-choice
    /// UI engine: a self-contained frameless Chromium window in the style
    /// of Z-LAG-TOOLBOX. Needs no WebView2 runtime and no installed browser.
    fn find_electron_shell() -> Option<PathBuf> {
        let mut bases: Vec<PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(d) = exe.parent() {
                bases.push(d.to_path_buf());
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            bases.push(cwd);
        }
        // dev layout: target/{debug,release}/ → walk up to the repo root.
        if let Some(first) = bases.first().cloned() {
            let mut p = first;
            for _ in 0..3 {
                match p.parent() {
                    Some(parent) => {
                        p = parent.to_path_buf();
                        bases.push(p.clone());
                    }
                    None => break,
                }
            }
        }
        for b in bases {
            for rel in [
                PathBuf::from("ui").join("electron.exe"),
                PathBuf::from("ui")
                    .join("node_modules")
                    .join("electron")
                    .join("dist")
                    .join("electron.exe"),
            ] {
                let cand = b.join(&rel);
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
        None
    }

    /// Style/hide hook shared by the external engines: waits for the titled
    /// window, hides the native shell (and, when `styled`, frameless-strips
    /// a raw `--app` Chromium window). On timeout the native shell surfaces
    /// `fail_status` / `fail_detail` on its canvas.
    fn hook_external_window(
        native_hwnd: isize,
        styled: bool,
        fail_status: &'static str,
        fail_detail: String,
    ) {
        let token = MAIN_WINDOW_TITLE.to_string();
        let _ = std::thread::Builder::new()
            .name("zray-shell-hook".into())
            .spawn(move || {
                for _ in 0..150 {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    let wins = find_windows(&token, native_hwnd);
                    if let Some(h) = wins.first().copied() {
                        EXTERNAL_HWND.store(h, Ordering::SeqCst);
                        unsafe {
                            if styled {
                                style_external_main(h);
                            }
                            // The native shell bows out — the desktop window
                            // is now the main UI.
                            ShowWindow(native_hwnd, SW_HIDE);
                        }
                        if styled {
                            // Chromium can re-apply its own frame while the
                            // page loads — restyle once more after it settles.
                            std::thread::sleep(std::time::Duration::from_millis(1400));
                            unsafe {
                                if IsWindow(h) != 0 {
                                    style_external_main(h);
                                }
                            }
                        } else {
                            // The Electron shell is already frameless.
                            unsafe {
                                SetForegroundWindow(h);
                            }
                        }
                        return;
                    }
                }
                // No window appeared — tell the user on the native shell.
                unsafe {
                    let sp = GetWindowLongPtrW(native_hwnd, GWLP_USERDATA) as *mut HostState;
                    if !sp.is_null() {
                        let st = &mut *sp;
                        st.status = fail_status;
                        st.detail = fail_detail;
                        InvalidateRect(native_hwnd, std::ptr::null(), 0);
                    }
                }
            });
    }

    /// Launch the bundled Electron shell (Z-LAG-TOOLBOX-style engine).
    fn spawn_electron_main(url: &str, native_hwnd: isize) -> bool {
        use std::process::Command;
        let Some(exe) = find_electron_shell() else {
            return false;
        };
        let Some(app_dir) = exe.parent() else {
            return false;
        };
        let mut cmd = Command::new(&exe);
        cmd.arg(app_dir)
            .arg(format!("--url={url}"))
            .arg(format!("--width={MAIN_W}"))
            .arg(format!("--height={MAIN_H}"));
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        if cmd.spawn().is_err() {
            return false;
        }
        hook_external_window(
            native_hwnd,
            false,
            "no-shell",
            "Z-Ray Electron shell window did not appear — reinstall Z-Ray".into(),
        );
        true
    }

    /// Installed Chromium-family browser — the fallback UI engine.
    fn find_browser() -> Option<PathBuf> {
        let pf86 = env_dir("ProgramFiles(x86)");
        let pf = env_dir("ProgramFiles");
        let local = env_dir("LOCALAPPDATA");
        let mut cands: Vec<PathBuf> = Vec::new();
        let mut push = |base: &Option<PathBuf>, rel: &str| {
            if let Some(b) = base {
                cands.push(b.join(rel));
            }
        };
        for rel in [
            r"Microsoft\Edge\Application\msedge.exe",
            r"Microsoft\Edge Beta\Application\msedge.exe",
            r"Microsoft\Edge Dev\Application\msedge.exe",
            r"Google\Chrome\Application\chrome.exe",
            r"Google\Chrome Beta\Application\chrome.exe",
            r"BraveSoftware\Brave-Browser\Application\brave.exe",
            r"Vivaldi\Application\vivaldi.exe",
            r"Chromium\Application\chrome.exe",
            r"Opera\opera.exe",
        ] {
            push(&pf86, rel);
            push(&pf, rel);
            push(&local, rel);
        }
        for cand in cands {
            if cand.is_file() {
                return Some(cand);
            }
        }
        for exe in [
            "msedge.exe",
            "chrome.exe",
            "brave.exe",
            "vivaldi.exe",
            "opera.exe",
        ] {
            if let Some(p) = app_paths(exe) {
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        // Last resort: whatever is on PATH.
        if let Some(path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path) {
                for exe in ["msedge.exe", "chrome.exe", "brave.exe", "vivaldi.exe"] {
                    let p = dir.join(exe);
                    if p.is_file() {
                        return Some(p);
                    }
                }
            }
        }
        None
    }

    thread_local! {
        static FIND_TOKEN: std::cell::RefCell<String> =
            std::cell::RefCell::new(String::new());
        static FOUND: std::cell::RefCell<Vec<isize>> = std::cell::RefCell::new(Vec::new());
    }

    extern "system" fn enum_cb(hwnd: isize, _lparam: isize) -> i32 {
        unsafe {
            let skip = EXTERNAL_SKIP.with(|s| s.get());
            if skip != 0 && hwnd == skip {
                return 1;
            }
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
        1
    }

    thread_local! {
        static EXTERNAL_SKIP: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
    }

    /// All top-level windows whose title contains `token` (optionally
    /// skipping our own native HWND so the external `--app` window is found).
    fn find_windows(token: &str, skip: isize) -> Vec<isize> {
        FIND_TOKEN.with(|t| *t.borrow_mut() = token.to_string());
        FOUND.with(|f| f.borrow_mut().clear());
        EXTERNAL_SKIP.with(|s| s.set(skip));
        unsafe {
            EnumWindows(Some(enum_cb), 0);
        }
        FOUND.with(|f| f.borrow().clone())
    }

    /// The main window to act on: visible first, then the external
    /// fallback, then any match.
    fn main_hwnd() -> Option<isize> {
        let wins = find_windows(MAIN_WINDOW_TITLE, 0);
        if wins.is_empty() {
            return None;
        }
        wins.iter()
            .copied()
            .find(|h| unsafe { IsWindowVisible(*h) != 0 })
            .or_else(|| {
                let e = EXTERNAL_HWND.load(Ordering::SeqCst);
                if e != 0 && wins.contains(&e) {
                    Some(e)
                } else {
                    None
                }
            })
            .or(Some(wins[0]))
    }

    /// Frameless style-strip for the external `--app` window (spec §2):
    /// `WS_POPUP | WS_THICKFRAME | WS_VISIBLE`, dark DWM frame, rounded
    /// corners, `zray.ico`, centered at MAIN_W x MAIN_H.
    unsafe fn style_external_main(hwnd: isize) {
        SetWindowLongPtrW(
            hwnd,
            GWL_STYLE,
            (WS_POPUP | WS_THICKFRAME | WS_VISIBLE) as isize,
        );
        let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex & !WS_EX_APPWINDOW as isize);
        apply_dark_mode(hwnd);
        let icon = load_shared_icon();
        if icon != 0 {
            SendMessageW(hwnd, WM_SETICON, 1, icon);
            SendMessageW(hwnd, WM_SETICON, 0, icon);
        }
        let x = (GetSystemMetrics(SM_CXSCREEN) - MAIN_W) / 2;
        let y = (GetSystemMetrics(SM_CYSCREEN) - MAIN_H) / 2;
        SetWindowPos(
            hwnd,
            0,
            x,
            y,
            MAIN_W,
            MAIN_H,
            SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED | SWP_SHOWWINDOW,
        );
    }

    /// Hybrid fallback: launch `url` in an external Chromium-family `--app`
    /// window (CREATE_NO_WINDOW, isolated profile) and style-strip it to a
    /// frameless native window. Returns false when no browser is installed
    /// (caller keeps the GDI canvas as the last resort).
    fn spawn_external_main(url: &str, native_hwnd: isize) -> bool {
        use std::process::Command;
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
            .arg(format!("--window-size={MAIN_W},{MAIN_H}"))
            .arg("--new-window")
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg("--no-first-run")
            .arg("--no-default-browser-check");
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        if cmd.spawn().is_err() {
            return false;
        }
        hook_external_window(
            native_hwnd,
            true,
            "no-browser",
            "Chromium window did not appear — install Edge, Chrome, or Brave".into(),
        );
        true
    }

    // --------------------------- WebView2 host ----------------------------

    const IID_IUNKNOWN: Guid = Guid {
        d1: 0x0000_0000,
        d2: 0x0000,
        d3: 0x0000,
        d4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    /// `ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler`
    const IID_ENV_DONE: Guid = Guid {
        d1: 0x4E8A_3389,
        d2: 0xC9D8,
        d3: 0x4BD2,
        d4: [0xB6, 0xB5, 0x12, 0x4F, 0xEE, 0x6C, 0xC1, 0x4D],
    };
    /// `ICoreWebView2CreateCoreWebView2ControllerCompletedHandler`
    const IID_CTRL_DONE: Guid = Guid {
        d1: 0x6C48_19F3,
        d2: 0xC9B7,
        d3: 0x4260,
        d4: [0x81, 0x27, 0xC9, 0xF5, 0xBD, 0xE7, 0xF6, 0x8C],
    };

    const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;

    #[derive(Clone, Copy, PartialEq)]
    enum Hover {
        None,
        Close,
        Max,
        Min,
        Retry,
        Copy,
    }

    struct HostState {
        url: String,
        /// `starting` | `ready` | `external` | `no-shell` | `no-browser` | `no-runtime` | `failed`
        status: &'static str,
        detail: String,
        env: *mut c_void,
        ctrl: *mut c_void,
        webview: *mut c_void,
        hmod: isize,
        icon: isize,
        font_title: isize,
        font_body: isize,
        font_small: isize,
        hover: Hover,
    }

    impl HostState {
        fn new(url: String) -> HostState {
            HostState {
                url,
                status: "starting",
                detail: String::new(),
                env: std::ptr::null_mut(),
                ctrl: std::ptr::null_mut(),
                webview: std::ptr::null_mut(),
                hmod: 0,
                icon: unsafe { load_shared_icon() },
                font_title: make_font(17, FW_SEMIBOLD),
                font_body: make_font(14, 400),
                font_small: make_font(12, 400),
                hover: Hover::None,
            }
        }
    }

    impl Drop for HostState {
        fn drop(&mut self) {
            unsafe {
                for p in [self.webview, self.ctrl, self.env] {
                    if !p.is_null() {
                        com_release(p);
                    }
                }
                for f in [self.font_title, self.font_body, self.font_small] {
                    if f != 0 {
                        DeleteObject(f);
                    }
                }
            }
        }
    }

    fn make_font(px: i32, weight: i32) -> isize {
        unsafe {
            CreateFontW(
                -px,
                0,
                0,
                0,
                weight,
                0,
                0,
                0,
                DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY,
                DEFAULT_PITCH | FF_DONTCARE,
                wide("Segoe UI").as_ptr(),
            )
        }
    }

    // ------------------------ raw COM handler objects ----------------------

    #[repr(C)]
    struct ComHandlerVtbl {
        qi: extern "system" fn(*mut ComHandler, *const Guid, *mut *mut c_void) -> i32,
        addref: extern "system" fn(*mut ComHandler) -> u32,
        release: extern "system" fn(*mut ComHandler) -> u32,
        invoke: extern "system" fn(*mut ComHandler, i32, *mut c_void) -> i32,
    }

    #[repr(C)]
    struct ComHandler {
        vtbl: *const ComHandlerVtbl,
        refs: AtomicU32,
        /// 0 = environment-completed handler, 1 = controller-completed handler
        kind: u8,
        hwnd: isize,
        url: String,
    }

    static HANDLER_VTBL: ComHandlerVtbl = ComHandlerVtbl {
        qi: handler_qi,
        addref: handler_addref,
        release: handler_release,
        invoke: handler_invoke,
    };

    extern "system" fn handler_qi(
        this: *mut ComHandler,
        riid: *const Guid,
        out: *mut *mut c_void,
    ) -> i32 {
        unsafe {
            let h = &*this;
            let want = if h.kind == 0 {
                &IID_ENV_DONE
            } else {
                &IID_CTRL_DONE
            };
            if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, want) {
                *out = this as *mut c_void;
                handler_addref(this);
                0
            } else {
                *out = std::ptr::null_mut();
                E_NOINTERFACE
            }
        }
    }

    extern "system" fn handler_addref(this: *mut ComHandler) -> u32 {
        unsafe { (*this).refs.fetch_add(1, Ordering::SeqCst) + 1 }
    }

    extern "system" fn handler_release(this: *mut ComHandler) -> u32 {
        let n = unsafe { (*this).refs.fetch_sub(1, Ordering::SeqCst) - 1 };
        if n == 0 {
            unsafe {
                drop(Box::from_raw(this));
            }
        }
        n
    }

    extern "system" fn handler_invoke(this: *mut ComHandler, hr: i32, arg: *mut c_void) -> i32 {
        unsafe {
            let h = &*this;
            let sp = GetWindowLongPtrW(h.hwnd, GWLP_USERDATA) as *mut HostState;
            if sp.is_null() {
                return 0;
            }
            let st = &mut *sp;
            match h.kind {
                0 => {
                    if hr < 0 || arg.is_null() {
                        st.status = "failed";
                        st.detail = format!("environment creation failed ({hr:#x})");
                        InvalidateRect(h.hwnd, std::ptr::null(), 0);
                        return 0;
                    }
                    st.env = arg;
                    com_addref(arg);
                    let ch = Box::into_raw(Box::new(ComHandler {
                        vtbl: &HANDLER_VTBL,
                        refs: AtomicU32::new(1),
                        kind: 1,
                        hwnd: h.hwnd,
                        url: h.url.clone(),
                    }));
                    let r = com_create_controller(arg, h.hwnd, ch as *mut c_void);
                    handler_release(ch);
                    if r < 0 {
                        st.status = "failed";
                        st.detail = format!("CreateCoreWebView2Controller: {r:#x}");
                        InvalidateRect(h.hwnd, std::ptr::null(), 0);
                    }
                }
                1 => {
                    if hr < 0 || arg.is_null() {
                        st.status = "failed";
                        st.detail = format!("controller creation failed ({hr:#x})");
                        InvalidateRect(h.hwnd, std::ptr::null(), 0);
                        return 0;
                    }
                    st.ctrl = arg;
                    com_addref(arg);
                    let (cw, chh) = client_size(h.hwnd);
                    // Full-client bounds: the dashboard draws its own
                    // titlebar (§3); native GDI chrome shows only in fallback.
                    let bounds = Rect {
                        left: 0,
                        top: 0,
                        right: cw.max(0),
                        bottom: chh.max(0),
                    };
                    let r1 = com_put_bounds(arg, bounds);
                    let mut wv: *mut c_void = std::ptr::null_mut();
                    let r2 = com_get_webview(arg, &mut wv);
                    if r1 < 0 || r2 < 0 || wv.is_null() {
                        st.status = "failed";
                        st.detail = format!("controller bind failed ({r1:#x}/{r2:#x})");
                        InvalidateRect(h.hwnd, std::ptr::null(), 0);
                        return 0;
                    }
                    st.webview = wv;
                    let uw = wide(&h.url);
                    let r3 = com_navigate(wv, uw.as_ptr());
                    if r3 < 0 {
                        st.status = "failed";
                        st.detail = format!("Navigate: {r3:#x}");
                        InvalidateRect(h.hwnd, std::ptr::null(), 0);
                        return 0;
                    }
                    st.status = "ready";
                    st.detail.clear();
                    InvalidateRect(h.hwnd, std::ptr::null(), 0);
                }
                _ => {}
            }
            0
        }
    }

    unsafe fn guid_eq(a: *const Guid, b: &Guid) -> bool {
        if a.is_null() {
            return false;
        }
        *a == *b
    }

    unsafe fn com_vtbl(p: *mut c_void) -> *const *const usize {
        *(p as *const *const *const usize)
    }

    unsafe fn com_addref(p: *mut c_void) {
        let vt = com_vtbl(p);
        let f: extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(*vt.add(1));
        f(p);
    }

    unsafe fn com_release(p: *mut c_void) {
        let vt = com_vtbl(p);
        let f: extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(*vt.add(2));
        f(p);
    }

    unsafe fn com_create_controller(env: *mut c_void, parent: isize, handler: *mut c_void) -> i32 {
        let vt = com_vtbl(env);
        let f: extern "system" fn(*mut c_void, isize, *mut c_void) -> i32 =
            std::mem::transmute(*vt.add(3));
        f(env, parent, handler)
    }

    unsafe fn com_put_bounds(ctrl: *mut c_void, rc: Rect) -> i32 {
        let vt = com_vtbl(ctrl);
        let f: extern "system" fn(*mut c_void, Rect) -> i32 = std::mem::transmute(*vt.add(6));
        f(ctrl, rc)
    }

    unsafe fn com_get_webview(ctrl: *mut c_void, out: *mut *mut c_void) -> i32 {
        let vt = com_vtbl(ctrl);
        let f: extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
            std::mem::transmute(*vt.add(25));
        f(ctrl, out)
    }

    unsafe fn com_navigate(wv: *mut c_void, url: *const u16) -> i32 {
        let vt = com_vtbl(wv);
        let f: extern "system" fn(*mut c_void, *const u16) -> i32 = std::mem::transmute(*vt.add(5));
        f(wv, url)
    }

    unsafe fn release_webview(st: &mut HostState) {
        for p in [st.webview, st.ctrl, st.env] {
            if !p.is_null() {
                com_release(p);
            }
        }
        st.webview = std::ptr::null_mut();
        st.ctrl = std::ptr::null_mut();
        st.env = std::ptr::null_mut();
    }

    /// Discover the Edge WebView2 client DLL, load it, and kick off
    /// `CreateWebViewEnvironmentWithOptionsInternal` (async; the completion
    /// handlers continue the chain on this thread's message pump).
    unsafe fn webview_start(hwnd: isize, st: &mut HostState) {
        st.status = "starting";
        st.detail.clear();
        // Phase 5 v5 (user decision): the bundled Electron shell — the
        // Z-LAG-TOOLBOX engine — is THE UI: a self-contained frameless
        // Chromium window (no WebView2, no installed browser required).
        if spawn_electron_main(&st.url, hwnd) {
            st.status = "external";
            st.detail = "Z-Ray Electron shell".into();
            return;
        }
        // Shell missing (old install) → standalone `--app` Chromium.
        if spawn_external_main(&st.url, hwnd) {
            st.status = "external";
            st.detail = "standalone Chromium window".into();
            return;
        }
        // Zero Chromium-family browsers on this machine — only then does
        // the legacy WebView2 path run, and the canvas is the last resort.
        let Some(dll) = find_webview2_dll() else {
            st.status = "no-browser";
            st.detail = "No Chromium browser found — install Edge, Chrome, or Brave".into();
            return;
        };
        let wd = wide(&dll.display().to_string());
        let hmod = LoadLibraryW(wd.as_ptr());
        if hmod == 0 {
            st.status = "no-browser";
            st.detail = format!("No Chromium browser ({} won't load)", dll.display());
            return;
        }
        st.hmod = hmod;
        let proc = GetProcAddress(
            hmod,
            b"CreateWebViewEnvironmentWithOptionsInternal\0".as_ptr(),
        );
        if proc == 0 {
            st.status = "no-browser";
            st.detail = "No Chromium browser — WebView2 entrypoint missing".into();
            return;
        }
        let ud = wide(&user_data_dir());
        let h = Box::into_raw(Box::new(ComHandler {
            vtbl: &HANDLER_VTBL,
            refs: AtomicU32::new(1),
            kind: 0,
            hwnd,
            url: st.url.clone(),
        }));
        type CreateEnvFn = extern "system" fn(u8, i32, *const u16, *mut c_void, *mut c_void) -> i32;
        let create: CreateEnvFn = std::mem::transmute(proc);
        let hr = create(1, 0, ud.as_ptr(), std::ptr::null_mut(), h as *mut c_void);
        handler_release(h);
        if hr < 0 {
            st.status = "no-browser";
            st.detail = format!("No Chromium browser — WebView2 env failed ({hr:#x})");
        }
    }

    // ------------------------------ GDI paint -----------------------------

    fn fill(hdc: isize, rc: &Rect, color: u32) {
        unsafe {
            let b = CreateSolidBrush(color);
            FillRect(hdc, rc, b);
            DeleteObject(b);
        }
    }

    fn draw_text(hdc: isize, text: &str, rc: &mut Rect, flags: u32, font: isize, color: u32) {
        unsafe {
            SelectObject(hdc, font);
            SetTextColor(hdc, color);
            SetBkMode(hdc, TRANSPARENT);
            let t = wide(text);
            DrawTextW(hdc, t.as_ptr(), t.len() as i32 - 1, rc, flags);
        }
    }

    /// Titlebar zones: `[min][max][close]` right-aligned, rest is caption.
    fn canvas_buttons(w: i32, h: i32) -> [(Rect, Hover, &'static str); 2] {
        let (b1, b2, bh, gap) = (150, 176, 36, 12);
        let total = b1 + b2 + gap;
        let x0 = ((w - total) / 2).max(0);
        let y0 = (h - 64 - bh).max(TB_H + 8);
        [
            (
                Rect {
                    left: x0,
                    top: y0,
                    right: x0 + b1,
                    bottom: y0 + bh,
                },
                Hover::Retry,
                "Retry WebView2",
            ),
            (
                Rect {
                    left: x0 + b1 + gap,
                    top: y0,
                    right: x0 + b1 + gap + b2,
                    bottom: y0 + bh,
                },
                Hover::Copy,
                "Copy Dashboard URL",
            ),
        ]
    }

    fn canvas_hit(w: i32, h: i32, x: i32, y: i32) -> Hover {
        for (r, hov, _) in canvas_buttons(w, h) {
            if x >= r.left && x < r.right && y >= r.top && y < r.bottom {
                return hov;
            }
        }
        Hover::None
    }

    fn draw_titlebar(hdc: isize, w: i32, st: &HostState) {
        let tb = Rect {
            left: 0,
            top: 0,
            right: w,
            bottom: TB_H,
        };
        fill(hdc, &tb, COL_TITLEBAR);
        let ln = Rect {
            left: 0,
            top: TB_H - 1,
            right: w,
            bottom: TB_H,
        };
        fill(hdc, &ln, COL_LINE);
        unsafe {
            if st.icon != 0 {
                DrawIconEx(hdc, 10, (TB_H - 16) / 2, st.icon, 16, 16, 0, 0, DI_NORMAL);
            }
        }
        let mut tr = Rect {
            left: 36,
            top: 0,
            right: (w - 3 * BTN_W - 8).max(46),
            bottom: TB_H,
        };
        draw_text(
            hdc,
            MAIN_WINDOW_TITLE,
            &mut tr,
            DT_TITLE,
            st.font_title,
            COL_TEXT,
        );
        let zones = [
            (w - 3 * BTN_W, Hover::Min, "─"),
            (w - 2 * BTN_W, Hover::Max, "□"),
            (w - BTN_W, Hover::Close, "✕"),
        ];
        for (bx, hov, glyph) in zones {
            let r = Rect {
                left: bx,
                top: 0,
                right: bx + BTN_W,
                bottom: TB_H,
            };
            if st.hover == hov {
                let c = if hov == Hover::Close {
                    COL_CLOSE_HOVER
                } else {
                    COL_BTN_HOVER
                };
                fill(hdc, &r, c);
            }
            let mut gr = r;
            draw_text(hdc, glyph, &mut gr, DT_CENTER_C, st.font_title, COL_TEXT);
        }
    }

    fn draw_canvas(hdc: isize, w: i32, h: i32, st: &HostState) {
        let all = Rect {
            left: 0,
            top: 0,
            right: w,
            bottom: h,
        };
        fill(hdc, &all, COL_BG);
        unsafe {
            if st.icon != 0 {
                DrawIconEx(
                    hdc,
                    (w - 48) / 2,
                    TB_H + 36,
                    st.icon,
                    48,
                    48,
                    0,
                    0,
                    DI_NORMAL,
                );
            }
        }
        let mut tr = Rect {
            left: 0,
            top: TB_H + 96,
            right: w,
            bottom: TB_H + 96 + 28,
        };
        draw_text(
            hdc,
            MAIN_WINDOW_TITLE,
            &mut tr,
            DT_CENTER_C,
            st.font_title,
            COL_TEXT,
        );
        let (msg, col) = match st.status {
            "starting" => ("Launching Z-Ray desktop window…", COL_ACCENT),
            "external" => ("Z-Ray desktop window is opening…", COL_ACCENT),
            "no-shell" => ("Z-Ray UI shell failed — reinstall Z-Ray", COL_RED),
            "no-browser" => (
                "No Chromium browser found — install Microsoft Edge, Chrome, or Brave",
                COL_RED,
            ),
            "no-runtime" => (
                "WebView2 runtime not found — install a Chromium browser",
                COL_RED,
            ),
            _ => ("Z-Ray UI failed to start", COL_RED),
        };
        let mut sr = Rect {
            left: 40,
            top: TB_H + 140,
            right: w - 40,
            bottom: TB_H + 140 + 24,
        };
        draw_text(hdc, msg, &mut sr, DT_CENTER_C, st.font_body, col);
        if !st.detail.is_empty() {
            let mut dr = Rect {
                left: 40,
                top: TB_H + 168,
                right: w - 40,
                bottom: TB_H + 168 + 20,
            };
            draw_text(
                hdc,
                &st.detail,
                &mut dr,
                DT_CENTER_C,
                st.font_small,
                COL_DIM,
            );
        }
        let url = format!("Dashboard · http://127.0.0.1:{}/", super::port());
        let mut ur = Rect {
            left: 40,
            top: h - 130,
            right: w - 40,
            bottom: h - 130 + 20,
        };
        draw_text(hdc, &url, &mut ur, DT_CENTER_C, st.font_small, COL_ACCENT);
        for (r, hov, label) in canvas_buttons(w, h) {
            unsafe {
                let brush = CreateSolidBrush(if st.hover == hov {
                    COL_BTN_HOVER
                } else {
                    COL_BTN
                });
                let border = if hov == Hover::Retry {
                    COL_ACCENT
                } else {
                    COL_LINE
                };
                let pen = CreatePen(PS_SOLID, 1, border);
                let ob = SelectObject(hdc, brush);
                let op = SelectObject(hdc, pen);
                RoundRect(hdc, r.left, r.top, r.right, r.bottom, 8, 8);
                SelectObject(hdc, op);
                SelectObject(hdc, ob);
                DeleteObject(pen);
                DeleteObject(brush);
            }
            let mut lr = r;
            draw_text(hdc, label, &mut lr, DT_CENTER_C, st.font_body, COL_TEXT);
        }
    }

    unsafe fn paint(hwnd: isize, sp: *mut HostState) {
        let mut ps: PaintStruct = std::mem::zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if !sp.is_null() && hdc != 0 {
            let st = &*sp;
            let (w, h) = client_size(hwnd);
            // When WebView2 is ready the child covers the full client (the
            // HTML titlebar is THE titlebar) — nothing native to draw.
            if st.status != "ready" && w > 0 && h > 0 {
                let bi = BitmapInfoHeader {
                    bi_size: 40,
                    bi_width: w,
                    bi_height: -h,
                    bi_planes: 1,
                    bi_bit_count: 32,
                    ..Default::default()
                };
                let mut bits: *mut c_void = std::ptr::null_mut();
                let dib = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, &mut bits, 0, 0);
                if dib != 0 && !bits.is_null() {
                    let mem = CreateCompatibleDC(hdc);
                    let old = SelectObject(mem, dib);
                    draw_titlebar(mem, w, st);
                    draw_canvas(mem, w, h, st);
                    BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
                    SelectObject(mem, old);
                    DeleteDC(mem);
                    DeleteObject(dib);
                } else {
                    draw_titlebar(hdc, w, st);
                    draw_canvas(hdc, w, h, st);
                }
            }
        }
        EndPaint(hwnd, &mut ps);
    }

    fn copy_text(text: &str) {
        unsafe {
            if OpenClipboard(0) == 0 {
                return;
            }
            EmptyClipboard();
            let mem = GlobalAlloc(GMEM_MOVEABLE, text.len() + 1);
            if mem != 0 {
                let p = GlobalLock(mem);
                if !p.is_null() {
                    std::ptr::copy_nonoverlapping(text.as_ptr(), p as *mut u8, text.len());
                    (p as *mut u8).add(text.len()).write(0);
                    GlobalUnlock(mem);
                    SetClipboardData(CF_TEXT, mem);
                }
            }
            CloseClipboard();
        }
    }

    // ------------------------------ window --------------------------------

    unsafe fn set_hover(hwnd: isize, sp: *mut HostState, h: Hover) {
        let st = &mut *sp;
        if st.hover != h {
            st.hover = h;
            InvalidateRect(hwnd, std::ptr::null(), 0);
        }
    }

    fn ensure_class() -> Result<(), ()> {
        static OK: AtomicBool = AtomicBool::new(false);
        if OK.load(Ordering::SeqCst) {
            return Ok(());
        }
        unsafe {
            let name = wide(CLASS_NAME);
            let cls = WndClassExW {
                cb_size: std::mem::size_of::<WndClassExW>() as u32,
                style: 0,
                wnd_proc: wnd_proc as usize,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: GetModuleHandleW(std::ptr::null()),
                h_icon: 0,
                h_cursor: LoadCursorW(0, 32512usize as *const u16),
                hbr_background: 0,
                lpsz_menu_name: std::ptr::null(),
                lpsz_class_name: name.as_ptr(),
                h_icon_sm: 0,
            };
            if RegisterClassExW(&cls) == 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err != 1410 {
                    return Err(());
                }
            }
        }
        OK.store(true, Ordering::SeqCst);
        Ok(())
    }

    extern "system" fn wnd_proc(hwnd: isize, msg: u32, w: usize, l: isize) -> isize {
        unsafe {
            let sp = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut HostState;
            match msg {
                WM_ERASEBKGND => 1,
                WM_PAINT => {
                    paint(hwnd, sp);
                    0
                }
                WM_SIZE => {
                    if !sp.is_null() {
                        let st = &mut *sp;
                        if !st.ctrl.is_null() {
                            let mut rc = Rect::default();
                            GetClientRect(hwnd, &mut rc);
                            let _ = com_put_bounds(
                                st.ctrl,
                                Rect {
                                    left: 0,
                                    top: 0,
                                    right: rc.right,
                                    bottom: rc.bottom,
                                },
                            );
                        }
                        InvalidateRect(hwnd, std::ptr::null(), 0);
                    }
                    0
                }
                WM_NCHITTEST => {
                    let x = (l & 0xFFFF) as u16 as i16 as i32;
                    let y = ((l >> 16) & 0xFFFF) as u16 as i16 as i32;
                    let (cw, ch) = client_size(hwnd);
                    if y < TB_H {
                        let h = if x >= cw - BTN_W {
                            Hover::Close
                        } else if x >= cw - 2 * BTN_W {
                            Hover::Max
                        } else if x >= cw - 3 * BTN_W {
                            Hover::Min
                        } else {
                            Hover::None
                        };
                        if !sp.is_null() {
                            set_hover(hwnd, sp, h);
                        }
                        return if h == Hover::None {
                            HTCAPTION
                        } else {
                            HTCLIENT
                        };
                    }
                    if IsZoomed(hwnd) == 0 {
                        let m = 6;
                        let edge = if x <= m && y <= m {
                            Some(HTTOPLEFT)
                        } else if x >= cw - m && y <= m {
                            Some(HTTOPRIGHT)
                        } else if x <= m && y >= ch - m {
                            Some(HTBOTTOMLEFT)
                        } else if x >= cw - m && y >= ch - m {
                            Some(HTBOTTOMRIGHT)
                        } else if x <= m {
                            Some(HTLEFT)
                        } else if x >= cw - m {
                            Some(HTRIGHT)
                        } else if y <= m {
                            Some(HTTOP)
                        } else if y >= ch - m {
                            Some(HTBOTTOM)
                        } else {
                            None
                        };
                        if let Some(hit) = edge {
                            if !sp.is_null() {
                                set_hover(hwnd, sp, Hover::None);
                            }
                            return hit;
                        }
                    }
                    if !sp.is_null() {
                        let st = &*sp;
                        let h = if st.status != "ready" {
                            canvas_hit(cw, ch, x, y)
                        } else {
                            Hover::None
                        };
                        set_hover(hwnd, sp, h);
                    }
                    HTCLIENT
                }
                WM_MOUSEMOVE => {
                    let mut ev = TrackMouseEv {
                        cb_size: std::mem::size_of::<TrackMouseEv>() as u32,
                        dw_flags: TME_LEAVE,
                        hwnd_track: hwnd,
                        dw_hover_time: 0,
                    };
                    TrackMouseEvent(&mut ev);
                    0
                }
                WM_MOUSELEAVE => {
                    if !sp.is_null() {
                        set_hover(hwnd, sp, Hover::None);
                    }
                    0
                }
                WM_LBUTTONUP => {
                    if sp.is_null() {
                        return 0;
                    }
                    let st = &mut *sp;
                    let x = (l & 0xFFFF) as u16 as i16 as i32;
                    let y = ((l >> 16) & 0xFFFF) as u16 as i16 as i32;
                    let (cw, ch) = client_size(hwnd);
                    if y < TB_H {
                        if x >= cw - BTN_W {
                            // ✕ closes to tray — the shield keeps running.
                            ShowWindow(hwnd, SW_HIDE);
                        } else if x >= cw - 2 * BTN_W {
                            if IsZoomed(hwnd) != 0 {
                                ShowWindow(hwnd, SW_RESTORE);
                            } else {
                                ShowWindow(hwnd, SW_MAXIMIZE);
                            }
                        } else if x >= cw - 3 * BTN_W {
                            ShowWindow(hwnd, SW_MINIMIZE);
                        }
                        return 0;
                    }
                    if st.status != "ready" {
                        match canvas_hit(cw, ch, x, y) {
                            Hover::Retry => {
                                if st.status != "starting" {
                                    release_webview(st);
                                    webview_start(hwnd, st);
                                    InvalidateRect(hwnd, std::ptr::null(), 0);
                                }
                            }
                            Hover::Copy => {
                                copy_text(&format!("http://127.0.0.1:{}/", super::port()));
                                st.detail = "Dashboard URL copied to clipboard".into();
                                InvalidateRect(hwnd, std::ptr::null(), 0);
                            }
                            _ => {}
                        }
                    }
                    0
                }
                WM_GETMINMAXINFO => {
                    if l != 0 {
                        let mi = l as *mut MinMaxInfo;
                        let (ww, wh) = work_area();
                        (*mi).pt_max_position = Point { x: 0, y: 0 };
                        (*mi).pt_max_size = Point { x: ww, y: wh };
                    }
                    0
                }
                WM_SYSCOMMAND => {
                    let cmd = w & 0xFFF0;
                    if cmd == SC_CLOSE {
                        // Close-to-tray (Phase 5 §1.2): hide, keep serving.
                        ShowWindow(hwnd, SW_HIDE);
                        0
                    } else if cmd == SC_KEYMENU {
                        0
                    } else {
                        DefWindowProcW(hwnd, msg, w, l)
                    }
                }
                WM_DESTROY => {
                    if !sp.is_null() {
                        let b = Box::from_raw(sp);
                        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                        drop(b);
                    }
                    PostQuitMessage(0);
                    0
                }
                _ => DefWindowProcW(hwnd, msg, w, l),
            }
        }
    }

    fn main_ui_thread(port: u16) {
        unsafe {
            let _ = CoInitializeEx(std::ptr::null_mut(), 0); // COINIT_APARTMENTTHREADED
            if ensure_class().is_err() {
                CoUninitialize();
                return;
            }
            let url = format!("http://127.0.0.1:{port}/");
            let st = Box::new(HostState::new(url));
            let cls = wide(CLASS_NAME);
            let title = wide(MAIN_WINDOW_TITLE);
            let x = (GetSystemMetrics(SM_CXSCREEN) - MAIN_W) / 2;
            let y = (GetSystemMetrics(SM_CYSCREEN) - MAIN_H) / 2;
            let style = WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU;
            let hwnd = CreateWindowExW(
                WS_EX_APPWINDOW,
                cls.as_ptr(),
                title.as_ptr(),
                style,
                x,
                y,
                MAIN_W,
                MAIN_H,
                0,
                0,
                GetModuleHandleW(std::ptr::null()),
                std::ptr::null_mut(),
            );
            if hwnd == 0 {
                CoUninitialize();
                return;
            }
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(st) as isize);
            NATIVE_HWND.store(hwnd, Ordering::SeqCst);
            let sp = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut HostState;
            let stref = &mut *sp;
            apply_dark_mode(hwnd);
            if stref.icon != 0 {
                SendMessageW(hwnd, WM_SETICON, 1, stref.icon);
                SendMessageW(hwnd, WM_SETICON, 0, stref.icon);
            }
            webview_start(hwnd, stref);
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
            let mut msg: Msg = std::mem::zeroed();
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            CoUninitialize();
            // The main window is gone — leave the desktop app entirely.
            std::process::exit(0);
        }
    }

    /// Idempotent: spawn the main-window UI thread (or refocus a live one).
    pub(super) fn spawn_main_window(port: u16) {
        static STARTED: AtomicBool = AtomicBool::new(false);
        if STARTED.swap(true, Ordering::SeqCst) {
            focus_existing();
            return;
        }
        let res = std::thread::Builder::new()
            .name("zray-main-ui".into())
            .spawn(move || main_ui_thread(port));
        if res.is_err() {
            STARTED.store(false, Ordering::SeqCst);
        }
    }

    pub(super) fn focus_existing() -> bool {
        // 1) Live standalone Chromium — revive/focus it.
        let ext = EXTERNAL_HWND.load(Ordering::SeqCst);
        if ext != 0 && unsafe { IsWindow(ext) } != 0 {
            unsafe {
                ShowWindow(ext, SW_RESTORE);
                SetForegroundWindow(ext);
            }
            return true;
        }
        // 2) Chromium was closed — relaunch the engine from the native
        //    shell (its canvas shows the launching state until the new
        //    window appears, then the hook hides the shell again).
        let native = NATIVE_HWND.load(Ordering::SeqCst);
        if native != 0 && unsafe { IsWindow(native) } != 0 {
            unsafe {
                ShowWindow(native, SW_SHOW);
                let sp = GetWindowLongPtrW(native, GWLP_USERDATA) as *mut HostState;
                if !sp.is_null() {
                    let st = &mut *sp;
                    if st.status != "starting" {
                        st.status = "starting";
                        st.detail.clear();
                        webview_start(native, st);
                        InvalidateRect(native, std::ptr::null(), 0);
                    }
                }
            }
            return true;
        }
        // 3) First-run race — focus whatever titled window exists.
        let Some(h) = main_hwnd() else {
            return false;
        };
        unsafe {
            ShowWindow(h, SW_RESTORE);
            SetForegroundWindow(h);
        }
        true
    }

    /// HTML titlebar controls (§3): minimize / maximize / close-to-tray /
    /// interactive drag. Targets whichever main window is live (embedded
    /// WebView2 HWND or the external `--app` fallback).
    pub(super) fn window_command(cmd: &str) -> bool {
        let Some(h) = main_hwnd() else {
            return false;
        };
        if unsafe { IsWindow(h) } == 0 {
            return false;
        }
        unsafe {
            match cmd {
                "minimize" => ShowWindow(h, SW_MINIMIZE) != 0,
                "maximize" => {
                    if IsZoomed(h) != 0 {
                        ShowWindow(h, SW_RESTORE);
                    } else {
                        ShowWindow(h, SW_MAXIMIZE);
                    }
                    true
                }
                "close" => ShowWindow(h, SW_HIDE) != 0, // close-to-tray
                "drag" => {
                    ReleaseCapture();
                    SendMessageW(h, WM_NCLBUTTONDOWN, HTCAPTION as usize, 0) != 0
                }
                _ => false,
            }
        }
    }

    pub(super) fn hide_console() {
        unsafe {
            let cw = GetConsoleWindow();
            if cw != 0 {
                ShowWindow(cw, SW_HIDE);
            }
        }
    }

    pub(super) fn error_box(msg: &str) {
        unsafe {
            let m = wide(msg);
            let c = wide("Z-Ray");
            MessageBoxW(0, m.as_ptr(), c.as_ptr(), MB_OK | MB_ICONERROR);
        }
    }
}

// ---------------------------------------------------------------------------
// HTML preview served at /notify-popup (browser fallback renderer)
// ---------------------------------------------------------------------------

pub const NOTIFY_POPUP_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Z-Ray Notification</title>
<link rel="icon" type="image/png" sizes="512x512" href="/icon.png"/>
<style>
:root{--bg:#080C16;--panel:#0C1220;--line:#1B2540;--txt:#D7E1F5;--dim:#7C8DB0;
--accent:#00F5D4;--accent2:#00BBF9;--danger:#FF3B5C;--gold:#F5A623;--ok:#10B981}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%}
body{background:radial-gradient(620px 420px at 85% -15%,#0E1A33 0%,var(--bg) 62%);
color:var(--txt);font:13px/1.45 "Segoe UI",system-ui,sans-serif;overflow:hidden;
display:flex;padding:8px}
#card{flex:1;display:flex;flex-direction:column;gap:8px;
background:rgba(8,12,22,.82);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
border:1px solid var(--line);border-radius:14px;padding:12px 14px 15px;
box-shadow:0 18px 50px rgba(0,0,0,.6),0 0 26px rgba(0,245,212,.07);
position:relative;transform:translateX(30px);opacity:0;will-change:transform,opacity;
transition:transform .28s cubic-bezier(.16,.84,.44,1),opacity .28s ease-out}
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
.rbadge{font-size:10px;font-weight:700;letter-spacing:.6px;color:var(--accent);
border-left:4px solid var(--accent);background:rgba(255,255,255,.03);padding:5px 9px;
border-radius:0 8px 8px 0}
.exact-reason-highlight{border-left:4px solid var(--accent)}
mark.reason-chip{background:rgba(0,245,212,.16);color:#fff;border:1px solid var(--accent);
border-radius:6px;padding:0 6px;font-family:ui-monospace,monospace;font-weight:600}
#cause{border-left:4px solid var(--accent);background:#0A1120;border-radius:0 10px 10px 0;
padding:8px 10px;color:#FFFFFF;font-weight:600;font-size:14px;max-height:66px;overflow:auto}
.btns{display:flex;flex-wrap:wrap;gap:6px;margin-top:auto}
.btns button{flex:1 1 calc(50% - 6px);border:1px solid #1E3A5F;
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
  <div class="rbadge">🔍 EXACT DETECTION CAUSE — WHY Z-RAY FLAGGED THIS:</div>
  <div id="cause" class="exact-reason-highlight">…</div>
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
 {label:'✅ Allow & Trust',action:'AllowWhitelist'},
 {label:'↩️ Undo Registry Key',action:'UndoRegistryKey'},
 {label:'🗄️ Quarantine',action:'Quarantine'},
 {label:'🔎 Inspect in Z-Ray',action:'OpenFull'}]};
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
 $('cause').innerHTML=(c.cause||'—').replace(/[&<>"]/g,ch=>
 ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[ch]))
 .replace(/"([^"]{3,60})"/g,'<mark class="reason-chip">$1</mark>');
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
