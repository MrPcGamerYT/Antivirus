//! **Z-Pulse** — Z-Ray's animated system tray controller.
//!
//! * [`TrayState`] / [`menu_items`] — platform-neutral icon state machine
//!   (procedural multi-frame icons generated in RAM) and the exact
//!   right-click menu, unit-tested on every OS.
//! * `#[cfg(windows)] win` — `Shell_NotifyIconW` host window with frame
//!   timers (radar sweep @120 ms, threat flash @200 ms), GDI-generated
//!   shield icons (no `.ico` files), `TrackPopupMenuEx` menu, and the
//!   pause/toggle plumbing wired to the shield.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TrayError {
    #[error("the Z-Pulse tray requires Windows")]
    UnsupportedPlatform,
    #[error("tray failed: {0}")]
    Internal(String),
}

/// Visual/behavioral state of the Z-Pulse shield.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayState {
    /// Emerald shield + "Z" — everything clean.
    IdleProtected,
    /// 4-frame rotating cyan radar sweep while scanning.
    Scanning,
    /// 2-frame flashing red alert shield synced with the Cyber-HUD popup.
    ThreatAlert,
    /// Glowing gold/amber shield when a notice was explained.
    NoticeModifier,
    /// Slate gray shield with pause badge.
    ShieldPaused,
}

impl TrayState {
    /// Spec-mandated tooltip text (`threats` = current alert count).
    pub fn tooltip(self, threats: usize) -> String {
        match self {
            TrayState::IdleProtected => {
                format!("Z-Ray (Z-Pulse Shield): Protected · Zero Lag ({threats} Threats)")
            }
            TrayState::Scanning => "Z-Ray: Scanning in memory...".to_string(),
            TrayState::ThreatAlert => {
                "Z-Ray: ⚡ THREAT INTERCEPTED — click for details".to_string()
            }
            TrayState::NoticeModifier => {
                "Z-Ray: Notice explained — verified 0% spyware".to_string()
            }
            TrayState::ShieldPaused => {
                "Z-Ray (Z-Pulse Shield): Paused — click to resume".to_string()
            }
        }
    }

    /// Number of procedural icon frames for this state.
    pub fn frame_count(self) -> usize {
        match self {
            TrayState::Scanning => 4,
            TrayState::ThreatAlert => 2,
            _ => 1,
        }
    }

    /// Animation tick in ms (0 = static icon).
    pub fn tick_ms(self) -> u64 {
        match self {
            TrayState::Scanning => 120,
            TrayState::ThreatAlert => 200,
            _ => 0,
        }
    }

    /// Base RGB of the shield for the current frame (emerald/cyan/red/gold/slate).
    pub fn frame_rgb(self, frame: usize) -> (u8, u8, u8) {
        match self {
            TrayState::IdleProtected => (16, 185, 129), // Emerald #10B981
            TrayState::Scanning => (0, 216, 255),       // Cyan #00D8FF
            TrayState::ThreatAlert => {
                if frame % 2 == 0 {
                    (255, 59, 92) // Neon red #FF3B5C
                } else {
                    (122, 29, 46) // dimmed half of the flash
                }
            }
            TrayState::NoticeModifier => (245, 166, 35), // Gold #F5A623
            TrayState::ShieldPaused => (100, 116, 139),  // Slate #64748B
        }
    }

    /// Radar-sweep angle (degrees) for frame `frame` of the scanning icon.
    pub fn sweep_degrees(self, frame: usize) -> f32 {
        if self == TrayState::Scanning {
            (frame as f32) * 90.0
        } else {
            0.0
        }
    }
}

/// Menu item ids (stable — matched in the tray window proc).
pub mod menu_id {
    pub const OPEN_DASHBOARD: u32 = 2001;
    pub const QUICK_SCAN_MEMORY: u32 = 2002;
    pub const SCAN_FILE: u32 = 2003;
    pub const PAUSE_15M: u32 = 2011;
    pub const PAUSE_1H: u32 = 2012;
    pub const RESUME: u32 = 2013;
    pub const OPEN_VAULT: u32 = 2022;
    pub const EXIT: u32 = 2099;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MenuItem {
    pub id: u32,
    pub label: &'static str,
    pub separator: bool,
}

const SEP: MenuItem = MenuItem {
    id: 0,
    label: "",
    separator: true,
};

/// The tray right-click menu (plain text — emoji render unreliably in
/// Win32 menus). No test/demo entries: everything here is a real action.
pub fn menu_items() -> Vec<MenuItem> {
    vec![
        MenuItem {
            id: menu_id::OPEN_DASHBOARD,
            label: "Open Z-Ray Dashboard",
            separator: false,
        },
        MenuItem {
            id: menu_id::QUICK_SCAN_MEMORY,
            label: "Quick Scan (Processes)",
            separator: false,
        },
        MenuItem {
            id: menu_id::SCAN_FILE,
            label: "Scan File or Archive...",
            separator: false,
        },
        SEP,
        MenuItem {
            id: menu_id::PAUSE_15M,
            label: "Pause Shield (15 minutes)",
            separator: false,
        },
        MenuItem {
            id: menu_id::PAUSE_1H,
            label: "Pause Shield (1 hour)",
            separator: false,
        },
        MenuItem {
            id: menu_id::RESUME,
            label: "Resume Shield",
            separator: false,
        },
        MenuItem {
            id: menu_id::OPEN_VAULT,
            label: "Open Quarantine Vault",
            separator: false,
        },
        SEP,
        MenuItem {
            id: menu_id::EXIT,
            label: "Exit Z-Ray",
            separator: false,
        },
    ]
}

// ---------------------------------------------------------------------------
// Open-dashboard hook — `zray gui` / the desktop entry register a callback
// that re-opens or focuses the main window in-process. Without a hook
// (standalone `zray tray`) a fresh `zray gui` process is spawned instead.
// ---------------------------------------------------------------------------

type OpenHook = Box<dyn Fn() + Send + Sync>;

fn open_hook() -> &'static std::sync::Mutex<Option<OpenHook>> {
    static HOOK: std::sync::OnceLock<std::sync::Mutex<Option<OpenHook>>> =
        std::sync::OnceLock::new();
    HOOK.get_or_init(|| std::sync::Mutex::new(None))
}

/// Register the "open/focus the dashboard window" action (Phase 5 §1.2).
/// Tray shows THIS icon file (the real Z-Ray app icon) in every state.
/// Call once before [`run`]; procedural icons remain as a fallback.
/// Close the tray host cleanly (removes the icon). Used before a
/// self-update restart; no-op when no tray host is running.
pub fn request_close() {
    #[cfg(windows)]
    win::request_close_host();
}

pub fn set_app_icon_file(path: std::path::PathBuf) {
    let _ = APP_ICON_FILE.set(path);
}
static APP_ICON_FILE: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

pub fn set_open_dashboard_hook<F: Fn() + Send + Sync + 'static>(f: F) {
    *open_hook().lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(f));
}

/// Run the registered hook; returns false when none is registered.
/// (Windows tray host only — the non-Windows tray is a console stub.)
#[cfg(windows)]
pub(crate) fn fire_open_dashboard_hook() -> bool {
    let guard = open_hook().lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(f) => {
            f();
            true
        }
        None => false,
    }
}

/// Resolve a menu command id.
pub fn command_for_id(id: u32) -> Option<u32> {
    menu_items()
        .into_iter()
        .find(|m| !m.separator && m.id == id)
        .map(|m| m.id)
}

/// Shared control surface between the tray thread and the shield.
pub struct PulseControl {
    pub paused: Arc<AtomicBool>,
    pub resume_at: MutexResume,
    pub threats: std::sync::atomic::AtomicUsize,
    pub state: std::sync::Mutex<TrayState>,
    pub exit: Arc<AtomicBool>,
}

/// Auto-resume deadline for timed pauses.
pub struct MutexResume(pub std::sync::Mutex<Option<Instant>>);

impl PulseControl {
    pub fn new() -> Self {
        Self::with_paused(Arc::new(AtomicBool::new(false)))
    }

    /// Share an existing pause flag (the shield's) so tray toggles are
    /// instant and race-free.
    pub fn with_paused(paused: Arc<AtomicBool>) -> Self {
        PulseControl {
            paused,
            resume_at: MutexResume(std::sync::Mutex::new(None)),
            threats: std::sync::atomic::AtomicUsize::new(0),
            state: std::sync::Mutex::new(TrayState::IdleProtected),
            exit: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn set_state(&self, s: TrayState) {
        if let Ok(mut g) = self.state.lock() {
            *g = s;
        }
    }

    pub fn state(&self) -> TrayState {
        self.state
            .lock()
            .map(|g| *g)
            .unwrap_or(TrayState::IdleProtected)
    }

    pub fn pause_for(&self, dur: std::time::Duration) {
        self.paused.store(true, Ordering::Relaxed);
        if let Ok(mut g) = self.resume_at.0.lock() {
            *g = Some(Instant::now() + dur);
        }
        self.set_state(TrayState::ShieldPaused);
    }

    pub fn resume(&self) {
        self.paused.store(false, Ordering::Relaxed);
        if let Ok(mut g) = self.resume_at.0.lock() {
            *g = None;
        }
        self.set_state(TrayState::IdleProtected);
    }

    /// Auto-resume when a timed pause expires (called from the frame timer).
    pub fn poll_auto_resume(&self) {
        let due = matches!(
            self.resume_at.0.lock().map(|g| *g).ok().flatten(),
            Some(t) if Instant::now() >= t
        );
        if due {
            self.resume();
        }
    }
}

impl Default for PulseControl {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Windows implementation (Shell_NotifyIconW + GDI procedural icons)
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub fn run(control: Arc<PulseControl>) -> Result<(), TrayError> {
    win::run(control)
}

#[cfg(not(windows))]
pub fn run(_control: Arc<PulseControl>) -> Result<(), TrayError> {
    Err(TrayError::UnsupportedPlatform)
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;

    #[repr(C)]
    struct NotifyIconDataW {
        cb_size: u32,
        h_wnd: isize,
        u_id: u32,
        u_flags: u32,
        u_callback_message: u32,
        h_icon: isize,
        sz_tip: [u16; 128],
        dw_state: u32,
        dw_state_mask: u32,
        sz_info: [u16; 256],
        u_timeout_or_version: u32,
        sz_info_title: [u16; 64],
        dw_info_flags: u32,
        guid_item: [u8; 16],
        h_balloon_icon: isize,
    }

    #[repr(C)]
    struct PointW {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct RectW {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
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
    struct MsgW {
        hwnd: isize,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: PointW,
    }

    #[repr(C)]
    struct IconInfoW {
        f_icon: i32,
        x_hotspot: u32,
        y_hotspot: u32,
        hbm_mask: isize,
        hbm_color: isize,
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassExW(cls: *const WndClassExW) -> u16;
        fn CreateWindowExW(
            ex: u32,
            cls: *const u16,
            name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            parent: isize,
            menu: isize,
            hinst: isize,
            param: *mut c_void,
        ) -> isize;
        fn DefWindowProcW(hwnd: isize, msg: u32, w: usize, l: isize) -> isize;
        fn SetTimer(hwnd: isize, id: usize, ms: u32, proc: usize) -> usize;
        fn GetMessageW(msg: *mut MsgW, hwnd: isize, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const MsgW) -> i32;
        fn DispatchMessageW(msg: *const MsgW) -> isize;
        fn PostQuitMessage(code: i32);
        fn PostMessageW(hwnd: isize, msg: u32, w: usize, l: isize) -> i32;
        fn CreatePopupMenu() -> isize;
        fn AppendMenuW(menu: isize, flags: u32, id: usize, text: *const u16) -> i32;
        fn DestroyMenu(menu: isize) -> i32;
        fn TrackPopupMenuEx(
            menu: isize,
            flags: u32,
            x: i32,
            y: i32,
            hwnd: isize,
            params: *mut c_void,
        ) -> u32;
        fn GetCursorPos(pt: *mut PointW) -> i32;
        fn SetForegroundWindow(hwnd: isize) -> i32;
        fn CreateIconIndirect(info: *const IconInfoW) -> isize;
        fn LoadImageW(
            hinst: isize,
            name: *const u16,
            typ: u32,
            cx: isize,
            cy: isize,
            fu: u32,
        ) -> isize;
        fn DestroyIcon(icon: isize) -> i32;
        fn LoadCursorW(hinst: isize, name: *const u16) -> isize;
        fn GetModuleHandleW(name: *const u16) -> isize;
        fn CreateFontW(
            height: i32,
            width: i32,
            escapement: i32,
            orientation: i32,
            weight: i32,
            italic: u32,
            underline: u32,
            strike: u32,
            charset: u32,
            outprec: u32,
            clipprec: u32,
            quality: u32,
            pitch: u32,
            family: *const u16,
        ) -> isize;
        fn SetTextColor(hdc: isize, color: u32) -> u32;
        fn SetBkMode(hdc: isize, mode: i32) -> i32;
        fn DrawTextW(
            hdc: isize,
            text: *const u16,
            count: i32,
            rect: *mut RectW,
            format: u32,
        ) -> i32;
        fn SelectObject(hdc: isize, obj: isize) -> isize;
        fn DeleteObject(obj: isize) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: isize) -> isize;
        fn CreateCompatibleBitmap(hdc: isize, w: i32, h: i32) -> isize;
        fn CreateBitmap(w: i32, h: i32, planes: u32, bits: u32, bits_data: *const c_void) -> isize;
        fn CreateSolidBrush(color: u32) -> isize;
        fn CreatePen(style: i32, width: i32, color: u32) -> isize;
        fn DeleteDC(hdc: isize) -> i32;
        fn Polygon(hdc: isize, pts: *const PointW, count: i32) -> i32;
        fn MoveToEx(hdc: isize, x: i32, y: i32, prev: *mut PointW) -> i32;
        fn LineTo(hdc: isize, x: i32, y: i32) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn Shell_NotifyIconW(msg: u32, data: *mut NotifyIconDataW) -> i32;
    }

    const NIM_ADD: u32 = 0;
    const NIM_MODIFY: u32 = 1;
    const NIM_DELETE: u32 = 2;
    const IMAGE_ICON: u32 = 1;
    const LR_LOADFROMFILE: u32 = 0x0010;
    const LR_DEFAULTSIZE: u32 = 0x0040;
    const NIF_MESSAGE: u32 = 0x1;
    const NIF_ICON: u32 = 0x2;
    const NIF_TIP: u32 = 0x4;
    const WM_APP_TRAY: u32 = 0x8000 + 42;
    const WM_RBUTTONUP: u32 = 0x0204;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_LBUTTONDBLCLK: u32 = 0x0203;
    const WM_COMMAND: u32 = 0x0111;
    const WM_TIMER: u32 = 0x0113;
    const TPM_RETURNCMD: u32 = 0x0100;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const MF_STRING: u32 = 0x0000;
    const MF_SEPARATOR: u32 = 0x0800;
    const MF_GRAYED: u32 = 0x8000_0000;
    const IDC_ARROW: *const u16 = 32512 as *const u16;

    const fn rgb(r: u8, g: u8, b: u8) -> u32 {
        r as u32 | ((g as u32) << 8) | ((b as u32) << 16)
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    use std::sync::atomic::AtomicIsize;
    use std::sync::Mutex;

    static HOST_HWND: AtomicIsize = AtomicIsize::new(0);

    /// Ask the tray host window to close — WM_DESTROY removes the icon
    /// (NIM_DELETE) before the process exits, so no ghost icon remains.
    pub(super) fn request_close_host() {
        let h = HOST_HWND.load(Ordering::Relaxed);
        if h != 0 {
            unsafe {
                PostMessageW(h, 0x0010 /*WM_CLOSE*/, 0, 0);
            }
        }
    }
    static CURRENT_ICON: AtomicIsize = AtomicIsize::new(0);
    static CONTROL: Mutex<Option<Arc<PulseControl>>> = Mutex::new(None);
    static CLASS_OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static LAST_FRAME: Mutex<Option<std::time::Instant>> = Mutex::new(None);

    fn control() -> Option<Arc<PulseControl>> {
        CONTROL.lock().ok().and_then(|g| g.clone())
    }

    fn set_control(c: Arc<PulseControl>) {
        if let Ok(mut g) = CONTROL.lock() {
            *g = Some(c);
        }
    }

    /// Generate a 32×32 shield icon in RAM — no `.ico` assets anywhere.
    unsafe fn build_icon(state: TrayState, frame: usize) -> isize {
        let screen = GetDC(0);
        let mem = CreateCompatibleDC(screen);
        let bmp = CreateCompatibleBitmap(screen, 32, 32);
        let old = SelectObject(mem, bmp);

        let (r, g, b) = state.frame_rgb(frame);
        let accent = rgb(r, g, b);

        // Transparent background.
        let bg = CreateSolidBrush(rgb(0x0D, 0x11, 0x17));
        // Use black bg (mask key) for color icon: fill then punch via mask.
        let black = CreateSolidBrush(0x000000);
        let rc = RectW {
            left: 0,
            top: 0,
            right: 32,
            bottom: 32,
        };
        FillRect(mem, &rc, black);
        DeleteObject(black);
        DeleteObject(bg);

        // Shield outline (polygon).
        let pts = [
            PointW { x: 16, y: 3 },
            PointW { x: 28, y: 8 },
            PointW { x: 28, y: 16 },
            PointW { x: 16, y: 29 },
            PointW { x: 4, y: 16 },
            PointW { x: 4, y: 8 },
        ];
        let pen = CreatePen(0, 2, accent);
        let brush = CreateSolidBrush(accent);
        let old_pen = SelectObject(mem, pen);
        let old_brush = SelectObject(mem, brush);
        Polygon(mem, pts.as_ptr(), pts.len() as i32);
        SelectObject(mem, old_brush);
        SelectObject(mem, old_pen);
        DeleteObject(brush);
        DeleteObject(pen);

        // Radar sweep (scanning frames) — a rotating line from center.
        if state == TrayState::Scanning {
            let ang = state.sweep_degrees(frame).to_radians();
            let cx = 16.0f32;
            let cy = 16.0f32;
            let x2 = cx + ang.cos() * 11.0;
            let y2 = cy + ang.sin() * 11.0;
            let pen2 = CreatePen(0, 2, rgb(0x0D, 0x11, 0x17));
            let old2 = SelectObject(mem, pen2);
            MoveToEx(mem, cx as i32, cy as i32, std::ptr::null_mut());
            LineTo(mem, x2 as i32, y2 as i32);
            SelectObject(mem, old2);
            DeleteObject(pen2);
        }

        // "Z" emblem (white, bold).
        let font = CreateFontW(
            -16,
            0,
            0,
            0,
            700,
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            wide("Segoe UI").as_ptr(),
        );
        let old_font = SelectObject(mem, font);
        SetTextColor(mem, rgb(0xFF, 0xFF, 0xFF));
        SetBkMode(mem, 1);
        let mut zr = RectW {
            left: 8,
            top: 4,
            right: 26,
            bottom: 26,
        };
        let z = wide("Z");
        DrawTextW(mem, z.as_ptr(), -1, &mut zr, 0x0000_0001 /*DT_CENTER*/);
        SelectObject(mem, old_font);
        DeleteObject(font);

        // Pause badge (slate state): small bar across the shield.
        if state == TrayState::ShieldPaused {
            let pen3 = CreatePen(0, 3, rgb(0xFF, 0xFF, 0xFF));
            let old3 = SelectObject(mem, pen3);
            MoveToEx(mem, 10, 16, std::ptr::null_mut());
            LineTo(mem, 22, 16);
            SelectObject(mem, old3);
            DeleteObject(pen3);
        }

        SelectObject(mem, old);
        let mask = CreateBitmap(32, 32, 1, 1, std::ptr::null());
        let info = IconInfoW {
            f_icon: 1,
            x_hotspot: 0,
            y_hotspot: 0,
            hbm_mask: mask,
            hbm_color: bmp,
        };
        let icon = CreateIconIndirect(&info);
        DeleteObject(mask);
        DeleteObject(bmp);
        DeleteDC(mem);
        ReleaseDC(0, screen);
        icon
    }

    // Small user32 helpers not worth a full declaration block above.
    #[link(name = "user32")]
    extern "system" {
        fn GetDC(hwnd: isize) -> isize;
        fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
        fn FillRect(hdc: isize, rect: *const RectW, brush: isize) -> i32;
    }

    unsafe fn push_icon(data: &mut NotifyIconDataW, msg: u32) -> bool {
        Shell_NotifyIconW(msg, data) != 0
    }

    fn make_data(hwnd: isize, icon: isize, tip: &str) -> NotifyIconDataW {
        let mut d: NotifyIconDataW = unsafe { std::mem::zeroed() };
        d.cb_size = std::mem::size_of::<NotifyIconDataW>() as u32;
        d.h_wnd = hwnd;
        d.u_id = 1;
        d.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        d.u_callback_message = WM_APP_TRAY;
        d.h_icon = icon;
        let t = wide(tip);
        let n = t.len().min(127);
        d.sz_tip[..n].copy_from_slice(&t[..n]);
        d
    }

    extern "system" fn host_proc(hwnd: isize, msg: u32, w: usize, l: isize) -> isize {
        unsafe {
            match msg {
                WM_APP_TRAY => match l as u32 {
                    WM_RBUTTONUP => {
                        show_menu(hwnd);
                        0
                    }
                    // Phase 5 §1.2: left single/double click re-opens or
                    // focuses the main window (never steals focus passively).
                    WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                        open_dashboard();
                        0
                    }
                    _ => DefWindowProcW(hwnd, msg, w, l),
                },
                WM_TIMER => {
                    let Some(ctrl) = control() else {
                        return 0;
                    };
                    ctrl.poll_auto_resume();
                    let state = ctrl.state();
                    let period = state.tick_ms();
                    if period > 0 {
                        let mut last = LAST_FRAME.lock().unwrap_or_else(|e| e.into_inner());
                        let elapsed_due = match *last {
                            Some(t) => t.elapsed().as_millis() as u64 >= period,
                            None => true,
                        };
                        if elapsed_due {
                            *last = Some(std::time::Instant::now());
                            let frame = (ctrl_frame() + 1) % state.frame_count().max(1);
                            set_frame(frame);
                            refresh_icon(state, frame, &ctrl);
                        }
                    }
                    0
                }
                WM_COMMAND => {
                    let id = (w & 0xFFFF) as u32;
                    handle_command(id);
                    0
                }
                0x0002 /*WM_DESTROY*/ => {
                    {
                        let icon = CURRENT_ICON.swap(0, Ordering::Relaxed);
                        if icon != 0 {
                            let mut d = make_data(hwnd, icon, "");
                            push_icon(&mut d, NIM_DELETE);
                            DestroyIcon(icon);
                        }
                    }
                    PostQuitMessage(0);
                    0
                }
                _ => DefWindowProcW(hwnd, msg, w, l),
            }
        }
    }

    static FRAME: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn ctrl_frame() -> usize {
        FRAME.load(Ordering::Relaxed)
    }
    fn set_frame(f: usize) {
        FRAME.store(f, Ordering::Relaxed);
    }

    /// The real Z-Ray icon (loaded once from the app's .ico) — used for
    /// every tray state so the tray always matches the app window.
    fn shared_app_icon() -> isize {
        static H: std::sync::OnceLock<isize> = std::sync::OnceLock::new();
        *H.get_or_init(|| {
            let Some(p) = super::APP_ICON_FILE.get() else {
                return 0;
            };
            let w = wide(&p.to_string_lossy());
            unsafe {
                LoadImageW(
                    0,
                    w.as_ptr(),
                    IMAGE_ICON,
                    0,
                    0,
                    LR_LOADFROMFILE | LR_DEFAULTSIZE,
                )
            }
        })
    }

    fn icon_for(state: TrayState, frame: usize) -> isize {
        let app = shared_app_icon();
        if app != 0 {
            app
        } else {
            unsafe { build_icon(state, frame) }
        }
    }

    unsafe fn refresh_icon(state: TrayState, frame: usize, ctrl: &PulseControl) {
        let hwnd = HOST_HWND.load(Ordering::Relaxed);
        if hwnd == 0 {
            return;
        }
        let icon = icon_for(state, frame);
        if icon == 0 {
            return;
        }
        let tip = state.tooltip(ctrl.threats.load(Ordering::Relaxed));
        let mut d = make_data(hwnd, icon, &tip);
        push_icon(&mut d, NIM_MODIFY);
        let old = CURRENT_ICON.swap(icon, Ordering::Relaxed);
        if old != 0 && old != icon {
            DestroyIcon(old);
        }
    }

    unsafe fn show_menu(hwnd: isize) {
        let menu = CreatePopupMenu();
        let paused = control()
            .map(|c| c.paused.load(Ordering::Relaxed))
            .unwrap_or(false);
        for item in menu_items() {
            if item.separator {
                AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            } else {
                // State-aware options: you can't pause an already-paused
                // shield or resume a running one.
                let mut flags = MF_STRING;
                let is_pause = item.id == menu_id::PAUSE_15M || item.id == menu_id::PAUSE_1H;
                if (is_pause && paused) || (item.id == menu_id::RESUME && !paused) {
                    flags |= MF_GRAYED;
                }
                AppendMenuW(menu, flags, item.id as usize, wide(item.label).as_ptr());
            }
        }
        let mut pt = PointW { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        // Required so the menu dismisses correctly without stealing focus.
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenuEx(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            hwnd,
            std::ptr::null_mut(),
        );
        DestroyMenu(menu);
        if cmd != 0 {
            handle_command(cmd as u32);
        }
    }

    /// Open (or focus) the main window: in-process hook when the dashboard
    /// is serving here, otherwise spawn a fresh `zray gui`.
    fn open_dashboard() {
        if crate::tray::fire_open_dashboard_hook() {
            return;
        }
        let exe = std::env::current_exe().unwrap_or_default();
        let mut c = std::process::Command::new(&exe);
        c.arg("gui");
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let _ = c.spawn();
    }

    fn handle_command(id: u32) {
        let Some(ctrl) = control() else {
            return;
        };
        let exe = std::env::current_exe().unwrap_or_default();
        // Report commands open a visible console so the user actually SEES
        // the result (CREATE_NO_WINDOW made these look like dead menu items).
        let spawn_visible = |args: &[&str]| {
            let mut c = std::process::Command::new(&exe);
            c.args(args);
            let _ = c.spawn();
        };
        match id {
            menu_id::OPEN_DASHBOARD => open_dashboard(),
            // The vault lives in the dashboard — open the real UI, not a
            // console listing that vanishes with CREATE_NO_WINDOW.
            menu_id::OPEN_VAULT => open_dashboard(),
            menu_id::QUICK_SCAN_MEMORY => spawn_visible(&["scan-memory"]),
            menu_id::SCAN_FILE => {
                // Portable file picker via PowerShell WinForms dialog.
                let script = r#"Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Filter = 'Archives|*.zip;*.7z;*.rar;*.tar;*.gz;*.tgz|All files|*.*'; if ($d.ShowDialog() -eq 'OK') { Write-Output $d.FileName }"#;
                let mut ps = std::process::Command::new("powershell");
                ps.args(["-NoProfile", "-Command", script]);
                {
                    use std::os::windows::process::CommandExt;
                    ps.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
                }
                if let Ok(out) = ps.output() {
                    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !path.is_empty() {
                        let mut c = std::process::Command::new(&exe);
                        c.args(["scan", &path]);
                        let _ = c.spawn();
                    }
                }
            }
            menu_id::PAUSE_15M => ctrl.pause_for(std::time::Duration::from_secs(15 * 60)),
            menu_id::PAUSE_1H => ctrl.pause_for(std::time::Duration::from_secs(60 * 60)),
            menu_id::RESUME => ctrl.resume(),
            menu_id::EXIT => {
                ctrl.exit.store(true, Ordering::Relaxed);
                ctrl.resume();
                let hwnd = HOST_HWND.load(Ordering::Relaxed);
                if hwnd != 0 {
                    unsafe {
                        PostMessageW(hwnd, 0x0010 /*WM_CLOSE*/, 0, 0);
                    }
                }
            }
            _ => {}
        }
    }

    /// Run the tray message loop (blocks until Exit).
    pub fn run(control: Arc<PulseControl>) -> Result<(), TrayError> {
        unsafe {
            set_control(Arc::clone(&control));
            let name = wide("ZRayPulseTray");
            if !CLASS_OK.load(Ordering::Relaxed) {
                let cls = WndClassExW {
                    cb_size: std::mem::size_of::<WndClassExW>() as u32,
                    style: 0,
                    wnd_proc: host_proc as usize,
                    cb_cls_extra: 0,
                    cb_wnd_extra: 0,
                    h_instance: GetModuleHandleW(std::ptr::null()),
                    h_icon: 0,
                    h_cursor: LoadCursorW(0, IDC_ARROW),
                    hbr_background: 0,
                    lpsz_menu_name: std::ptr::null(),
                    lpsz_class_name: name.as_ptr(),
                    h_icon_sm: 0,
                };
                if RegisterClassExW(&cls) == 0 {
                    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    if err != 1410 {
                        return Err(TrayError::Internal(format!("RegisterClassExW: {err}")));
                    }
                }
                CLASS_OK.store(true, Ordering::Relaxed);
            }
            let hwnd = CreateWindowExW(
                0,
                name.as_ptr(),
                wide("Z-Ray Pulse").as_ptr(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                GetModuleHandleW(std::ptr::null()),
                std::ptr::null_mut(),
            );
            if hwnd == 0 {
                return Err(TrayError::Internal("CreateWindowExW failed".into()));
            }
            HOST_HWND.store(hwnd, Ordering::Relaxed);

            let icon = icon_for(TrayState::IdleProtected, 0);
            CURRENT_ICON.store(icon, Ordering::Relaxed);
            let tip = TrayState::IdleProtected.tooltip(0);
            let mut d = make_data(hwnd, icon, &tip);
            if !push_icon(&mut d, NIM_ADD) {
                return Err(TrayError::Internal(
                    "Shell_NotifyIconW(NIM_ADD) failed".into(),
                ));
            }

            // 50 ms base tick; per-state periods are enforced in WM_TIMER.
            SetTimer(hwnd, 1, 50, 0);

            let mut msg: MsgW = std::mem::zeroed();
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            if let Ok(mut g) = CONTROL.lock() {
                *g = None;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tooltips_match_spec() {
        assert_eq!(
            TrayState::IdleProtected.tooltip(0),
            "Z-Ray (Z-Pulse Shield): Protected · Zero Lag (0 Threats)"
        );
        assert_eq!(
            TrayState::Scanning.tooltip(0),
            "Z-Ray: Scanning in memory..."
        );
        assert!(TrayState::ThreatAlert.tooltip(1).contains("THREAT"));
        assert!(TrayState::ShieldPaused.tooltip(0).contains("Paused"));
    }

    #[test]
    fn animation_frames_and_ticks() {
        assert_eq!(TrayState::IdleProtected.frame_count(), 1);
        assert_eq!(TrayState::Scanning.frame_count(), 4);
        assert_eq!(TrayState::ThreatAlert.frame_count(), 2);
        assert_eq!(TrayState::Scanning.tick_ms(), 120);
        assert_eq!(TrayState::ThreatAlert.tick_ms(), 200);
        assert_eq!(TrayState::IdleProtected.tick_ms(), 0);
        // Radar sweep rotates 90° per frame.
        assert_eq!(TrayState::Scanning.sweep_degrees(0), 0.0);
        assert_eq!(TrayState::Scanning.sweep_degrees(3), 270.0);
        // Threat flash alternates bright/dim red.
        assert_ne!(
            TrayState::ThreatAlert.frame_rgb(0),
            TrayState::ThreatAlert.frame_rgb(1)
        );
    }

    #[test]
    fn menu_layout_matches_spec() {
        let items = menu_items();
        let labels: Vec<&str> = items
            .iter()
            .filter(|m| !m.separator)
            .map(|m| m.label)
            .collect();
        assert_eq!(labels[0], "Open Z-Ray Dashboard");
        assert_eq!(labels[1], "Quick Scan (Processes)");
        assert_eq!(labels[2], "Scan File or Archive...");
        assert!(labels
            .iter()
            .any(|l| l.contains("Pause Shield (15 minutes)")));
        assert!(labels.iter().any(|l| l.contains("Pause Shield (1 hour)")));
        assert!(labels.iter().any(|l| l.contains("Resume Shield")));
        assert!(
            !labels.iter().any(|l| l.to_lowercase().contains("test")),
            "no test/demo entries in the tray menu"
        );
        assert!(labels.iter().any(|l| l.contains("Open Quarantine Vault")));
        assert_eq!(*labels.last().unwrap(), "Exit Z-Ray");
        // Two separators (after Scan File, after Open Vault)
        assert_eq!(items.iter().filter(|m| m.separator).count(), 2);
        // Every non-sep id resolves
        for m in items.iter().filter(|m| !m.separator) {
            assert_eq!(command_for_id(m.id), Some(m.id));
        }
        assert_eq!(command_for_id(9999), None);
    }

    #[test]
    fn pulse_control_pause_resume_auto() {
        let c = PulseControl::new();
        assert!(!c.paused.load(Ordering::Relaxed));
        c.pause_for(std::time::Duration::from_millis(10));
        assert!(c.paused.load(Ordering::Relaxed));
        assert_eq!(c.state(), TrayState::ShieldPaused);
        std::thread::sleep(std::time::Duration::from_millis(30));
        c.poll_auto_resume();
        assert!(
            !c.paused.load(Ordering::Relaxed),
            "timed pause auto-resumes"
        );
        assert_eq!(c.state(), TrayState::IdleProtected);
        c.resume();
        assert!(!c.exit.load(Ordering::Relaxed));
    }

    #[cfg(not(windows))]
    #[test]
    fn tray_reports_unsupported_off_windows() {
        let err = run(Arc::new(PulseControl::new())).unwrap_err();
        assert!(matches!(err, TrayError::UnsupportedPlatform));
    }
}
