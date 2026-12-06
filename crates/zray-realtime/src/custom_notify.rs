//! Z-Ray **Custom Notification Engine** — a borderless Cyber-HUD popup
//! window (no standard Windows toasts, no Action Center, no focus stealing).
//!
//! * [`CardSpec`] / [`CardAnimator`] / [`card_slot`] — platform-neutral card
//!   model, 60 FPS slide-in/fade-out + hover-pause countdown state machine,
//!   and bottom-right stacking geometry (unit-tested on every OS).
//! * [`render_console`] — cross-platform test renderer used on Linux/macOS
//!   and by `zray gui`'s notification preview.
//! * `#[cfg(windows)] win` — the real Win32 implementation: `WS_POPUP`
//!   layered topmost tool window (`WS_EX_NOACTIVATE` = gamer-safe, never
//!   steals focus), `SPI_GETWORKAREA` placement, `WM_TIMER` @16 ms,
//!   DWM rounded corners, GDI-drawn obsidian card with glowing color-coded
//!   border, child BUTTON controls, and an auto-dismiss progress bar that
//!   pauses on hover.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use thiserror::Error;

use zray_engine::report::ThreatVerdict;

/// Brand strings (shared with the tray, GUI and installer).
pub const WATERMARK: &str = "Z-RAY · BY TEAM Z-LAG";
#[derive(Debug, Error)]
pub enum NotifyError {
    #[error("custom notification windows are only available on Windows")]
    UnsupportedPlatform,
    #[error("notification window failed: {0}")]
    Window(String),
}

/// What kind of Cyber-HUD card to show (drives accent + header + buttons).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardKind {
    Threat,
    Unlicensed,
    Optimizer,
    Clean,
    Installer,
}

impl CardKind {
    /// Glowing border / header accent (hex, spec-mandated palette).
    pub fn accent(self) -> &'static str {
        match self {
            CardKind::Threat => "#FF3B5C",     // Neon Red
            CardKind::Unlicensed => "#F5A623", // Amber Gold
            CardKind::Optimizer => "#00D8FF",  // Electric Cyan
            CardKind::Clean => "#10B981",      // Emerald
            CardKind::Installer => "#A78BFA",  // Violet (installer lifecycle)
        }
    }

    pub fn header(self) -> &'static str {
        match self {
            CardKind::Threat => "⚡ Z-RAY ALERT: THREAT INTERCEPTED",
            CardKind::Unlicensed => "🔍 Z-RAY: UNLICENSED APP / LICENSE BYPASS",
            CardKind::Optimizer => "⚙️ Z-RAY: SYSTEM / REGISTRY OPTIMIZER",
            CardKind::Clean => "🛡️ Z-RAY VERIFIED CLEAN",
            CardKind::Installer => "📦 Z-RAY: INSTALLER ACTIVITY DETECTED",
        }
    }

    /// Auto-dismiss budget: 15 s for threats, 8 s otherwise (spec).
    pub fn hold_ms(self) -> u64 {
        match self {
            CardKind::Threat => 15_000,
            CardKind::Installer => 20_000,
            _ => 8_000,
        }
    }
}

/// Interactive button actions recorded into [`take_pending_actions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardAction {
    /// Threat already isolated — acknowledge and dismiss.
    Quarantined,
    /// Request quarantine of the noticed file.
    Quarantine,
    /// Zero-fill shred the offending file.
    Shred,
    /// Restore from the vault and allow.
    RestoreAllow,
    /// Allow the file and whitelist its Blake3 hash.
    AllowWhitelist,
    /// Trust the explained optimizer and whitelist.
    TrustOptimizer,
    /// Open the full Z-Ray dashboard.
    OpenFull,
    /// Installer lifecycle: keep the changes and whitelist the installer.
    AllowInstall,
    /// Installer lifecycle: restore every registry value this session wrote.
    UndoInstallerChanges,
    /// Installer lifecycle: revert everything and terminate the installer.
    AbortInstaller,
    /// Restore the prior registry value for the card's event (1-click undo).
    UndoRegistryKey,
}

#[derive(Debug, Clone)]
pub struct CardButton {
    pub label: &'static str,
    pub action: CardAction,
}

/// Full description of one notification card.
#[derive(Debug, Clone)]
pub struct CardSpec {
    pub kind: CardKind,
    pub header: String,
    pub path: String,
    pub cause: String,
    /// Scan speed for clean cards (e.g. `47µs · Zero Lag`).
    pub micros: Option<u64>,
    pub buttons: Vec<CardButton>,
    pub hold_ms: u64,
    /// Identifier for button callbacks: quarantine id (threats) or path.
    pub context: String,
}

impl CardSpec {
    /// Build the spec-mandated card for a verdict.
    pub fn for_verdict(
        verdict: ThreatVerdict,
        path: &str,
        cause: &str,
        micros: Option<u64>,
        context: &str,
    ) -> CardSpec {
        let kind = match verdict {
            ThreatVerdict::MaliciousThreat => CardKind::Threat,
            ThreatVerdict::NoticeUnlicensedApp => CardKind::Unlicensed,
            ThreatVerdict::NoticeSystemOptimizer => CardKind::Optimizer,
            ThreatVerdict::SuspiciousPacked => CardKind::Unlicensed,
            ThreatVerdict::Clean | ThreatVerdict::CleanOpenSource => CardKind::Clean,
        };
        // Four spec actions on every live card; Clean stays informational.
        let buttons = match kind {
            CardKind::Clean => Vec::new(),
            other => action_buttons(other),
        };
        let header = if kind == CardKind::Clean {
            format!(
                "{} · {}µs · Zero Lag",
                CardKind::Clean.header(),
                micros.unwrap_or(0)
            )
        } else {
            kind.header().to_string()
        };
        CardSpec {
            kind,
            header,
            path: path.to_string(),
            cause: cause.to_string(),
            micros,
            buttons,
            hold_ms: kind.hold_ms(),
            context: context.to_string(),
        }
    }
}

/// The notification card's four interactive actions (spec labels), mapped
/// per card kind so every button is wired to a real Rust API.
fn action_buttons(kind: CardKind) -> Vec<CardButton> {
    let allow = match kind {
        CardKind::Installer => CardAction::AllowInstall,
        CardKind::Optimizer => CardAction::TrustOptimizer,
        CardKind::Threat | CardKind::Unlicensed => CardAction::AllowWhitelist,
        CardKind::Clean => CardAction::Quarantined,
    };
    let undo = match kind {
        CardKind::Installer => CardAction::UndoInstallerChanges,
        _ => CardAction::UndoRegistryKey,
    };
    let quarantine = match kind {
        CardKind::Installer => CardAction::AbortInstaller,
        _ => CardAction::Quarantine,
    };
    vec![
        CardButton {
            label: "✅ Allow & Trust",
            action: allow,
        },
        CardButton {
            label: "↩️ Undo Registry Key",
            action: undo,
        },
        CardButton {
            label: "🗄️ Quarantine",
            action: quarantine,
        },
        CardButton {
            label: "🔎 Inspect in Z-Ray",
            action: CardAction::OpenFull,
        },
    ]
}

impl CardSpec {
    /// Installer lifecycle card: Allow & Whitelist / Undo All Registry
    /// Changes / Quarantine & Abort, with the Installation Activity Summary
    /// as the cause line.
    pub fn for_installer(session: &crate::registry_sentry::InstallerSession) -> Self {
        CardSpec {
            kind: CardKind::Installer,
            header: CardKind::Installer.header().to_string(),
            path: session.process_path.clone(),
            cause: session.summary_line(),
            micros: None,
            buttons: action_buttons(CardKind::Installer),
            hold_ms: CardKind::Installer.hold_ms(),
            context: session.id.to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// Hover-pause countdown + 60 FPS slide/fade animation (platform-neutral)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    SlideIn,
    Hold,
    FadeOut,
}

const SLIDE_MS: u32 = 200;
const FADE_MS: u32 = 250;
const SLIDE_DISTANCE: i32 = 40;
/// 16 ms ≈ 60 FPS.
pub const TICK_MS: u32 = 16;

pub struct CardAnimator {
    total_ms: u64,
    remaining_ms: u64,
    phase: Phase,
    phase_ms: u32,
    hover: bool,
    pub frames: u32,
}

impl CardAnimator {
    pub fn new(total_ms: u64) -> Self {
        CardAnimator {
            total_ms: total_ms.max(1),
            remaining_ms: total_ms,
            phase: Phase::SlideIn,
            phase_ms: 0,
            hover: false,
            frames: 0,
        }
    }

    /// Hovering pauses the auto-dismiss countdown (progress bar freezes).
    pub fn set_hover(&mut self, hovered: bool) {
        self.hover = hovered;
    }

    pub fn is_hovered(&self) -> bool {
        self.hover
    }

    /// Advance one frame; returns `false` once the card should be destroyed.
    pub fn tick(&mut self, dt_ms: u32) -> bool {
        self.frames = self.frames.wrapping_add(1);
        match self.phase {
            Phase::SlideIn => {
                self.phase_ms = self.phase_ms.saturating_add(dt_ms);
                if self.phase_ms >= SLIDE_MS {
                    self.phase = Phase::Hold;
                    self.phase_ms = 0;
                }
                true
            }
            Phase::Hold => {
                if !self.hover {
                    self.remaining_ms = self.remaining_ms.saturating_sub(dt_ms as u64);
                }
                if self.remaining_ms == 0 {
                    self.phase = Phase::FadeOut;
                    self.phase_ms = 0;
                }
                true
            }
            Phase::FadeOut => {
                self.phase_ms = self.phase_ms.saturating_add(dt_ms);
                self.phase_ms < FADE_MS
            }
        }
    }

    /// Progress bar fraction still remaining (0.0 → 1.0); frozen on hover.
    pub fn progress(&self) -> f32 {
        (self.remaining_ms as f32 / self.total_ms as f32).clamp(0.0, 1.0)
    }

    /// Vertical slide offset (px) — 40 → 0 during slide-in.
    pub fn slide_px(&self) -> i32 {
        match self.phase {
            Phase::SlideIn => {
                let t = (self.phase_ms as f32 / SLIDE_MS as f32).clamp(0.0, 1.0);
                ((1.0 - t) * SLIDE_DISTANCE as f32) as i32
            }
            _ => 0,
        }
    }

    /// Layered-window alpha 0..=255 (slide-in fade + final fade-out).
    pub fn alpha(&self) -> u8 {
        match self.phase {
            Phase::SlideIn => {
                let t = (self.phase_ms as f32 / SLIDE_MS as f32).clamp(0.0, 1.0);
                (t * 255.0) as u8
            }
            Phase::Hold => 255,
            Phase::FadeOut => {
                let t = (self.phase_ms as f32 / FADE_MS as f32).clamp(0.0, 1.0);
                ((1.0 - t) * 255.0) as u8
            }
        }
    }

    /// Threat cards pulse their danger border (~500 ms per half-cycle).
    pub fn pulse_on(&self) -> bool {
        (self.frames / 31) % 2 == 0
    }
}

// ---------------------------------------------------------------------------
// Bottom-right stacking geometry (up to 3 cards, above the taskbar)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

pub const CARD_W: i32 = 440;
pub const CARD_H: i32 = 255;
const CARD_MARGIN: i32 = 16;
const CARD_GAP: i32 = 10;
pub const MAX_STACK: usize = 3;

/// Slot `0` sits bottom-right (newest); slots stack upward. `work` is the
/// monitor work area (`SPI_GETWORKAREA`) so cards never cover the taskbar.
pub fn card_slot(work: Rect, index: usize) -> Rect {
    let index = index.min(MAX_STACK - 1);
    Rect {
        x: work.x + work.w - CARD_W - CARD_MARGIN,
        y: work.y + work.h - CARD_H - CARD_MARGIN - index as i32 * (CARD_H + CARD_GAP),
        w: CARD_W,
        h: CARD_H,
    }
}

// ---------------------------------------------------------------------------
// Pending button actions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct PendingAction {
    pub action: CardAction,
    pub context: String,
}

static PENDING: Mutex<Vec<PendingAction>> = Mutex::new(Vec::new());

/// Drain button presses recorded by notification cards.
pub fn take_pending_actions() -> Vec<PendingAction> {
    PENDING
        .lock()
        .map(|mut p| std::mem::take(&mut *p))
        .unwrap_or_default()
}

// Used by the Windows button handler (and unit tests).
#[allow(dead_code)]
fn record(action: CardAction, context: &str) {
    if let Ok(mut p) = PENDING.lock() {
        p.push(PendingAction {
            action,
            context: context.to_string(),
        });
    }
}

// ---------------------------------------------------------------------------
// Public notify API
// ---------------------------------------------------------------------------

/// Show a threat card (context = quarantine id).
pub fn notify_threat(path: &Path, summary: &str, quarantine_id: &str) -> Result<(), NotifyError> {
    show(CardSpec::for_verdict(
        ThreatVerdict::MaliciousThreat,
        &path.display().to_string(),
        summary,
        None,
        quarantine_id,
    ))
}

/// Show a notice card (unlicensed app / optimizer).
pub fn notify_notice(
    path: &Path,
    verdict: ThreatVerdict,
    summary: &str,
) -> Result<(), NotifyError> {
    show(CardSpec::for_verdict(
        verdict,
        &path.display().to_string(),
        summary,
        None,
        &path.display().to_string(),
    ))
}

/// Show a verified-clean card with its scan speed.
pub fn notify_clean(path: &Path, micros: u64) -> Result<(), NotifyError> {
    show(CardSpec::for_verdict(
        ThreatVerdict::Clean,
        &path.display().to_string(),
        "No malicious indicators found.",
        Some(micros),
        &path.display().to_string(),
    ))
}

/// Fire a live demo card (tray menu / GUI preview button).
pub fn demo() -> Result<(), NotifyError> {
    show(CardSpec::for_verdict(
        ThreatVerdict::MaliciousThreat,
        r"C:\Users\you\Downloads\fake_crack.bat",
        "Pretends to be a patcher, but secretly extracts browser passwords to a \
         Discord Webhook (https://discord.com/api/webhooks/1099…/SECRETTOKEN).",
        None,
        "demo",
    ))
}

// ---------------------------------------------------------------------------
// Last-card store — the native Chromium popup (/notify-popup) and the
// dashboard poll this to render the exact same card.
// ---------------------------------------------------------------------------

fn last_card_slot() -> &'static Mutex<Option<(u64, CardSpec)>> {
    static SLOT: OnceLock<Mutex<Option<(u64, CardSpec)>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

fn next_card_seq() -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

/// Publish a card for the native popup / dashboard mirror.
pub fn set_last_card(spec: &CardSpec) {
    let seq = next_card_seq();
    let mut slot = last_card_slot().lock().unwrap_or_else(|e| e.into_inner());
    *slot = Some((seq, spec.clone()));
}

/// Latest published card `(seq, spec)` — seq increments per card so pollers
/// can detect changes.
pub fn last_card() -> Option<(u64, CardSpec)> {
    last_card_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Record a button press from the HTML notification card into the pending
/// action queue drained by shield / smart-scan / gui loops.
pub fn push_action(action: CardAction, context: &str) {
    record(action, context);
}

// ---------------------------------------------------------------------------
// Native popup spawner — optional callback a host can register to render the
// card in its own native window. Without it (default; shield-only runs) the
// in-process GDI Cyber-HUD window is used on Windows.
// ---------------------------------------------------------------------------

type NativeSpawner = Box<dyn Fn() -> Result<(), String> + Send + Sync>;

fn native_spawner() -> &'static Mutex<Option<NativeSpawner>> {
    static SP: OnceLock<Mutex<Option<NativeSpawner>>> = OnceLock::new();
    SP.get_or_init(|| Mutex::new(None))
}

/// Register the native Chromium popup spawner (called by `zray gui`).
pub fn set_native_spawner<F>(f: F)
where
    F: Fn() -> Result<(), String> + Send + Sync + 'static,
{
    let mut slot = native_spawner().lock().unwrap_or_else(|e| e.into_inner());
    *slot = Some(Box::new(f));
}

/// Display a card: publish it for `/notify-popup`, hand it to a registered
/// native spawner when present, otherwise draw the in-process GDI Cyber-HUD
/// window; console renderer everywhere for logs/tests.
pub fn show(spec: CardSpec) -> Result<(), NotifyError> {
    set_last_card(&spec);
    #[cfg(windows)]
    {
        let spawned = {
            let slot = native_spawner().lock().unwrap_or_else(|e| e.into_inner());
            slot.as_ref().map(|f| f().is_ok()).unwrap_or(false)
        };
        if spawned {
            let anim = CardAnimator::new(spec.hold_ms);
            println!("{}", render_console(&spec, &anim));
            return Ok(());
        }
        win::spawn(spec)
    }
    #[cfg(not(windows))]
    {
        let anim = CardAnimator::new(spec.hold_ms);
        println!("{}", render_console(&spec, &anim));
        Ok(())
    }
}

/// Close every open Cyber-HUD card window (`POST /api/notify/close`).
/// Returns true when at least one card was open.
#[cfg(windows)]
pub fn close_cards() -> bool {
    win::close_all()
}

/// Non-Windows: cards only render on the console — nothing to close.
#[cfg(not(windows))]
pub fn close_cards() -> bool {
    false
}

// ---------------------------------------------------------------------------
// Cross-platform test renderer
// ---------------------------------------------------------------------------

fn hex_to_rgb(hex: &str) -> (u8, u8, u8) {
    let h = hex.trim_start_matches('#');
    let v = u32::from_str_radix(h, 16).unwrap_or(0x888888);
    (
        ((v >> 16) & 0xFF) as u8,
        ((v >> 8) & 0xFF) as u8,
        (v & 0xFF) as u8,
    )
}

/// Render the Cyber-HUD card as an ANSI-styled console box (the
/// cross-platform renderer; on Windows the same layout is drawn in GDI).
pub fn render_console(spec: &CardSpec, anim: &CardAnimator) -> String {
    let (r, g, b) = hex_to_rgb(spec.kind.accent());
    let border = format!("\x1b[38;2;{r};{g};{b}m");
    let reset = "\x1b[0m";
    let dim = "\x1b[2m";
    let bold = "\x1b[1m";

    let mut out = String::new();
    out.push_str(&format!("{border}┌─ {} ", spec.header));
    out.push_str(&"─".repeat(8));
    out.push_str(&format!("┐{reset}\n"));
    out.push_str(&format!("{border}│{reset} {bold}{}{reset}\n", spec.path));

    // Cause box (#161B22 = ANSI truecolor approximated with dim text).
    out.push_str(&format!("{border}│{reset} {dim}┌─ exact cause ─{reset}\n"));
    for line in wrap(&spec.cause, 66) {
        out.push_str(&format!("{border}│{reset} {dim}│{reset} {line}\n"));
    }
    out.push_str(&format!("{border}│{reset} {dim}└───────────────{reset}\n"));

    if !spec.buttons.is_empty() {
        let labels: Vec<String> = spec
            .buttons
            .iter()
            .map(|b| format!("[{}]", b.label))
            .collect();
        out.push_str(&format!("{border}│{reset} {}\n", labels.join(" ")));
    }

    // Hover-pause progress bar.
    let width = 40usize;
    let filled = (anim.progress() * width as f32).round() as usize;
    let bar: String = "█".repeat(filled) + &"░".repeat(width.saturating_sub(filled));
    let state = if anim.is_hovered() {
        "⏸ paused"
    } else {
        "auto-dismiss"
    };
    out.push_str(&format!(
        "{border}│{reset} {border}{bar}{reset} {dim}{state} · {}ms{reset}\n",
        anim.remaining_display()
    ));
    out.push_str(&format!(
        "{border}└{} {dim}{WATERMARK}{reset}{border}─{reset}\n",
        "─".repeat(60)
    ));
    out
}

impl CardAnimator {
    /// Milliseconds left on the countdown (for the renderer).
    pub fn remaining_display(&self) -> u64 {
        self.remaining_ms
    }
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        if cur.len() + word.len() + 1 > width && !cur.is_empty() {
            lines.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(word);
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

// ---------------------------------------------------------------------------
// Windows: borderless Cyber-HUD Win32 window (raw user32/gdi32/dwmapi)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, OnceLock};

    /// Win32 `DRAWITEMSTRUCT` (owner-drawn buttons).
    #[repr(C)]
    struct DrawItemStruct {
        ctl_type: u32,
        ctl_id: u32,
        item_id: u32,
        item_action: u32,
        item_state: u32,
        hwnd_item: isize,
        hdc: isize,
        rc_item: RectW,
        item_data: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RectW {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct PointW {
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
        rc_paint: RectW,
        f_restore: i32,
        f_inc_update: i32,
        rgb_reserved: [u8; 32],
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
        fn DestroyWindow(hwnd: isize) -> i32;
        fn ShowWindow(hwnd: isize, cmd: i32) -> i32;
        fn SetTimer(hwnd: isize, id: usize, ms: u32, proc: usize) -> usize;
        fn KillTimer(hwnd: isize, id: usize) -> i32;
        fn InvalidateRect(hwnd: isize, rect: *const RectW, erase: i32) -> i32;
        fn UpdateWindow(hwnd: isize) -> i32;
        fn SetLayeredWindowAttributes(hwnd: isize, key: u32, alpha: u8, flags: u32) -> i32;
        fn SetWindowPos(
            hwnd: isize,
            after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
        fn GetWindowRect(hwnd: isize, rect: *mut RectW) -> i32;
        fn GetCursorPos(pt: *mut PointW) -> i32;
        fn SystemParametersInfoW(action: u32, param: u32, pv: *mut c_void, winini: u32) -> i32;
        fn GetMessageW(msg: *mut MsgW, hwnd: isize, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const MsgW) -> i32;
        fn DispatchMessageW(msg: *const MsgW) -> isize;
        fn PostQuitMessage(code: i32);
        fn PostMessageW(hwnd: isize, msg: u32, w: usize, l: isize) -> i32;
        fn BeginPaint(hwnd: isize, ps: *mut PaintStruct) -> isize;
        fn EndPaint(hwnd: isize, ps: *const PaintStruct) -> i32;
        fn DrawTextW(
            hdc: isize,
            text: *const u16,
            count: i32,
            rect: *mut RectW,
            format: u32,
        ) -> i32;
        fn SetTextColor(hdc: isize, color: u32) -> u32;
        fn SetBkMode(hdc: isize, mode: i32) -> i32;
        fn LoadCursorW(hinst: isize, name: *const u16) -> isize;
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
        fn CreateSolidBrush(color: u32) -> isize;
        fn CreatePen(style: i32, width: i32, color: u32) -> isize;
        fn SelectObject(hdc: isize, obj: isize) -> isize;
        fn DeleteObject(obj: isize) -> i32;
        fn GetStockObject(obj: i32) -> isize;
        fn FillRect(hdc: isize, rect: *const RectW, brush: isize) -> i32;
        fn RoundRect(hdc: isize, x1: i32, y1: i32, x2: i32, y2: i32, w: i32, h: i32) -> i32;
        fn GetModuleHandleW(name: *const u16) -> isize;
    }

    #[repr(C)]
    #[derive(Default)]
    struct BitmapInfoH {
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

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateDIBSection(
            hdc: isize,
            bmi: *const BitmapInfoH,
            usage: u32,
            bits: *mut *mut c_void,
            section: isize,
            offset: u32,
        ) -> isize;
        fn CreateCompatibleDC(hdc: isize) -> isize;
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
    }

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(hwnd: isize, attr: u32, value: *const c_void, size: u32) -> i32;
    }

    const WM_DESTROY: u32 = 0x0002;
    const WM_PAINT: u32 = 0x000F;
    const WM_TIMER: u32 = 0x0113;
    const WM_COMMAND: u32 = 0x0111;
    const WM_DRAWITEM: u32 = 0x002B;
    const WM_MOUSEMOVE: u32 = 0x0200;
    const WS_POPUP: u32 = 0x8000_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_CHILD: u32 = 0x4000_0000;
    const WS_EX_TOPMOST: u32 = 0x0000_0008;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
    const WS_EX_LAYERED: u32 = 0x0008_0000;
    const LWA_ALPHA: u32 = 0x0000_0002;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SW_SHOWNOACTIVATE: i32 = 4;
    const SPI_GETWORKAREA: u32 = 0x0030;
    const DT_LEFT: u32 = 0x0000;
    const DT_CENTER: u32 = 0x0001;
    const DT_VCENTER: u32 = 0x0004;
    const DT_SINGLELINE: u32 = 0x0020;
    const DT_WORDELLIPSIS: u32 = 0x00020000;
    const DT_END_ELLIPSIS: u32 = 0x00008000;
    const DT_NOPREFIX: u32 = 0x00000800;
    const ODT_BUTTON: u32 = 1;
    const ODA_DRAWITEM: u32 = 1;
    const ODS_SELECTED: u32 = 0x0001;
    const BS_OWNERDRAW: u32 = 0x0000_000B;
    const TRANSPARENT: i32 = 1;
    const PS_SOLID: i32 = 0;
    const NULL_BRUSH: i32 = 5;
    const FW_BOLD: i32 = 700;
    const DEFAULT_CHARSET: u32 = 1;
    const OUT_DEFAULT_PRECIS: u32 = 0;
    const CLIP_DEFAULT_PRECIS: u32 = 0;
    const CLEARTYPE_QUALITY: u32 = 5;
    const DEFAULT_PITCH: u32 = 0;
    const FF_DONTCARE: u32 = 0;
    const IDC_ARROW: *const u16 = 32512 as *const u16;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_ROUND: u32 = 2;
    const BUTTON_BASE: usize = 1000;
    // Dashboard design tokens (gui.rs :root) — the toast must match the app.
    const COLOR_BG: u32 = rgb(0x07, 0x0A, 0x12); // --bg     #070A12
    const COLOR_BOX: u32 = rgb(0x0C, 0x12, 0x20); // --panel  #0C1220
    const COLOR_LINE: u32 = rgb(0x1B, 0x25, 0x40); // --line   #1B2540
    const COLOR_BAR_BG: u32 = COLOR_LINE;
    const COLOR_TEXT: u32 = rgb(0xD7, 0xE1, 0xF5); // --txt    #D7E1F5
    const COLOR_DIM: u32 = rgb(0x7C, 0x8D, 0xB0); // --dim    #7C8DB0
    const COLOR_WHITE: u32 = rgb(0xFF, 0xFF, 0xFF);
    const COLOR_WATERMARK: u32 = rgb(0x5F, 0x6E, 0x94);
    // Dashboard button system (primary / ghost / danger)
    const BTN_PRIMARY_BG: u32 = rgb(0x08, 0x3B, 0x44);
    const BTN_PRIMARY_BD: u32 = rgb(0x17, 0x55, 0x6A);
    const BTN_PRIMARY_TX: u32 = rgb(0xB9, 0xFF, 0xF4);
    const BTN_GHOST_BG: u32 = rgb(0x0C, 0x15, 0x26);
    const BTN_GHOST_BD: u32 = COLOR_LINE;
    const BTN_GHOST_TX: u32 = COLOR_DIM;
    const BTN_DANGER_BG: u32 = rgb(0x3A, 0x10, 0x20);
    const BTN_DANGER_BD: u32 = rgb(0x7A, 0x20, 0x38);
    const BTN_DANGER_TX: u32 = rgb(0xFF, 0xB3, 0xC0);
    const RB_BADGE: &str = "🔍 EXACT DETECTION CAUSE — WHY Z-RAY FLAGGED THIS:";

    const fn rgb(r: u8, g: u8, b: u8) -> u32 {
        r as u32 | ((g as u32) << 8) | ((b as u32) << 16)
    }

    fn hex_accent(spec: &CardSpec) -> u32 {
        let (r, g, b) = hex_to_rgb(spec.kind.accent());
        rgb(r, g, b)
    }

    /// Accent of the card that owns a given action (pressed-button border).
    fn hex_accent_from_action(_action: CardAction) -> u32 {
        // Cards are single-accent; resolve from the live card state.
        let guard = cards().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .first()
            .map(|(_, c)| hex_accent(&c.spec))
            .unwrap_or(rgb(0x00, 0xF5, 0xD4))
    }

    /// Live windows (for stacking) + per-window state.
    struct WinCard {
        spec: CardSpec,
        anim: CardAnimator,
        font_title: isize,
        font_body: isize,
        font_small: isize,
        hovered: bool,
    }

    static CLASS_OK: AtomicBool = AtomicBool::new(false);
    static CARDS: OnceLock<Mutex<Vec<(isize, WinCard)>>> = OnceLock::new();

    fn cards() -> &'static Mutex<Vec<(isize, WinCard)>> {
        CARDS.get_or_init(|| Mutex::new(Vec::new()))
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    extern "system" fn wnd_proc(hwnd: isize, msg: u32, w: usize, l: isize) -> isize {
        unsafe {
            match msg {
                WM_TIMER => {
                    let mut guard = cards().lock().unwrap_or_else(|e| e.into_inner());
                    let Some(idx) = guard.iter().position(|(h, _)| *h == hwnd) else {
                        return DefWindowProcW(hwnd, msg, w, l);
                    };
                    // Hover-pause: cursor inside the card?
                    let mut pt = PointW { x: 0, y: 0 };
                    let mut rc = RectW {
                        left: 0,
                        top: 0,
                        right: 0,
                        bottom: 0,
                    };
                    let inside = GetCursorPos(&mut pt) != 0
                        && GetWindowRect(hwnd, &mut rc) != 0
                        && pt.x >= rc.left
                        && pt.x < rc.right
                        && pt.y >= rc.top
                        && pt.y < rc.bottom;
                    let card = &mut guard[idx].1;
                    if card.hovered != inside {
                        card.hovered = inside;
                        card.anim.set_hover(inside);
                    }
                    let alive = card.anim.tick(TICK_MS);
                    let alpha = card.anim.alpha();
                    let slide = card.anim.slide_px();
                    let slot = idx.min(MAX_STACK - 1);
                    drop(guard);
                    SetLayeredWindowAttributes(hwnd, 0, alpha, LWA_ALPHA);
                    if let Some(work) = work_area() {
                        let rect = card_slot(work, slot);
                        SetWindowPos(
                            hwnd,
                            -1,
                            rect.x,
                            rect.y + slide,
                            0,
                            0,
                            SWP_NOSIZE | SWP_NOACTIVATE,
                        );
                    }
                    InvalidateRect(hwnd, std::ptr::null(), 1);
                    UpdateWindow(hwnd);
                    if !alive {
                        DestroyWindow(hwnd);
                    }
                    0
                }
                WM_PAINT => {
                    let mut ps: PaintStruct = std::mem::zeroed();
                    let hdc = BeginPaint(hwnd, &mut ps);
                    // Double-buffered: draw the card into a DIB, blit once.
                    let bi = BitmapInfoH {
                        bi_size: 40,
                        bi_width: CARD_W,
                        bi_height: -CARD_H,
                        bi_planes: 1,
                        bi_bit_count: 32,
                        ..Default::default()
                    };
                    let mut bits: *mut c_void = std::ptr::null_mut();
                    let dib = CreateDIBSection(hdc, &bi, 0, &mut bits, 0, 0);
                    if dib != 0 && !bits.is_null() {
                        let mem = CreateCompatibleDC(hdc);
                        let old = SelectObject(mem, dib);
                        paint_card(hwnd, mem);
                        BitBlt(hdc, 0, 0, CARD_W, CARD_H, mem, 0, 0, 0x00CC_0020);
                        SelectObject(mem, old);
                        DeleteDC(mem);
                        DeleteObject(dib);
                    } else {
                        paint_card(hwnd, hdc);
                    }
                    EndPaint(hwnd, &ps);
                    0
                }
                WM_MOUSEMOVE => 0, // hover is polled in WM_TIMER (WS_EX_NOACTIVATE)
                WM_DRAWITEM => {
                    if l == 0 {
                        return DefWindowProcW(hwnd, msg, w, l);
                    }
                    let di = &*(l as *const DrawItemStruct);
                    if di.ctl_type != ODT_BUTTON
                        || di.item_action != ODA_DRAWITEM
                        || di.ctl_id < BUTTON_BASE as u32
                    {
                        return DefWindowProcW(hwnd, msg, w, l);
                    }
                    let idx = (di.ctl_id - BUTTON_BASE as u32) as usize;
                    // Resolve the action → dashboard button variant.
                    let action = {
                        let guard = cards().lock().unwrap_or_else(|e| e.into_inner());
                        guard
                            .iter()
                            .find(|(h, _)| *h == hwnd)
                            .and_then(|(_, c)| c.spec.buttons.get(idx))
                            .map(|b| b.action)
                    };
                    let Some(action) = action else {
                        return DefWindowProcW(hwnd, msg, w, l);
                    };
                    let (bg, bd, tx) = match action {
                        CardAction::Quarantine | CardAction::Shred | CardAction::AbortInstaller => {
                            (BTN_DANGER_BG, BTN_DANGER_BD, BTN_DANGER_TX)
                        }
                        CardAction::AllowWhitelist
                        | CardAction::AllowInstall
                        | CardAction::TrustOptimizer
                        | CardAction::RestoreAllow => (BTN_PRIMARY_BG, BTN_PRIMARY_BD, BTN_PRIMARY_TX),
                        _ => (BTN_GHOST_BG, BTN_GHOST_BD, BTN_GHOST_TX),
                    };
                    let selected = (di.item_state & ODS_SELECTED) != 0;
                    let (fill, border, text) = if selected {
                        let accent = hex_accent_from_action(action);
                        (bg, accent, COLOR_WHITE)
                    } else {
                        (bg, bd, tx)
                    };
                    {
                        let hdc = di.hdc;
                        let rc = di.rc_item;
                        let brush = CreateSolidBrush(fill);
                        let pen = CreatePen(PS_SOLID, 2, border);
                        let old_brush = SelectObject(hdc, brush);
                        let old_pen = SelectObject(hdc, pen);
                        RoundRect(
                            hdc,
                            rc.left,
                            rc.top,
                            rc.right,
                            rc.bottom,
                            8,
                            8,
                        );
                        SelectObject(hdc, old_pen);
                        SelectObject(hdc, old_brush);
                        DeleteObject(pen);
                        DeleteObject(brush);
                        // Label
                        let card_label = {
                            let guard = cards().lock().unwrap_or_else(|e| e.into_inner());
                            guard
                                .iter()
                                .find(|(h, _)| *h == hwnd)
                                .and_then(|(_, c)| c.spec.buttons.get(idx))
                                .map(|b| wide(b.label))
                                .unwrap_or_default()
                        };
                        SetBkMode(hdc, TRANSPARENT);
                        SetTextColor(hdc, text);
                        // font_body lives on the card state.
                        let font = {
                            let guard = cards().lock().unwrap_or_else(|e| e.into_inner());
                            guard
                                .iter()
                                .find(|(h, _)| *h == hwnd)
                                .map(|(_, c)| c.font_body)
                                .unwrap_or(0)
                        };
                        if font != 0 {
                            SelectObject(hdc, font);
                        }
                        let mut tr = RectW {
                            left: rc.left + 4,
                            top: rc.top,
                            right: rc.right - 4,
                            bottom: rc.bottom,
                        };
                        DrawTextW(
                            hdc,
                            card_label.as_ptr(),
                            -1,
                            &mut tr,
                            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                        );
                        if font != 0 {
                            SelectObject(hdc, GetStockObject(17 /*SYSTEM_FONT*/));
                        }
                    }
                    1
                }
                WM_COMMAND => {
                    let id = w & 0xFFFF;
                    if id >= BUTTON_BASE {
                        let mut guard = cards().lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(pos) = guard.iter().position(|(h, _)| *h == hwnd) {
                            let card = guard.remove(pos).1;
                            let idx = id - BUTTON_BASE;
                            if let Some(btn) = card.spec.buttons.get(idx) {
                                record(btn.action, &card.spec.context);
                            }
                            drop(guard);
                            DestroyWindow(hwnd);
                        }
                        return 0;
                    }
                    DefWindowProcW(hwnd, msg, w, l)
                }
                WM_DESTROY => {
                    let mut guard = cards().lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(pos) = guard.iter().position(|(h, _)| *h == hwnd) {
                        let card = guard.remove(pos).1;
                        DeleteObject(card.font_title);
                        DeleteObject(card.font_body);
                        DeleteObject(card.font_small);
                    }
                    KillTimer(hwnd, 1);
                    if guard.is_empty() {
                        PostQuitMessage(0);
                    }
                    0
                }
                _ => DefWindowProcW(hwnd, msg, w, l),
            }
        }
    }

    fn work_area() -> Option<Rect> {
        let mut rc = RectW {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let ok = unsafe {
            SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut rc as *mut RectW as *mut c_void, 0)
        };
        if ok == 0 {
            return None;
        }
        Some(Rect {
            x: rc.left,
            y: rc.top,
            w: rc.right - rc.left,
            h: rc.bottom - rc.top,
        })
    }

    fn ensure_class() -> Result<(), NotifyError> {
        if CLASS_OK.load(Ordering::Relaxed) {
            return Ok(());
        }
        unsafe {
            let name = wide("ZRayCyberHud");
            let cls = WndClassExW {
                cb_size: std::mem::size_of::<WndClassExW>() as u32,
                style: 0,
                wnd_proc: wnd_proc as usize,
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
                // Already registered in this process is fine.
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err != 1410 {
                    return Err(NotifyError::Window(format!("RegisterClassExW: {err}")));
                }
            }
        }
        CLASS_OK.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Spawn the card on its own message-loop thread (never blocks shield).
    pub fn spawn(spec: CardSpec) -> Result<(), NotifyError> {
        ensure_class()?;
        // Enforce the 3-card stack: ask the oldest to close.
        {
            let guard = cards().lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_STACK {
                // Ask the oldest card to close itself (its own thread does
                // the actual DestroyWindow); the new card still stacks at
                // slot MAX_STACK-1 until then.
                let oldest = guard[0].0;
                unsafe {
                    PostMessageW(oldest, 0x0010 /*WM_CLOSE*/, 0, 0);
                }
            }
        }
        let handle = std::thread::Builder::new()
            .name("zray-notify".into())
            .spawn(move || card_thread(spec))
            .map_err(|e| NotifyError::Window(e.to_string()))?;
        // Detach: the thread exits when the card dismisses itself.
        drop(handle);
        Ok(())
    }

    /// Ask every open card to close; returns true if any were open.
    pub fn close_all() -> bool {
        let handles: Vec<isize> = {
            let guard = cards().lock().unwrap_or_else(|e| e.into_inner());
            guard.iter().map(|(h, _)| *h).collect()
        };
        if handles.is_empty() {
            return false;
        }
        for h in handles {
            unsafe {
                PostMessageW(h, 0x0010 /*WM_CLOSE*/, 0, 0);
            }
        }
        true
    }

    fn card_thread(spec: CardSpec) {
        let hold = spec.hold_ms;
        if ensure_class().is_err() {
            return;
        }
        let work = work_area().unwrap_or(Rect {
            x: 0,
            y: 0,
            w: 1920,
            h: 1040,
        });
        let slot = {
            let guard = cards().lock().unwrap_or_else(|e| e.into_inner());
            guard.len().min(MAX_STACK - 1)
        };
        let rect = card_slot(work, slot);
        unsafe {
            let cls = wide("ZRayCyberHud");
            let title = wide("Z-Ray");
            let ex = WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED;
            let style = WS_POPUP | WS_VISIBLE;
            let hwnd = CreateWindowExW(
                ex,
                cls.as_ptr(),
                title.as_ptr(),
                style,
                rect.x,
                rect.y + CARD_H, // start below → slide-in
                rect.w,
                rect.h,
                0,
                0,
                GetModuleHandleW(std::ptr::null()),
                std::ptr::null_mut(),
            );
            if hwnd == 0 {
                return;
            }
            // DWM rounded corners (Windows 11); ignored on older builds.
            let pref: u32 = DWMWCP_ROUND;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                &pref as *const u32 as *const c_void,
                std::mem::size_of::<u32>() as u32,
            );
            SetLayeredWindowAttributes(hwnd, 0, 0, LWA_ALPHA);

            let font_title = CreateFontW(
                -18,
                0,
                0,
                0,
                FW_BOLD,
                0,
                0,
                0,
                DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY,
                DEFAULT_PITCH | FF_DONTCARE,
                wide("Segoe UI").as_ptr(),
            );
            let font_body = CreateFontW(
                -14,
                0,
                0,
                0,
                400,
                0,
                0,
                0,
                DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY,
                DEFAULT_PITCH | FF_DONTCARE,
                wide("Segoe UI").as_ptr(),
            );
            let font_small = CreateFontW(
                -11,
                0,
                0,
                0,
                400,
                0,
                0,
                0,
                DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY,
                DEFAULT_PITCH | FF_DONTCARE,
                wide("Segoe UI").as_ptr(),
            );

            let card = WinCard {
                spec,
                anim: CardAnimator::new(hold),
                font_title,
                font_body,
                font_small,
                hovered: false,
            };
            cards()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((hwnd, card));

            // Child BUTTON controls (BS_PUSHBUTTON, flat-ish).
            let buttons = cards()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .find(|(h, _)| *h == hwnd)
                .map(|(_, c)| c.spec.buttons.clone())
                .unwrap_or_default();
            let btn_h = 26i32;
            let btn_w = 98i32;
            let mut bx = 14i32;
            let by = rect.h - btn_h - 14;
            for (i, b) in buttons.iter().enumerate() {
                let label = wide(b.label);
                let name = wide("BUTTON");
                CreateWindowExW(
                    0,
                    name.as_ptr(),
                    label.as_ptr(),
                    WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                    bx,
                    by,
                    btn_w,
                    btn_h,
                    hwnd,
                    (BUTTON_BASE + i) as isize,
                    GetModuleHandleW(std::ptr::null()),
                    std::ptr::null_mut(),
                );
                bx += btn_w + 8;
            }

            ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            SetTimer(hwnd, 1, TICK_MS, 0);

            // Per-card message loop.
            let mut msg: MsgW = std::mem::zeroed();
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    fn paint_card(hwnd: isize, hdc: isize) {
        unsafe {
            let guard = cards().lock().unwrap_or_else(|e| e.into_inner());
            let Some((_, card)) = guard.iter().find(|(h, _)| *h == hwnd) else {
                return;
            };
            // Paints in client space (0,0)-(w,h).
            let w = CARD_W;
            let h = CARD_H;
            let rc = RectW {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            };

            let accent = hex_accent(&card.spec);
            let accent = if card.spec.kind == CardKind::Threat && !card.anim.pulse_on() {
                rgb(0x7A, 0x1D, 0x2E) // dimmed half of the pulse
            } else {
                accent
            };

            // Obsidian background.
            let bg = CreateSolidBrush(COLOR_BG);
            FillRect(hdc, &rc, bg);
            DeleteObject(bg);

            // Glowing 2px color-coded border (rounded).
            let pen = CreatePen(PS_SOLID, 2, accent);
            let old_pen = SelectObject(hdc, pen);
            let old_brush = SelectObject(hdc, GetStockObject(NULL_BRUSH));
            RoundRect(hdc, 1, 1, w - 1, h - 1, 14, 14);
            SelectObject(hdc, old_brush);
            SelectObject(hdc, old_pen);
            DeleteObject(pen);

            // Header badge.
            let mut header_rect = RectW {
                left: 16,
                top: 12,
                right: w - 16,
                bottom: 40,
            };
            let header = wide(&card.spec.header);
            SetTextColor(hdc, accent);
            SetBkMode(hdc, TRANSPARENT);
            SelectObject(hdc, card.font_title);
            DrawTextW(
                hdc,
                header.as_ptr(),
                -1,
                &mut header_rect,
                DT_LEFT | DT_END_ELLIPSIS | DT_NOPREFIX,
            );

            // Path.
            let mut path_rect = RectW {
                left: 16,
                top: 42,
                right: w - 16,
                bottom: 64,
            };
            let path = wide(&card.spec.path);
            SetTextColor(hdc, COLOR_TEXT);
            SelectObject(hdc, card.font_body);
            DrawTextW(
                hdc,
                path.as_ptr(),
                -1,
                &mut path_rect,
                DT_LEFT | DT_WORDELLIPSIS | DT_NOPREFIX,
            );

            // Exact-cause box — the dashboard's .exact-reason-highlight:
            // panel fill, 1px --line border, 4px accent left bar, badge line,
            // then the cause in white.
            let box_rect = RectW {
                left: 14,
                top: 68,
                right: w - 14,
                bottom: h - 52,
            };
            let bx = CreateSolidBrush(COLOR_BOX);
            FillRect(hdc, &box_rect, bx);
            DeleteObject(bx);
            let line_pen = CreatePen(PS_SOLID, 1, COLOR_LINE);
            let old_pen = SelectObject(hdc, line_pen);
            let old_brush = SelectObject(hdc, GetStockObject(NULL_BRUSH));
            RoundRect(hdc, 14, 68, w - 14, h - 52, 10, 10);
            SelectObject(hdc, old_brush);
            SelectObject(hdc, old_pen);
            DeleteObject(line_pen);
            // Accent left bar (4px, severity color).
            let stripe = RectW {
                left: 15,
                top: 69,
                right: 19,
                bottom: h - 53,
            };
            let sb = CreateSolidBrush(accent);
            FillRect(hdc, &stripe, sb);
            DeleteObject(sb);
            // Badge line.
            let mut badge_rect = RectW {
                left: 26,
                top: 74,
                right: w - 24,
                bottom: 90,
            };
            let badge = wide(RB_BADGE);
            SetTextColor(hdc, accent);
            SelectObject(hdc, card.font_small);
            DrawTextW(
                hdc,
                badge.as_ptr(),
                -1,
                &mut badge_rect,
                DT_LEFT | DT_END_ELLIPSIS | DT_NOPREFIX,
            );
            // Cause text (dashboard .rb-text: white, 600).
            let mut cause_rect = RectW {
                left: 26,
                top: 94,
                right: w - 24,
                bottom: h - 58,
            };
            let cause = wide(&card.spec.cause);
            SetTextColor(hdc, COLOR_WHITE);
            SelectObject(hdc, card.font_body);
            DrawTextW(
                hdc,
                cause.as_ptr(),
                -1,
                &mut cause_rect,
                DT_LEFT | DT_WORDELLIPSIS | DT_NOPREFIX,
            );

            // Watermark.
            let mut wm_rect = RectW {
                left: 16,
                top: h - 48,
                right: w - 16,
                bottom: h - 32,
            };
            let wm = wide(WATERMARK);
            SetTextColor(hdc, COLOR_WATERMARK);
            SelectObject(hdc, card.font_small);
            DrawTextW(hdc, wm.as_ptr(), -1, &mut wm_rect, DT_LEFT | DT_NOPREFIX);
            // Best-effort DC cleanup: re-select the default stock font.
            SelectObject(hdc, GetStockObject(17 /*SYSTEM_FONT*/));

            // Hover-pause progress bar along the bottom edge.
            let bar_bg = RectW {
                left: 6,
                top: h - 8,
                right: w - 6,
                bottom: h - 4,
            };
            let bb = CreateSolidBrush(COLOR_BAR_BG);
            FillRect(hdc, &bar_bg, bb);
            DeleteObject(bb);
            let filled = ((w - 12) as f32 * card.anim.progress()) as i32;
            if filled > 0 {
                let bar_fg = RectW {
                    left: 6,
                    top: h - 8,
                    right: 6 + filled,
                    bottom: h - 4,
                };
                let bf = CreateSolidBrush(accent);
                FillRect(hdc, &bar_fg, bf);
                DeleteObject(bf);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zray_engine::report::ThreatVerdict;

    #[test]
    fn threat_card_follows_spec_layout() {
        let spec = CardSpec::for_verdict(
            ThreatVerdict::MaliciousThreat,
            r"C:\evil\crack.bat",
            "Pretends to be a patcher, but secretly extracts browser passwords to a Discord Webhook.",
            None,
            "qid-1",
        );
        assert_eq!(spec.kind, CardKind::Threat);
        assert_eq!(spec.header, "⚡ Z-RAY ALERT: THREAT INTERCEPTED");
        assert_eq!(spec.kind.accent(), "#FF3B5C");
        assert_eq!(spec.hold_ms, 15_000);
        let labels: Vec<&str> = spec.buttons.iter().map(|b| b.label).collect();
        assert_eq!(
            labels,
            vec![
                "✅ Allow & Trust",
                "↩️ Undo Registry Key",
                "🗄️ Quarantine",
                "🔎 Inspect in Z-Ray"
            ]
        );
        // Threat cards wire Allow → whitelist, Undo → registry revert.
        assert_eq!(spec.buttons[0].action, CardAction::AllowWhitelist);
        assert_eq!(spec.buttons[1].action, CardAction::UndoRegistryKey);
    }

    #[test]
    fn notice_and_optimizer_and_clean_cards() {
        let unlic = CardSpec::for_verdict(
            ThreatVerdict::NoticeUnlicensedApp,
            "a.bat",
            "license bypass only",
            None,
            "a.bat",
        );
        assert_eq!(unlic.kind.accent(), "#F5A623");
        assert_eq!(unlic.hold_ms, 8_000);
        let labels: Vec<&str> = unlic.buttons.iter().map(|b| b.label).collect();
        assert_eq!(
            labels,
            vec![
                "✅ Allow & Trust",
                "↩️ Undo Registry Key",
                "🗄️ Quarantine",
                "🔎 Inspect in Z-Ray"
            ]
        );

        let opt = CardSpec::for_verdict(
            ThreatVerdict::NoticeSystemOptimizer,
            "t.ps1",
            "registry tweaks",
            None,
            "t.ps1",
        );
        assert_eq!(opt.kind.accent(), "#00D8FF");
        let labels: Vec<&str> = opt.buttons.iter().map(|b| b.label).collect();
        assert_eq!(
            labels,
            vec![
                "✅ Allow & Trust",
                "↩️ Undo Registry Key",
                "🗄️ Quarantine",
                "🔎 Inspect in Z-Ray"
            ]
        );
        // Optimizer Allow → trust-in-place (keeps the tweak).
        assert_eq!(opt.buttons[0].action, CardAction::TrustOptimizer);

        let clean =
            CardSpec::for_verdict(ThreatVerdict::Clean, "ok.txt", "benign", Some(47), "ok.txt");
        assert_eq!(clean.kind.accent(), "#10B981");
        assert!(clean.buttons.is_empty());
        assert!(clean.header.contains("47µs · Zero Lag"));
    }

    #[test]
    fn animator_slide_hold_fade_lifecycle() {
        let mut a = CardAnimator::new(1_000);
        // Slide-in: 200 ms at 16 ms/frame.
        let mut frames = 0;
        while a.tick(TICK_MS) && frames < 100 {
            if a.slide_px() == 0 && frames > 0 {
                break;
            }
            frames += 1;
        }
        assert!(a.slide_px() == 0, "slide completes");
        // Countdown runs while unhovered.
        let before = a.remaining_display();
        for _ in 0..10 {
            a.tick(TICK_MS);
        }
        assert!(a.remaining_display() < before);
        // Hover pauses the countdown.
        a.set_hover(true);
        let paused = a.remaining_display();
        for _ in 0..10 {
            a.tick(TICK_MS);
        }
        assert_eq!(a.remaining_display(), paused, "hover pauses countdown");
        a.set_hover(false);
        // Run to completion: fade-out ends the card.
        let mut guard = 0;
        while a.tick(TICK_MS) && guard < 10_000 {
            guard += 1;
        }
        assert!(!a.tick(TICK_MS), "card dismisses after fade-out");
    }

    #[test]
    fn progress_bar_freezes_on_hover() {
        let mut a = CardAnimator::new(8_000);
        for _ in 0..60 {
            a.tick(TICK_MS);
        }
        let p1 = a.progress();
        a.set_hover(true);
        for _ in 0..60 {
            a.tick(TICK_MS);
        }
        assert_eq!(p1, a.progress(), "progress frozen on hover");
    }

    #[test]
    fn stack_slots_stack_upward_in_bottom_right() {
        let work = Rect {
            x: 0,
            y: 0,
            w: 1920,
            h: 1040,
        };
        let s0 = card_slot(work, 0);
        let s1 = card_slot(work, 1);
        let s2 = card_slot(work, 2);
        let s3 = card_slot(work, 99); // clamps to 3 slots
        assert_eq!(s0.x, s1.x, "all slots share the right edge x");
        assert_eq!(s0.x + CARD_W + 16, work.x + work.w, "right margin");
        assert_eq!(
            s0.y + CARD_H + 16,
            work.y + work.h,
            "bottom margin / above taskbar"
        );
        assert!(s1.y < s0.y && s2.y < s1.y, "stacks upward");
        assert_eq!(s3.y, s2.y, "extra slots clamp");
    }

    #[test]
    fn console_renderer_contains_brand_and_cause() {
        let spec = CardSpec::for_verdict(
            ThreatVerdict::MaliciousThreat,
            "evil.exe",
            "steals browser passwords",
            None,
            "x",
        );
        let anim = CardAnimator::new(spec.hold_ms);
        let out = render_console(&spec, &anim);
        assert!(out.contains(WATERMARK), "watermark present");
        assert!(out.contains("THREAT INTERCEPTED"), "header present");
        assert!(out.contains("steals browser passwords"), "cause present");
        assert!(out.contains("[✅ Allow & Trust]"), "buttons present");
        // Accent renders as a 24-bit ANSI border (#FF3B5C → rgb 255;59;92).
        assert!(out.contains("\x1b[38;2;255;59;92m"), "accent color present");
    }

    #[test]
    fn pending_actions_roundtrip() {
        record(CardAction::Shred, "file.bin");
        record(CardAction::OpenFull, "ctx");
        let got = take_pending_actions();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].action, CardAction::Shred);
        assert_eq!(got[0].context, "file.bin");
        assert!(take_pending_actions().is_empty(), "drain is one-shot");
    }

    #[test]
    fn non_windows_show_renders_console_card() {
        // On Linux/macOS the engine falls back to the console renderer.
        let r = notify_threat(std::path::Path::new("/tmp/x"), "demo cause", "qid");
        assert!(r.is_ok());
        let r = notify_clean(std::path::Path::new("/tmp/ok"), 47);
        assert!(r.is_ok());
        assert!(demo().is_ok());
    }
}
