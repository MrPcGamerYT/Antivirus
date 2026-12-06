//! `zray-realtime::registry_sentry` — live installer & registry lifecycle
//! sentry.
//!
//! Three cooperating pieces, per the product spec:
//!
//! 1. **Registry translation engine feed** — every observed write runs through
//!    [`zray_engine::registry_explain::explain_registry_write`] and lands in a
//!    ring buffer of [`RegistryEvent`]s (512 cap, first-old-wins originals).
//! 2. **One-click revert** — [`revert`] restores a single event's prior state
//!    (byte-faithful on Windows via `RegSetValueExW`, simulated elsewhere),
//!    [`undo_session`] restores every value an installer session touched back
//!    to its first-seen original, and hostile writes are auto-blocked at
//!    record time.
//! 3. **Installer lifecycle** — [`begin_installer`] opens a session that
//!    aggregates registry changes and created files, renders the Cyber-HUD
//!    notification with Allow / Undo / Abort actions, and feeds the
//!    Installation Activity Summary.
//!
//! [`start_platform_watch`] (Windows) polls a curated set of hot registry
//! subkeys — Defender policy, IFEO debugger redirections, Tcpip gaming
//! tuning, Run/RunOnce/StartupApproved, optimizer subtrees — diffing every
//! ~2 s, and opens a session when a setup/installer process appears.
//! [`simulate_optimizer_tweaks`] drives the whole pipeline cross-platform so
//! the dashboard tab and notification HUD can be exercised without a real
//! installer.

use crate::custom_notify::{self, CardSpec};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use zray_engine::registry_explain::{
    escalate_trojanized, explain_registry_write, RegistryAction, RegistryExplanation, TrojanSignals,
};
use zray_engine::report::ThreatVerdict;

/// Ring-buffer cap for registry events (spec: bounded memory, <15 MB).
const MAX_EVENTS: usize = 512;
/// Installer-session history cap.
const MAX_SESSIONS: usize = 64;

/// One observed registry write, fully attributed and classified.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegistryEvent {
    /// Monotonic event id (dashboard revert handle).
    pub id: u64,
    /// Writing process id (0 = unattributed).
    pub pid: u32,
    /// Writing process path (or session process / "unattributed").
    pub process_path: String,
    /// Full key path as observed.
    pub key_path: String,
    /// Value name (`""` for default values).
    pub value_name: String,
    /// Decoded prior data (empty = value absent before the write).
    pub old_data: String,
    /// Decoded new data.
    pub new_data: String,
    /// Unix epoch milliseconds.
    pub timestamp_ms: u64,
    /// Deep classification (action / verdict / exact summary / badge).
    pub explanation: RegistryExplanation,
    /// True once the prior state has been restored (or auto-blocked).
    pub reverted: bool,
    /// True when the hostile auto-block path ran at record time.
    pub auto_blocked: bool,
    /// Owning installer session id (0 = unattributed).
    pub session: u64,
    /// Registry value type (`REG_SZ`=1, `REG_DWORD`=4, …) for faithful revert.
    pub value_type: u32,
    /// Exact prior bytes as hex (empty = value was absent).
    pub old_raw_hex: String,
    /// True once the user explicitly trusted this change (Allow / Trust).
    #[serde(default)]
    pub accepted: bool,
}

/// Installer session lifecycle state.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SessionState {
    /// Watching — registry changes stream into this session.
    Active,
    /// User pressed Allow & Whitelist — changes kept, future hits ignored.
    Allowed,
    /// User pressed Undo — all session values restored.
    Reverted,
    /// User pressed Abort — session reverted and process terminated.
    Aborted,
}

/// An installation-activity session (begin → aggregate → allow/undo/abort).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InstallerSession {
    /// Session id (events reference it via `RegistryEvent::session`).
    pub id: u64,
    /// Installer process id.
    pub pid: u32,
    /// Installer process path / image name.
    pub process_path: String,
    /// Unix epoch ms of session start.
    pub started_ms: u64,
    /// Files created during the session (shield file-event feed).
    pub files: Vec<String>,
    /// Event ids recorded under this session.
    pub event_ids: Vec<u64>,
    /// Lifecycle state.
    pub state: SessionState,
    /// True for watcher-created sessions: Abort may terminate the process.
    /// Synthetic sessions (simulate / tests) never kill.
    pub trusted: bool,
}

impl InstallerSession {
    /// Installation Activity Summary line for the HUD / dashboard.
    pub fn summary_line(&self) -> String {
        format!(
            "Installation Activity Summary: {} registry change(s), {} file(s) created by {} (pid {}).",
            self.event_ids.len(),
            self.files.len(),
            self.process_path,
            self.pid
        )
    }
}

/// Point-in-time copy of the sentry state for API consumers.
#[derive(Debug, Clone, Serialize)]
pub struct SentrySnapshot {
    /// Newest events first.
    pub events: Vec<RegistryEvent>,
    /// Sessions, newest first.
    pub sessions: Vec<InstallerSession>,
}

struct SentryState {
    next_id: u64,
    next_session: u64,
    events: VecDeque<RegistryEvent>,
    sessions: VecDeque<InstallerSession>,
    /// First-seen original decoded value per `(key, value)` — undo-all target.
    originals: HashMap<(String, String), String>,
    /// First-seen original `(type, raw_hex)` per `(key, value)`.
    original_raw: HashMap<(String, String), (u32, String)>,
    /// Correlated trojan signals per pid (optimizer → malicious escalation).
    signals: HashMap<u32, TrojanSignals>,
    /// Installer paths the user allowed (watcher skips them).
    allowed: HashSet<String>,
    /// Watcher baseline: `HKLM\sub\value` → `(type, data)` (Windows).
    #[cfg(windows)]
    watch_prev: HashMap<String, (u32, String)>,
    /// Watcher thread started (Windows).
    #[cfg(windows)]
    watcher_running: bool,
}

impl Default for SentryState {
    fn default() -> Self {
        Self {
            next_id: 1,
            next_session: 1,
            events: VecDeque::new(),
            sessions: VecDeque::new(),
            originals: HashMap::new(),
            original_raw: HashMap::new(),
            signals: HashMap::new(),
            allowed: HashSet::new(),
            #[cfg(windows)]
            watch_prev: HashMap::new(),
            #[cfg(windows)]
            watcher_running: false,
        }
    }
}

fn lock_state() -> MutexGuard<'static, SentryState> {
    static STATE: OnceLock<Mutex<SentryState>> = OnceLock::new();
    STATE
        .get_or_init(|| Mutex::new(SentryState::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Test serialiser — the sentry state is a process-wide singleton.
#[cfg(test)]
fn test_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Hex-encode bytes.
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode a hex string (empty input → empty output). Windows-only: feeds
/// byte-faithful registry restores.
#[cfg(windows)]
fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() {
        return Some(Vec::new());
    }
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Synthesize the raw prior bytes for a `(type, data)` pair when the exact
/// bytes were not captured (public `record` path).
fn synth_raw(value_type: u32, data: &str) -> String {
    match value_type {
        4 => data
            .parse::<u32>()
            .map(|v| to_hex(&v.to_le_bytes()))
            .unwrap_or_default(),
        _ => {
            let wide: Vec<u8> = data.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            to_hex(&wide)
        }
    }
}

/// Guess a plausible value type when the caller did not supply one:
/// pure decimal numbers are `REG_SZ` on Windows for strings like
/// MenuShowDelay but `REG_DWORD` for TcpAckFrequency — the watcher and
/// simulator always pass an explicit type, so this is a best-effort default
/// for external callers (tests, integrations).
fn guess_type(old: &str, new: &str) -> u32 {
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if numeric(old) && numeric(new) {
        4
    } else {
        1
    }
}

/// Record a registry write with full fidelity (type + raw bytes).
///
/// `value_type` / `old_raw_hex` are supplied by the platform watcher;
/// `None` synthesizes them from the decoded strings. The event is classified,
/// appended to the ring buffer, session-attributed by pid, escalated when
/// trojan signals correlate, and auto-blocked when classified hostile.
pub fn record_full(
    pid: u32,
    process_path: &str,
    key_path: &str,
    value_name: &str,
    old_data: &str,
    new_data: &str,
    value_type: Option<u32>,
    old_raw_hex: Option<String>,
) -> RegistryEvent {
    let mut state = lock_state();
    let value_type = value_type.unwrap_or_else(|| guess_type(old_data, new_data));
    let old_raw_hex = old_raw_hex.unwrap_or_else(|| {
        if old_data.is_empty() {
            String::new()
        } else {
            synth_raw(value_type, old_data)
        }
    });

    // Trojanized-optimizer rule: webhook URLs / hidden Run backdoors noted
    // from THIS write retro-escalate the pid's prior optimizer events.
    let write_signals = auto_signals_from_write(key_path, value_name, new_data);
    let retro_ids = merge_signal_and_retro(&mut state, pid, &write_signals);

    let mut explanation = explain_registry_write(key_path, value_name, new_data);
    if let Some(signals) = state.signals.get(&pid).copied() {
        explanation = escalate_trojanized(&explanation, &signals);
    }

    // Session attribution: an active session owned by this pid.
    let session = state
        .sessions
        .iter()
        .rev()
        .find(|s| s.state == SessionState::Active && s.pid == pid && pid != 0)
        .map(|s| s.id)
        .unwrap_or(0);

    let id = state.next_id;
    state.next_id += 1;

    // First-old-wins: remember the true original for session undo-all.
    let key = (key_path.to_string(), value_name.to_string());
    state
        .originals
        .entry(key.clone())
        .or_insert_with(|| old_data.to_string());
    state
        .original_raw
        .entry(key)
        .or_insert_with(|| (value_type, old_raw_hex.clone()));

    let mut event = RegistryEvent {
        id,
        pid,
        process_path: process_path.to_string(),
        key_path: key_path.to_string(),
        value_name: value_name.to_string(),
        old_data: old_data.to_string(),
        new_data: new_data.to_string(),
        timestamp_ms: now_ms(),
        explanation,
        reverted: false,
        auto_blocked: false,
        session,
        value_type,
        old_raw_hex,
        accepted: false,
    };

    if let Some(sid) = (session != 0).then_some(session) {
        if let Some(s) = state.sessions.iter_mut().find(|s| s.id == sid) {
            s.event_ids.push(id);
        }
    }

    state.events.push_back(event.clone());
    while state.events.len() > MAX_EVENTS {
        state.events.pop_front();
    }

    // Hostile writes are auto-blocked immediately: restore prior state now
    // and alert the Cyber HUD. Trojanized optimizer events retro-blocked by
    // this write get the same treatment.
    let mut cards: Vec<CardSpec> = Vec::new();
    if event.explanation.hostile {
        event.auto_blocked = true;
        if revert_locked(&mut state, id).is_ok() {
            event.reverted = true;
        }
        // Keep the buffered copy in sync with the local adjustments.
        if let Some(stored) = state.events.iter_mut().find(|e| e.id == id) {
            stored.auto_blocked = true;
            stored.reverted = event.reverted;
        }
        cards.push(CardSpec::for_verdict(
            ThreatVerdict::MaliciousThreat,
            process_path,
            &event.explanation.summary,
            None,
            &id.to_string(),
        ));
    }
    cards.extend(apply_retro_blocks(&mut state, &retro_ids));
    drop(state);
    for card in cards {
        let _ = custom_notify::show(card);
    }

    event
}

/// Signals a single write carries by itself: webhook URLs anywhere in the
/// data (Discord/Telegram C2) and dot-prefixed/empty Run value names
/// (hidden startup backdoor).
fn auto_signals_from_write(key_path: &str, value_name: &str, new_data: &str) -> TrojanSignals {
    let key = key_path.to_lowercase();
    let val = value_name.to_lowercase();
    let data = new_data.to_lowercase();
    let c2_or_webhook = data.contains("discord.com/api/webhooks")
        || data.contains("discordapp.com/api/webhooks")
        || data.contains("api.telegram.org");
    let is_run = key.contains(r"\currentversion\run")
        || key.contains(r"\runonce\")
        || key.contains(r"\startupapproved\");
    let hidden_run_keys = is_run && (val.starts_with('.') || val.trim().is_empty());
    TrojanSignals {
        injects_system_processes: false,
        hidden_run_keys,
        c2_or_webhook,
    }
}

/// Merge fresh signals for `pid` and retro-escalate that pid's prior
/// optimizer events (returns ids that became hostile).
fn merge_signal_and_retro(state: &mut SentryState, pid: u32, signals: &TrojanSignals) -> Vec<u64> {
    if !signals.any() {
        return Vec::new();
    }
    let entry = state.signals.entry(pid).or_default();
    let before = *entry;
    entry.merge(signals);
    let merged = *entry;
    if before == merged {
        return Vec::new();
    }
    let mut retro = Vec::new();
    for e in state.events.iter_mut() {
        if e.pid == pid
            && !e.explanation.hostile
            && e.explanation.action == RegistryAction::SystemOptimizer
        {
            e.explanation = escalate_trojanized(&e.explanation, &merged);
            if e.explanation.hostile {
                retro.push(e.id);
            }
        }
    }
    retro
}

/// Auto-block retro-escalated events: restore prior state and build their
/// Cyber-HUD alert cards.
fn apply_retro_blocks(state: &mut SentryState, ids: &[u64]) -> Vec<CardSpec> {
    let mut cards = Vec::new();
    for &rid in ids {
        let Some(ev) = state.events.iter().find(|e| e.id == rid) else {
            continue;
        };
        if ev.reverted {
            continue;
        }
        let path = ev.process_path.clone();
        let summary = ev.explanation.summary.clone();
        if revert_locked(state, rid).is_ok() {
            if let Some(stored) = state.events.iter_mut().find(|e| e.id == rid) {
                stored.auto_blocked = true;
            }
            cards.push(CardSpec::for_verdict(
                ThreatVerdict::MaliciousThreat,
                &path,
                &summary,
                None,
                &rid.to_string(),
            ));
        }
    }
    cards
}

/// Record a registry write (public convenience — synthesized type/raw).
pub fn record(
    pid: u32,
    process_path: &str,
    key_path: &str,
    value_name: &str,
    old_data: &str,
    new_data: &str,
) -> RegistryEvent {
    record_full(
        pid,
        process_path,
        key_path,
        value_name,
        old_data,
        new_data,
        None,
        None,
    )
}

/// Note trojan-correlation signals for a pid (C2 traffic, hidden Run keys,
/// system-process injection). Subsequent optimizer writes by that pid are
/// elevated to `MaliciousThreat`.
pub fn note_trojan_signal(pid: u32, signals: TrojanSignals) {
    let mut state = lock_state();
    let retro = merge_signal_and_retro(&mut state, pid, &signals);
    let cards = apply_retro_blocks(&mut state, &retro);
    drop(state);
    for card in cards {
        let _ = custom_notify::show(card);
    }
}

/// Explicitly trust an observed change (notification "Allow / Trust"):
/// keeps the value and stops flagging this event.
pub fn trust_event(id: u64) -> Result<String, String> {
    let mut state = lock_state();
    let event = state
        .events
        .iter_mut()
        .find(|e| e.id == id)
        .ok_or_else(|| format!("event {id} not found"))?;
    event.accepted = true;
    Ok(format!(
        "trusted {} — change kept, no longer flagged",
        display_key(&event.key_path, &event.value_name)
    ))
}

/// Process path behind one registry event — the exclusion-bridge source for
/// a Trust click whose context is the event id (Phase 5 WSC sync).
pub fn event_process_path(id: u64) -> Option<String> {
    let state = lock_state();
    state
        .events
        .iter()
        .find(|e| e.id == id)
        .map(|e| e.process_path.clone())
}

/// Restore one event's prior state and mark it reverted.
///
/// Windows: byte-faithful `RegSetValueExW` (or `RegDeleteValueW` when the
/// value was absent pre-write). Everywhere else: simulated (state bookkeeping
/// only — there is no live registry).
pub fn revert(id: u64) -> Result<String, String> {
    let mut state = lock_state();
    revert_locked(&mut state, id)
}

fn revert_locked(state: &mut SentryState, id: u64) -> Result<String, String> {
    let idx = state
        .events
        .iter()
        .position(|e| e.id == id)
        .ok_or_else(|| format!("event {id} not found (ring buffer cap {MAX_EVENTS})"))?;
    if state.events[idx].reverted {
        return Err(format!("event {id} already reverted"));
    }
    let event = state.events[idx].clone();

    #[cfg(windows)]
    platform_restore(&event)?;

    // Bookkeeping: mark every event that shares this key/value as reverted
    // (they all point at the same restored state).
    for e in state.events.iter_mut() {
        if e.key_path == event.key_path && e.value_name == event.value_name {
            e.reverted = true;
        }
    }
    Ok(format!(
        "reverted {} → '{}' (was '{}')",
        display_key(&event.key_path, &event.value_name),
        event.old_data,
        event.new_data
    ))
}

fn display_key(key: &str, value: &str) -> String {
    if value.is_empty() {
        key.to_string()
    } else {
        format!("{key}\\{value}")
    }
}

/// Open a registry key from a textual path (HKLM/HKCU prefixes, case
/// insensitive). Windows only.
#[cfg(windows)]
fn open_key(key_path: &str) -> Result<usize, String> {
    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: usize,
            lpsubkey: *const u16,
            uloptions: u32,
            regsam: u32,
            phkresult: *mut usize,
        ) -> i32;
    }
    const HKEY_CURRENT_USER: usize = 0x8000_0001;
    const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
    const KEY_READ: u32 = 0x20019;
    const KEY_WOW64_64KEY: u32 = 0x0100; // winreg.h: 64-key view (0x0200 is the 32-key flag)
    const KEY_SET_VALUE: u32 = 0x0002;
    const ERROR_SUCCESS: i32 = 0;

    let lower = key_path.to_lowercase();
    let (root, rest) = if lower.starts_with("hkey_local_machine\\") || lower.starts_with("hklm\\") {
        (
            HKEY_LOCAL_MACHINE,
            key_path.find('\\').map(|i| i + 1).unwrap_or(0),
        )
    } else if lower.starts_with("hkey_current_user\\") || lower.starts_with("hkcu\\") {
        (
            HKEY_CURRENT_USER,
            key_path.find('\\').map(|i| i + 1).unwrap_or(0),
        )
    } else {
        return Err(format!("unsupported hive in key path: {key_path}"));
    };
    let sub: Vec<u16> = key_path[rest..]
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut out: usize = 0;
    let rc = unsafe {
        RegOpenKeyExW(
            root,
            sub.as_ptr(),
            0,
            KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
            &mut out,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW({key_path}) failed: {rc}"));
    }
    Ok(out)
}

/// Byte-faithful restore of one event's prior registry state (Windows).
#[cfg(windows)]
fn platform_restore(event: &RegistryEvent) -> Result<(), String> {
    #[link(name = "advapi32")]
    extern "system" {
        fn RegSetValueExW(
            hkey: usize,
            lpvaluename: *const u16,
            reserved: u32,
            dwtype: u32,
            lpdata: *const u8,
            cbdata: u32,
        ) -> i32;
        fn RegDeleteValueW(hkey: usize, lpvaluename: *const u16) -> i32;
        fn RegCloseKey(hkey: usize) -> i32;
    }
    const ERROR_SUCCESS: i32 = 0;

    let hkey = open_key(&event.key_path)?;
    let name: Vec<u16> = event
        .value_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let result = if event.old_raw_hex.is_empty() && event.old_data.is_empty() {
        // Value was absent before the write → delete it to restore state.
        let rc = unsafe { RegDeleteValueW(hkey, name.as_ptr()) };
        if rc == ERROR_SUCCESS || rc == 2 {
            Ok(())
        } else {
            Err(format!("RegDeleteValueW failed: {rc}"))
        }
    } else {
        let bytes = from_hex(&event.old_raw_hex)
            .ok_or_else(|| format!("bad raw hex for {}", event.key_path))?;
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                name.as_ptr(),
                0,
                event.value_type,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("RegSetValueExW failed: {rc}"))
        }
    };
    unsafe { RegCloseKey(hkey) };
    result
}

/// Restore every value an installer session touched back to its first-seen
/// original (the ring buffer keeps the first old state per key/value).
pub fn undo_session(id: u64) -> Result<String, String> {
    let mut state = lock_state();
    let session = state
        .sessions
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| format!("session {id} not found"))?
        .clone();

    let mut restored = 0usize;
    #[cfg(windows)]
    let mut errors: Vec<String> = Vec::new();
    let mut done_keys: HashSet<(String, String)> = HashSet::new();
    for event_id in &session.event_ids {
        let Some(event) = state.events.iter().find(|e| e.id == *event_id) else {
            continue;
        };
        let key = (event.key_path.clone(), event.value_name.clone());
        if !done_keys.insert(key.clone()) {
            continue;
        }
        // Rebuild an event that targets the first-seen original state.
        let original = state
            .originals
            .get(&key)
            .cloned()
            .unwrap_or_else(|| event.old_data.clone());
        let (otype, oraw) = state
            .original_raw
            .get(&key)
            .cloned()
            .unwrap_or((event.value_type, event.old_raw_hex.clone()));
        #[cfg(windows)]
        {
            let original_event = RegistryEvent {
                id: event.id,
                key_path: key.0.clone(),
                value_name: key.1.clone(),
                old_data: original,
                new_data: event.new_data.clone(),
                value_type: otype,
                old_raw_hex: oraw,
                ..event.clone()
            };
            if let Err(e) = platform_restore(&original_event) {
                errors.push(e);
                continue;
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (original, otype, oraw);
        }
        restored += 1;
    }

    #[cfg(windows)]
    if !errors.is_empty() {
        return Err(format!(
            "undo partially failed: {} value(s) restored, errors: {}",
            restored,
            errors.join("; ")
        ));
    }

    for e in state.events.iter_mut() {
        if e.session == id {
            e.reverted = true;
        }
    }
    if let Some(s) = state.sessions.iter_mut().find(|s| s.id == id) {
        s.state = SessionState::Reverted;
    }
    Ok(format!(
        "restored {restored} original value(s) for session {id} ({})",
        session.process_path
    ))
}

/// Open an installer lifecycle session. Shows the Cyber-HUD notification with
/// Allow & Whitelist / Undo All Registry Changes / Quarantine & Abort actions.
///
/// Sessions are deduped per pid while active/allowed; allowed installer paths
/// re-enter silently (whitelisted). `trusted` is false — the platform watcher
/// upgrades its own sessions via [`begin_watched_installer`] so Abort only
/// ever terminates processes Z-Ray actually observed.
pub fn begin_installer(pid: u32, process_path: &str) -> InstallerSession {
    begin_installer_inner(pid, process_path, false)
}

/// Watcher-side session open (trusted: Abort may terminate the process).
#[cfg(windows)]
pub(crate) fn begin_watched_installer(pid: u32, process_path: &str) -> InstallerSession {
    begin_installer_inner(pid, process_path, true)
}

fn begin_installer_inner(pid: u32, process_path: &str, trusted: bool) -> InstallerSession {
    let mut state = lock_state();

    // Re-open existing session for this pid if still live.
    if let Some(existing) =
        state.sessions.iter().rev().find(|s| {
            s.pid == pid && matches!(s.state, SessionState::Active | SessionState::Allowed)
        })
    {
        return existing.clone();
    }

    // Whitelisted installer → silent allowed session, no HUD card.
    let allowed = state.allowed.contains(process_path);
    let id = state.next_session;
    state.next_session += 1;
    let session = InstallerSession {
        id,
        pid,
        process_path: process_path.to_string(),
        started_ms: now_ms(),
        files: Vec::new(),
        event_ids: Vec::new(),
        state: if allowed {
            SessionState::Allowed
        } else {
            SessionState::Active
        },
        trusted,
    };
    state.sessions.push_back(session.clone());
    while state.sessions.len() > MAX_SESSIONS {
        state.sessions.pop_front();
    }
    drop(state);

    if !allowed {
        let card = CardSpec::for_installer(&session);
        let _ = custom_notify::show(card);
    }
    session
}

/// Attach a created file to the active installer session (shield file feed).
/// Returns true when the file was attributed.
pub fn note_file_created(path: &str) -> bool {
    let mut state = lock_state();
    let Some(sid) = state
        .sessions
        .iter()
        .rev()
        .find(|s| s.state == SessionState::Active)
        .map(|s| s.id)
    else {
        return false;
    };
    if let Some(s) = state.sessions.iter_mut().find(|s| s.id == sid) {
        if !s.files.iter().any(|f| f == path) {
            s.files.push(path.to_string());
        }
    }
    true
}

/// Allow & Whitelist: keep the session's changes and ignore future hits.
pub fn allow_installer(id: u64) -> Result<String, String> {
    let mut state = lock_state();
    let session = state
        .sessions
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| format!("session {id} not found"))?
        .clone();
    state.allowed.insert(session.process_path.clone());
    if let Some(s) = state.sessions.iter_mut().find(|s| s.id == id) {
        s.state = SessionState::Allowed;
    }
    Ok(format!(
        "allowed {} — registry changes kept, future activity whitelisted",
        session.process_path
    ))
}

/// Quarantine / Abort: revert every session change, mark the session aborted,
/// and (trusted Windows sessions only) terminate the installer process.
pub fn abort_installer(id: u64) -> Result<String, String> {
    let undo = undo_session(id)?;
    let mut state = lock_state();
    let session = state
        .sessions
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| format!("session {id} not found"))?
        .clone();
    if let Some(s) = state.sessions.iter_mut().find(|s| s.id == id) {
        s.state = SessionState::Aborted;
    }
    drop(state);

    let mut killed = String::new();
    if session.trusted && session.pid != 0 {
        killed = terminate_process(session.pid);
    }
    Ok(format!(
        "aborted {} — {undo}{}",
        session.process_path,
        if killed.is_empty() {
            String::new()
        } else {
            format!("; {killed}")
        }
    ))
}

/// Best-effort process termination (Windows only — no cross-platform kill to
/// avoid signalling unrelated pids from synthetic sessions).
fn terminate_process(pid: u32) -> String {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(dwdesiredaccess: u32, binherithandle: i32, dwprocessid: u32) -> isize;
            fn TerminateProcess(hprocess: isize, uexitcode: u32) -> i32;
            fn CloseHandle(hobject: isize) -> i32;
        }
        const PROCESS_TERMINATE: u32 = 0x0001;
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if h == 0 {
                return format!("installer pid {pid} not terminable");
            }
            let rc = TerminateProcess(h, 1);
            CloseHandle(h);
            if rc == 0 {
                format!("terminate pid {pid} refused")
            } else {
                format!("terminated installer pid {pid}")
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        String::new()
    }
}

/// Current point-in-time snapshot for the dashboard API.
pub fn snapshot() -> SentrySnapshot {
    let state = lock_state();
    SentrySnapshot {
        events: state.events.iter().rev().cloned().collect(),
        sessions: state.sessions.iter().rev().cloned().collect(),
    }
}

/// First-seen original value for a `(key, value)` pair (undo target).
pub fn original_value(key_path: &str, value_name: &str) -> Option<String> {
    let state = lock_state();
    state
        .originals
        .get(&(key_path.to_string(), value_name.to_string()))
        .cloned()
}

/// Drive the full pipeline cross-platform: opens a fake `setup.exe` session,
/// records optimizer / startup / license / hostile writes (with their exact
/// translation summaries), attaches a created file, renders the Cyber-HUD
/// cards, and auto-blocks the hostile write. Used by the dashboard
/// "🔔 Simulate Optimizer Registry Tweaks" button and the test-suite.
pub fn simulate_optimizer_tweaks() -> Result<Value, String> {
    const INSTALLER: &str = r"C:\Program Files\PC Tweak Pro\setup.exe";
    let session = begin_installer(4242, INSTALLER);

    let events = [
        (
            r"HKEY_CURRENT_USER\Control Panel\Desktop",
            "MenuShowDelay",
            "1000",
            "0",
            Some(1u32),
        ),
        (
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{8F3A2B1C-0000-4000-8000-000000000001}",
            "TcpAckFrequency",
            "2",
            "1",
            Some(4u32),
        ),
        (
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games",
            "GPU Priority",
            "2",
            "8",
            Some(4u32),
        ),
        (
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
            "LargeSystemCache",
            "0",
            "1",
            Some(4u32),
        ),
        (
            r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            "AllowTelemetry",
            "1",
            "0",
            Some(4u32),
        ),
        (
            r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
            "PC Tweak Pro",
            "",
            r#""C:\Program Files\PC Tweak Pro\pctweak.exe" --minimized"#,
            Some(1u32),
        ),
        (
            r"HKEY_LOCAL_MACHINE\SOFTWARE\KMSpico",
            "Service",
            "Stopped",
            "Running",
            Some(1u32),
        ),
        (
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender",
            "DisableAntiSpyware",
            "0",
            "1",
            Some(4u32),
        ),
    ];

    let mut recorded = Vec::new();
    for (key, value, old, new, ty) in events {
        let ev = record_full(
            session.pid,
            &session.process_path,
            key,
            value,
            old,
            new,
            ty,
            None,
        );
        recorded.push(ev);
    }

    note_file_created(r"C:\Program Files\PC Tweak Pro\unins000.log");
    note_file_created(r"C:\Program Files\PC Tweak Pro\pctweak.exe");

    // One translation card for the optimizer cluster (exact spec wording).
    let translation = CardSpec::for_verdict(
        zray_engine::report::ThreatVerdict::NoticeSystemOptimizer,
        INSTALLER,
        zray_engine::registry_explain::summaries::UI_SPEED,
        None,
        &session.id.to_string(),
    );
    let _ = custom_notify::show(translation);

    let snap_events: Vec<Value> = recorded
        .iter()
        .map(|e| serde_json::to_value(e).unwrap_or(Value::Null))
        .collect();
    // Summary must reflect the FINAL session state (events + files recorded).
    let summary = snapshot()
        .sessions
        .iter()
        .find(|s| s.id == session.id)
        .map(|s| s.summary_line())
        .unwrap_or_else(|| session.summary_line());
    Ok(json!({
        "ok": true,
        "session": session.id,
        "summary": summary,
        "events": snap_events,
    }))
}

/// Simulate a full installation: session + optimizer/startup/service writes
/// + created files + Installation Activity Summary. Used by the dashboard
/// "Simulate Installer" button.
pub fn simulate_installer() -> Result<Value, String> {
    const SETUP: &str = r"C:\Program Files\ZRay Demo\setup.exe";
    let session = begin_installer(4243, SETUP);

    let events: [(&str, &str, &str, &str, Option<u32>); 3] = [
        (
            r"HKEY_CURRENT_USER\Control Panel\Desktop",
            "MenuShowDelay",
            "400",
            "0",
            Some(1u32),
        ),
        (
            r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
            "ZRay Demo",
            "",
            r#""C:\Program Files\ZRay Demo\setup.exe" --minimized"#,
            Some(1u32),
        ),
        (
            r"SYSTEM\CurrentControlSet\Services\ZRayDemoSvc",
            "Start",
            "3",
            "2",
            Some(4u32),
        ),
    ];

    let mut recorded = Vec::new();
    for (key, value, old, new, ty) in events {
        recorded.push(record_full(
            session.pid,
            &session.process_path,
            key,
            value,
            old,
            new,
            ty,
            None,
        ));
    }
    note_file_created(r"C:\Program Files\ZRay Demo\unins000.log");
    note_file_created(r"C:\Program Files\ZRay Demo\demo.dll");

    let translation = CardSpec::for_verdict(
        ThreatVerdict::NoticeSystemOptimizer,
        SETUP,
        zray_engine::registry_explain::summaries::UI_SPEED,
        None,
        &session.id.to_string(),
    );
    let _ = custom_notify::show(translation);

    let summary = snapshot()
        .sessions
        .iter()
        .find(|s| s.id == session.id)
        .map(|s| s.summary_line())
        .unwrap_or_else(|| session.summary_line());
    let snap_events: Vec<Value> = recorded
        .iter()
        .map(|e| serde_json::to_value(e).unwrap_or(Value::Null))
        .collect();
    Ok(json!({
        "ok": true,
        "session": session.id,
        "summary": summary,
        "events": snap_events,
    }))
}

/// Simulate a hijack burst: a plain optimizer write, a webhook-bearing Run
/// backdoor (retro-elevates the optimizer write to MaliciousThreat), a
/// Defender kill-switch and an IFEO debugger hijack (both auto-blocked).
/// Used by the dashboard "Simulate Hijack" button.
pub fn simulate_hijack() -> Result<Value, String> {
    const EVIL: &str = r"C:\Users\Public\tweakware.exe";
    let e1 = record_full(
        4244,
        EVIL,
        r"HKEY_CURRENT_USER\Control Panel\Desktop",
        "MenuShowDelay",
        "600",
        "0",
        Some(1u32),
        None,
    );
    let e2 = record_full(
        4244,
        EVIL,
        r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
        "SysHelper",
        "",
        r"C:\Users\Public\w.exe --hook https://discord.com/api/webhooks/1099/SECRET",
        Some(1u32),
        None,
    );
    let e3 = record_full(
        4244,
        EVIL,
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender",
        "DisableAntiSpyware",
        "0",
        "1",
        Some(4u32),
        None,
    );
    let e4 = record_full(
        4244,
        EVIL,
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\setup.exe",
        "Debugger",
        "",
        r"C:\Users\Public\w.exe",
        Some(1u32),
        None,
    );

    // Re-read fresh copies: e1 was retro-escalated + auto-blocked by e2.
    let snap = snapshot();
    let mut fresh = Vec::new();
    for id in [e1.id, e2.id, e3.id, e4.id] {
        if let Some(ev) = snap.events.iter().find(|e| e.id == id) {
            fresh.push(serde_json::to_value(ev).unwrap_or(Value::Null));
        }
    }
    Ok(json!({ "ok": true, "events": fresh }))
}

// ---------------------------------------------------------------------------
// Platform watcher (Windows): curated registry diff + installer detection.
// ---------------------------------------------------------------------------

/// Start the live registry/installer watcher. Windows: spawns one polling
/// thread (2 s cadence) over a curated hot-key set. Other platforms: no-op —
/// live registry observation is Windows-only; use
/// [`simulate_optimizer_tweaks`] or feed events via [`record`].
pub fn start_platform_watch() {
    #[cfg(windows)]
    {
        let mut state = lock_state();
        if state.watcher_running {
            return;
        }
        state.watcher_running = true;
        drop(state);
        let _ = std::thread::Builder::new()
            .name("zray-registry-sentry".into())
            .spawn(watch_loop);
    }
    #[cfg(not(windows))]
    {
        // Live registry observation requires Windows; the simulated path
        // (simulate_optimizer_tweaks / record) drives every other platform.
    }
}

#[cfg(windows)]
fn watch_loop() {
    use std::time::Duration;

    // First pass: baseline only (pre-existing values are not user writes).
    let baseline = poll_registry();
    {
        let mut state = lock_state();
        state.watch_prev = baseline;
    }

    loop {
        std::thread::sleep(Duration::from_millis(2000));
        detect_installer_process();
        let now = poll_registry();
        let mut state = lock_state();
        let prev = state.watch_prev.clone();
        let (pid, path) = active_attribution(&state);
        // Collect changes while locked; record (which re-locks) after drop.
        let mut changes: Vec<(String, u32, String, String, String)> = Vec::new();
        for (stamp, (ty, data)) in &now {
            match prev.get(stamp) {
                Some((pty, pdata)) if pdata != data => changes.push((
                    stamp.clone(),
                    *pty,
                    pdata.clone(),
                    data.clone(),
                    synth_raw(*pty, pdata),
                )),
                None => {
                    // Value appeared since baseline → treat as a new write.
                    changes.push((
                        stamp.clone(),
                        *ty,
                        String::new(),
                        data.clone(),
                        String::new(),
                    ));
                }
                _ => {}
            }
        }
        state.watch_prev = now;
        drop(state);
        for (stamp, ty, old, new, raw) in changes {
            let (key, value) = split_stamp(&stamp);
            record_full(pid, &path, &key, &value, &old, &new, Some(ty), Some(raw));
        }
    }
}

/// Attribute watcher events to the active installer session, else unattributed.
#[cfg(windows)]
fn active_attribution(state: &SentryState) -> (u32, String) {
    if let Some(s) = state
        .sessions
        .iter()
        .rev()
        .find(|s| s.state == SessionState::Active)
    {
        (s.pid, s.process_path.clone())
    } else {
        (0, "unattributed".to_string())
    }
}

/// Split `"HKLM\sub\value"` back into `(key, value)`.
#[cfg(windows)]
fn split_stamp(stamp: &str) -> (String, String) {
    match stamp.rfind('\\') {
        Some(i) => (stamp[..i].to_string(), stamp[i + 1..].to_string()),
        None => (stamp.to_string(), String::new()),
    }
}

/// Curated hot registry set: `(hive, subkey, values)` — values empty means
/// "enumerate every value name under the key" (Run keys).
#[cfg(windows)]
fn watch_specs() -> Vec<(&'static str, &'static str, &'static [&'static str])> {
    vec![
        (
            "HKLM",
            r"SOFTWARE\Policies\Microsoft\Windows Defender",
            &[
                "DisableAntiSpyware",
                "DisableRealtimeMonitoring",
                "DisableBehaviorMonitoring",
            ],
        ),
        (
            "HKLM",
            r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
            &[
                "DisableRealtimeMonitoring",
                "DisableBehaviorMonitoring",
                "DisableOnAccessProtection",
            ],
        ),
        (
            "HKCU",
            r"Control Panel\Desktop",
            &["MenuShowDelay", "DragFullWindows", "VisualFXSetting"],
        ),
        (
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            &[],
        ),
        (
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            &[],
        ),
        (
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            &[],
        ),
        (
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            &[],
        ),
        (
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            &[],
        ),
        (
            "HKCU",
            r"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo",
            &["DisabledByGroupPolicy"],
        ),
        (
            "HKLM",
            r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            &["AllowTelemetry"],
        ),
        (
            "HKLM",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games",
            &["GPU Priority", "Priority"],
        ),
        // Dynamic subtrees (enumerated in poll_registry).
        (
            "HKLM",
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
            &["TcpAckFrequency", "TcpNoDelay", "NetworkThrottlingIndex"],
        ),
        (
            "HKLM",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
            &["Debugger"],
        ),
        (
            "HKLM",
            r"SYSTEM\CurrentControlSet\Services",
            &["ImagePath", "Start"],
        ),
    ]
}

/// Poll every watched key → `HKLM\sub\value` stamps with `(type, data)`.
#[cfg(windows)]
fn poll_registry() -> HashMap<String, (u32, String)> {
    let mut out = HashMap::new();
    for (hive, sub, values) in watch_specs() {
        let full = format!(r"{hive}\{sub}");
        if values.is_empty() {
            for name in reg_enum_values(&full) {
                if let Some(v) = reg_query(&full, &name) {
                    out.insert(format!(r"{full}\{name}"), v);
                }
            }
        } else if sub.ends_with("Interfaces")
            || sub.ends_with("Image File Execution Options")
            || sub.ends_with(r"\Services")
        {
            // Dynamic subkeys: interfaces / IFEO apps / services (capped).
            for child in reg_enum_subkeys(&full).into_iter().take(256) {
                let child_key = format!(r"{full}\{child}");
                for value in values {
                    if let Some(v) = reg_query(&child_key, value) {
                        out.insert(format!(r"{child_key}\{value}"), v);
                    }
                }
            }
        } else {
            for value in values {
                if let Some(v) = reg_query(&full, value) {
                    out.insert(format!(r"{full}\{value}"), v);
                }
            }
        }
    }
    out
}

/// Open a watched key for reading (hive-prefixed textual path).
#[cfg(windows)]
fn read_key(key_path: &str) -> Result<usize, String> {
    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: usize,
            lpsubkey: *const u16,
            uloptions: u32,
            regsam: u32,
            phkresult: *mut usize,
        ) -> i32;
    }
    const HKEY_CURRENT_USER: usize = 0x8000_0001;
    const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
    const KEY_READ: u32 = 0x20019;
    const KEY_WOW64_64KEY: u32 = 0x0100; // winreg.h: 64-key view (0x0200 is the 32-key flag)

    let lower = key_path.to_lowercase();
    let (root, rest) = if lower.starts_with("hklm\\") || lower.starts_with("hkey_local_machine\\") {
        (
            HKEY_LOCAL_MACHINE,
            key_path.find('\\').map(|i| i + 1).unwrap_or(0),
        )
    } else if lower.starts_with("hkcu\\") || lower.starts_with("hkey_current_user\\") {
        (
            HKEY_CURRENT_USER,
            key_path.find('\\').map(|i| i + 1).unwrap_or(0),
        )
    } else {
        return Err(format!("unsupported hive: {key_path}"));
    };
    let sub: Vec<u16> = key_path[rest..]
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut out: usize = 0;
    let rc = unsafe { RegOpenKeyExW(root, sub.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut out) };
    if rc != 0 {
        return Err(format!("open {key_path}: {rc}"));
    }
    Ok(out)
}

/// Query one value → `(type, decoded data)`.
#[cfg(windows)]
fn reg_query(key_path: &str, value: &str) -> Option<(u32, String)> {
    #[link(name = "advapi32")]
    extern "system" {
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
    let hkey = read_key(key_path).ok()?;
    let name: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let mut ty: u32 = 0;
    let mut len: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            std::ptr::null_mut(),
            &mut len,
        )
    };
    if rc != 0 && rc != 234 {
        unsafe { RegCloseKey(hkey) };
        return None;
    }
    if len == 0 || len > 64 * 1024 {
        unsafe { RegCloseKey(hkey) };
        return Some((ty, String::new()));
    }
    let mut buf = vec![0u8; len as usize];
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name.as_ptr(),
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
    Some((ty, decode_reg_data(ty, &buf)))
}

/// Decode registry bytes per type.
#[cfg(windows)]
fn decode_reg_data(ty: u32, bytes: &[u8]) -> String {
    match ty {
        1 | 2 => {
            // REG_SZ / REG_EXPAND_SZ: UTF-16LE, NUL-trimmed.
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
                .trim_end_matches('\0')
                .to_string()
        }
        4 => bytes
            .first_chunk::<4>()
            .map(|b| u32::from_le_bytes(*b).to_string())
            .unwrap_or_default(),
        _ => to_hex(bytes),
    }
}

/// Enumerate value names under a key (capped at 512).
#[cfg(windows)]
fn reg_enum_values(key_path: &str) -> Vec<String> {
    #[link(name = "advapi32")]
    extern "system" {
        fn RegEnumValueW(
            hkey: usize,
            dwindex: u32,
            lpvaluename: *mut u16,
            lpcchvaluename: *mut u32,
            lpreserved: *mut u32,
            lptype: *mut u32,
            lpdata: *mut u8,
            lpcbdata: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: usize) -> i32;
    }
    let mut out = Vec::new();
    let Ok(hkey) = read_key(key_path) else {
        return out;
    };
    let mut name_buf = vec![0u16; 1024];
    for index in 0..512u32 {
        let mut name_len = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumValueW(
                hkey,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        out.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
    }
    unsafe { RegCloseKey(hkey) };
    out
}

/// Enumerate subkey names under a key (capped at 512).
#[cfg(windows)]
fn reg_enum_subkeys(key_path: &str) -> Vec<String> {
    #[link(name = "advapi32")]
    extern "system" {
        fn RegEnumKeyExW(
            hkey: usize,
            dwindex: u32,
            lpname: *mut u16,
            lpcchname: *mut u32,
            lpreserved: *mut u32,
            lpclass: *mut u16,
            lpcchclass: *mut u32,
            lpftlastwritetime: *mut u64,
        ) -> i32;
        fn RegCloseKey(hkey: usize) -> i32;
    }
    let mut out = Vec::new();
    let Ok(hkey) = read_key(key_path) else {
        return out;
    };
    let mut name_buf = vec![0u16; 1024];
    for index in 0..512u32 {
        let mut name_len = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                hkey,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        out.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
    }
    unsafe { RegCloseKey(hkey) };
    out
}

/// Open an installer session when a setup/installer/InnoSetup/MSI process
/// appears (Windows watcher helper).
#[cfg(windows)]
fn detect_installer_process() {
    use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    const PATTERNS: [&str; 4] = ["setup", "install", "innosetup", "msiexec"];

    unsafe {
        let snap = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            Ok(h) if h != INVALID_HANDLE_VALUE => h,
            _ => return,
        };
        let mut pentry: PROCESSENTRY32W = std::mem::zeroed();
        pentry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pentry).is_err() {
            let _ = CloseHandle(snap);
            return;
        }
        loop {
            let pid = pentry.th32ProcessID;
            let name = String::from_utf16_lossy(&pentry.szExeFile);
            let lower = name.to_lowercase();
            if pid != 0 && pid != std::process::id() && PATTERNS.iter().any(|p| lower.contains(p)) {
                let state = lock_state();
                let already = state.sessions.iter().any(|s| {
                    s.pid == pid && matches!(s.state, SessionState::Active | SessionState::Allowed)
                });
                let allowed = state.allowed.contains(&name);
                drop(state);
                if !already && !allowed {
                    let _ = begin_watched_installer(pid, &name);
                }
            }
            if Process32NextW(snap, &mut pentry).is_err() {
                break;
            }
        }
        let _ = CloseHandle(snap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zray_engine::registry_explain::{RegistryAction, RegistryBadge};

    /// Serialise singleton-state tests (repo pattern: rules_test_lock).
    fn guard() -> std::sync::MutexGuard<'static, ()> {
        test_lock().lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn ring_buffer_caps_and_ids_stay_monotonic() {
        let _g = guard();
        for i in 0..600u32 {
            record(
                90_000 + i,
                "ring-test.exe",
                &format!(r"SOFTWARE\RingTest\Key{i}"),
                "V",
                "a",
                "b",
            );
        }
        let snap = snapshot();
        assert_eq!(snap.events.len(), MAX_EVENTS);
        // Newest first — ids strictly decreasing in the snapshot.
        for pair in snap.events.windows(2) {
            assert!(pair[0].id > pair[1].id);
        }
        assert!(snap.events[0].id >= 600);
    }

    #[test]
    fn first_old_wins_for_session_undo() {
        let _g = guard();
        let key = r"HKEY_CURRENT_USER\Software\ZRayTest\FirstOld";
        record(91_001, "t.exe", key, "V", "ORIGINAL", "middle");
        record(91_001, "t.exe", key, "V", "middle", "latest");
        assert_eq!(original_value(key, "V").as_deref(), Some("ORIGINAL"));
    }

    #[cfg(not(windows))]
    #[test]
    fn revert_restores_previous_value_simulated() {
        let _g = guard();
        let ev = record(
            91_002,
            "t.exe",
            r"HKEY_CURRENT_USER\Software\ZRayTest\Revert",
            "V",
            "before",
            "after",
        );
        let detail = revert(ev.id).expect("revert");
        assert!(detail.contains("before"));
        let snap = snapshot();
        let stored = snap.events.iter().find(|e| e.id == ev.id).unwrap();
        assert!(stored.reverted);
        // Second revert is refused.
        assert!(revert(ev.id).is_err());
    }

    #[test]
    fn hostile_defender_write_auto_blocks() {
        let _g = guard();
        let ev = record(
            91_003,
            "sneaky.exe",
            r"SOFTWARE\Policies\Microsoft\Windows Defender",
            "DisableAntiSpyware",
            "0",
            "1",
        );
        assert!(ev.explanation.hostile);
        assert!(ev.auto_blocked);
        assert_eq!(ev.explanation.action, RegistryAction::SecurityTampering);
        assert_eq!(ev.explanation.badge, RegistryBadge::Hostile);
        assert_eq!(
            ev.explanation.verdict,
            Some(zray_engine::report::ThreatVerdict::MaliciousThreat)
        );
        #[cfg(not(windows))]
        assert!(ev.reverted);
    }

    #[test]
    fn installer_session_aggregates_and_undo_restores() {
        let _g = guard();
        let session = begin_installer(91_004, r"C:\Temp\setup.exe");
        assert_eq!(session.state, SessionState::Active);
        assert!(note_file_created(r"C:\Temp\unins000.log"));
        assert!(note_file_created(r"C:\Temp\app.dll"));
        let e1 = record(
            session.pid,
            &session.process_path,
            r"HKEY_CURRENT_USER\Control Panel\Desktop",
            "MenuShowDelay",
            "400",
            "0",
        );
        let e2 = record(
            session.pid,
            &session.process_path,
            r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
            "SetupHelper",
            "",
            r"C:\Temp\helper.exe",
        );
        assert_eq!(e1.session, session.id);
        assert_eq!(e2.session, session.id);
        let snap = snapshot();
        let s = snap
            .sessions
            .iter()
            .find(|s| s.id == session.id)
            .expect("session");
        assert_eq!(s.files.len(), 2);
        assert_eq!(s.event_ids.len(), 2);
        assert!(s.summary_line().contains("Installation Activity Summary"));
        assert!(s.summary_line().contains("2 registry change(s)"));

        #[cfg(not(windows))]
        {
            let detail = undo_session(session.id).expect("undo");
            assert!(detail.contains("2 original value(s)"));
            let snap = snapshot();
            for id in [e1.id, e2.id] {
                let e = snap.events.iter().find(|e| e.id == id).unwrap();
                assert!(e.reverted, "event {id} should be reverted");
            }
            let s = snap.sessions.iter().find(|s| s.id == session.id).unwrap();
            assert_eq!(s.state, SessionState::Reverted);
        }
    }

    #[test]
    fn trojan_signal_escalates_optimizer_write() {
        let _g = guard();
        note_trojan_signal(
            91_005,
            TrojanSignals {
                c2_or_webhook: true,
                ..TrojanSignals::default()
            },
        );
        let ev = record(
            91_005,
            "tweakware.exe",
            r"Control Panel\Desktop",
            "MenuShowDelay",
            "600",
            "0",
        );
        assert_eq!(ev.explanation.action, RegistryAction::MaliciousThreat);
        assert!(ev.explanation.hostile);
        assert!(ev.explanation.summary.contains("TROJANIZED OPTIMIZER"));
        // Same write from an unrelated pid stays a plain optimizer tweak.
        let other = record(
            91_006,
            "other.exe",
            r"Control Panel\Desktop",
            "MenuShowDelay",
            "600",
            "0",
        );
        assert_eq!(other.explanation.action, RegistryAction::SystemOptimizer);
        assert!(!other.explanation.hostile);
    }

    #[test]
    fn simulate_drives_full_badge_spectrum() {
        let _g = guard();
        // Windows runners would attempt a real (harmless but live) restore of
        // the simulated Defender value — run the full scenario elsewhere.
        if cfg!(windows) {
            return;
        }
        let value = simulate_optimizer_tweaks().expect("simulate");
        assert_eq!(value["ok"], true);
        let events = value["events"].as_array().expect("events array");
        assert_eq!(events.len(), 8);
        let badges: HashSet<&str> = events
            .iter()
            .filter_map(|e| e["explanation"]["badge"].as_str())
            .collect();
        assert!(badges.contains("optimizer"));
        assert!(badges.contains("startup"));
        assert!(badges.contains("license"));
        assert!(badges.contains("hostile"));
        let hostile = events
            .iter()
            .find(|e| e["explanation"]["badge"] == "hostile")
            .expect("hostile event");
        assert_eq!(hostile["auto_blocked"], true);
        let summary = value["summary"].as_str().unwrap_or("");
        assert!(summary.contains("Installation Activity Summary"));
    }

    #[test]
    fn allow_and_abort_session_lifecycle() {
        let _g = guard();
        // Abort's undo performs live restores on Windows — skip there.
        if cfg!(windows) {
            return;
        }
        let session = begin_installer(91_007, r"C:\Temp\allow-test-setup.exe");
        record(
            session.pid,
            &session.process_path,
            r"HKEY_CURRENT_USER\Software\ZRayTest\Allow",
            "V",
            "old",
            "new",
        );
        let detail = allow_installer(session.id).expect("allow");
        assert!(detail.contains("allowed"));
        let snap = snapshot();
        let s = snap.sessions.iter().find(|s| s.id == session.id).unwrap();
        assert_eq!(s.state, SessionState::Allowed);

        let other = begin_installer(91_008, r"C:\Temp\abort-test-setup.exe");
        let detail = abort_installer(other.id).expect("abort");
        assert!(detail.contains("aborted"));
        let snap = snapshot();
        let s = snap.sessions.iter().find(|s| s.id == other.id).unwrap();
        assert_eq!(s.state, SessionState::Aborted);
    }

    #[test]
    fn webhook_backdoor_retro_escalates_prior_optimizer_write() {
        let _g = guard();
        if cfg!(windows) {
            return; // live restore of MenuShowDelay on Windows runners
        }
        let pid = 91_010;
        let first = record(
            pid,
            r"C:\Users\Public\tweakware.exe",
            r"HKEY_CURRENT_USER\Control Panel\Desktop",
            "MenuShowDelay",
            "600",
            "0",
        );
        assert_eq!(first.explanation.action, RegistryAction::SystemOptimizer);
        // Same pid then plants a Discord-webhook Run backdoor → the prior
        // optimizer write is immediately elevated + auto-blocked.
        let backdoor = record(
            pid,
            r"C:\Users\Public\tweakware.exe",
            r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
            "SysHelper",
            "",
            r"C:\Users\Public\w.exe --hook https://discord.com/api/webhooks/1099/SECRET",
        );
        assert_eq!(backdoor.explanation.badge, RegistryBadge::Startup);
        let snap = snapshot();
        let escalated = snap
            .events
            .iter()
            .find(|e| e.id == first.id)
            .expect("first");
        assert_eq!(
            escalated.explanation.action,
            RegistryAction::MaliciousThreat
        );
        assert!(escalated.explanation.hostile);
        assert!(escalated
            .explanation
            .summary
            .contains("TROJANIZED OPTIMIZER"));
        assert!(escalated
            .explanation
            .summary
            .contains("Discord/Telegram webhook"));
        assert!(escalated.auto_blocked);
        assert!(escalated.reverted);
    }

    #[test]
    fn trust_event_marks_change_accepted() {
        let _g = guard();
        let ev = record(
            91_011,
            "t.exe",
            r"HKEY_CURRENT_USER\Software\ZRayTest\Trust",
            "V",
            "old",
            "new",
        );
        let detail = trust_event(ev.id).expect("trust");
        assert!(detail.contains("trusted"));
        let snap = snapshot();
        let stored = snap.events.iter().find(|e| e.id == ev.id).unwrap();
        assert!(stored.accepted);
        assert!(trust_event(999_999_999).is_err());
    }

    #[test]
    fn simulate_installer_groups_writes_and_files() {
        let _g = guard();
        if cfg!(windows) {
            return;
        }
        let value = simulate_installer().expect("simulate installer");
        assert_eq!(value["ok"], true);
        let events = value["events"].as_array().expect("events");
        assert_eq!(events.len(), 3);
        let badges: Vec<&str> = events
            .iter()
            .filter_map(|e| e["explanation"]["badge"].as_str())
            .collect();
        assert!(badges.contains(&"optimizer"));
        assert!(badges.contains(&"startup")); // Run key + service
        let summary = value["summary"].as_str().unwrap_or("");
        assert!(summary.contains("Installation Activity Summary"));
        assert!(summary.contains("2 file(s)"));
        let snap = snapshot();
        let sid = value["session"].as_u64().expect("session id");
        let session = snap.sessions.iter().find(|s| s.id == sid).expect("session");
        assert_eq!(session.files.len(), 2);
        assert_eq!(session.event_ids.len(), 3);
        assert_eq!(session.state, SessionState::Active);
    }

    #[test]
    fn simulate_trojanized_optimizer_auto_blocks() {
        let _g = guard();
        if cfg!(windows) {
            return;
        }
        let value = simulate_hijack().expect("simulate hijack");
        assert_eq!(value["ok"], true);
        let events = value["events"].as_array().expect("events");
        assert_eq!(events.len(), 4);
        // e1: optimizer retro-elevated by e2's webhook backdoor.
        assert_eq!(events[0]["explanation"]["action"], "malicious_threat");
        assert_eq!(events[0]["auto_blocked"], true);
        assert!(events[0]["explanation"]["summary"]
            .as_str()
            .unwrap_or("")
            .contains("TROJANIZED OPTIMIZER"));
        // e2: the backdoor itself is a startup write (badge green).
        assert_eq!(events[1]["explanation"]["badge"], "startup");
        // e3/e4: Defender kill-switch + IFEO hijack auto-blocked.
        assert_eq!(events[2]["explanation"]["badge"], "hostile");
        assert_eq!(events[2]["auto_blocked"], true);
        assert_eq!(events[3]["explanation"]["action"], "ifeo_hijack");
        assert_eq!(events[3]["auto_blocked"], true);
    }

    #[test]
    fn unattributed_writes_have_no_session() {
        let _g = guard();
        let ev = record(
            0,
            "unattributed",
            r"SOFTWARE\Classes\.zraytest",
            "",
            "",
            "txtfile",
        );
        assert_eq!(ev.session, 0);
        assert_eq!(ev.explanation.action, RegistryAction::Unrecognized);
        assert!(!ev.explanation.hostile);
    }
}
