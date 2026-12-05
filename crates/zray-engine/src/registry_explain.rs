//! `zray-engine::registry_explain` — deep registry key/value classification
//! (Z-LAG-TOOLBOX Phase 4 translation matrix).
//!
//! Every registry write observed by the real-time layer is run through
//! [`explain_registry_write`], which maps the (key path, value name, new data)
//! triple onto a [`RegistryExplanation`]: the semantic [`RegistryAction`], an
//! optional [`ThreatVerdict`], the exact plain-English summary string, and the
//! dashboard badge colour class ([`RegistryBadge`]).
//!
//! Classification order (hostile first — highest severity wins):
//!
//! 1. **Hostile hijack** — Defender real-time protection kill-switches and
//!    Image File Execution Options `…\Debugger` redirections → auto-block +
//!    `MaliciousThreat`.
//! 2. **System & gaming optimizers** — UI speed, Nagle/gaming ping, game-mode
//!    priority, RAM cache, privacy telemetry → `NoticeSystemOptimizer`.
//! 3. **Startup & services** — `Run` / `RunOnce` / `StartupApproved` and
//!    `CurrentControlSet\Services\*` → startup persistence notices.
//! 4. **Offline license registration** — KMS emulators, serial/product-key
//!    material → `NoticeUnlicensedApp` (0 % spyware — user's call).
//! 5. **Unrecognized** — everything else: recorded, never escalated.

use crate::report::ThreatVerdict;
use serde::{Deserialize, Serialize};

/// What a registry write *means* for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryAction {
    /// A known system-optimizer tweak (UI/gaming/RAM/privacy).
    SystemOptimizer,
    /// A program was made to start automatically with Windows boot.
    StartupPersistence,
    /// A service was installed/changed under CurrentControlSet\Services.
    ServiceInstalled,
    /// KMS / cracked-serial license material was touched.
    LicenseBypass,
    /// Hostile security tampering (Defender policy values).
    SecurityTampering,
    /// Image File Execution Options debugger redirection.
    #[serde(rename = "ifeo_hijack")]
    IfEOHijack,
    /// Hostile write elevated by trojanized-optimizer correlation.
    MaliciousThreat,
    /// Classified, but not on the known-cause list.
    Unrecognized,
}

impl RegistryAction {
    /// Stable lowercase id used by the dashboard badge mapping.
    pub fn as_str(&self) -> &'static str {
        match self {
            RegistryAction::SystemOptimizer => "system_optimizer",
            RegistryAction::StartupPersistence => "startup_persistence",
            RegistryAction::ServiceInstalled => "service_installed",
            RegistryAction::LicenseBypass => "license_bypass",
            RegistryAction::SecurityTampering => "security_tampering",
            RegistryAction::IfEOHijack => "ifeo_hijack",
            RegistryAction::MaliciousThreat => "malicious_threat",
            RegistryAction::Unrecognized => "unrecognized",
        }
    }
}

/// Dashboard badge colour class (emoji + colour chosen by the web UI).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryBadge {
    /// 🟢 startup / service persistence.
    Startup,
    /// 🟡 offline license patch.
    License,
    /// 🔵 optimizer tweak.
    Optimizer,
    /// 🔴 hostile hijack / tampering.
    Hostile,
    /// ⚪ unrecognised write.
    Other,
}

impl RegistryBadge {
    /// Stable id the dashboard maps to emoji + colour.
    pub fn as_str(&self) -> &'static str {
        match self {
            RegistryBadge::Startup => "startup",
            RegistryBadge::License => "license",
            RegistryBadge::Optimizer => "optimizer",
            RegistryBadge::Hostile => "hostile",
            RegistryBadge::Other => "other",
        }
    }
}

/// Result of classifying a single registry write.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistryExplanation {
    /// Semantic action category.
    pub action: RegistryAction,
    /// Threat verdict when the write carries one (hostile/optimizer/license);
    /// `None` when there is no verdict claim to make (startup/unknown).
    pub verdict: Option<ThreatVerdict>,
    /// Exact user-facing summary string (plain-English translation).
    pub summary: String,
    /// Dashboard badge class.
    pub badge: RegistryBadge,
    /// True only for hostile hijack/tampering writes.
    pub hostile: bool,
}

/// Correlation signals for the trojanized-optimizer rule: an optimizer write
/// that ALSO adds a hidden startup backdoor, contacts a Discord/Telegram
/// webhook, or injects into system processes is elevated to
/// [`RegistryAction::MaliciousThreat`] with a dual-behavior explanation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrojanSignals {
    /// The writing process injects into system processes.
    pub injects_system_processes: bool,
    /// The writing process planted a hidden startup Run backdoor.
    pub hidden_run_keys: bool,
    /// The writing process contacted a Discord/Telegram webhook / C2.
    pub c2_or_webhook: bool,
}

impl TrojanSignals {
    /// True when any correlation signal is present.
    pub fn any(&self) -> bool {
        self.injects_system_processes || self.hidden_run_keys || self.c2_or_webhook
    }

    /// Merge `other` into `self` (bitwise OR of all signals).
    pub fn merge(&mut self, other: &TrojanSignals) {
        self.injects_system_processes |= other.injects_system_processes;
        self.hidden_run_keys |= other.hidden_run_keys;
        self.c2_or_webhook |= other.c2_or_webhook;
    }

    /// Human-readable list of the dual behaviors present.
    pub fn behaviors(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.hidden_run_keys {
            out.push("planted a hidden startup backdoor");
        }
        if self.c2_or_webhook {
            out.push("contacted a Discord/Telegram webhook (C2)");
        }
        if self.injects_system_processes {
            out.push("injects into system processes");
        }
        out
    }
}

/// Exact plain-English translation strings (Phase 4 matrix — product copy).
pub mod summaries {
    /// UI responsiveness optimizer tweak (MenuShowDelay / WindowMetrics /
    /// VisualFXSetting).
    pub const UI_SPEED: &str =
        "⚡ UI Speed Tweak: Reduced Windows menu delay to 0ms for instant animations.";
    /// TCP gaming tweak (TcpAckFrequency / TCPNoDelay / NetworkThrottlingIndex).
    pub const GAMING_PING: &str =
        "🎮 Gaming Ping Tweak: Disabled Nagle's algorithm to lower multiplayer latency.";
    /// Multimedia scheduler priorities (SystemResponsiveness / GPU Priority).
    pub const GAME_MODE: &str =
        "🚀 Game Mode Priority: Allocated maximum CPU/GPU scheduling priority to games.";
    /// Memory-management cache tuning.
    pub const RAM_CACHE: &str =
        "🧠 RAM Cache Optimization: Tuned Windows kernel memory caching.";
    /// Privacy / telemetry opt-out.
    pub const PRIVACY: &str =
        "🔒 Privacy Tweak: Disabled background Windows diagnostic telemetry.";
    /// Startup registration summary — `app` is the program/service name.
    pub fn startup(app: &str) -> String {
        format!("🚀 Startup Registration: Added '{app}' to launch automatically on Windows boot.")
    }
    /// Offline license registration (0 % spyware — user decides).
    pub const LICENSE: &str =
        "🔑 Offline License Registration: Modified local software activation keys (0% spyware).";
    /// Defender real-time protection kill-switch.
    pub const DEFENDER: &str =
        "🚨 CRITICAL: Process tried to disable Windows Security real-time protection!";
    /// IFEO debugger hijack.
    pub const IFEO: &str =
        "🚨 CRITICAL: Process attempted an IFEO debugger hijack of a system binary!";
    /// Trojanized-optimizer dual-behavior explanation appended to the base
    /// summary when correlation signals are present.
    pub fn trojanized(base: &str, behaviors: &[&str]) -> String {
        format!(
            "{base} ⚠️ TROJANIZED OPTIMIZER: the same process also {} — an 'optimization' bundled with covert persistence/C2 is treated as a MaliciousThreat.",
            behaviors.join(" and ")
        )
    }
}

/// Classify a single registry write: `(key_path, value_name, new_data)`.
///
/// Key paths are matched case-insensitively and may use `\` or `/`
/// separators. `new_data` is the decoded value (strings for REG_SZ,
/// decimal strings for REG_DWORD).
pub fn explain_registry_write(
    key_path: &str,
    value_name: &str,
    new_data: &str,
) -> RegistryExplanation {
    let key = key_path.to_lowercase();
    let val = value_name.to_lowercase();
    let data = new_data.trim();

    // ---- 1. hostile first ------------------------------------------------
    if let Some(summary) = hostile_reason(&key, &val) {
        let action = if key.contains("image file execution options") {
            RegistryAction::IfEOHijack
        } else {
            RegistryAction::SecurityTampering
        };
        return RegistryExplanation {
            action,
            verdict: Some(ThreatVerdict::MaliciousThreat),
            summary: summary.to_string(),
            badge: RegistryBadge::Hostile,
            hostile: true,
        };
    }

    // ---- 2. system & gaming optimizers -----------------------------------
    if let Some(summary) = optimizer_reason(&key, &val) {
        return RegistryExplanation {
            action: RegistryAction::SystemOptimizer,
            verdict: Some(ThreatVerdict::NoticeSystemOptimizer),
            summary: summary.to_string(),
            badge: RegistryBadge::Optimizer,
            hostile: false,
        };
    }

    // ---- 3. startup & services -------------------------------------------
    if let Some(action) = startup_action(&key) {
        let app = if action == RegistryAction::ServiceInstalled {
            service_app_name(key_path, data, value_name)
        } else {
            startup_program_name(data, value_name)
        };
        return RegistryExplanation {
            action,
            verdict: None,
            summary: summaries::startup(&app),
            badge: RegistryBadge::Startup,
            hostile: false,
        };
    }

    // ---- 4. offline license registration ----------------------------------
    if is_license_key(&key, &val) {
        return RegistryExplanation {
            action: RegistryAction::LicenseBypass,
            verdict: Some(ThreatVerdict::NoticeUnlicensedApp),
            summary: summaries::LICENSE.to_string(),
            badge: RegistryBadge::License,
            hostile: false,
        };
    }

    // ---- 5. unrecognised --------------------------------------------------
    RegistryExplanation {
        action: RegistryAction::Unrecognized,
        verdict: None,
        summary: format!("Unrecognized registry write: {value_name} under {key_path}"),
        badge: RegistryBadge::Other,
        hostile: false,
    }
}

/// Trojanized-optimizer rule: an optimizer-badged write correlated with a
/// hidden startup backdoor, Discord/Telegram webhook traffic, or
/// system-process injection is elevated to [`RegistryAction::MaliciousThreat`]
/// with a plain-English dual-behavior explanation.
///
/// Non-optimizer explanations pass through unchanged.
pub fn escalate_trojanized(
    explanation: &RegistryExplanation,
    signals: &TrojanSignals,
) -> RegistryExplanation {
    if explanation.action != RegistryAction::SystemOptimizer || !signals.any() {
        return explanation.clone();
    }
    let mut out = explanation.clone();
    out.action = RegistryAction::MaliciousThreat;
    out.verdict = Some(ThreatVerdict::MaliciousThreat);
    out.badge = RegistryBadge::Hostile;
    out.hostile = true;
    out.summary = summaries::trojanized(&explanation.summary, &signals.behaviors());
    out
}

/// Hostile writes: Defender kill-switch values and IFEO debugger hijacks.
fn hostile_reason(key: &str, val: &str) -> Option<&'static str> {
    if key.contains("windows defender") && val.starts_with("disable") {
        return Some(summaries::DEFENDER);
    }
    if key.contains("image file execution options") && val.ends_with("debugger") {
        return Some(summaries::IFEO);
    }
    None
}

/// Optimizer subtrees and their exact translation strings.
fn optimizer_reason(key: &str, val: &str) -> Option<&'static str> {
    // Gaming ping: Tcpip interface tuning (Nagle etc.).
    if key.contains("tcpip") && is_tcp_tweak_value(val) {
        return Some(summaries::GAMING_PING);
    }
    // Game-mode priority: multimedia scheduler (SystemResponsiveness,
    // Tasks\Games\GPU Priority / Priority).
    if key.contains("multimedia") && key.contains("systemprofile") {
        return Some(summaries::GAME_MODE);
    }
    // RAM cache: session-manager memory management.
    if key.contains("memory management") {
        return Some(summaries::RAM_CACHE);
    }
    // Privacy: telemetry kill-switches.
    if val == "allowtelemetry" || val == "advertisinginfo" || val == "disabletelemetry" {
        return Some(summaries::PRIVACY);
    }
    // UI speed: Desktop values + the whole WindowMetrics subtree.
    if key.contains("windowmetrics")
        || (is_ui_tweak_value(val)
            && (key.contains("control panel") || key.contains("desktop")))
    {
        return Some(summaries::UI_SPEED);
    }
    None
}

/// TCP gaming-tweak value names.
fn is_tcp_tweak_value(val: &str) -> bool {
    matches!(
        val,
        "tcpackfrequency"
            | "tcpnodelay"
            | "networkthrottlingindex"
            | "tcp1323opts"
            | "globalmaxtcpwindowsize"
            | "tcpfinatimeout"
            | "tcphtimeout"
            | "tcptimedelay"
    )
}

/// UI responsiveness tweak value names.
fn is_ui_tweak_value(val: &str) -> bool {
    matches!(
        val,
        "menushowdelay"
            | "minanimate"
            | "visualfxsetting"
            | "dragfullwindows"
            | "smoothscroll"
            | "clockresolution"
    )
}

/// Which persistence action a key maps to (Run keys vs. service keys).
fn startup_action(key: &str) -> Option<RegistryAction> {
    // Strip WOW6432Node so both 32/64-bit views classify the same.
    let key = key.replace("wow6432node\\", "");
    if key.contains("\\currentversion\\run")
        || key.contains("\\currentversion\\runonce")
        || key.contains("\\startupapproved\\")
    {
        return Some(RegistryAction::StartupPersistence);
    }
    if (key.contains("currentcontrolset\\services\\")
        || key.contains("controlset001\\services\\")
        || key.contains("controlset002\\services\\"))
        && key.starts_with("system\\")
    {
        return Some(RegistryAction::ServiceInstalled);
    }
    None
}

/// Service name for a `Services\*` write: the ImagePath executable when the
/// value carries one, otherwise the service key's own name.
fn service_app_name(key: &str, data: &str, value_name: &str) -> String {
    if value_name.eq_ignore_ascii_case("ImagePath") && !data.is_empty() {
        // ImagePath may be an unquoted path with spaces: cut at the first
        // executable extension so `C:\\Program Files\\Demo\\demo.exe -k`
        // yields `demo.exe`.
        let lower = data.to_lowercase();
        for ext in [".exe", ".sys", ".dll", ".bat", ".cmd", ".com"] {
            if let Some(pos) = lower.find(ext) {
                return file_name_of(&data[..pos + ext.len()]);
            }
        }
        return startup_program_name(data, value_name);
    }
    key.rsplit('\\')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(value_name)
        .to_string()
}

/// KMS emulator / serial / registration material — deliberately tight to
/// keep false positives at zero.
fn is_license_key(key: &str, val: &str) -> bool {
    let kms_tool = [
        "kmspico",
        "kmsauto",
        "kms8",
        "microkms",
        "windows loader",
        "reloaded team",
    ];
    if kms_tool.iter().any(|t| key.contains(t) || val.contains(t)) {
        return true;
    }
    // Classic cracked-install value names.
    if matches!(val, "digitalproductid" | "backupproductkeydefault")
        && (key.contains("currentversion") || key.contains("registration"))
    {
        return true;
    }
    if val == "productid" && key.contains("currentversion") && key.contains("windows") {
        return true;
    }
    // Software Registration / License / Serial subtrees.
    let in_tree = |seg: &str| -> bool {
        let needle = format!("\\{seg}");
        key.ends_with(&needle) || key.contains(&format!("{needle}\\"))
    };
    if in_tree("registration") || in_tree("license") || in_tree("serial") {
        return val.contains("product")
            || val.contains("license")
            || val.contains("key")
            || val.contains("serial");
    }
    if key.contains("\\software\\") && (val == "serial" || val == "productkey") {
        return true;
    }
    false
}

/// Extract the program name from a Run-key data string
/// (`"C:\Path\app.exe" --flag` → `app.exe`), falling back to the value name.
fn startup_program_name(data: &str, value_name: &str) -> String {
    // Quoted paths may contain spaces — take everything between the quotes:
    //   "C:\Program Files\app.exe" --flag  →  C:\Program Files\app.exe
    // Unquoted data: first whitespace token.
    let trimmed = data.trim();
    let token = if trimmed.starts_with('"') {
        trimmed
            .trim_start_matches('"')
            .split('"')
            .next()
            .unwrap_or("")
            .trim()
    } else {
        trimmed.split_whitespace().next().unwrap_or("")
    };
    if token.is_empty() {
        return value_name.to_string();
    }
    if token.contains('\\') || token.contains('/') {
        file_name_of(token)
    } else {
        token.to_string()
    }
}

/// Last path segment of `path` (either separator).
fn file_name_of(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(path)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_menu_show_delay_is_optimizer_with_exact_summary() {
        let e = explain_registry_write(r"Control Panel\Desktop", "MenuShowDelay", "0");
        assert_eq!(e.action, RegistryAction::SystemOptimizer);
        assert_eq!(e.verdict, Some(ThreatVerdict::NoticeSystemOptimizer));
        assert_eq!(e.summary, summaries::UI_SPEED);
        assert_eq!(e.badge, RegistryBadge::Optimizer);
        assert!(!e.hostile);
    }

    #[test]
    fn windowmetrics_subtree_and_visualfx_are_ui_speed() {
        let e = explain_registry_write(
            r"Control Panel\Desktop\WindowMetrics",
            "MinAnimate",
            "0",
        );
        assert_eq!(e.action, RegistryAction::SystemOptimizer);
        assert_eq!(e.summary, summaries::UI_SPEED);
        let e = explain_registry_write(r"Control Panel\Desktop", "VisualFXSetting", "2");
        assert_eq!(e.summary, summaries::UI_SPEED);
    }

    #[test]
    fn tcp_gaming_tweak_is_optimizer_with_exact_summary() {
        let e = explain_registry_write(
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}",
            "TcpAckFrequency",
            "1",
        );
        assert_eq!(e.action, RegistryAction::SystemOptimizer);
        assert_eq!(e.summary, summaries::GAMING_PING);
        assert_eq!(e.badge, RegistryBadge::Optimizer);
        let e = explain_registry_write(
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}",
            "TCPNoDelay",
            "1",
        );
        assert_eq!(e.summary, summaries::GAMING_PING);
    }

    #[test]
    fn multimedia_system_profile_is_game_mode_priority() {
        let e = explain_registry_write(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games",
            "GPU Priority",
            "8",
        );
        assert_eq!(e.action, RegistryAction::SystemOptimizer);
        assert_eq!(e.summary, summaries::GAME_MODE);
        let e = explain_registry_write(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
            "SystemResponsiveness",
            "0",
        );
        assert_eq!(e.summary, summaries::GAME_MODE);
    }

    #[test]
    fn memory_management_is_ram_cache() {
        let e = explain_registry_write(
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
            "LargeSystemCache",
            "1",
        );
        assert_eq!(e.action, RegistryAction::SystemOptimizer);
        assert_eq!(e.summary, summaries::RAM_CACHE);
        let e = explain_registry_write(
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
            "DisablePagingExecutive",
            "1",
        );
        assert_eq!(e.summary, summaries::RAM_CACHE);
    }

    #[test]
    fn telemetry_keys_are_privacy_tweak() {
        let e = explain_registry_write(
            r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            "AllowTelemetry",
            "0",
        );
        assert_eq!(e.action, RegistryAction::SystemOptimizer);
        assert_eq!(e.summary, summaries::PRIVACY);
        assert_eq!(e.badge, RegistryBadge::Optimizer);
    }

    #[test]
    fn run_key_is_startup_persistence_with_program_name() {
        let e = explain_registry_write(
            r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
            "EvilUpdater",
            r#""C:\Users\bob\AppData\evil.exe" --silent"#,
        );
        assert_eq!(e.action, RegistryAction::StartupPersistence);
        assert_eq!(e.verdict, None);
        assert_eq!(
            e.summary,
            "🚀 Startup Registration: Added 'evil.exe' to launch automatically on Windows boot."
        );
        assert_eq!(e.badge, RegistryBadge::Startup);
    }

    #[test]
    fn startup_quoted_path_with_spaces_extracts_full_program_name() {
        let e = explain_registry_write(
            r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
            "PC Tweak Pro",
            r#""C:\Program Files\PC Tweak Pro\pctweak.exe" --minimized"#,
        );
        assert_eq!(e.action, RegistryAction::StartupPersistence);
        assert_eq!(
            e.summary,
            "🚀 Startup Registration: Added 'pctweak.exe' to launch automatically on Windows boot."
        );
    }

    #[test]
    fn startup_approved_is_startup_persistence() {
        let e = explain_registry_write(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            "SomeApp",
            "020000000000000000000000",
        );
        assert_eq!(e.action, RegistryAction::StartupPersistence);
        assert_eq!(e.badge, RegistryBadge::Startup);
    }

    #[test]
    fn services_key_is_service_installed_with_service_name() {
        let e = explain_registry_write(
            r"SYSTEM\CurrentControlSet\Services\ZRayDemoSvc",
            "Start",
            "2",
        );
        assert_eq!(e.action, RegistryAction::ServiceInstalled);
        assert_eq!(e.verdict, None);
        assert_eq!(e.badge, RegistryBadge::Startup);
        assert_eq!(
            e.summary,
            "🚀 Startup Registration: Added 'ZRayDemoSvc' to launch automatically on Windows boot."
        );
        // ImagePath uses the executable name.
        let e = explain_registry_write(
            r"SYSTEM\CurrentControlSet\Services\DemoSvc",
            "ImagePath",
            r"C:\Program Files\Demo\demo.exe -k",
        );
        assert_eq!(e.action, RegistryAction::ServiceInstalled);
        assert!(e.summary.contains("'demo.exe'"));
    }

    #[test]
    fn kms_and_serial_keys_are_license_bypass_with_exact_summary() {
        for (key, val) in [
            (r"SOFTWARE\KMSpico", "Service"),
            (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DigitalProductId"),
            (
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "BackupProductKeyDefault",
            ),
            (r"SOFTWARE\Foo\Registration", "ProductId"),
            (r"SOFTWARE\Contoso\License", "SerialHash"),
        ] {
            let e = explain_registry_write(key, val, "1");
            assert_eq!(
                e.action,
                RegistryAction::LicenseBypass,
                "key={key} val={val}"
            );
            assert_eq!(e.verdict, Some(ThreatVerdict::NoticeUnlicensedApp));
            assert_eq!(e.summary, summaries::LICENSE);
            assert_eq!(e.badge, RegistryBadge::License);
            assert!(!e.hostile);
        }
    }

    #[test]
    fn defender_disable_is_hostile_auto_block() {
        let e = explain_registry_write(
            r"SOFTWARE\Policies\Microsoft\Windows Defender",
            "DisableAntiSpyware",
            "1",
        );
        assert_eq!(e.action, RegistryAction::SecurityTampering);
        assert_eq!(e.verdict, Some(ThreatVerdict::MaliciousThreat));
        assert_eq!(e.summary, summaries::DEFENDER);
        assert_eq!(e.badge, RegistryBadge::Hostile);
        assert!(e.hostile);
        let e = explain_registry_write(
            r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
            "DisableRealtimeMonitoring",
            "1",
        );
        assert!(e.hostile);
        assert_eq!(e.summary, summaries::DEFENDER);
    }

    #[test]
    fn ifeo_debugger_is_hostile_hijack() {
        let e = explain_registry_write(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\setup.exe",
            "Debugger",
            r"C:\evil.exe",
        );
        assert_eq!(e.action, RegistryAction::IfEOHijack);
        assert_eq!(e.verdict, Some(ThreatVerdict::MaliciousThreat));
        assert_eq!(e.summary, summaries::IFEO);
        assert!(e.hostile);
    }

    #[test]
    fn trojanized_optimizer_elevates_with_dual_behavior_explanation() {
        let base = explain_registry_write(r"Control Panel\Desktop", "MenuShowDelay", "0");
        assert_eq!(base.action, RegistryAction::SystemOptimizer);
        let signals = TrojanSignals {
            c2_or_webhook: true,
            hidden_run_keys: true,
            ..TrojanSignals::default()
        };
        let escalated = escalate_trojanized(&base, &signals);
        assert_eq!(escalated.action, RegistryAction::MaliciousThreat);
        assert_eq!(escalated.verdict, Some(ThreatVerdict::MaliciousThreat));
        assert!(escalated.hostile);
        assert_eq!(escalated.badge, RegistryBadge::Hostile);
        assert!(escalated.summary.starts_with(summaries::UI_SPEED));
        assert!(escalated.summary.contains("TROJANIZED OPTIMIZER"));
        assert!(escalated.summary.contains("hidden startup backdoor"));
        assert!(escalated.summary.contains("Discord/Telegram webhook"));
        // No signals → unchanged.
        let clean = escalate_trojanized(&base, &TrojanSignals::default());
        assert_eq!(clean, base);
    }

    #[test]
    fn benign_keys_stay_unrecognized_no_false_positives() {
        // Winlogon Shell is NOT a Run key.
        let e = explain_registry_write(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            "Shell",
            "explorer.exe",
        );
        assert_eq!(e.action, RegistryAction::Unrecognized);
        assert_eq!(e.verdict, None);
        assert_eq!(e.badge, RegistryBadge::Other);
        // A `Debugger` value outside IFEO is not hostile.
        let e = explain_registry_write(r"SOFTWARE\SomeVendor\Tool", "Debugger", "x");
        assert!(!e.hostile);
        assert_eq!(e.action, RegistryAction::Unrecognized);
        // Ordinary file association keys are unrecognised.
        let e = explain_registry_write(r"SOFTWARE\Classes\.txt", "", "txtfile");
        assert_eq!(e.action, RegistryAction::Unrecognized);
        // A serial PORT value is not a license serial.
        let e = explain_registry_write(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Ports",
            "COM1",
            "",
        );
        assert_eq!(e.action, RegistryAction::Unrecognized);
    }
}


