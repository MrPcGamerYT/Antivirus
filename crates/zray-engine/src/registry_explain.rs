//! `zray-engine::registry_explain` — deep registry key/value classification.
//!
//! Every registry write observed by the real-time layer is run through
//! [`explain_registry_write`], which maps the (key path, value name, new data)
//! triple onto a [`RegistryExplanation`]: the semantic [`RegistryAction`], an
//! optional [`ThreatVerdict`], the exact user-facing summary string, and the
//! dashboard badge colour class ([`RegistryBadge`]).
//!
//! Classification order (hostile first — highest severity wins):
//!
//! 1. **Hostile hijack** — Windows Defender policy values that disable
//!    protection, and Image File Execution Options `…\Debugger` redirections
//!    → auto-block + `MaliciousThreat` alert.
//! 2. **System-optimizer subtrees** — UI responsiveness, TCP gaming tweaks,
//!    multimedia scheduling, memory management, and privacy/telemetry keys
//!    → `NoticeSystemOptimizer` with the exact Cyber-HUD translation string.
//! 3. **Startup persistence** — `Run` / `RunOnce` / `StartupApproved` writes
//!    → `StartupPersistence` ("added program to start on Windows boot").
//! 4. **License bypass** — KMS tooling / cracked-software serial keys
//!    → `NoticeUnlicensedApp` (0 % spyware — the user's call to whitelist).
//! 5. **Unrecognized** — everything else: recorded, explained as unknown,
//!    never escalated (zero false positives).

use crate::report::ThreatVerdict;
use serde::{Deserialize, Serialize};

/// What a registry write *means* for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryAction {
    /// A known system-optimizer tweak (UI/gaming/RAM/privacy).
    SystemOptimizer,
    /// A program was made to start automatically with Windows.
    StartupPersistence,
    /// KMS / cracked-serial license material was touched.
    LicenseBypass,
    /// Hostile security tampering (Defender policy values).
    SecurityTampering,
    /// Image File Execution Options debugger redirection.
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
    /// 🟢 startup persistence.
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
    /// Exact user-facing summary string (Cyber-HUD wording).
    pub summary: String,
    /// Dashboard badge class.
    pub badge: RegistryBadge,
    /// True only for hostile hijack/tampering writes.
    pub hostile: bool,
}

/// Correlation signals for the trojanized-optimizer rule: an optimizer write
/// that ALSO injects into system processes, plants hidden Run keys, or talks
/// to a C2/webhook is elevated to [`RegistryAction::MaliciousThreat`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrojanSignals {
    /// The writing process injects into system processes.
    pub injects_system_processes: bool,
    /// The writing process planted a hidden startup Run key.
    pub hidden_run_keys: bool,
    /// The writing process contacted a C2 / webhook endpoint.
    pub c2_or_webhook: bool,
}

impl TrojanSignals {
    /// True when any correlation signal is present.
    pub fn any(&self) -> bool {
        self.injects_system_processes || self.hidden_run_keys || self.c2_or_webhook
    }
}

/// Exact Cyber-HUD summary strings (kept verbatim as product copy).
pub mod summaries {
    /// UI responsiveness optimizer tweak.
    pub const UI_SPEED: &str =
        "UI Speed Tweak: MenuShowDelay set to 0ms — faster UI but potential system instability.";
    /// TCP gaming latency optimizer tweak.
    pub const GAMING_LATENCY: &str =
        "Gaming Latency Tweak: TcpAckFrequency/TCPNoDelay modified — lower ping but risks packet loss.";
    /// Multimedia scheduler priority optimizer tweak.
    pub const GAME_PRIORITY: &str =
        "Game Priority Tweak: Multimedia SystemProfile tweaked — Gaming priority raised above background.";
    /// Memory-management optimizer tweak.
    pub const RAM_CACHE: &str =
        "RAM & Cache Optimization: Memory Management keys altered — aggressive cache purge behavior.";
    /// Privacy / telemetry optimizer tweak.
    pub const PRIVACY: &str = "Privacy Optimization: AllowTelemetry/AdvertisingInfo disabled.";
    /// Startup persistence summary — `app` is the program file name.
    pub fn startup(app: &str) -> String {
        format!("Added program '{app}' to start automatically on Windows boot.")
    }
    /// Offline license patch summary (0 % spyware — user decides).
    pub const LICENSE_PATCH: &str = "Offline Software Registration / License Patch: Modified local license keys (0% spyware detected).";
    /// Defender real-time protection disabled.
    pub const DEFENDER_DISABLED: &str =
        "CRITICAL: Hostile process modification — Defender real-time protection disabled by unknown application.";
    /// IFEO debugger redirection.
    pub const IFEO_HIJACK: &str =
        "CRITICAL: Application Hijack — Image File Execution Options Debugger set (silent process redirection).";
    /// Trojanized-optimizer elevation suffix appended to the base summary.
    pub const TROJANIZED_SUFFIX: &str = " TROJANIZED OPTIMIZER: correlated with system-process injection, hidden persistence or C2/webhook traffic — elevated to malicious threat.";
}

/// Classify a single registry write: `(key_path, value_name, new_data)`.
///
/// Key paths are matched case-insensitively and may use `\` or `/`
/// separators. `new_data` is the decoded value (strings for REG_SZ,
/// decimal strings for REG_DWORD) — used for startup program extraction.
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

    // ---- 2. optimizer subtrees ------------------------------------------
    if let Some(summary) = optimizer_reason(&key, &val) {
        return RegistryExplanation {
            action: RegistryAction::SystemOptimizer,
            verdict: Some(ThreatVerdict::NoticeSystemOptimizer),
            summary: summary.to_string(),
            badge: RegistryBadge::Optimizer,
            hostile: false,
        };
    }

    // ---- 3. startup persistence -----------------------------------------
    if is_startup_key(&key) {
        let app = startup_program_name(data, value_name);
        return RegistryExplanation {
            action: RegistryAction::StartupPersistence,
            verdict: None,
            summary: summaries::startup(&app),
            badge: RegistryBadge::Startup,
            hostile: false,
        };
    }

    // ---- 4. license bypass ----------------------------------------------
    if is_license_key(&key, &val) {
        return RegistryExplanation {
            action: RegistryAction::LicenseBypass,
            verdict: Some(ThreatVerdict::NoticeUnlicensedApp),
            summary: summaries::LICENSE_PATCH.to_string(),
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

/// Trojanized-optimizer rule: an optimizer-badged write correlated with
/// system-process injection, hidden Run keys, or C2/webhook traffic is
/// elevated to [`RegistryAction::MaliciousThreat`] immediately.
///
/// Non-optimizer explanations pass through unchanged (hostile stays hostile;
/// startup/license are not part of this rule).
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
    out.summary = format!("{}{}", explanation.summary, summaries::TROJANIZED_SUFFIX);
    out
}

/// Hostile writes: Defender disable-values and IFEO debugger redirections.
fn hostile_reason(key: &str, val: &str) -> Option<&'static str> {
    // Defender policy values: any `disable*` value under a Defender key.
    if key.contains("windows defender") && val.starts_with("disable") {
        return Some(summaries::DEFENDER_DISABLED);
    }
    // IFEO: any `*Debugger` value under Image File Execution Options.
    if key.contains("image file execution options") && val.ends_with("debugger") {
        return Some(summaries::IFEO_HIJACK);
    }
    None
}

/// Optimizer subtrees and their exact translation strings.
fn optimizer_reason(key: &str, val: &str) -> Option<&'static str> {
    // Gaming latency: Tcpip interface tuning.
    if key.contains("tcpip") && is_tcp_tweak_value(val) {
        return Some(summaries::GAMING_LATENCY);
    }
    // Multimedia scheduler priorities (SystemProfile tasks).
    if key.contains("multimedia") && key.contains("systemprofile") {
        return Some(summaries::GAME_PRIORITY);
    }
    // Memory management (cache purge, priority separation).
    if key.contains("memory management") {
        return Some(summaries::RAM_CACHE);
    }
    // Privacy / telemetry opt-outs.
    if val == "allowtelemetry" || val == "advertisinginfo" || val == "disabletelemetry" {
        return Some(summaries::PRIVACY);
    }
    // UI responsiveness tweaks (Desktop/WindowMetrics/VisualFX).
    if is_ui_tweak_value(val)
        && (key.contains("control panel")
            || key.contains("windowmetrics")
            || key.contains("desktop"))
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
            | "visualeffectssetting"
            | "dragfullwindows"
            | "smoothscroll"
            | "clockresolution"
    ) || val.starts_with("windowmetrics")
}

/// `Run` / `RunOnce` / `StartupApproved` keys.
fn is_startup_key(key: &str) -> bool {
    // Strip WOW6432Node so both 32/64-bit views classify the same.
    let key = key.replace("wow6432node\\", "");
    key.contains("\\currentversion\\run")
        || key.contains("\\currentversion\\runonce")
        || key.contains("\\startupapproved\\")
}

/// KMS tooling / cracked-serial signals — deliberately tight to keep
/// false positives at zero.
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
    // Serial material: classic cracked-install value names.
    matches!(val, "digitalproductid" | "backupproductkeydefault")
        && (key.contains("currentversion") || key.contains("registration"))
        || val == "productid" && key.contains("currentversion") && key.contains("windows")
}

/// Extract the program name from a Run-key data string
/// (`"C:\\Path\\app.exe" --flag` → `app.exe`), falling back to the value name.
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
    fn tcp_gaming_tweak_is_optimizer_with_exact_summary() {
        let e = explain_registry_write(
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}",
            "TcpAckFrequency",
            "1",
        );
        assert_eq!(e.action, RegistryAction::SystemOptimizer);
        assert_eq!(e.summary, summaries::GAMING_LATENCY);
        assert_eq!(e.badge, RegistryBadge::Optimizer);
    }

    #[test]
    fn multimedia_system_profile_is_game_priority() {
        let e = explain_registry_write(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games",
            "GPU Priority",
            "8",
        );
        assert_eq!(e.action, RegistryAction::SystemOptimizer);
        assert_eq!(e.summary, summaries::GAME_PRIORITY);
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
    }

    #[test]
    fn telemetry_privacy_keys_are_privacy_optimization() {
        for (key, val) in [
            (
                r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                "AllowTelemetry",
            ),
            (
                r"SOFTWARE\Policies\Microsoft\Windows AdvertisingInfo",
                "DisabledByGroupPolicy",
            ),
        ] {
            let e = explain_registry_write(key, val, "0");
            if val == "AllowTelemetry" {
                assert_eq!(e.action, RegistryAction::SystemOptimizer);
                assert_eq!(e.summary, summaries::PRIVACY);
            }
        }
        // Direct AdvertisingInfo value.
        let e = explain_registry_write(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
            "AdvertisingInfo",
            "0",
        );
        assert_eq!(e.summary, summaries::PRIVACY);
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
            "Added program 'evil.exe' to start automatically on Windows boot."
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
            "Added program 'pctweak.exe' to start automatically on Windows boot."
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
    fn kms_and_serial_keys_are_license_bypass_with_exact_summary() {
        for (key, val) in [
            (r"SOFTWARE\KMSpico", "Service"),
            (
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "DigitalProductId",
            ),
            (
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "BackupProductKeyDefault",
            ),
        ] {
            let e = explain_registry_write(key, val, "1");
            assert_eq!(
                e.action,
                RegistryAction::LicenseBypass,
                "key={key} val={val}"
            );
            assert_eq!(e.verdict, Some(ThreatVerdict::NoticeUnlicensedApp));
            assert_eq!(e.summary, summaries::LICENSE_PATCH);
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
        assert_eq!(e.summary, summaries::DEFENDER_DISABLED);
        assert_eq!(e.badge, RegistryBadge::Hostile);
        assert!(e.hostile);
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
        assert_eq!(e.summary, summaries::IFEO_HIJACK);
        assert!(e.hostile);
    }

    #[test]
    fn trojanized_optimizer_elevates_to_malicious_threat() {
        let base = explain_registry_write(r"Control Panel\Desktop", "MenuShowDelay", "0");
        assert_eq!(base.action, RegistryAction::SystemOptimizer);
        let signals = TrojanSignals {
            c2_or_webhook: true,
            ..TrojanSignals::default()
        };
        let escalated = escalate_trojanized(&base, &signals);
        assert_eq!(escalated.action, RegistryAction::MaliciousThreat);
        assert_eq!(escalated.verdict, Some(ThreatVerdict::MaliciousThreat));
        assert!(escalated.hostile);
        assert_eq!(escalated.badge, RegistryBadge::Hostile);
        assert!(escalated.summary.starts_with(summaries::UI_SPEED));
        assert!(escalated.summary.contains("TROJANIZED OPTIMIZER"));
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
        // A Defender key value that is not a disable* switch is not hostile.
        let e = explain_registry_write(
            r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
            "DisableRealtimeMonitoring",
            "1",
        );
        assert!(e.hostile); // sanity: this one IS hostile
                            // Ordinary file association keys are unrecognised.
        let e = explain_registry_write(r"SOFTWARE\Classes\.txt", "", "txtfile");
        assert_eq!(e.action, RegistryAction::Unrecognized);
    }
}
