//! SIMD-accelerated multi-pattern behavioral signature database.
//!
//! All literal patterns are matched with `aho-corasick` in ASCII case-insensitive
//! mode directly over raw `&[u8]` slices (zero-copy). Co-occurrence rules
//! (e.g. `GetAsyncKeyState` **and** `SetWindowsHookEx`) are applied afterwards in
//! [`derive_behaviors`] so that single, commonly-used API names never produce a
//! malicious verdict on their own.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// EICAR standard antivirus test file (68 bytes, case-sensitive).
pub const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// Every statically detectable behavior / indicator class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Behavior {
    // --- Test signature -------------------------------------------------
    EicarTestString,

    // --- Profile 4a: Info-stealer ---------------------------------------
    BrowserLoginDataAccess,
    DpapiCredentialDecrypt,
    DiscordTokenExfil,
    CryptoWalletTheft,
    LsassMemoryDump,
    NetworkOutboundApi,

    // --- Profile 4b: Ransomware -----------------------------------------
    WmicShadowcopyDelete,
    RansomNoteDropping,
    FileEncryptionApi,
    VssadminDeleteShadows,

    // --- Profile 4c: RAT / Backdoor / Loader -----------------------------
    ProcessHollowing,
    RemoteThreadInjection,
    Keylogging,
    AmsiBypassPatching,
    C2BackdoorSocket,

    // --- Profile 4d: Cryptominer -----------------------------------------
    StratumMiningPool,

    // --- Profile 2: License bypass / patcher -----------------------------
    SteamApiHooking,
    KmsActivationEmulator,
    HostsFileModification,
    LocalBinaryPatching,
    LicenseRegistryWrite,

    // --- Profile 3: System / registry optimizer --------------------------
    ServicesRegistryEdit,
    TelemetryKeyModification,
    BcdeditUsage,
    PowerCfgUsage,
    TempCleaning,
    MemoryTrimmingApi,

    // --- Profile 1: Open-source / dev footprint --------------------------
    RustToolchain,
    GoToolchain,
    PythonToolchain,
    DotNetToolchain,
    ElectronFootprint,
    AutoHotkeyFootprint,

    // --- Phase 2: next-gen traps ----------------------------------------
    /// Discord webhook / Telegram bot exfiltration endpoints.
    WebhookExfiltration,
    /// Right-to-Left Override (U+202E …) characters in the file name.
    FilenameRloSpoofing,
    /// Deceptive double extension (`.pdf.exe`, `.jpg.scr`, …).
    DoubleExtension,
    /// `.lnk` shortcut hiding a shell downloader (powershell/cmd/mshta/…).
    LnkHiddenDownloader,

    // --- Co-occurrence markers (never reported directly) -----------------
    MarkerShadowVssadmin,
    MarkerShadowDeleteCmd,
    MarkerInjectThread,
    MarkerInjectAlloc,
    MarkerInjectWrite,
    MarkerKeyCapture,
    MarkerKeyHook,
    MarkerAmsiScanBuffer,
    MarkerMemoryProtect,
    MarkerRegSetValueEx,
}

impl Behavior {
    /// Markers only feed co-occurrence rules; they are not listed as standalone actions.
    pub fn is_marker(self) -> bool {
        matches!(
            self,
            Behavior::MarkerShadowVssadmin
                | Behavior::MarkerShadowDeleteCmd
                | Behavior::MarkerInjectThread
                | Behavior::MarkerInjectAlloc
                | Behavior::MarkerInjectWrite
                | Behavior::MarkerKeyCapture
                | Behavior::MarkerKeyHook
                | Behavior::MarkerAmsiScanBuffer
                | Behavior::MarkerMemoryProtect
                | Behavior::MarkerRegSetValueEx
        )
    }
}

/// Literal pattern table: (behavior, ASCII pattern).
/// Patterns are matched case-insensitively.
static PATTERN_TABLE: &[(Behavior, &str)] = &[
    // Phase 2 — exfiltration traps
    (Behavior::WebhookExfiltration, "discord.com/api/webhooks/"),
    (
        Behavior::WebhookExfiltration,
        "discordapp.com/api/webhooks/",
    ),
    (Behavior::WebhookExfiltration, "api.telegram.org/bot"),
    // Profile 4a — Info-stealer
    (Behavior::BrowserLoginDataAccess, "login data"),
    (Behavior::BrowserLoginDataAccess, "local state"),
    (Behavior::DpapiCredentialDecrypt, "cryptunprotectdata"),
    (Behavior::DiscordTokenExfil, "discord.com/api/webhooks"),
    (Behavior::DiscordTokenExfil, "discordapp.com/api/webhooks"),
    (Behavior::CryptoWalletTheft, "wallet.dat"),
    (Behavior::CryptoWalletTheft, "exodus\\storage"),
    (Behavior::CryptoWalletTheft, "exodus.wallet"),
    (Behavior::CryptoWalletTheft, "metamask"),
    (Behavior::CryptoWalletTheft, "electrum"),
    (Behavior::LsassMemoryDump, "minidumpwritedump"),
    (Behavior::LsassMemoryDump, "lsass.exe"),
    (Behavior::LsassMemoryDump, "procdump"),
    (Behavior::NetworkOutboundApi, "winhttpopen"),
    (Behavior::NetworkOutboundApi, "winhttpconnect"),
    (Behavior::NetworkOutboundApi, "internetopenurl"),
    (Behavior::NetworkOutboundApi, "urldownloadtofile"),
    (Behavior::NetworkOutboundApi, "wsastartup"),
    (Behavior::NetworkOutboundApi, "invoke-webrequest"),
    (Behavior::NetworkOutboundApi, "net.webclient"),
    (Behavior::NetworkOutboundApi, "httpclient"),
    // Profile 4b — Ransomware
    (Behavior::MarkerShadowVssadmin, "vssadmin"),
    (Behavior::MarkerShadowDeleteCmd, "delete shadows"),
    (Behavior::MarkerShadowDeleteCmd, "delete shadow copy"),
    (Behavior::WmicShadowcopyDelete, "wmic shadowcopy delete"),
    (Behavior::WmicShadowcopyDelete, "shadowcopy delete"),
    (Behavior::FileEncryptionApi, "bcryptencrypt"),
    (Behavior::FileEncryptionApi, "cryptencrypt"),
    (Behavior::RansomNoteDropping, "how_to_decrypt"),
    (
        Behavior::RansomNoteDropping,
        "your_files_have_been_encrypted",
    ),
    (
        Behavior::RansomNoteDropping,
        "all_files_have_been_encrypted",
    ),
    (Behavior::RansomNoteDropping, "files_have_been_encrypted"),
    (Behavior::RansomNoteDropping, "decrypt_your_files"),
    // Profile 4c — RAT / Backdoor / Loader
    (Behavior::ProcessHollowing, "ntunmapviewofsection"),
    (Behavior::ProcessHollowing, "zwunmapviewofsection"),
    (Behavior::MarkerInjectThread, "createremotethread"),
    (Behavior::MarkerInjectThread, "ntcreatethreadex"),
    (Behavior::MarkerInjectThread, "queueuserapc"),
    (Behavior::MarkerInjectAlloc, "virtualallocex"),
    (Behavior::MarkerInjectWrite, "writeprocessmemory"),
    (Behavior::MarkerInjectWrite, "ntwritevirtualmemory"),
    (Behavior::MarkerKeyCapture, "getasynckeystate"),
    (Behavior::MarkerKeyHook, "setwindowshookex"),
    (Behavior::MarkerAmsiScanBuffer, "amsiscanbuffer"),
    (Behavior::MarkerMemoryProtect, "virtualprotect"),
    (Behavior::C2BackdoorSocket, "mimikatz"),
    (Behavior::C2BackdoorSocket, "sekurlsa"),
    (Behavior::C2BackdoorSocket, "-nop -w hidden"),
    (Behavior::C2BackdoorSocket, "-nop -ep bypass"),
    // Profile 4d — Cryptominer
    (Behavior::StratumMiningPool, "stratum+tcp://"),
    (Behavior::StratumMiningPool, "stratum+ssl://"),
    (Behavior::StratumMiningPool, "stratum+udp://"),
    (Behavior::StratumMiningPool, "stratum://"),
    // Profile 2 — License bypass / patcher
    (Behavior::SteamApiHooking, "steam_api"),
    (Behavior::SteamApiHooking, "steamapi_init"),
    (Behavior::SteamApiHooking, "steamapi_runcallbacks"),
    (Behavior::KmsActivationEmulator, "kms38"),
    (Behavior::KmsActivationEmulator, "kmspico"),
    (Behavior::KmsActivationEmulator, "vlmcsd"),
    (Behavior::KmsActivationEmulator, "kmsauto"),
    (Behavior::KmsActivationEmulator, "autokms"),
    (Behavior::KmsActivationEmulator, "kms_vl_all"),
    (Behavior::KmsActivationEmulator, "kms emulator"),
    (Behavior::KmsActivationEmulator, "online kms"),
    (Behavior::KmsActivationEmulator, "keymanagementservice"),
    (Behavior::KmsActivationEmulator, "slmgr"),
    (Behavior::KmsActivationEmulator, "gvlk"),
    (Behavior::HostsFileModification, "drivers\\etc\\hosts"),
    (Behavior::HostsFileModification, "system32\\drivers\\etc"),
    (Behavior::HostsFileModification, "etc/hosts"),
    (Behavior::LocalBinaryPatching, "minhook"),
    (Behavior::LocalBinaryPatching, "detourattach"),
    (Behavior::LocalBinaryPatching, "detourtransactionbegin"),
    (Behavior::LocalBinaryPatching, "easyhook"),
    (Behavior::LocalBinaryPatching, "detours"),
    (Behavior::LicenseRegistryWrite, "softwareprotectionplatform"),
    (Behavior::LicenseRegistryWrite, "ospp.vbs"),
    (Behavior::LicenseRegistryWrite, "clipsvc"),
    (Behavior::MarkerRegSetValueEx, "regsetvalueex"),
    // Profile 3 — System / registry optimizer
    (
        Behavior::ServicesRegistryEdit,
        "system\\currentcontrolset\\services",
    ),
    (Behavior::ServicesRegistryEdit, "currentcontrolset/services"),
    (Behavior::TelemetryKeyModification, "allowtelemetry"),
    (Behavior::TelemetryKeyModification, "diagtrack"),
    (
        Behavior::TelemetryKeyModification,
        "datacollection\\policies",
    ),
    (Behavior::TelemetryKeyModification, "windowsfeedback"),
    (Behavior::TelemetryKeyModification, "sqmclient"),
    (Behavior::BcdeditUsage, "bcdedit"),
    (Behavior::PowerCfgUsage, "powercfg"),
    (Behavior::TempCleaning, "cleanmgr"),
    (Behavior::TempCleaning, "disk cleanup"),
    (Behavior::TempCleaning, "del /f /s /q"),
    (Behavior::TempCleaning, "rmdir /s /q"),
    (Behavior::TempCleaning, "rd /s /q"),
    (Behavior::MemoryTrimmingApi, "emptyworkingset"),
    (Behavior::MemoryTrimmingApi, "setprocessworkingsetsize"),
    (Behavior::MemoryTrimmingApi, "k32emptyworkingset"),
    // Profile 1 — Open-source / developer footprints
    (Behavior::RustToolchain, "rust_eh_personality"),
    (Behavior::RustToolchain, "rust_begin_unwind"),
    (Behavior::RustToolchain, "core::panicking"),
    (Behavior::RustToolchain, "/rustc/"),
    (Behavior::GoToolchain, "runtime.main"),
    (Behavior::GoToolchain, "go.buildid"),
    (Behavior::GoToolchain, "runtime.gopanic"),
    (Behavior::GoToolchain, "runtime.morestack"),
    (Behavior::GoToolchain, ".gopclntab"),
    (Behavior::PythonToolchain, "py_main"),
    (Behavior::PythonToolchain, "py_initialize"),
    (Behavior::PythonToolchain, "pyinstaller"),
    (Behavior::PythonToolchain, "_meipass"),
    (Behavior::PythonToolchain, "python3.dll"),
    (Behavior::DotNetToolchain, "_corexemain"),
    (Behavior::DotNetToolchain, "mscoree"),
    (Behavior::DotNetToolchain, "v4.0.30319"),
    (Behavior::DotNetToolchain, ".netcoreapp"),
    (Behavior::ElectronFootprint, "app.asar"),
    (Behavior::ElectronFootprint, "electron.asar"),
    (Behavior::ElectronFootprint, "electron_run_as_node"),
    (Behavior::AutoHotkeyFootprint, "autohotkey"),
    (Behavior::AutoHotkeyFootprint, "ahk_class"),
    (Behavior::AutoHotkeyFootprint, "ahk.exe"),
];

/// Pre-compiled SIMD multi-pattern matcher (built once per process).
pub struct PatternMatcher {
    ac: AhoCorasick,
    eicar_ac: AhoCorasick,
}

impl PatternMatcher {
    fn build() -> Result<Self, aho_corasick::BuildError> {
        let patterns: Vec<&str> = PATTERN_TABLE.iter().map(|(_, p)| *p).collect();
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(patterns)?;
        let eicar_ac = AhoCorasickBuilder::new().build([EICAR])?;
        Ok(Self { ac, eicar_ac })
    }

    /// Global lazily-initialized matcher.
    pub fn global() -> &'static PatternMatcher {
        static MATCHER: OnceLock<PatternMatcher> = OnceLock::new();
        MATCHER.get_or_init(|| {
            // Static, compile-time-constant pattern set: build() can only fail on
            // programmer error in the table above, never on external input.
            Self::build().expect("static behavioral pattern table is valid")
        })
    }

    /// Run the full pattern table over a byte slice (zero-copy, SIMD).
    pub fn match_all(&self, bytes: &[u8], out: &mut BTreeSet<Behavior>) {
        for m in self.ac.find_iter(bytes) {
            if let Some((behavior, _)) = PATTERN_TABLE.get(m.pattern().as_usize()) {
                out.insert(*behavior);
            }
        }
    }

    /// Exact EICAR test-string lookup (case-sensitive).
    pub fn find_eicar(&self, bytes: &[u8]) -> bool {
        self.eicar_ac.find(bytes).is_some()
    }
}

/// Apply co-occurrence rules that turn raw marker sets into definitive behaviors.
///
/// These rules are the core of ZRay's "Intent vs Capabilities" separation:
/// single, benign API names (e.g. `GetAsyncKeyState` used by a hotkey utility)
/// never escalate on their own.
pub fn derive_behaviors(base: &mut BTreeSet<Behavior>) {
    // Evaluate every co-occurrence condition against an immutable snapshot first
    // so inserts below cannot conflict with the borrow used for inspection.
    let snapshot = base.clone();
    let has = |b: Behavior| snapshot.contains(&b);

    let mut derived: Vec<Behavior> = Vec::new();

    // Remote thread injection requires thread creation plus an allocator or writer.
    if has(Behavior::MarkerInjectThread)
        && (has(Behavior::MarkerInjectAlloc) || has(Behavior::MarkerInjectWrite))
    {
        derived.push(Behavior::RemoteThreadInjection);
    }

    // Keylogging requires BOTH global capture APIs (hotkey tools often use only one).
    if has(Behavior::MarkerKeyCapture) && has(Behavior::MarkerKeyHook) {
        derived.push(Behavior::Keylogging);
    }

    // AMSI patching: an unsigned binary resolving `AmsiScanBuffer` while also
    // flipping page protection with `VirtualProtect` — classic AMSI bypass shape.
    // (Signed AMSI *providers* legitimately touch AmsiScanBuffer and are not flagged.)
    if has(Behavior::MarkerAmsiScanBuffer) && has(Behavior::MarkerMemoryProtect) {
        derived.push(Behavior::AmsiBypassPatching);
    }

    // Shadow-copy deletion: `vssadmin` together with an explicit delete command.
    if has(Behavior::MarkerShadowVssadmin) && has(Behavior::MarkerShadowDeleteCmd) {
        derived.push(Behavior::VssadminDeleteShadows);
    }

    // Registry write on licensing keys: `RegSetValueEx` next to KMS activation strings.
    if has(Behavior::MarkerRegSetValueEx) && has(Behavior::KmsActivationEmulator) {
        derived.push(Behavior::LicenseRegistryWrite);
    }

    for b in derived {
        base.insert(b);
    }
}

/// Human-readable plain-English label for every reportable behavior.
pub fn behavior_label(b: Behavior) -> &'static str {
    match b {
        Behavior::EicarTestString => "EICAR standard antivirus test signature present",
        Behavior::BrowserLoginDataAccess => {
            "Reads browser saved-password databases (Chrome/Edge/Brave 'Login Data' / 'Local State')"
        }
        Behavior::DpapiCredentialDecrypt => {
            "Decrypts Windows DPAPI-protected credentials (CryptUnprotectData)"
        }
        Behavior::DiscordTokenExfil => "Exfiltrates Discord account tokens via webhook URLs",
        Behavior::WebhookExfiltration => "Discord webhook / Telegram bot exfiltration endpoint",
        Behavior::FilenameRloSpoofing => "Right-to-Left Override (U+202E) filename spoof",
        Behavior::DoubleExtension => "Deceptive double extension (e.g. .pdf.exe)",
        Behavior::LnkHiddenDownloader => "Shortcut (.lnk) hides a hidden shell downloader",
        Behavior::CryptoWalletTheft => {
            "Locates cryptocurrency wallet files (wallet.dat / Exodus / Electrum / MetaMask)"
        }
        Behavior::LsassMemoryDump => "Dumps LSASS process memory to steal logon credentials",
        Behavior::NetworkOutboundApi => {
            "Uses outbound network APIs (WinHTTP / WinINet / Winsock / WebClient)"
        }
        Behavior::WmicShadowcopyDelete => "Deletes shadow copies via WMI (wmic shadowcopy delete)",
        Behavior::RansomNoteDropping => "Drops a ransom note file after encryption",
        Behavior::FileEncryptionApi => "Calls file-encryption APIs in a loop (BCryptEncrypt / CryptEncrypt)",
        Behavior::VssadminDeleteShadows => "Deletes Windows Volume Shadow Copies (vssadmin delete shadows)",
        Behavior::ProcessHollowing => "Process hollowing indicators (NtUnmapViewOfSection)",
        Behavior::RemoteThreadInjection => {
            "Remote code injection into other processes (VirtualAllocEx / WriteProcessMemory / CreateRemoteThread)"
        }
        Behavior::Keylogging => "Global keystroke capture (GetAsyncKeyState + SetWindowsHookEx)",
        Behavior::AmsiBypassPatching => "AMSI tampering pattern (AmsiScanBuffer resolved while patching page protection)",
        Behavior::C2BackdoorSocket => "Command-and-control backdoor strings (mimikatz / hidden PowerShell shell)",
        Behavior::StratumMiningPool => "Cryptocurrency Stratum mining pool endpoint",
        Behavior::SteamApiHooking => "Steam API DLL hooking (steam_api / SteamAPI_Init)",
        Behavior::KmsActivationEmulator => "KMS activation emulator strings (KMSpico / kms38 / vlmcsd / slmgr)",
        Behavior::HostsFileModification => "Hosts-file modification (redirects domains to 127.0.0.1)",
        Behavior::LocalBinaryPatching => "Local binary byte-patching hooks (MinHook / Microsoft Detours)",
        Behavior::LicenseRegistryWrite => "Writes software-licensing registry keys (SoftwareProtectionPlatform / ospp.vbs)",
        Behavior::ServicesRegistryEdit => {
            "Edits Windows Services registry keys (HKLM\\SYSTEM\\CurrentControlSet\\Services)"
        }
        Behavior::TelemetryKeyModification => {
            "Modifies Windows telemetry / data-collection policy keys (AllowTelemetry / DiagTrack)"
        }
        Behavior::BcdeditUsage => "Runs bcdedit boot-configuration commands",
        Behavior::PowerCfgUsage => "Runs powercfg power-plan configuration commands",
        Behavior::TempCleaning => "Temp / Prefetch cleanup commands (cleanmgr, del /f /s /q)",
        Behavior::MemoryTrimmingApi => "Trims process working sets (EmptyWorkingSet)",
        Behavior::RustToolchain => "Rust toolchain runtime markers (rust_eh_personality)",
        Behavior::GoToolchain => "Go toolchain runtime markers (runtime.main / .gopclntab)",
        Behavior::PythonToolchain => "Python / PyInstaller runtime markers (Py_Main / _MEIPASS)",
        Behavior::DotNetToolchain => ".NET / CLR runtime markers (_CorExeMain / mscoree)",
        Behavior::ElectronFootprint => "Electron application footprint (app.asar)",
        Behavior::AutoHotkeyFootprint => "AutoHotkey script footprint",
        // Markers are internal-only.
        _ => "(internal co-occurrence marker)",
    }
}

// ---------------------------------------------------------------------------
// Network / infrastructure indicator extraction (URLs, raw IPs, .onion hosts)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
pub struct NetworkIndicators {
    pub urls: Vec<String>,
    pub ips: Vec<String>,
    pub onions: Vec<String>,
}

impl NetworkIndicators {
    pub fn is_empty(&self) -> bool {
        self.urls.is_empty() && self.ips.is_empty() && self.onions.is_empty()
    }
}

/// ASCII case-insensitive substring search.
fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let first = needle[0].to_ascii_lowercase();
    let nlen = needle.len();
    for i in 0..=(hay.len() - nlen) {
        if hay[i].to_ascii_lowercase() == first
            && hay[i..i + nlen]
                .iter()
                .zip(needle)
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            return Some(i);
        }
    }
    None
}

/// Extract outbound infrastructure indicators from a byte slice with bounded output.
pub fn extract_indicators(bytes: &[u8], out: &mut NetworkIndicators) {
    // --- URLs ------------------------------------------------------------
    for scheme in [b"http://" as &[u8], b"https://"] {
        let mut from = 0usize;
        while out.urls.len() < 8 {
            let Some(rel) = find_ci(&bytes[from..], scheme) else {
                break;
            };
            let start = from + rel;
            let mut end = start;
            while end < bytes.len() && end - start < 200 {
                let b = bytes[end];
                if b.is_ascii_whitespace()
                    || matches!(
                        b,
                        b'"' | b'\'' | b'<' | b'>' | b')' | b']' | b'}' | 0 | b'`' | b','
                    )
                {
                    break;
                }
                end += 1;
            }
            if end - start > scheme.len() + 3 {
                let url = String::from_utf8_lossy(&bytes[start..end]).into_owned();
                if !out.urls.contains(&url) {
                    out.urls.push(url);
                }
            }
            from = end.max(start + scheme.len());
            if from >= bytes.len() {
                break;
            }
        }
    }

    // --- Discord/Telegram exfiltration endpoints (scheme-optional) -------
    for prefix in [
        b"discord.com/api/webhooks/" as &[u8],
        b"discordapp.com/api/webhooks/",
        b"api.telegram.org/bot",
    ] {
        let mut from = 0usize;
        while out.urls.len() < 16 {
            let Some(rel) = find_ci(&bytes[from..], prefix) else {
                break;
            };
            let start = from + rel;
            let mut end = start;
            while end < bytes.len() && end - start < 200 {
                let b = bytes[end];
                if b.is_ascii_whitespace()
                    || matches!(
                        b,
                        b'"' | b'\'' | b'<' | b'>' | b')' | b']' | b'}' | 0 | b'`' | b','
                    )
                {
                    break;
                }
                end += 1;
            }
            if end - start > prefix.len() {
                let mut url = String::from_utf8_lossy(&bytes[start..end]).into_owned();
                if !url.starts_with("http") {
                    url.insert_str(0, "https://");
                }
                if !out.urls.contains(&url) {
                    out.urls.push(url);
                }
            }
            from = end.max(start + prefix.len());
            if from >= bytes.len() {
                break;
            }
        }
    }

    // --- Raw IPv4 addresses ---------------------------------------------
    let mut i = 0usize;
    'outer: while i + 7 <= bytes.len() && out.ips.len() < 8 {
        // Must start with a digit
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        // Boundary check: previous byte must not be digit/dot
        if i > 0 && (bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.') {
            i += 1;
            continue;
        }
        let mut vals = [0u32; 4];
        let mut octet_count = 0usize;
        let mut j = i;
        let mut valid = true;
        while octet_count < 4 && j < bytes.len() {
            // Read one octet (1-3 digits, value <= 255)
            let mut digits = 0usize;
            let mut val = 0u32;
            while j < bytes.len() && bytes[j].is_ascii_digit() && digits < 3 {
                val = val * 10 + (bytes[j] - b'0') as u32;
                digits += 1;
                j += 1;
            }
            if digits == 0 || val > 255 {
                valid = false;
                break;
            }
            vals[octet_count] = val;
            octet_count += 1;
            // Consume the dot separator only when another octet may follow
            if octet_count < 4 && j < bytes.len() && bytes[j] == b'.' {
                j += 1;
            } else {
                break;
            }
        }
        if valid && octet_count == 4 {
            // Final boundary: next byte must not be a digit or dot (rejects "1.2.3.4.5")
            let ok_boundary = j >= bytes.len() || !(bytes[j].is_ascii_digit() || bytes[j] == b'.');
            if ok_boundary {
                let ip = String::from_utf8_lossy(&bytes[i..j]).into_owned();
                if !out.ips.contains(&ip) {
                    out.ips.push(ip);
                }
                i = j;
                continue 'outer;
            }
        }
        i += 1;
    }

    // --- .onion addresses -------------------------------------------------
    let mut from = 0usize;
    while out.onions.len() < 4 {
        let Some(rel) = find_ci(&bytes[from..], b".onion") else {
            break;
        };
        let dot_pos = from + rel;
        // Walk backwards over base32 characters (a-z, 2-7)
        let mut start = dot_pos;
        while start > 0 {
            let prev = bytes[start - 1].to_ascii_lowercase();
            if prev.is_ascii_alphanumeric() {
                start -= 1;
            } else {
                break;
            }
        }
        let host_len = dot_pos - start;
        if (16..=56).contains(&host_len) {
            let host = String::from_utf8_lossy(&bytes[start..dot_pos + 6]).into_owned();
            if !out.onions.contains(&host) {
                out.onions.push(host);
            }
        }
        from = dot_pos + 6;
        if from >= bytes.len() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eicar_constant_matches_reference() {
        assert_eq!(EICAR.len(), 68);
        assert!(EICAR.starts_with(b"X5O!P%@AP[4\\PZX54"));
        assert!(EICAR.ends_with(b"$H+H*"));
    }

    #[test]
    fn eicar_detected_case_sensitive() {
        let m = PatternMatcher::global();
        assert!(m.find_eicar(EICAR));
        // Wrong case must not match the EICAR automaton
        let mut wrong = EICAR.to_vec();
        wrong[0] = b'x';
        assert!(!m.find_eicar(&wrong));
    }

    #[test]
    fn cooccurrence_rules_fire_correctly() {
        let mut set = BTreeSet::new();
        set.insert(Behavior::MarkerInjectThread);
        set.insert(Behavior::MarkerInjectAlloc);
        derive_behaviors(&mut set);
        assert!(set.contains(&Behavior::RemoteThreadInjection));

        // Single marker alone never escalates
        let mut solo = BTreeSet::new();
        solo.insert(Behavior::MarkerKeyCapture);
        derive_behaviors(&mut solo);
        assert!(!solo.contains(&Behavior::Keylogging));
    }

    #[test]
    fn indicator_extraction() {
        let mut out = NetworkIndicators::default();
        let sample = b"connect http://evil.example:8080/steal?a=1 now to 185.199.108.153 and abcdefghijklmnopqrstuvwxyz234567.onion";
        extract_indicators(sample, &mut out);
        assert_eq!(out.urls.len(), 1);
        assert!(out.urls[0].starts_with("http://evil.example"));
        assert!(out.ips.iter().any(|ip| ip == "185.199.108.153"));
        assert!(out.onions.iter().any(|o| o.ends_with(".onion")));
    }
}
