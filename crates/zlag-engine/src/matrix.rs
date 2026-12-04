//! The 4-Profile "True-Cause" Behavioral & Heuristic Verdict Matrix.
//!
//! Separates **Intent** from **Capabilities**:
//! - Profile 1 (open-source footprints) and Profile 2/3 behaviors (license
//!   bypass, registry tweaking) are *not* malware — they are reported with a
//!   plain-English notice that states exactly what the file does.
//! - Profile 4 behaviors (stealers, ransomware, RATs, miners) — or a Profile
//!   2/3 file that *also* carries Profile 4 behavior (trojanized cracks) —
//!   escalate to `MaliciousThreat`.

use crate::report::{BehavioralProfile, MalwareCategory, PeMetadata, ScriptMetadata, ThreatVerdict};
use crate::signatures::{behavior_label, Behavior};
use std::collections::BTreeSet;

pub struct EvalInput<'a> {
    pub behaviors: &'a BTreeSet<Behavior>,
    pub urls: &'a [String],
    pub ips: &'a [String],
    pub onions: &'a [String],
    pub pe: Option<&'a PeMetadata>,
    pub script: Option<&'a ScriptMetadata>,
    pub eicar: bool,
}

pub struct EvalOutput {
    pub verdict: ThreatVerdict,
    pub exact_cause_summary: String,
    pub matched_profiles: Vec<BehavioralProfile>,
}

#[derive(Debug, Default)]
struct ProfileFlags {
    p1_toolchains: Vec<String>,
    p2: Vec<Behavior>,
    p3: Vec<Behavior>,
    stealer: bool,
    ransomware: bool,
    rat: bool,
    miner: bool,
}

impl<'a> EvalInput<'a> {
    fn network_present(&self) -> bool {
        !self.urls.is_empty() || !self.ips.is_empty() || !self.onions.is_empty()
    }

    fn classify(&self) -> ProfileFlags {
        let has = |b: Behavior| self.behaviors.contains(&b);
        let mut f = ProfileFlags::default();

        // --- Profile 1: open-source / dev footprint -----------------------
        for b in [
            Behavior::RustToolchain,
            Behavior::GoToolchain,
            Behavior::PythonToolchain,
            Behavior::DotNetToolchain,
            Behavior::ElectronFootprint,
            Behavior::AutoHotkeyFootprint,
        ] {
            if has(b) {
                f.p1_toolchains.push(behavior_label(b).to_string());
            }
        }
        if let Some(pe) = self.pe {
            for t in &pe.detected_toolchains {
                if !f.p1_toolchains.iter().any(|x| x.contains(t.as_str())) {
                    f.p1_toolchains.push(format!("{t} runtime markers"));
                }
            }
        }

        // --- Profile 2: license bypass / patcher (NO outbound theft) -------
        // Guard: bare hosts-file path strings ("etc/hosts") exist in every
        // OS binary that does name resolution (bash, libc, …). Hosts edits
        // only count inside a script or alongside another patcher signal —
        // this keeps zero-false-positive behavior on system binaries.
        // `script` is Some only when the unpacker actually classified the
        // file as a script (.bat/.ps1/…) — binaries never reach this.
        let script_context = self.script.is_some();
        let patcher_tool = has(Behavior::SteamApiHooking)
            || has(Behavior::KmsActivationEmulator)
            || has(Behavior::LocalBinaryPatching)
            || has(Behavior::LicenseRegistryWrite);
        for b in [
            Behavior::SteamApiHooking,
            Behavior::KmsActivationEmulator,
            Behavior::LocalBinaryPatching,
            Behavior::LicenseRegistryWrite,
        ] {
            if has(b) {
                f.p2.push(b);
            }
        }
        if has(Behavior::HostsFileModification) && (script_context || patcher_tool) {
            f.p2.push(Behavior::HostsFileModification);
        }

        // --- Profile 3: system & registry optimizer (NO stealth/backdoor) --
        for b in [
            Behavior::ServicesRegistryEdit,
            Behavior::TelemetryKeyModification,
            Behavior::BcdeditUsage,
            Behavior::PowerCfgUsage,
            Behavior::TempCleaning,
            Behavior::MemoryTrimmingApi,
        ] {
            if has(b) {
                f.p3.push(b);
            }
        }

        // --- Profile 4a: info-stealer -------------------------------------
        // Credential theft capability + outbound network capability.
        let stealer_core = has(Behavior::DiscordTokenExfil)
            || has(Behavior::CryptoWalletTheft)
            || has(Behavior::LsassMemoryDump)
            || (has(Behavior::BrowserLoginDataAccess)
                && has(Behavior::DpapiCredentialDecrypt));
        f.stealer = stealer_core && self.network_present();

        // Phase 2 — Discord/Telegram webhook exfiltration trap: an embedded
        // webhook/bot URL combined with credential/file access or packed
        // code is an exfiltration channel, regardless of other network IO.
        let webhook = has(Behavior::WebhookExfiltration) || has(Behavior::DiscordTokenExfil);
        if webhook {
            let credential_access = stealer_core
                || has(Behavior::BrowserLoginDataAccess)
                || has(Behavior::DpapiCredentialDecrypt)
                || has(Behavior::CryptoWalletTheft)
                || has(Behavior::LsassMemoryDump);
            let packed_code = self
                .pe
                .map(|p| p.max_section_entropy >= 7.0 || p.has_rwx_section)
                .unwrap_or(false);
            if credential_access || packed_code {
                f.stealer = true;
            }
        }

        // --- Profile 4b: ransomware ---------------------------------------
        // Shadow-copy destruction + mass encryption or ransom notes (2-of-3).
        let shadow_kill = has(Behavior::VssadminDeleteShadows) || has(Behavior::WmicShadowcopyDelete);
        let encrypt = has(Behavior::FileEncryptionApi);
        let note = has(Behavior::RansomNoteDropping);
        f.ransomware = (shadow_kill && (encrypt || note)) || (encrypt && note);

        // --- Profile 4c: RAT / backdoor / loader --------------------------
        // Keylogging alone is ambiguous (legitimate hotkey/accessibility
        // tools use the same APIs), so it must be paired with network or
        // injection capability to count as a backdoor.
        let keylog_weaponized = has(Behavior::Keylogging)
            && (self.network_present()
                || has(Behavior::RemoteThreadInjection)
                || has(Behavior::ProcessHollowing));
        // Guard: security products legitimately mention AmsiScanBuffer/ETW.
        // Count AMSI patching as a backdoor only for unsigned binaries, or
        // when paired with actual injection/C2 evidence.
        let other_rat = has(Behavior::ProcessHollowing)
            || has(Behavior::RemoteThreadInjection)
            || has(Behavior::C2BackdoorSocket)
            || keylog_weaponized;
        let amsi_weaponized = has(Behavior::AmsiBypassPatching)
            && (other_rat
                || !self
                    .pe
                    .map(|p| p.authenticode_signed)
                    .unwrap_or(false));
        f.rat = other_rat || amsi_weaponized;

        // --- Profile 4d: cryptominer --------------------------------------
        f.miner = has(Behavior::StratumMiningPool);

        f
    }
}

/// Produce the plain-English exact-cause summary for a classified file.
fn build_summary(flags: &ProfileFlags, input: &EvalInput<'_>) -> (ThreatVerdict, String) {
    let has = |b: Behavior| input.behaviors.contains(&b);
    let signer = input
        .pe
        .and_then(|p| p.signer_subject.as_deref())
        .map(|s| format!(" ({s})"))
        .unwrap_or_default();

    // EICAR is its own universe.
    if input.eicar {
        return (
            ThreatVerdict::MaliciousThreat,
            "EICAR standard antivirus test signature: this is the industry-standard \
             harmless test file used to verify antivirus detection. It contains no \
             actual malware, but any antivirus must detect it."
                .to_string(),
        );
    }

    let webhook_endpoint = input.urls.iter().find(|u| {
        let l = u.to_lowercase();
        l.contains("webhooks/") || l.contains("telegram.org/bot")
    });

    let p4_categories = [
        (flags.stealer, MalwareCategory::InfoStealer),
        (flags.ransomware, MalwareCategory::Ransomware),
        (flags.rat, MalwareCategory::RatBackdoorLoader),
        (flags.miner, MalwareCategory::Cryptominer),
    ];
    let active_categories: Vec<MalwareCategory> = p4_categories
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, c)| *c)
        .collect();

    // ---- Profile 4 wins over everything (incl. trojanized cracks) --------
    if !active_categories.is_empty() {
        let mut parts: Vec<String> = Vec::new();
        for cat in &active_categories {
            parts.push(match cat {
                MalwareCategory::InfoStealer => {
                    "steals browser & app credentials: it reads Chrome/Edge \
                     'Login Data', decrypts stored passwords with Windows DPAPI \
                     (CryptUnprotectData), collects Discord tokens / crypto wallets, \
                     and sends them to an external server"
                        .to_string()
                }
                MalwareCategory::Ransomware => {
                    "destroys Windows Volume Shadow Copies (vssadmin / wmic), runs a \
                     mass file-encryption loop (BCryptEncrypt / CryptEncrypt) over the \
                     user's files, and drops ransom notes"
                        .to_string()
                }
                MalwareCategory::RatBackdoorLoader => {
                    let mut mechanics = Vec::new();
                    if has(Behavior::ProcessHollowing) {
                        mechanics.push("hollows system processes (NtUnmapViewOfSection)");
                    }
                    if has(Behavior::RemoteThreadInjection) {
                        mechanics
                            .push("injects code into explorer.exe/svchost.exe (CreateRemoteThread)");
                    }
                    if has(Behavior::Keylogging) {
                        mechanics.push("captures every keystroke (SetWindowsHookEx)");
                    }
                    if has(Behavior::AmsiBypassPatching) {
                        mechanics.push("patches AMSI/ETW scanning to hide itself");
                    }
                    if has(Behavior::C2BackdoorSocket) {
                        mechanics.push("contains mimikatz / hidden PowerShell C2 shell code");
                    }
                    format!(
                        "contains a remote-access backdoor that {} and waits for \
                         commands from a command-and-control server",
                        if mechanics.is_empty() {
                            "hides inside system processes".to_string()
                        } else {
                            mechanics.join(", ")
                        }
                    )
                }
                MalwareCategory::Cryptominer => {
                    "connects to a Stratum cryptocurrency mining pool and burns \
                     high CPU in the background to mine coins for the attacker"
                        .to_string()
                }
                MalwareCategory::EicarTestSignature => String::new(),
            });
        }
        let secret = parts.join("; and ");

        // Trojanized cracks: license/registry surface + hidden payload.
        if flags.p2.is_empty() && flags.p3.is_empty() {
            let mut summary = format!(
                "CRITICAL THREAT: This file secretly {secret}. It contains no legitimate \
                 function beyond the malicious payload — treat it as a confirmed malware sample."
            );
            if let Some(u) = webhook_endpoint {
                summary.push_str(&format!(
                    " Exfiltration endpoint embedded in plain text: {u}."
                ));
            }
            return (ThreatVerdict::MaliciousThreat, summary);
        }
        let surface = if !flags.p2.is_empty() {
            "appears to be an unlicensed app / patcher that modifies local licensing, \
             DLLs, or the hosts file"
        } else {
            "appears to be a system optimizer that edits the Windows Registry and \
             performance settings"
        };
        let mut summary = format!(
            "CRITICAL THREAT: While this app {surface}, it secretly {secret}. \
             The licensing/optimizer behavior is real, but the hidden payload makes \
             this a trojanized sample — do not run it."
        );
        if let Some(u) = webhook_endpoint {
            summary.push_str(&format!(
                " Exfiltration endpoint embedded in plain text: {u}."
            ));
        }
        return (ThreatVerdict::MaliciousThreat, summary);
    }

    // ---- Phase 2 traps: LNK downloader / filename spoofing ---------------
    if has(Behavior::LnkHiddenDownloader) {
        return (
            ThreatVerdict::MaliciousThreat,
            "CRITICAL THREAT: Windows shortcut (.lnk) bomb: the shortcut's target and \
             arguments invoke a shell interpreter (powershell / cmd / mshta / curl / \
             certutil …) with hidden-window or download semantics to fetch and run \
             remote content silently. Shortcuts like this are a classic malware \
             dropper — do not open it."
                .to_string(),
        );
    }
    if has(Behavior::FilenameRloSpoofing) && (input.pe.is_some() || input.script.is_some()) {
        return (
            ThreatVerdict::MaliciousThreat,
            "CRITICAL THREAT: Unicode Right-to-Left Override (U+202E) filename spoof: \
             the name embeds bidi control characters that disguise the real extension \
             (e.g. making an .exe render as .pdf). This deliberate deception is a \
             dropper technique — the content behind the pretty name is an \
             executable/script payload."
                .to_string(),
        );
    }
    if has(Behavior::DoubleExtension)
        && (input.pe.is_some() || input.script.is_some() || has(Behavior::FilenameRloSpoofing))
    {
        return (
            ThreatVerdict::MaliciousThreat,
            "CRITICAL THREAT: Deceptive double extension (e.g. .pdf.exe / .jpg.scr): the \
             file name masks an executable or script payload behind a harmless-looking \
             first extension. Combined with the actual PE/script content this is a \
             dropper technique."
                .to_string(),
        );
    }

    // ---- Profile 2: license bypass (safe, explained exactly) -------------
    if !flags.p2.is_empty() {
        let mut mechanisms: Vec<&str> = Vec::new();
        for b in &flags.p2 {
            mechanisms.push(match b {
                Behavior::SteamApiHooking => "Steam API hooking",
                Behavior::KmsActivationEmulator => "KMS activation emulator strings",
                Behavior::HostsFileModification => "hosts-file redirection to 127.0.0.1",
                Behavior::LocalBinaryPatching => "local byte-patching hooks (MinHook/Detours)",
                Behavior::LicenseRegistryWrite => "licensing registry writes",
                _ => "",
            });
        }
        let mut summary = format!(
            "Unlicensed App / License Bypass: Modifies local licensing checks, DLLs, or \
             hosts file. Contains NO data theft, spyware, or remote backdoor. \
             Detected mechanisms: {}.",
            mechanisms.join(", ")
        );
        if !flags.p3.is_empty() {
            summary.push_str(
                " It also performs registry/performance tweaks typical of system optimizers.",
            );
        }
        return (ThreatVerdict::NoticeUnlicensedApp, summary);
    }

    // ---- Profile 3: system optimizer (safe, explained exactly) -----------
    if !flags.p3.is_empty() {
        let mut mechanisms: Vec<&str> = Vec::new();
        for b in &flags.p3 {
            mechanisms.push(match b {
                Behavior::ServicesRegistryEdit => "Services registry edits",
                Behavior::TelemetryKeyModification => "telemetry policy keys",
                Behavior::BcdeditUsage => "bcdedit boot configuration",
                Behavior::PowerCfgUsage => "powercfg power plans",
                Behavior::TempCleaning => "temp/prefetch cleanup",
                Behavior::MemoryTrimmingApi => "working-set trimming",
                _ => "",
            });
        }
        let summary = format!(
            "System Optimizer / Tweaker: Modifies Windows Registry and system performance \
             settings. No malicious behavior. Detected mechanisms: {}.",
            mechanisms.join(", ")
        );
        return (ThreatVerdict::NoticeSystemOptimizer, summary);
    }

    // ---- Deceptive naming without confirmable content ---------------------
    if has(Behavior::DoubleExtension) || has(Behavior::FilenameRloSpoofing) {
        let what = if has(Behavior::DoubleExtension) {
            "a deceptive double extension (e.g. .pdf.exe)"
        } else {
            "Right-to-Left Override (U+202E) characters in the file name"
        };
        return (
            ThreatVerdict::SuspiciousPacked,
            format!(
                "Deceptive file naming: {what}. The content itself shows no confirmed \
                 malicious payload, but this naming pattern is routinely used by \
                 malware droppers to disguise what you are about to run — verify the \
                 publisher before opening."
            ),
        );
    }

    // ---- Opaque packing ---------------------------------------------------
    if let Some(pe) = input.pe {
        let packed_tool = !pe.detected_packers.is_empty();
        let high_entropy = pe.max_section_entropy >= 7.25;
        if packed_tool || (high_entropy && (pe.imported_symbol_count < 6 || pe.has_rwx_section)) {
            let packer = if pe.detected_packers.is_empty() {
                "unknown protector".to_string()
            } else {
                pe.detected_packers.join(", ")
            };
            let summary = format!(
                "Heavily packed / obfuscated executable: section entropy reaches {:.2} \
                 bits/byte and the import table is reduced to {} symbols (packer: {}). \
                 Packers hide a program's inner workings — legitimate software can be \
                 packed too, but without an Authenticode signature this binary cannot \
                 be audited. Inspect it before running.",
                pe.max_section_entropy, pe.imported_symbol_count, packer
            );
            return (ThreatVerdict::SuspiciousPacked, summary);
        }
    }

    // ---- Profile 1 / fully clean -----------------------------------------
    let toolchain_desc = if flags.p1_toolchains.is_empty() {
        None
    } else {
        Some(flags.p1_toolchains.join(", "))
    };

    match (input.pe, toolchain_desc) {
        (Some(pe), Some(tc)) if !pe.authenticode_signed => (
            ThreatVerdict::CleanOpenSource,
            format!(
                "Open-source / indie software footprint ({tc}). The binary is unsigned, \
                 but no malicious behaviors were found: no credential access, no \
                 outbound exfiltration, no stealth or injection techniques, and no \
                 ransomware/RAT/miner indicators. Unsigned open-source builds are \
                 normal — safe to run."
            ),
        ),
        (Some(pe), None) if !pe.authenticode_signed => (
            ThreatVerdict::CleanOpenSource,
            "No malicious indicators found. The binary is unsigned and carries no \
             toolchain or behavioral markers of any threat profile — ordinary, \
             auditable code."
                .to_string(),
        ),
        (Some(pe), toolchain) => {
            let _ = toolchain;
            (
                ThreatVerdict::Clean,
                format!(
                    "No malicious indicators found. Authenticode signature present{signer}; \
                     imports, section entropy, and behavior profile analysis are all benign \
                     ({} imported symbols).",
                    pe.imported_symbol_count
                ),
            )
        }
        (None, Some(tc)) => (
            ThreatVerdict::CleanOpenSource,
            format!(
                "Open-source / indie software footprint ({tc}). No malicious behaviors, \
                 no credential access, no outbound exfiltration, and no stealth techniques \
                 were found. Safe to run."
            ),
        ),
        (None, None) => (
            ThreatVerdict::Clean,
            "No malicious indicators found: no credential access, no injection or \
             stealth techniques, no ransomware/RAT/miner patterns, and no license-bypass \
             or system-tampering behaviors."
                .to_string(),
        ),
    }
}

/// Run the complete 4-profile matrix over a matched behavior set.
pub fn evaluate(input: &EvalInput<'_>) -> EvalOutput {
    let flags = input.classify();
    let (verdict, exact_cause_summary) = build_summary(&flags, input);

    let mut matched_profiles = Vec::new();
    if input.eicar {
        matched_profiles.push(BehavioralProfile::MaliciousThreat(
            MalwareCategory::EicarTestSignature,
        ));
    }
    if flags.stealer {
        matched_profiles.push(BehavioralProfile::MaliciousThreat(
            MalwareCategory::InfoStealer,
        ));
    }
    if flags.ransomware {
        matched_profiles.push(BehavioralProfile::MaliciousThreat(
            MalwareCategory::Ransomware,
        ));
    }
    if flags.rat {
        matched_profiles.push(BehavioralProfile::MaliciousThreat(
            MalwareCategory::RatBackdoorLoader,
        ));
    }
    if flags.miner {
        matched_profiles.push(BehavioralProfile::MaliciousThreat(
            MalwareCategory::Cryptominer,
        ));
    }
    if !flags.p2.is_empty() {
        matched_profiles.push(BehavioralProfile::LicenseBypass);
    }
    if !flags.p3.is_empty() {
        matched_profiles.push(BehavioralProfile::SystemOptimizer);
    }
    if !flags.p1_toolchains.is_empty() {
        matched_profiles.push(BehavioralProfile::OpenSourceDeveloper);
    }

    EvalOutput {
        verdict,
        exact_cause_summary,
        matched_profiles,
    }
}
