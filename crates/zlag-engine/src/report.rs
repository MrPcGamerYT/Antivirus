use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;

/// Primary explainable verdict produced by ZLAGShield's True-Cause Matrix.
/// Separates developer/user intent from underlying system capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ThreatVerdict {
    /// Verified digitally signed or completely benign software.
    Clean,
    /// Unsigned software built with known open-source / indie toolchains (Rust, Go, PyInstaller, .NET, Electron, AutoHotkey) with zero malicious indicators.
    CleanOpenSource,
    /// Local license bypass, crack, keygen, or patcher with NO data theft, spyware, or backdoor.
    NoticeUnlicensedApp,
    /// Legitimate Windows Registry / Service / Telemetry tweaker or PC optimizer with NO malicious behavior.
    NoticeSystemOptimizer,
    /// Heavily encrypted or obfuscated executable concealing its Import Address Table.
    SuspiciousPacked,
    /// Confirmed malware (Info-Stealer, Ransomware, RAT/Backdoor, Cryptominer, EICAR, or Trojanized Crack/Optimizer).
    MaliciousThreat,
}

pub type Verdict = ThreatVerdict;

impl ThreatVerdict {
    pub fn is_threat(self) -> bool {
        matches!(self, ThreatVerdict::MaliciousThreat)
    }

    pub fn is_notice(self) -> bool {
        matches!(
            self,
            ThreatVerdict::NoticeUnlicensedApp
                | ThreatVerdict::NoticeSystemOptimizer
                | ThreatVerdict::SuspiciousPacked
        )
    }

    pub fn is_safe(self) -> bool {
        matches!(self, ThreatVerdict::Clean | ThreatVerdict::CleanOpenSource)
    }

    pub fn label(self) -> &'static str {
        match self {
            ThreatVerdict::Clean => "CLEAN (Verified / Benign)",
            ThreatVerdict::CleanOpenSource => "CLEAN (Open-Source / Unsigned Indie App)",
            ThreatVerdict::NoticeUnlicensedApp => "NOTICE: Unlicensed App / Patcher (Not a Virus)",
            ThreatVerdict::NoticeSystemOptimizer => {
                "NOTICE: System & Registry Optimizer (Not a Virus)"
            }
            ThreatVerdict::SuspiciousPacked => "SUSPICIOUS: Heavily Packed / Encrypted Binary",
            ThreatVerdict::MaliciousThreat => "MALICIOUS THREAT (Critical Security Risk)",
        }
    }
}

impl fmt::Display for ThreatVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BehavioralProfile {
    /// Profile 1: Open-Source / Developer Footprint
    OpenSourceDeveloper,
    /// Profile 2: License Bypass / Unlicensed App / Patcher
    LicenseBypass,
    /// Profile 3: System & Registry Optimizer / Tweaker
    SystemOptimizer,
    /// Profile 4: True Malicious Threats
    MaliciousThreat(MalwareCategory),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MalwareCategory {
    InfoStealer,
    Ransomware,
    RatBackdoorLoader,
    Cryptominer,
    EicarTestSignature,
}

impl fmt::Display for MalwareCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MalwareCategory::InfoStealer => write!(f, "Credential & Info-Stealer"),
            MalwareCategory::Ransomware => write!(f, "Ransomware / Shadow-Copy Wiper"),
            MalwareCategory::RatBackdoorLoader => write!(f, "RAT / Process Hollowing Loader"),
            MalwareCategory::Cryptominer => write!(f, "Hidden Cryptominer"),
            MalwareCategory::EicarTestSignature => write!(f, "EICAR Antivirus Test Payload"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileFormat {
    Pe32,
    Pe64,
    Script(String),
    RawBinary,
}

impl fmt::Display for FileFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FileFormat::Pe32 => write!(f, "Windows PE32 (x86)"),
            FileFormat::Pe64 => write!(f, "Windows PE32+ (x86_64)"),
            FileFormat::Script(ext) => write!(f, "Script ({ext})"),
            FileFormat::RawBinary => write!(f, "Binary / Data"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RichHeaderEntry {
    pub product_id: u16,
    pub build_id: u16,
    pub use_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeSectionReport {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub is_rwx: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeMetadata {
    pub is_64bit: bool,
    pub is_dll: bool,
    pub entry_point: u64,
    pub image_base: u64,
    pub authenticode_signed: bool,
    pub signer_subject: Option<String>,
    pub certificate_size: u32,
    pub rich_header_present: bool,
    pub rich_header_checksum: Option<u32>,
    pub rich_entries: Vec<RichHeaderEntry>,
    pub imported_dll_count: usize,
    pub imported_symbol_count: usize,
    pub notable_imports: Vec<String>,
    pub detected_toolchains: Vec<String>,
    pub detected_packers: Vec<String>,
    pub max_section_entropy: f64,
    pub has_rwx_section: bool,
    pub sections: Vec<PeSectionReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptMetadata {
    pub script_type: String,
    pub decoded_base64_layers: usize,
    pub deobfuscated_fragments: usize,
    pub unpacked_preview: Option<String>,
}

/// Complete explainable scan output returned by `zlag-engine` and cached by `zlag-cache`.
/// Per-entry verdict inside an archive (X-Ray breakdown), e.g.
/// `bundle.zip -> crack.exe [NoticeUnlicensedApp]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveEntryReport {
    pub name: String,
    pub size_bytes: u64,
    pub compressed_size: u64,
    pub verdict: ThreatVerdict,
    pub cause: String,
    pub unlocked_with: Option<String>,
}

/// Full in-memory archive X-Ray result attached to a [`ScanReport`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveReport {
    /// `zip` | `tar.gz` | `tar` | `gzip` | `7z` | `rar`
    pub format: String,
    pub entries: Vec<ArchiveEntryReport>,
    pub encrypted_entries: usize,
    pub total_uncompressed_bytes: u64,
    pub bomb_detected: bool,
    pub passwords_tried: usize,
    pub auto_unlocked_with: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub target_path: Option<PathBuf>,
    pub file_size: u64,
    pub blake3_hash: String,
    pub file_format: FileFormat,
    pub verdict: ThreatVerdict,
    pub exact_cause_summary: String,
    pub detected_behaviors: Vec<String>,
    pub matched_profiles: Vec<BehavioralProfile>,
    pub network_indicators: Vec<String>,
    pub pe_metadata: Option<PeMetadata>,
    pub script_metadata: Option<ScriptMetadata>,
    /// In-memory archive X-Ray breakdown (ZIP/gzip/tar/7z/RAR only).
    pub archive_metadata: Option<ArchiveReport>,
    pub scan_duration_microseconds: u64,
    pub served_from_cache: bool,
}
