//! In-memory archive X-Ray: ZIP, gzip/.tar.gz, plain tar, 7z and RAR —
//! scanned entirely in RAM, never extracting to disk.
//!
//! Features:
//! * **Anti-zip-bomb shield** — abnormal `uncompressed/compressed` ratios
//!   (>100× when >50 MB) are flagged *before* any entry is expanded, plus
//!   a hard per-entry/total inflation cap while inflating.
//! * **Encrypted archive auto-unlocker** — ZipCrypto archives are decrypted
//!   by trying the common malware-distributor password list.
//! * **Per-entry explainable breakdown** — every inner file is run through
//!   the full engine and reported with its own verdict and exact cause.

use crate::inflate::{deflate_literals, inflate, InflError};
use crate::report::{ArchiveEntryReport, ArchiveReport, ThreatVerdict};
use std::path::PathBuf;

/// Worst verdict across a set (rank order matches `zray_engine::worst_verdict`).
fn worst_of<'a>(verdicts: impl IntoIterator<Item = &'a ThreatVerdict>) -> Option<ThreatVerdict> {
    let mut worst: Option<ThreatVerdict> = None;
    for v in verdicts {
        let rank = |v: ThreatVerdict| match v {
            ThreatVerdict::MaliciousThreat => 5,
            ThreatVerdict::SuspiciousPacked => 4,
            ThreatVerdict::NoticeUnlicensedApp | ThreatVerdict::NoticeSystemOptimizer => 3,
            ThreatVerdict::CleanOpenSource => 2,
            ThreatVerdict::Clean => 1,
        };
        if worst.map(|w| rank(*v) > rank(w)).unwrap_or(true) {
            worst = Some(*v);
        }
    }
    worst
}

/// Passwords commonly used by malware distributors on "password protected"
/// sample drops. Tried in order against ZipCrypto archives.
pub const COMMON_PASSWORDS: &[&str] = &[
    "infected", "1234", "123456", "password", "pass", "virus", "patch", "crack", "2025", "2026",
];

const MAX_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;
const MAX_ENTRIES: usize = 512;
const MAX_ENTRY_INFLATE: usize = 32 * 1024 * 1024;
const MAX_TOTAL_INFLATE: usize = 128 * 1024 * 1024;
const BOMB_MIN_UNCOMPRESSED: u64 = 50 * 1024 * 1024;
const BOMB_RATIO: f64 = 100.0;

/// Outcome of an archive X-Ray pass.
pub struct ArchiveScan {
    pub verdict: ThreatVerdict,
    pub cause: String,
    pub report: ArchiveReport,
}

/// Detect the archive format from magic bytes (and optional extension).
pub fn detect_format(bytes: &[u8], path: Option<&std::path::Path>) -> Option<&'static str> {
    if bytes.len() >= 4 && &bytes[..4] == b"PK\x03\x04" {
        return Some("zip");
    }
    if bytes.len() >= 4 && &bytes[..4] == b"PK\x05\x06" {
        return Some("zip"); // empty archive
    }
    if bytes.len() >= 6 && &bytes[..6] == b"7z\xBC\xAF'\x1C" {
        return Some("7z");
    }
    if bytes.len() >= 6 && &bytes[..6] == b"Rar!\x1A\x07" {
        return Some("rar");
    }
    if bytes.len() >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B {
        return Some("gzip");
    }
    // tar: "ustar" magic at offset 257, or .tar/.tgz extension with
    // plausible 512-byte block structure.
    if bytes.len() >= 263 && &bytes[257..262] == b"ustar" {
        return Some("tar");
    }
    if let Some(p) = path {
        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            match ext.to_ascii_lowercase().as_str() {
                "tar" if bytes.len() >= 512 => return Some("tar"),
                "tgz" | "gz" => return Some("gzip"),
                "zip" => return Some("zip"),
                "7z" => return Some("7z"),
                "rar" => return Some("rar"),
                _ => {}
            }
        }
    }
    None
}

fn is_bomb(uncompressed: u64, compressed: u64) -> bool {
    if uncompressed < BOMB_MIN_UNCOMPRESSED {
        return false;
    }
    if compressed == 0 {
        return true;
    }
    (uncompressed as f64) / (compressed as f64) > BOMB_RATIO
}

fn mb(v: u64) -> f64 {
    v as f64 / (1024.0 * 1024.0)
}

fn entry_report(
    name: &str,
    size: u64,
    compressed: u64,
    verdict: ThreatVerdict,
    cause: String,
    unlocked_with: Option<String>,
) -> ArchiveEntryReport {
    ArchiveEntryReport {
        name: name.to_string(),
        size_bytes: size,
        compressed_size: compressed,
        verdict,
        cause,
        unlocked_with,
    }
}

/// Run the X-Ray. Returns `None` when `bytes` is not an archive.
pub fn scan_archive(
    archive_name: &str,
    bytes: &[u8],
    path: Option<&std::path::Path>,
) -> Option<ArchiveScan> {
    let format = detect_format(bytes, path)?;
    if bytes.len() > MAX_ARCHIVE_BYTES {
        let cause = format!(
            "Archive X-Ray skipped: {archive_name} is {} MB, over the {} MB in-memory \
             budget. Raw stream was still pattern-scanned.",
            mb(bytes.len() as u64),
            mb(MAX_ARCHIVE_BYTES as u64)
        );
        return Some(ArchiveScan {
            verdict: ThreatVerdict::Clean,
            cause,
            report: ArchiveReport {
                format: format.to_string(),
                entries: Vec::new(),
                encrypted_entries: 0,
                total_uncompressed_bytes: 0,
                bomb_detected: false,
                passwords_tried: 0,
                auto_unlocked_with: None,
            },
        });
    }

    match format {
        "zip" => scan_zip(archive_name, bytes),
        "gzip" => scan_gzip(archive_name, bytes),
        "tar" => scan_tar(archive_name, bytes),
        "7z" => scan_7z(archive_name, bytes),
        "rar" => scan_rar(archive_name, bytes),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// ZIP
// ---------------------------------------------------------------------------

struct ZipEntry {
    name: String,
    flags: u16,
    method: u16,
    compressed: u64,
    uncompressed: u64,
    mtime: u16,
    local_offset: u32,
}

fn u16le(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32le(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn find_eocd(bytes: &[u8]) -> Option<(usize, u16, u32, u32)> {
    // EOCD is at most 22 + 65535 (comment) bytes from the end.
    let scan_from = bytes.len().saturating_sub(22 + 65535);
    let mut i = bytes.len().saturating_sub(22);
    loop {
        if i < scan_from {
            return None;
        }
        if &bytes[i..i + 4] == b"PK\x05\x06" {
            let entries = u16le(bytes, i + 10)?;
            let cd_size = u32le(bytes, i + 12)?;
            let cd_off = u32le(bytes, i + 16)?;
            return Some((i, entries, cd_size, cd_off));
        }
        if i == 0 {
            return None;
        }
        i -= 1;
    }
}

fn parse_central_dir(bytes: &[u8], cd_off: u32, cd_size: u32, expected: u16) -> Vec<ZipEntry> {
    let mut entries = Vec::new();
    let start = cd_off as usize;
    let end = (cd_off as u64 + cd_size as u64).min(bytes.len() as u64) as usize;
    let mut pos = start;
    while pos + 46 <= end && entries.len() < MAX_ENTRIES {
        if &bytes[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let Some(flags) = u16le(bytes, pos + 8) else {
            break;
        };
        let Some(method) = u16le(bytes, pos + 10) else {
            break;
        };
        let Some(mtime) = u16le(bytes, pos + 12) else {
            break;
        };
        let Some(compressed) = u32le(bytes, pos + 20) else {
            break;
        };
        let Some(uncompressed) = u32le(bytes, pos + 24) else {
            break;
        };
        let Some(nlen) = u16le(bytes, pos + 28) else {
            break;
        };
        let Some(elen) = u16le(bytes, pos + 30) else {
            break;
        };
        let Some(clen) = u16le(bytes, pos + 32) else {
            break;
        };
        let Some(local_offset) = u32le(bytes, pos + 42) else {
            break;
        };
        let name_start = pos + 46;
        let name_end = name_start + nlen as usize;
        if name_end > end {
            break;
        }
        let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();
        entries.push(ZipEntry {
            name,
            flags,
            method,
            compressed: compressed as u64,
            uncompressed: uncompressed as u64,
            mtime,
            local_offset,
        });
        pos = name_end + elen as usize + clen as usize;
    }
    let _ = expected;
    entries
}

/// Standard CRC-32 (IEEE 802.3, reflected) — required by the ZipCrypto
/// key schedule and entry integrity checks.
fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

/// One step of the PKZIP stream cipher key schedule.
fn zipcrypto_update(keys: &mut [u32; 3], byte: u8) {
    keys[0] = crc32_update(keys[0], &[byte]);
    keys[1] = keys[1]
        .wrapping_add(keys[0] & 0xFF)
        .wrapping_mul(1_347_758_13)
        .wrapping_add(1);
    keys[2] = crc32_update(keys[2], &[(keys[1] >> 24) as u8]);
}

fn zipcrypto_decrypt_byte(keys: &[u32; 3]) -> u8 {
    let temp = (keys[2] | 2) as u16;
    (((temp.wrapping_mul(temp ^ 1)) >> 8) & 0xFF) as u8
}

fn zipcrypto_keys(password: &str) -> [u32; 3] {
    let mut keys = [0x1234_5678u32, 0x2345_6789, 0x5467_8912];
    for b in password.bytes() {
        zipcrypto_update(&mut keys, b);
    }
    keys
}

/// Encrypt with the PKZIP stream cipher (used by the simulator to *create*
/// encrypted test archives). The key schedule advances with each
/// **plaintext** byte.
pub fn zipcrypto_encrypt(password: &str, plain: &[u8]) -> Vec<u8> {
    let mut keys = zipcrypto_keys(password);
    let mut out = Vec::with_capacity(plain.len());
    for &p in plain {
        let c = p ^ zipcrypto_decrypt_byte(&keys);
        out.push(c);
        zipcrypto_update(&mut keys, p);
    }
    out
}

/// Decrypt a ZipCrypto stream. The key schedule advances with each
/// recovered **plaintext** byte.
pub fn zipcrypto_decrypt(password: &str, data: &[u8]) -> Vec<u8> {
    let mut keys = zipcrypto_keys(password);
    let mut out = Vec::with_capacity(data.len());
    for &c in data {
        let p = c ^ zipcrypto_decrypt_byte(&keys);
        out.push(p);
        zipcrypto_update(&mut keys, p);
    }
    out
}

struct ZipCryptoAttempt {
    content: Vec<u8>,
    password: String,
}

/// Entry verdict for content that could not be decrypted/expanded.
fn opaque_entry_verdict(encrypted: bool, reason: &str) -> (ThreatVerdict, String) {
    if encrypted {
        (
            ThreatVerdict::SuspiciousPacked,
            format!(
                "Encrypted archive entry — {reason}. Automatic analysis is blocked; \
                 re-scan after unlocking manually."
            ),
        )
    } else {
        (
            ThreatVerdict::SuspiciousPacked,
            format!("Archive entry could not be expanded — {reason}."),
        )
    }
}

fn scan_entry_content(
    archive_name: &str,
    entry_name: &str,
    content: &[u8],
) -> (ThreatVerdict, String) {
    let virtual_path = PathBuf::from(format!("{archive_name} -> {entry_name}"));
    let report = crate::scan_bytes_in_archive(Some(virtual_path), content);
    (report.verdict, report.exact_cause_summary)
}

fn scan_zip(archive_name: &str, bytes: &[u8]) -> Option<ArchiveScan> {
    let (_, entry_count, cd_size, cd_off) = find_eocd(bytes)?;
    let entries = parse_central_dir(bytes, cd_off, cd_size, entry_count);
    if entries.is_empty() {
        return Some(ArchiveScan {
            verdict: ThreatVerdict::Clean,
            cause: format!("Archive X-Ray ({archive_name}): valid ZIP with no entries."),
            report: ArchiveReport {
                format: "zip".into(),
                entries: Vec::new(),
                encrypted_entries: 0,
                total_uncompressed_bytes: 0,
                bomb_detected: false,
                passwords_tried: 0,
                auto_unlocked_with: None,
            },
        });
    }

    // ---- Anti-zip-bomb shield: header-based, BEFORE touching any data ----
    let mut total_unc = 0u64;
    let mut total_comp = 0u64;
    for e in &entries {
        total_unc += e.uncompressed;
        total_comp += e.compressed;
        if is_bomb(e.uncompressed, e.compressed) {
            let ratio = if e.compressed == 0 {
                f64::INFINITY
            } else {
                e.uncompressed as f64 / e.compressed as f64
            };
            let cause = format!(
                "Archive Decompression Bomb (Zip Bomb) detected: entry \"{}\" declares \
                 {:.1} MB uncompressed from {:.1} KB compressed ({:.0}x > {}x limit, \
                 > {} MB threshold). Expansion was aborted before a single byte was \
                 written to memory.",
                e.name,
                mb(e.uncompressed),
                e.compressed as f64 / 1024.0,
                ratio,
                BOMB_RATIO as u64,
                mb(BOMB_MIN_UNCOMPRESSED),
            );
            let mut report_entries = Vec::new();
            report_entries.push(entry_report(
                &e.name,
                e.uncompressed,
                e.compressed,
                ThreatVerdict::MaliciousThreat,
                cause.clone(),
                None,
            ));
            return Some(ArchiveScan {
                verdict: ThreatVerdict::MaliciousThreat,
                cause,
                report: ArchiveReport {
                    format: "zip".into(),
                    entries: report_entries,
                    encrypted_entries: 0,
                    total_uncompressed_bytes: total_unc,
                    bomb_detected: true,
                    passwords_tried: 0,
                    auto_unlocked_with: None,
                },
            });
        }
    }
    if is_bomb(total_unc, total_comp) {
        let cause = format!(
            "Archive Decompression Bomb (Zip Bomb) detected: the archive declares \
             {:.1} MB total uncompressed from {:.1} KB compressed ({:.0}x > {}x limit).",
            mb(total_unc),
            total_comp as f64 / 1024.0,
            total_unc as f64 / total_comp.max(1) as f64,
            BOMB_RATIO as u64,
        );
        return Some(ArchiveScan {
            verdict: ThreatVerdict::MaliciousThreat,
            cause,
            report: ArchiveReport {
                format: "zip".into(),
                entries: Vec::new(),
                encrypted_entries: 0,
                total_uncompressed_bytes: total_unc,
                bomb_detected: true,
                passwords_tried: 0,
                auto_unlocked_with: None,
            },
        });
    }

    // ---- Per-entry expansion + full engine scan (all in RAM) ------------
    let mut reports: Vec<ArchiveEntryReport> = Vec::new();
    let mut encrypted_entries = 0usize;
    let mut passwords_tried = 0usize;
    let mut auto_unlocked_with: Option<String> = None;
    let mut total_inflated = 0usize;

    for e in &entries {
        if reports.len() >= MAX_ENTRIES {
            break;
        }
        let encrypted = e.flags & 1 != 0;
        // Local header: signature(4) ver(2) flags(2) method(2) time(2) date(2)
        // crc(4) csize(4) usize(4) nlen(2) elen(2)
        let lho = e.local_offset as usize;
        if lho + 30 > bytes.len() || &bytes[lho..lho + 4] != b"PK\x03\x04" {
            reports.push(entry_report(
                &e.name,
                e.uncompressed,
                e.compressed,
                ThreatVerdict::SuspiciousPacked,
                "Local header missing or corrupt — entry skipped.".into(),
                None,
            ));
            continue;
        }
        let Some(local_nlen) = u16le(bytes, lho + 26) else {
            continue;
        };
        let Some(local_elen) = u16le(bytes, lho + 28) else {
            continue;
        };
        let Some(local_crc) = u32le(bytes, lho + 14) else {
            continue;
        };
        let data_off = lho + 30 + local_nlen as usize + local_elen as usize;
        let data_end = data_off + e.compressed as usize;
        if data_end > bytes.len() {
            reports.push(entry_report(
                &e.name,
                e.uncompressed,
                e.compressed,
                ThreatVerdict::SuspiciousPacked,
                "Entry data extends past end of archive — truncated/corrupt.".into(),
                None,
            ));
            continue;
        }
        let raw = &bytes[data_off..data_end];

        let expanded: Vec<u8> = if encrypted {
            encrypted_entries += 1;
            if e.method == 99 {
                // AES-encrypted (WinZip AE-x): needs PBKDF2+AES — out of
                // scope for the offline unlocker; report as opaque.
                let (v, c) = opaque_entry_verdict(
                    true,
                    "AES-256 encrypted (method 99), common passwords cannot be tried \
                     without a full AES key derivation",
                );
                reports.push(entry_report(
                    &e.name,
                    e.uncompressed,
                    e.compressed,
                    v,
                    c,
                    None,
                ));
                continue;
            }
            if raw.len() < 13 {
                let (v, c) = opaque_entry_verdict(true, "encryption header truncated");
                reports.push(entry_report(
                    &e.name,
                    e.uncompressed,
                    e.compressed,
                    v,
                    c,
                    None,
                ));
                continue;
            }
            passwords_tried += COMMON_PASSWORDS.len();
            let check = local_crc;
            let mut unlocked: Option<ZipCryptoAttempt> = None;
            for pwd in COMMON_PASSWORDS {
                let mut dec = zipcrypto_decrypt(pwd, raw);
                let last = dec[11];
                let expected = if e.flags & 0x08 != 0 {
                    ((e.mtime >> 8) & 0xFF) as u8
                } else {
                    ((check >> 24) & 0xFF) as u8
                };
                if last == expected {
                    let content = dec.split_off(12);
                    dec.clear();
                    unlocked = Some(ZipCryptoAttempt {
                        content,
                        password: pwd.to_string(),
                    });
                    break;
                }
            }
            let Some(attempt) = unlocked else {
                let (v, c) = opaque_entry_verdict(
                    true,
                    "ZipCrypto password not in the common distributor list",
                );
                reports.push(entry_report(
                    &e.name,
                    e.uncompressed,
                    e.compressed,
                    v,
                    c,
                    None,
                ));
                continue;
            };
            if auto_unlocked_with.is_none() {
                auto_unlocked_with = Some(attempt.password.clone());
            }
            let decrypted = attempt.content;
            let expanded = match e.method {
                0 => decrypted,
                8 => match inflate(
                    &decrypted,
                    MAX_ENTRY_INFLATE.min(MAX_TOTAL_INFLATE.saturating_sub(total_inflated)),
                ) {
                    Ok(v) => v,
                    Err(InflError::OutputLimit) => {
                        let cause = format!(
                            "Archive Decompression Bomb (Zip Bomb) detected: entry \"{}\" \
                             expanded past the {} MB per-entry inflation cap.",
                            e.name,
                            MAX_ENTRY_INFLATE / (1024 * 1024)
                        );
                        return Some(ArchiveScan {
                            verdict: ThreatVerdict::MaliciousThreat,
                            cause: cause.clone(),
                            report: ArchiveReport {
                                format: "zip".into(),
                                entries: vec![entry_report(
                                    &e.name,
                                    e.uncompressed,
                                    e.compressed,
                                    ThreatVerdict::MaliciousThreat,
                                    cause,
                                    auto_unlocked_with,
                                )],
                                encrypted_entries,
                                total_uncompressed_bytes: total_unc,
                                bomb_detected: true,
                                passwords_tried,
                                auto_unlocked_with: None,
                            },
                        });
                    }
                    Err(err) => {
                        let (v, c) = opaque_entry_verdict(false, &format!("deflate error: {err}"));
                        reports.push(entry_report(
                            &e.name,
                            e.uncompressed,
                            e.compressed,
                            v,
                            c,
                            auto_unlocked_with.clone(),
                        ));
                        continue;
                    }
                },
                _ => {
                    let (v, c) = opaque_entry_verdict(
                        true,
                        &format!("unsupported compression method {}", e.method),
                    );
                    reports.push(entry_report(
                        &e.name,
                        e.uncompressed,
                        e.compressed,
                        v,
                        c,
                        None,
                    ));
                    continue;
                }
            };
            expanded
        } else {
            match e.method {
                0 => raw.to_vec(),
                8 => {
                    let cap =
                        MAX_ENTRY_INFLATE.min(MAX_TOTAL_INFLATE.saturating_sub(total_inflated));
                    match inflate(raw, cap) {
                        Ok(v) => v,
                        Err(InflError::OutputLimit) => {
                            let cause = format!(
                                "Archive Decompression Bomb (Zip Bomb) detected: entry \"{}\" \
                                 expanded past the {} MB inflation cap while its declared \
                                 size was only {} bytes.",
                                e.name,
                                MAX_ENTRY_INFLATE / (1024 * 1024),
                                e.uncompressed
                            );
                            return Some(ArchiveScan {
                                verdict: ThreatVerdict::MaliciousThreat,
                                cause: cause.clone(),
                                report: ArchiveReport {
                                    format: "zip".into(),
                                    entries: vec![entry_report(
                                        &e.name,
                                        e.uncompressed,
                                        e.compressed,
                                        ThreatVerdict::MaliciousThreat,
                                        cause,
                                        None,
                                    )],
                                    encrypted_entries,
                                    total_uncompressed_bytes: total_unc,
                                    bomb_detected: true,
                                    passwords_tried,
                                    auto_unlocked_with: None,
                                },
                            });
                        }
                        Err(err) => {
                            let (v, c) =
                                opaque_entry_verdict(false, &format!("deflate error: {err}"));
                            reports.push(entry_report(
                                &e.name,
                                e.uncompressed,
                                e.compressed,
                                v,
                                c,
                                None,
                            ));
                            continue;
                        }
                    }
                }
                _ => {
                    let (v, c) = opaque_entry_verdict(
                        false,
                        &format!("unsupported compression method {}", e.method),
                    );
                    reports.push(entry_report(
                        &e.name,
                        e.uncompressed,
                        e.compressed,
                        v,
                        c,
                        None,
                    ));
                    continue;
                }
            }
        };

        total_inflated += expanded.len();
        let (verdict, cause) = scan_entry_content(archive_name, &e.name, &expanded);
        reports.push(entry_report(
            &e.name,
            e.uncompressed,
            e.compressed,
            verdict,
            cause,
            auto_unlocked_with.clone().filter(|_| encrypted),
        ));
    }

    finish_archive(
        "zip",
        reports,
        encrypted_entries,
        total_unc,
        passwords_tried,
        auto_unlocked_with,
    )
}

fn finish_archive(
    format: &str,
    reports: Vec<ArchiveEntryReport>,
    encrypted_entries: usize,
    total_unc: u64,
    passwords_tried: usize,
    auto_unlocked_with: Option<String>,
) -> Option<ArchiveScan> {
    let worst = worst_of(reports.iter().map(|r| &r.verdict));
    let verdict = worst.unwrap_or(ThreatVerdict::Clean);
    let mut cause = format!(
        "Archive X-Ray ({format}): {} entr{} analyzed in RAM{}.",
        reports.len(),
        if reports.len() == 1 { "y" } else { "ies" },
        match &auto_unlocked_with {
            Some(p) =>
                format!(", auto-unlocked with common password \"{p}\" ({passwords_tried} tried)"),
            None if encrypted_entries > 0 => {
                format!(
                    " ({encrypted_entries} encrypted entr{} left opaque)",
                    if encrypted_entries == 1 { "y" } else { "ies" }
                )
            }
            None => String::new(),
        }
    );
    let highlights: Vec<String> = reports
        .iter()
        .filter(|r| {
            r.verdict != ThreatVerdict::Clean && r.verdict != ThreatVerdict::CleanOpenSource
        })
        .take(8)
        .map(|r| format!("{} -> [{}] {}", r.name, r.verdict.label(), r.cause))
        .collect();
    if !highlights.is_empty() {
        cause.push(' ');
        cause.push_str(&highlights.join(" | "));
    } else {
        cause.push_str(" All entries verified benign.");
    }
    Some(ArchiveScan {
        verdict,
        cause,
        report: ArchiveReport {
            format: format.to_string(),
            entries: reports,
            encrypted_entries,
            total_uncompressed_bytes: total_unc,
            bomb_detected: false,
            passwords_tried,
            auto_unlocked_with,
        },
    })
}

// ---------------------------------------------------------------------------
// gzip / tar.gz
// ---------------------------------------------------------------------------

fn gzip_payload_offset(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 10 || bytes[0] != 0x1F || bytes[1] != 0x8B || bytes[2] != 8 {
        return None;
    }
    let flg = bytes[3];
    let mut pos = 10usize;
    if flg & 0x04 != 0 {
        // FEXTRA
        let xlen = u16le(bytes, pos)? as usize;
        pos += 2 + xlen;
    }
    if flg & 0x08 != 0 {
        // FNAME (NUL-terminated)
        while pos < bytes.len() && bytes[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flg & 0x10 != 0 {
        // FCOMMENT
        while pos < bytes.len() && bytes[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flg & 0x02 != 0 {
        pos += 2; // FHCRC
    }
    if pos >= bytes.len() {
        return None;
    }
    Some(pos)
}

fn gzip_bomb_scan(archive_name: &str) -> ArchiveScan {
    let cause = format!(
        "Archive Decompression Bomb (Zip Bomb) detected: {archive_name} inflates past          the {} MB in-memory cap (classic gzip/zip bomb ratio). Expansion aborted.",
        MAX_TOTAL_INFLATE / (1024 * 1024)
    );
    ArchiveScan {
        verdict: ThreatVerdict::MaliciousThreat,
        cause: cause.clone(),
        report: ArchiveReport {
            format: "gzip".into(),
            entries: vec![entry_report(
                "gzip-member",
                u64::MAX,
                0,
                ThreatVerdict::MaliciousThreat,
                cause,
                None,
            )],
            encrypted_entries: 0,
            total_uncompressed_bytes: 0,
            bomb_detected: true,
            passwords_tried: 0,
            auto_unlocked_with: None,
        },
    }
}

fn scan_gzip(archive_name: &str, bytes: &[u8]) -> Option<ArchiveScan> {
    let payload_off = gzip_payload_offset(bytes)?;
    let inflated = match inflate(&bytes[payload_off..], MAX_TOTAL_INFLATE) {
        Ok(v) => v,
        Err(InflError::OutputLimit) => return Some(gzip_bomb_scan(archive_name)),
        Err(_) => return None,
    };
    // .tar.gz: unpacked payload is a tar stream.
    if inflated.len() >= 512
        && (&inflated[257..262.min(inflated.len())] == b"ustar" || looks_like_tar(&inflated))
    {
        let mut scan = scan_tar(archive_name, &inflated)?;
        scan.report.format = "tar.gz".into();
        scan.cause = scan
            .cause
            .replace("Archive X-Ray (tar)", "Archive X-Ray (tar.gz)");
        return Some(scan);
    }
    // Single-file gzip: scan the inflated member directly.
    let (verdict, cause) = scan_entry_content(archive_name, "gzip-member", &inflated);
    let reports = vec![entry_report(
        "gzip-member",
        inflated.len() as u64,
        bytes.len() as u64,
        verdict,
        cause.clone(),
        None,
    )];
    Some(ArchiveScan {
        verdict,
        cause: format!("Archive X-Ray (gzip): single member inflated in RAM. {cause}"),
        report: ArchiveReport {
            format: "gzip".into(),
            entries: reports,
            encrypted_entries: 0,
            total_uncompressed_bytes: inflated.len() as u64,
            bomb_detected: false,
            passwords_tried: 0,
            auto_unlocked_with: None,
        },
    })
}

// ---------------------------------------------------------------------------
// tar
// ---------------------------------------------------------------------------

fn looks_like_tar(data: &[u8]) -> bool {
    if data.len() < 512 {
        return false;
    }
    // A tar member name is NUL-padded printable ASCII; size field octal.
    let name = &data[0..100];
    let name_ok = name[0] != 0
        && name
            .iter()
            .take(100)
            .all(|&b| b == 0 || (0x20..=0x7E).contains(&b));
    let size_field = &data[124..136];
    let size_ok = size_field
        .iter()
        .all(|&b| b == 0 || b == b' ' || (b'0'..=b'7').contains(&b) || b == b'\n');
    name_ok && size_ok
}

fn octal(field: &[u8]) -> u64 {
    let s: String = field
        .iter()
        .take_while(|&&b| b != 0 && b != b' ' && b != b'\n')
        .map(|&b| b as char)
        .collect();
    u64::from_str_radix(s.trim(), 8).unwrap_or(0)
}

fn scan_tar(archive_name: &str, data: &[u8]) -> Option<ArchiveScan> {
    let mut reports = Vec::new();
    let mut total_unc = 0u64;
    let mut off = 0usize;
    while off + 512 <= data.len() && reports.len() < MAX_ENTRIES {
        let block = &data[off..off + 512];
        if block.iter().all(|&b| b == 0) {
            break;
        }
        // name[0..100], size[124..136], typeflag[156], prefix[345..500]
        let raw_name = &block[0..100];
        let name_len = raw_name.iter().position(|&b| b == 0).unwrap_or(100);
        let mut name = String::from_utf8_lossy(&raw_name[..name_len]).into_owned();
        if name.is_empty() {
            break;
        }
        if &block[257..262] == b"ustar" {
            let prefix = &block[345..500];
            let p_len = prefix.iter().position(|&b| b == 0).unwrap_or(100);
            if p_len > 0 {
                let p = String::from_utf8_lossy(&prefix[..p_len]);
                name = format!("{p}/{name}");
            }
        }
        let size = octal(&block[124..136]);
        let typeflag = block[156];
        let content_off = off + 512;
        let content_end = (content_off as u64 + size).min(data.len() as u64) as usize;

        if matches!(typeflag, 0 | b'0') && size > 0 && content_off <= data.len() {
            total_unc += size;
            let content = &data[content_off..content_end];
            let (verdict, cause) = scan_entry_content(archive_name, &name, content);
            reports.push(entry_report(&name, size, size, verdict, cause, None));
        }
        let advance = 512 + ((size as usize + 511) / 512) * 512;
        if advance < 512 {
            break;
        }
        off += advance;
    }
    finish_archive("tar", reports, 0, total_unc, 0, None)
}

// ---------------------------------------------------------------------------
// 7z — signature + header/stream inspection (no full LZMA decode offline)
// ---------------------------------------------------------------------------

fn scan_7z(archive_name: &str, bytes: &[u8]) -> Option<ArchiveScan> {
    if bytes.len() < 32 {
        return None;
    }
    // Start header: sig(6) ver(2) crc(4) next_off(8) next_size(8) next_crc(4)
    let next_off = u64::from_le_bytes(bytes[12..20].try_into().ok()?) as usize;
    let next_size = u64::from_le_bytes(bytes[20..28].try_into().ok()?) as usize;
    let next_start = 32usize.checked_add(next_off)?;
    let header = if next_size > 0 && next_start + next_size <= bytes.len() {
        &bytes[next_start..next_start + next_size]
    } else {
        &[]
    };

    // AES-256+SHA-256 coder id = 06 F1 07 01 (present when encrypted).
    let aes_id = [0x06u8, 0xF1, 0x07, 0x01];
    let encrypted = header.windows(4).any(|w| w == aes_id) || header.first() == Some(&0x17); // kEncodedHeader (compressed/encrypted)

    let (verdict, cause) = scan_entry_content(archive_name, "7z-container", bytes);
    let entry_cause = if encrypted {
        format!(
            "{cause} NOTE: this 7z container is encrypted (AES-256) — content inspection \
             is limited to the outer stream; supply the password to a manual unpack for \
             full analysis."
        )
    } else {
        cause
    };
    let entry_verdict = if encrypted && verdict == ThreatVerdict::Clean {
        ThreatVerdict::SuspiciousPacked
    } else {
        verdict
    };
    let reports = vec![entry_report(
        "7z-container (header & stream inspection)",
        bytes.len() as u64,
        bytes.len() as u64,
        entry_verdict,
        entry_cause.clone(),
        None,
    )];
    Some(ArchiveScan {
        verdict: entry_verdict,
        cause: format!("Archive X-Ray (7z): {entry_cause}"),
        report: ArchiveReport {
            format: "7z".into(),
            entries: reports,
            encrypted_entries: if encrypted { 1 } else { 0 },
            total_uncompressed_bytes: 0,
            bomb_detected: false,
            passwords_tried: 0,
            auto_unlocked_with: None,
        },
    })
}

// ---------------------------------------------------------------------------
// RAR (RAR4 full header walk; RAR5 best-effort with raw fallback)
// ---------------------------------------------------------------------------

fn read_vint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *data.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

fn scan_rar(archive_name: &str, bytes: &[u8]) -> Option<ArchiveScan> {
    if bytes.starts_with(b"Rar!\x1A\x07\x01\x00") {
        return scan_rar5(archive_name, bytes);
    }
    if !bytes.starts_with(b"Rar!\x1A\x07\x00") {
        return None;
    }
    // RAR4: walk base headers from offset 7 (after marker block).
    let mut pos = 7usize;
    let mut reports = Vec::new();
    let mut encrypted_entries = 0usize;
    let mut total_unc = 0u64;
    while pos + 7 <= bytes.len() && reports.len() < MAX_ENTRIES {
        let head_crc = u16le(bytes, pos)?;
        let head_type = bytes[pos + 2];
        let head_flags = u16le(bytes, pos + 3)?;
        let head_size = u16le(bytes, pos + 5)? as usize;
        let _ = head_crc;
        if head_size < 7 || pos + head_size > bytes.len() {
            break;
        }
        if head_type == 0x7B {
            break; // end of archive
        }
        if head_type == 0x74 {
            // File header (RAR3 layout after the 7-byte base):
            // PACK(4) UNP(4) [HIGH_PACK(4) HIGH_UNP(4) if LHD_LARGE]
            // HOST(1) CRC(4) FTIME(4) UNP_VER(1) METHOD(1) NAME_SIZE(2)
            // ATTR(4) NAME...
            let base = pos + 7;
            let large = head_flags & 0x100 != 0;
            let shift = if large { 8 } else { 0 };
            let pack_size = u32le(bytes, base)? as u64;
            let mut unp_size = u32le(bytes, base + 4)? as u64;
            if large {
                let high_unp = u32le(bytes, base + 12)? as u64;
                unp_size |= high_unp << 32;
            }
            let method = *bytes.get(base + 18 + shift)?;
            let name_size = u16le(bytes, base + 19 + shift)? as usize;
            let name_off = base + 25 + shift;
            let name_end = name_off + name_size;
            if name_end > bytes.len() {
                break;
            }
            let name = String::from_utf8_lossy(&bytes[name_off..name_end]).into_owned();
            let encrypted = head_flags & 0x04 != 0; // FHD_PASSWORD
            total_unc += unp_size;
            let content_off = name_end;
            if encrypted {
                encrypted_entries += 1;
                let (v, c) = opaque_entry_verdict(
                    true,
                    "RAR password protection (AES/SHA key schedule — cannot be tried \
                     offline with the ZipCrypto password list)",
                );
                reports.push(entry_report(&name, unp_size, pack_size, v, c, None));
            } else if method == 0x30 {
                // Stored
                let end = (content_off as u64 + pack_size).min(bytes.len() as u64) as usize;
                let content = &bytes[content_off..end];
                let (verdict, cause) = scan_entry_content(archive_name, &name, content);
                reports.push(entry_report(
                    &name, unp_size, pack_size, verdict, cause, None,
                ));
            } else {
                // Proprietary compressed method: header inspection only.
                let (v, c) = opaque_entry_verdict(
                    false,
                    "proprietary RAR compression — header & name inspected, stream not expanded",
                );
                reports.push(entry_report(&name, unp_size, pack_size, v, c, None));
            }
            // File block data follows the header; pack_size is the data size.
            pos += head_size + pack_size as usize;
            continue;
        }
        let mut advance = head_size;
        if head_flags & 0x8000 != 0 {
            // LONG_BLOCK: ADD_SIZE at offset 7
            let add = u32le(bytes, pos + 7).unwrap_or(0) as usize;
            advance += add;
        }
        if advance == 0 {
            break;
        }
        pos += advance;
    }
    finish_archive("rar", reports, encrypted_entries, total_unc, 0, None)
}

fn scan_rar5(archive_name: &str, bytes: &[u8]) -> Option<ArchiveScan> {
    // RAR5: marker(8) then CRC32(4) + varint-sized headers.
    let mut pos = 8usize;
    let mut reports = Vec::new();
    let mut encrypted_entries = 0usize;
    let mut total_unc = 0u64;
    while pos + 5 <= bytes.len() && reports.len() < MAX_ENTRIES {
        pos += 4; // header CRC32 (not verified — stream inspection)
        let hsize = read_vint(bytes, &mut pos)? as usize;
        let hstart = pos;
        let hend = hstart + hsize;
        if hend > bytes.len() {
            break;
        }
        let htype = read_vint(bytes, &mut pos)?;
        let hflags = read_vint(bytes, &mut pos)?;
        if hflags & 0x0001 != 0 {
            let _extra = read_vint(bytes, &mut pos)?; // extra area size
        }
        let data_size = if hflags & 0x0002 != 0 {
            read_vint(bytes, &mut pos)?
        } else {
            0
        };
        match htype {
            1 => {
                // archive header
                pos = hend;
                if data_size > 0 {
                    pos += data_size as usize;
                }
            }
            2 => {
                // file header
                let file_flags = read_vint(bytes, &mut pos)?;
                let unp_size = read_vint(bytes, &mut pos)?;
                let _attr = read_vint(bytes, &mut pos)?;
                if file_flags & 0x0002 != 0 {
                    let _mdata = read_vint(bytes, &mut pos)?;
                }
                let _comp = read_vint(bytes, &mut pos)?;
                let _host = read_vint(bytes, &mut pos)?;
                let name_len = read_vint(bytes, &mut pos)? as usize;
                if pos + name_len > bytes.len() {
                    break;
                }
                let raw = &bytes[pos..pos + name_len];
                let name = String::from_utf8_lossy(raw).into_owned();
                // Look for an encryption extra record (id 0x01) before header end.
                let extra_area = &bytes[pos + name_len..hend];
                let encrypted = extra_area
                    .windows(2)
                    .any(|w| w[0] == 0x01 && (w[1] & 0x80 == 0));
                total_unc += unp_size;
                if encrypted {
                    encrypted_entries += 1;
                    let (v, c) = opaque_entry_verdict(
                        true,
                        "RAR5 AES encryption — cannot be unlocked offline",
                    );
                    reports.push(entry_report(&name, unp_size, data_size, v, c, None));
                } else if data_size > 0 {
                    let start = hend;
                    let end = (start as u64 + data_size).min(bytes.len() as u64) as usize;
                    let content = &bytes[start..end];
                    let (verdict, cause) = scan_entry_content(archive_name, &name, content);
                    reports.push(entry_report(
                        &name, unp_size, data_size, verdict, cause, None,
                    ));
                }
                pos = hend;
                if data_size > 0 {
                    pos += data_size as usize;
                }
            }
            5 => break, // end of archive
            _ => {
                pos = hend;
                if data_size > 0 {
                    pos += data_size as usize;
                }
            }
        }
    }
    if reports.is_empty() {
        // Structural walk failed — fall back to whole-stream inspection.
        let (verdict, cause) = scan_entry_content(archive_name, "rar5-stream", bytes);
        let reports = vec![entry_report(
            "rar5-stream (signature inspection)",
            bytes.len() as u64,
            bytes.len() as u64,
            verdict,
            cause.clone(),
            None,
        )];
        return Some(ArchiveScan {
            verdict,
            cause: format!("Archive X-Ray (rar5): {cause}"),
            report: ArchiveReport {
                format: "rar".into(),
                entries: reports,
                encrypted_entries: 0,
                total_uncompressed_bytes: 0,
                bomb_detected: false,
                passwords_tried: 0,
                auto_unlocked_with: None,
            },
        });
    }
    finish_archive("rar", reports, encrypted_entries, total_unc, 0, None)
}

// ---------------------------------------------------------------------------
// Test-support builders (also used by `sim` for `zray test-verdicts`)
// ---------------------------------------------------------------------------

/// Build a ZIP around (name, content) pairs using the stored method.
pub fn build_zip_store(entries: &[(&str, &[u8])]) -> Vec<u8> {
    build_zip_with(entries, &[])
}

/// Build a ZIP where `encrypted` names get ZipCrypto encryption with
/// `password` (stored method).
pub fn build_zip_with(entries: &[(&str, &[u8])], encrypted: &[(&str, &str)]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    let mut count = 0u16;
    for (name, content) in entries {
        let name_b = name.as_bytes();
        let is_enc = encrypted.iter().any(|(n, _)| n == name);
        let (payload, flags, crc) = if is_enc {
            let pwd = encrypted
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, p)| *p)
                .unwrap_or("infected");
            let crc = crc32_update(0xFFFF_FFFF, content) ^ 0xFFFF_FFFF;
            //12-byte header: 11 filler + check byte (high CRC byte), all
            // encrypted with the key schedule.
            let mut header = vec![0x5Au8; 12];
            header[11] = ((crc >> 24) & 0xFF) as u8;
            let mut stream = header;
            stream.extend_from_slice(content);
            (zipcrypto_encrypt(pwd, &stream), 0x0001u16, crc)
        } else {
            (
                content.to_vec(),
                0u16,
                crc32_update(0xFFFF_FFFF, content) ^ 0xFFFF_FFFF,
            )
        };
        let method = 0u16; // stored
        let offset = out.len() as u32;
        // Local file header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mtime
        out.extend_from_slice(&0u16.to_le_bytes()); // mdate
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_b);
        out.extend_from_slice(&payload);

        // Central directory record
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // mtime
        central.extend_from_slice(&0u16.to_le_bytes()); // mdate
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(content.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&0u16.to_le_bytes()); // int attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // ext attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_b);
        count += 1;
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    let cd_size = out.len() as u32 - cd_offset;
    // EOCD
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Build a ZIP whose central directory *declares* a huge entry (the
/// header-based zip-bomb shield fires before any expansion).
pub fn build_zip_bomb() -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let payload = deflate_literals(&[0u8; 4096]);
    let declared_unc: u32 = 200 * 1024 * 1024; // 200 MB
    let declared_comp = payload.len().max(1_000) as u32; // ~1 KB -> ratio ≫ 100
    let name = b"payload.bin";
    let offset = out.len() as u32;
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes()); // deflate
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // crc (unchecked: bomb fires first)
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&declared_unc.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(&payload);
    // Pad compressed data so `comp` matches the declared size closely enough
    // that the ratio is computed from the DECLARED sizes (central dir).
    let cd_offset = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&declared_comp.to_le_bytes());
    out.extend_from_slice(&declared_unc.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(name);
    let cd_size = out.len() as u32 - cd_offset;
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Wrap raw bytes in a gzip container (header + fixed-Huffman deflate).
pub fn build_gzip(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1F, 0x8B, 0x08, 0x08]; // magic, CM, FNAME
    out.extend_from_slice(&0u32.to_le_bytes()); // mtime
    out.push(0x00); // XFL
    out.push(0x03); // OS = Unix
    out.extend_from_slice(name.as_bytes());
    out.push(0x00);
    out.extend_from_slice(&deflate_literals(data));
    let crc = crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF;
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::ThreatVerdict;

    #[test]
    fn stored_zip_roundtrip_scans_entries() {
        let zip = build_zip_store(&[
            ("readme.txt", b"hello world, nothing bad here"),
            ("evil.bat", b"@echo off\r\nslmgr /ipk KMS38\r\n"),
        ]);
        let scan = scan_archive("bundle.zip", &zip, None).expect("zip detected");
        assert_eq!(scan.report.format, "zip");
        assert_eq!(scan.report.entries.len(), 2);
        let readme = scan
            .report
            .entries
            .iter()
            .find(|e| e.name == "readme.txt")
            .expect("readme entry");
        assert!(
            matches!(
                readme.verdict,
                ThreatVerdict::Clean | ThreatVerdict::CleanOpenSource
            ),
            "readme should be clean, got {:?}",
            readme.verdict
        );
        let evil = scan
            .report
            .entries
            .iter()
            .find(|e| e.name == "evil.bat")
            .expect("evil entry");
        assert_eq!(evil.verdict, ThreatVerdict::NoticeUnlicensedApp);
        assert!(
            scan.verdict == ThreatVerdict::NoticeUnlicensedApp,
            "archive verdict is worst entry"
        );
        assert!(scan.cause.contains("evil.bat"));
    }

    #[test]
    fn zip_bomb_flagged_from_headers_before_expansion() {
        let bomb = build_zip_bomb();
        let scan = scan_archive("innocent.zip", &bomb, None).expect("zip detected");
        assert_eq!(scan.verdict, ThreatVerdict::MaliciousThreat);
        assert!(scan.report.bomb_detected);
        assert!(
            scan.cause.contains("Decompression Bomb"),
            "cause: {}",
            scan.cause
        );
        assert!(scan.cause.contains("payload.bin"));
    }

    #[test]
    fn encrypted_zip_auto_unlocked_with_common_password() {
        // Patcher content that only becomes visible after decryption.
        let content = b"@echo off\r\nKMSpico emulator / slmgr /ipk KMS38\r\n";
        let zip = build_zip_with(
            &[("activator.bat", content.as_slice())],
            &[("activator.bat", "infected")],
        );
        let scan = scan_archive("sample.zip", &zip, None).expect("zip detected");
        assert_eq!(scan.report.encrypted_entries, 1);
        assert_eq!(
            scan.report.auto_unlocked_with.as_deref(),
            Some("infected"),
            "should unlock with the common password"
        );
        let entry = &scan.report.entries[0];
        assert_eq!(entry.verdict, ThreatVerdict::NoticeUnlicensedApp);
        assert_eq!(entry.unlocked_with.as_deref(), Some("infected"));
        assert!(scan.cause.contains("auto-unlocked"));
    }

    #[test]
    fn gzip_member_scans_in_ram() {
        let gz = build_gzip("note.txt", b"clean contents here");
        let scan = scan_archive("note.txt.gz", &gz, None).expect("gzip detected");
        assert_eq!(scan.report.format, "gzip");
        assert_eq!(scan.report.entries.len(), 1);
        assert!(matches!(
            scan.verdict,
            ThreatVerdict::Clean | ThreatVerdict::CleanOpenSource
        ));
    }

    #[test]
    fn gzip_tar_roundtrip() {
        // Minimal tar with one member.
        let mut tar = Vec::new();
        let name = b"doc.txt";
        let content = b"tar member payload";
        let mut header = vec![0u8; 512];
        header[..name.len()].copy_from_slice(name);
        let size_oct = format!("{:o}", content.len());
        header[124..124 + size_oct.len()].copy_from_slice(size_oct.as_bytes());
        header[124 + size_oct.len()] = 0;
        header[156] = b'0';
        header[257..262].copy_from_slice(b"ustar");
        header[262..264].copy_from_slice(b"00");
        tar.extend_from_slice(&header);
        tar.extend_from_slice(content);
        tar.extend_from_slice(&vec![0u8; 512]); // end marker
        let gz = build_gzip("archive.tar", &tar);
        let scan = scan_archive("archive.tar.gz", &gz, None).expect("tar.gz detected");
        assert_eq!(scan.report.format, "tar.gz");
        assert_eq!(scan.report.entries.len(), 1);
        assert!(scan.report.entries[0].name.contains("doc.txt"));
    }

    #[test]
    fn detects_all_formats() {
        assert_eq!(detect_format(b"PK\x03\x04rest", None), Some("zip"));
        assert_eq!(detect_format(b"7z\xBC\xAF'\x1Crest", None), Some("7z"));
        assert_eq!(detect_format(b"Rar!\x1A\x07\x00rest", None), Some("rar"));
        assert_eq!(detect_format(&[0x1F, 0x8B, 0x08, 0x00], None), Some("gzip"));
        let mut tar = vec![0u8; 512];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(detect_format(&tar, None), Some("tar"));
        assert_eq!(detect_format(b"not an archive", None), None);
    }
}
