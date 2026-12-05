//! Hot-reloadable community / custom detection rules (`custom-rules.json`).
//!
//! Operators can drop new stealer-webhook strings, indicator substrings and
//! known-bad BLAKE3 hashes into the config directory and push them into the
//! running engine **without restarting** (`load_json` / `load_default_file`
//! swap the rule set atomically). Matches only ever *raise* a verdict —
//! they can never downgrade a built-in detection.

use std::path::PathBuf;
use std::sync::{RwLock, RwLockReadGuard};

use serde::{Deserialize, Serialize};

use crate::report::ThreatVerdict;

/// One external indicator substring (matched ASCII-case-insensitively
/// against raw file bytes and archive entries).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndicatorRule {
    /// Short rule id shown in the exact cause (e.g. `community.webhook.42`).
    pub id: String,
    /// Substring to search for (non-empty, ASCII).
    pub pattern: String,
    /// Verdict to apply when the pattern is present.
    pub verdict: ThreatVerdict,
    /// Plain-English explanation surfaced to the user.
    pub label: String,
}

/// One known-bad file identified by its BLAKE3-256 digest (64 hex chars).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashRule {
    pub id: String,
    /// Lowercase or uppercase 64-character BLAKE3 hex digest.
    pub blake3: String,
    pub verdict: ThreatVerdict,
    pub label: String,
}

/// On-disk shape of `custom-rules.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleFile {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub indicators: Vec<IndicatorRule>,
    #[serde(default)]
    pub hashes: Vec<HashRule>,
}

/// A validated, in-memory rule set.
#[derive(Debug, Clone, Default)]
pub struct ExternalRules {
    pub indicators: Vec<IndicatorRule>,
    /// Keyed by lowercase hex digest.
    pub hashes: std::collections::HashMap<String, HashRule>,
}

/// What a rule match produced.
#[derive(Debug, Clone)]
pub struct ExternalHit {
    pub id: String,
    pub verdict: ThreatVerdict,
    pub label: String,
}

/// Errors raised while parsing or validating a rule file.
#[derive(Debug, thiserror::Error)]
pub enum RulesError {
    #[error("cannot read rules file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid rules JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("rule {0}: pattern must be non-empty ASCII")]
    EmptyPattern(String),
    #[error("rule {0}: blake3 digest must be 64 hex characters")]
    BadHash(String),
    #[error("rule {0}: id must be non-empty")]
    EmptyId(String),
}

fn validate(rules: &ExternalRules) -> Result<(), RulesError> {
    for r in &rules.indicators {
        if r.id.trim().is_empty() {
            return Err(RulesError::EmptyId(r.id.clone()));
        }
        if r.pattern.is_empty() || !r.pattern.is_ascii() {
            return Err(RulesError::EmptyPattern(r.id.clone()));
        }
    }
    for r in rules.hashes.values() {
        if r.id.trim().is_empty() {
            return Err(RulesError::EmptyId(r.id.clone()));
        }
        if r.blake3.len() != 64 || !r.blake3.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(RulesError::BadHash(r.id.clone()));
        }
    }
    Ok(())
}

fn compile(file: RuleFile) -> Result<ExternalRules, RulesError> {
    let mut hashes = std::collections::HashMap::new();
    for h in file.hashes {
        hashes.insert(h.blake3.to_ascii_lowercase(), h);
    }
    let out = ExternalRules {
        indicators: file.indicators,
        hashes,
    };
    validate(&out)?;
    Ok(out)
}

static RULES: std::sync::OnceLock<RwLock<ExternalRules>> = std::sync::OnceLock::new();

fn rules() -> &'static RwLock<ExternalRules> {
    RULES.get_or_init(|| RwLock::new(ExternalRules::default()))
}

/// Parse and atomically install a rule set from JSON text.
/// Returns the number of rules active after the swap.
pub fn load_json(json: &str) -> Result<usize, RulesError> {
    let file: RuleFile = serde_json::from_str(json)?;
    let compiled = compile(file)?;
    let total = compiled.indicators.len() + compiled.hashes.len();
    if let Ok(mut guard) = rules().write() {
        *guard = compiled;
    }
    Ok(total)
}

/// Install an empty rule set (used by tests / `update --clear-rules`).
pub fn clear() {
    if let Ok(mut guard) = rules().write() {
        *guard = ExternalRules::default();
    }
}

/// Read `custom-rules.json` from the default config directory and load it.
/// A missing file is fine (returns `Ok(0)`); parse/IO errors surface.
pub fn load_default_file() -> Result<usize, RulesError> {
    let path = default_rules_path();
    if !path.exists() {
        return Ok(0);
    }
    let text = std::fs::read_to_string(&path).map_err(|source| RulesError::Io {
        path: path.display().to_string(),
        source,
    })?;
    load_json(&text)
}

/// Explicit path variant (used by the dashboard save-and-reload flow).
pub fn load_file(path: &std::path::Path) -> Result<usize, RulesError> {
    let text = std::fs::read_to_string(path).map_err(|source| RulesError::Io {
        path: path.display().to_string(),
        source,
    })?;
    load_json(&text)
}

/// `%LOCALAPPDATA%\ZRay\custom-rules.json` on Windows,
/// `~/.cache/zray/custom-rules.json` elsewhere (mirrors the scan cache dir).
pub fn default_rules_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(base) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(base).join("ZRay").join("custom-rules.json");
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".").join(".cache"));
    home.join(".cache").join("zray").join("custom-rules.json")
}

/// Snapshot of the active rule set for status displays.
pub fn summary() -> (usize, usize, PathBuf) {
    let g: RwLockReadGuard<'_, ExternalRules> = rules().read().unwrap_or_else(|e| e.into_inner());
    (g.indicators.len(), g.hashes.len(), default_rules_path())
}

/// Community/custom hit for these bytes, if any (hash first — O(1)).
/// Never panics: a poisoned lock degrades to "no external rules".
pub fn match_external(blake3_hex: &str, bytes: &[u8]) -> Option<ExternalHit> {
    let g: RwLockReadGuard<'_, ExternalRules> = rules().read().unwrap_or_else(|e| e.into_inner());
    if g.indicators.is_empty() && g.hashes.is_empty() {
        return None;
    }
    let key = blake3_hex.to_ascii_lowercase();
    if let Some(h) = g.hashes.get(&key) {
        return Some(ExternalHit {
            id: h.id.clone(),
            verdict: h.verdict,
            label: h.label.clone(),
        });
    }
    for r in &g.indicators {
        let pat = r.pattern.as_bytes();
        if bytes.len() >= pat.len()
            && bytes
                .windows(pat.len())
                .any(|w| w.eq_ignore_ascii_case(pat))
        {
            return Some(ExternalHit {
                id: r.id.clone(),
                verdict: r.verdict,
                label: r.label.clone(),
            });
        }
    }
    None
}

/// Severity rank used when deciding whether a rule may raise a verdict.
pub fn rank(v: ThreatVerdict) -> u8 {
    match v {
        ThreatVerdict::MaliciousThreat => 5,
        ThreatVerdict::SuspiciousPacked => 4,
        ThreatVerdict::NoticeUnlicensedApp | ThreatVerdict::NoticeSystemOptimizer => 3,
        ThreatVerdict::CleanOpenSource => 2,
        ThreatVerdict::Clean => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The custom-rules store is process-global; tests that install rules
    /// must not run concurrently or they clobber each other's state
    /// (flaked on the Windows CI runner's parallel test threads).
    fn rules_test_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    const GOOD_JSON: &str = r#"{
        "version": 1,
        "indicators": [
            {
                "id": "community.webhook.42",
                "pattern": "ZRAY_TEST_COMMUNITY_C2_XYZ",
                "verdict": "MaliciousThreat",
                "label": "Community rule: known exfiltration webhook beacon."
            }
        ],
        "hashes": [
            {
                "id": "community.hash.1",
                "blake3": "0000000000000000000000000000000000000000000000000000000000000000",
                "verdict": "MaliciousThreat",
                "label": "Community rule: known-bad sample."
            }
        ]
    }"#;

    #[test]
    fn parses_valid_rules() {
        let _lock = rules_test_lock();
        let n = load_json(GOOD_JSON).expect("valid rules");
        assert_eq!(n, 2);
        let (ind, hashes, path) = summary();
        assert_eq!(ind, 1);
        assert_eq!(hashes, 1);
        assert!(path.to_string_lossy().ends_with("custom-rules.json"));
        clear();
    }

    #[test]
    fn rejects_bad_hash_length() {
        let bad = r#"{"version":1,"hashes":[{"id":"x","blake3":"deadbeef",
            "verdict":"MaliciousThreat","label":"no"}]}"#;
        assert!(matches!(load_json(bad), Err(RulesError::BadHash(_))));
    }

    #[test]
    fn rejects_empty_pattern() {
        let bad = r#"{"version":1,"indicators":[{"id":"x","pattern":"",
            "verdict":"Clean","label":"no"}]}"#;
        assert!(matches!(load_json(bad), Err(RulesError::EmptyPattern(_))));
    }

    #[test]
    fn rejects_invalid_json() {
        assert!(matches!(load_json("{not json"), Err(RulesError::Json(_))));
    }

    #[test]
    fn indicator_hit_raises_verdict_end_to_end() {
        let _lock = rules_test_lock();
        load_json(GOOD_JSON).expect("load");
        let payload = b"hello ZRAY_TEST_COMMUNITY_C2_XYZ world";
        let report = crate::scan_bytes(None, payload);
        assert_eq!(report.verdict, ThreatVerdict::MaliciousThreat);
        assert!(
            report
                .exact_cause_summary
                .contains("Community rule: known exfiltration webhook"),
            "cause: {}",
            report.exact_cause_summary
        );
        assert!(report
            .detected_behaviors
            .iter()
            .any(|b| b.contains("community.webhook.42")));
        clear();
        let after = crate::scan_bytes(None, payload);
        assert_eq!(after.verdict, ThreatVerdict::Clean);
    }

    #[test]
    fn hash_hit_matches_case_insensitively() {
        let _lock = rules_test_lock();
        let payload = b"ordinary bytes for hashing";
        let hex = blake3::hash(payload).to_hex().to_string();
        let json = format!(
            r#"{{"version":1,"hashes":[{{"id":"h","blake3":"{}",
                "verdict":"SuspiciousPacked","label":"Community rule: packed dropper."}}]}}"#,
            hex.to_uppercase()
        );
        load_json(&json).expect("load");
        let report = crate::scan_bytes(None, payload);
        assert_eq!(report.verdict, ThreatVerdict::SuspiciousPacked);
        assert!(report.exact_cause_summary.contains("packed dropper"));
        clear();
    }

    #[test]
    fn rules_never_lower_a_verdict() {
        let _lock = rules_test_lock();
        // EICAR is already MaliciousThreat; a Clean rule cannot downgrade it.
        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let hex = blake3::hash(eicar).to_hex().to_string();
        let json = format!(
            r#"{{"version":1,"hashes":[{{"id":"h","blake3":"{hex}",
                "verdict":"Clean","label":"allowlist attempt"}}]}}"#
        );
        load_json(&json).expect("load");
        let report = crate::scan_bytes(None, eicar);
        assert_eq!(report.verdict, ThreatVerdict::MaliciousThreat);
        clear();
    }
}
