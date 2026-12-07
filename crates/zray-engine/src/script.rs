use crate::report::ScriptMetadata;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use std::path::Path;

const SCRIPT_EXTENSIONS: &[(&str, &str)] = &[
    ("ps1", "PowerShell"),
    ("bat", "Windows Batch"),
    ("cmd", "Windows Command Script"),
    ("vbs", "VBScript"),
    ("js", "JScript / JavaScript"),
];

pub struct UnpackedScript {
    pub metadata: ScriptMetadata,
    pub unpacked_payload: Vec<u8>,
}

/// Detect whether `path` or `bytes` corresponds to a Windows script (.ps1, .bat, .cmd, .vbs, .js).
pub fn detect_script_type(path: Option<&Path>, bytes: &[u8]) -> Option<&'static str> {
    if let Some(p) = path {
        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            let lower = ext.to_ascii_lowercase();
            for &(k, label) in SCRIPT_EXTENSIONS {
                if lower == k {
                    return Some(label);
                }
            }
        }
    }

    // Content-based heuristic for in-memory / extensionless scripts (skip PE binaries)
    if bytes.len() >= 2 && &bytes[0..2] == b"MZ" {
        return None;
    }
    let sample = &bytes[..bytes.len().min(2048)];
    let Ok(text) = std::str::from_utf8(sample) else {
        return None;
    };
    let lower = text.to_ascii_lowercase();
    if lower.contains("powershell")
        || lower.contains("-encodedcommand")
        || lower.contains("frombase64string")
        || lower.contains("invoke-expression")
    {
        return Some("PowerShell");
    }
    if lower.starts_with("@echo off") || lower.contains("\n@echo off") || lower.contains("bcdedit ")
    {
        return Some("Windows Batch");
    }
    if lower.contains("wscript.createobject") || lower.contains("createobject(\"wscript.shell\")") {
        return Some("VBScript");
    }
    None
}

/// Unpack obfuscated scripts and recursively decode Base64 PowerShell / JScript payloads.
pub fn unpack_script(script_type: &str, bytes: &[u8]) -> UnpackedScript {
    // Limit de-obfuscation work buffer to first 4 MiB so giant logs never spike RAM
    let slice = &bytes[..bytes.len().min(4 * 1024 * 1024)];
    let raw_text = String::from_utf8_lossy(slice);

    let mut deobfuscated_fragments = 0usize;
    let normalized = normalize_obfuscation(&raw_text, &mut deobfuscated_fragments);

    let mut decoded_layers = 0usize;
    let mut accumulated = String::new();
    if deobfuscated_fragments > 0 {
        accumulated.push_str(&normalized);
        accumulated.push('\n');
    }

    let mut frontier = vec![normalized];
    for _depth in 0..4 {
        let mut next_frontier = Vec::new();
        for text in &frontier {
            for candidate in extract_base64_candidates(text) {
                if let Some(decoded) = decode_powershell_or_utf8_b64(&candidate) {
                    decoded_layers += 1;
                    let mut inner_frags = 0;
                    let clean_inner = normalize_obfuscation(&decoded, &mut inner_frags);
                    deobfuscated_fragments += inner_frags;
                    accumulated.push_str("\n--- [DECODED_BASE64_LAYER] ---\n");
                    accumulated.push_str(&clean_inner);
                    next_frontier.push(clean_inner);
                }
            }
        }
        if next_frontier.is_empty() {
            break;
        }
        frontier = next_frontier;
    }

    let unpacked_preview = if !accumulated.is_empty() {
        let trimmed = accumulated
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with("--- [DECODED"))
            .collect::<Vec<_>>()
            .join(" ");
        if trimmed.is_empty() {
            None
        } else {
            let preview: String = trimmed.chars().take(180).collect();
            Some(preview)
        }
    } else {
        None
    };

    UnpackedScript {
        metadata: ScriptMetadata {
            script_type: script_type.to_string(),
            decoded_base64_layers: decoded_layers,
            deobfuscated_fragments,
            unpacked_preview,
        },
        unpacked_payload: accumulated.into_bytes(),
    }
}

/// Strip Batch `^` / PowerShell `` ` `` escape insertion and collapse `'a'+'b'` string concatenation.
fn normalize_obfuscation(input: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        // Detect caret or backtick inserted between ASCII identifier characters
        if (bytes[i] == b'^' || bytes[i] == b'`')
            && i > 0
            && i + 1 < bytes.len()
            && bytes[i - 1].is_ascii_alphanumeric()
            && (bytes[i + 1].is_ascii_alphanumeric() || bytes[i + 1] == b'-')
        {
            *count += 1;
            i += 1;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }

    // Collapse adjacent single/double quoted string concatenations: 'Amsi' + 'ScanBuffer' -> 'AmsiScanBuffer'
    collapse_string_concat(&out, count)
}

fn collapse_string_concat(input: &str, count: &mut usize) -> String {
    let mut result = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let quote = chars[i];
        if quote == '\'' || quote == '"' {
            // Find the closing quote of the first literal (stop at newline)
            let mut close = i + 1;
            while close < chars.len() && chars[close] != quote && chars[close] != '\n' {
                close += 1;
            }
            if close < chars.len() && chars[close] == quote {
                // Look ahead for `+` and a second matching quote
                let mut k = close + 1;
                while k < chars.len() && (chars[k] == ' ' || chars[k] == '\t') {
                    k += 1;
                }
                if k < chars.len() && (chars[k] == '+' || chars[k] == '&') {
                    let mut m = k + 1;
                    while m < chars.len() && (chars[m] == ' ' || chars[m] == '\t') {
                        m += 1;
                    }
                    if m < chars.len() && chars[m] == quote {
                        // Merge 'first' + 'second' (+ 'third' ...) into 'firstsecondthird'
                        *count += 1;
                        result.push(quote);
                        result.extend(&chars[i + 1..close]);
                        let mut open = m;
                        loop {
                            let mut c = open + 1;
                            while c < chars.len() && chars[c] != quote && chars[c] != '\n' {
                                c += 1;
                            }
                            if c >= chars.len() || chars[c] != quote {
                                // Unterminated tail: flush the remainder literally
                                result.extend(&chars[open..c]);
                                i = c;
                                break;
                            }
                            result.extend(&chars[open + 1..c]);
                            *count += 1;
                            // Continue the chain if another `+ '<quote>` follows
                            let mut nx = c + 1;
                            while nx < chars.len() && (chars[nx] == ' ' || chars[nx] == '\t') {
                                nx += 1;
                            }
                            let mut chained = false;
                            if nx < chars.len() && (chars[nx] == '+' || chars[nx] == '&') {
                                let mut m2 = nx + 1;
                                while m2 < chars.len() && (chars[m2] == ' ' || chars[m2] == '\t') {
                                    m2 += 1;
                                }
                                if m2 < chars.len() && chars[m2] == quote {
                                    open = m2;
                                    chained = true;
                                }
                            }
                            if chained {
                                continue;
                            }
                            result.push(quote);
                            i = c + 1;
                            break;
                        }
                        continue;
                    }
                }
            }
        }
        result.push(chars[i]);
        i += 1;
    }
    result
}

/// Extract Base64 tokens following `-EncodedCommand` / `-enc` / `FromBase64String` / `atob`
/// or standalone valid Base64 blocks >= 24 chars.
fn extract_base64_candidates(text: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    let is_b64_char = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=';

    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if is_b64_char(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_b64_char(bytes[i]) {
                i += 1;
            }
            let len = i - start;
            if len >= 24 && len % 4 <= 3 {
                let token = &text[start..i];
                // Must look like Base64 (mix of upper/lower/digits or padding, or preceded by -enc/FromBase64)
                let mut prefix_start = start.saturating_sub(40);
                // `start - 40` can land mid-UTF-8-char — slicing there PANICS
                // (this crashed scans on real-world JS files: "byte index …
                // is not a char boundary"). Walk back to a boundary first.
                while prefix_start > 0 && !text.is_char_boundary(prefix_start) {
                    prefix_start -= 1;
                }
                let prefix = text[prefix_start..start].to_ascii_lowercase();
                let explicit_b64 =
                    prefix.contains("-e") || prefix.contains("base64") || prefix.contains("atob");
                let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
                let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
                let has_digit_or_pad = token
                    .bytes()
                    .any(|b| b.is_ascii_digit() || b == b'=' || b == b'+');
                if explicit_b64 || (len >= 32 && has_upper && has_lower && has_digit_or_pad) {
                    if !candidates.iter().any(|c| c == token) {
                        candidates.push(token.to_string());
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    candidates
}

fn decode_powershell_or_utf8_b64(token: &str) -> Option<String> {
    let clean = token.trim_end_matches('=');
    let raw = STANDARD
        .decode(token)
        .or_else(|_| STANDARD_NO_PAD.decode(clean))
        .ok()?;
    if raw.len() < 8 {
        return None;
    }

    // Check UTF-16LE (PowerShell -EncodedCommand standard: alternating ASCII + 0x00 bytes)
    if raw.len() % 2 == 0 {
        let zero_odd_bytes = raw.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        if zero_odd_bytes * 3 >= (raw.len() / 2) * 2 {
            let u16s: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            if let Ok(decoded) = String::from_utf16(&u16s) {
                if is_mostly_printable(&decoded) {
                    return Some(decoded);
                }
            }
        }
    }

    // Check standard UTF-8
    if let Ok(decoded) = String::from_utf8(raw) {
        if is_mostly_printable(&decoded) {
            return Some(decoded);
        }
    }

    None
}

fn is_mostly_printable(s: &str) -> bool {
    let total = s.chars().count();
    if total < 4 {
        return false;
    }
    let printable = s
        .chars()
        .filter(|&c| c.is_ascii_graphic() || c.is_ascii_whitespace())
        .count();
    printable * 10 >= total * 8
}

#[cfg(test)]
mod tests {
    use super::extract_base64_candidates;

    #[test]
    fn base64_prefix_slice_never_panics_on_multibyte_text() {
        // Regression: `start - 40` landed mid-UTF-8-char when scanning
        // real-world JS (undici-fetch) and panicked the scan thread —
        // "byte index … is not a char boundary".
        let mut text = "é中🙂".repeat(40);
        text.push(' ');
        text.push_str("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5");
        let cands = extract_base64_candidates(&text);
        assert!(
            !cands.is_empty(),
            "token must still be extracted: {cands:?}"
        );
    }
}
