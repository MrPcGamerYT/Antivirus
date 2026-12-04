# VanguardAV

**Open-source, ultra-optimized, featherweight antivirus written in pure Rust — with zero false positives and 100% explainable detections.**

VanguardAV separates **Intent from Capabilities**: unsigned open-source apps, unlicensed
patchers/cracks and legitimate registry optimizers are *explained precisely* instead of
falsely flagged, while trojanized cracks, credential stealers, ransomware, RATs, loaders
and cryptominers are caught as `MaliciousThreat` with a plain-English **exact cause**.

| Target | Guarantee |
| --- | --- |
| Idle RAM | < 15 MB |
| CPU overhead | < 1 % (debounced, throttled, cached real-time shield) |
| False positives | 0 on benign FOSS apps / safe patchers / system optimizers |
| Explainability | every verdict ships `exact_cause_summary` + `detected_behaviors` |
| Cache lookups | < 50 µs (blake3 partial hash keyed by size + mtime) |

## Quick start

```bash
cargo build --release
./target/release/vanguard test-verdicts     # prove the verdict matrix in-memory
./target/release/vanguard scan ./some/dir   # rich color-coded explainable report
./target/release/vanguard shield .          # real-time protection (Ctrl+C to stop)
./target/release/vanguard scan-memory       # audit running processes & modules
./target/release/vanguard quarantine list   # inspect the vault
```

### Commands

| Command | What it does |
| --- | --- |
| `vanguard scan <path> [--json] [--quiet]` | Walks files (skips `.git`, `target`, `node_modules`), scans each with the engine + cache, prints verdict, exact cause, behaviors, PE/script metadata and timing. Exit `1` if threats found. |
| `vanguard scan-memory [--json]` | Sweeps `/proc` (or ToolHelp on Windows): every process image + up to 16 loaded modules, plus unbacked executable-memory detection for injection/hollowing. |
| `vanguard shield [paths...] [--report-only] [--debounce-ms N] [--interval-ms N]` | `notify`-based filesystem shield: coalesces events (debounce), throttles scan batches, auto-quarantines threats, raises actionable toasts (**View Reason / Quarantine / Allow**), prints WMI `AntiVirusProduct` coexistence status at startup. |
| `vanguard test-verdicts` | Generates 8 simulated payloads **in memory** (no fixtures on disk) and proves the 4-profile matrix: open-source binary, KMS patcher, registry optimizer, trojanized crack, EICAR, ransomware, miner, benign text. |
| `vanguard quarantine list [--json]` | Lists vault items (UUID, original path, ISO-8601 time, verdict, reason, blake3). |
| `vanguard quarantine restore <ID>` | Reverses XOR neutralization, verifies blake3 integrity, restores to the original path (recreating parents), **whitelists the hash** so the shield never re-scans it, deletes vault artifacts. |
| `vanguard quarantine delete <ID>` | Zero-fills (shreds) the neutralized bytes, then deletes. |

Exit codes: `0` safe (incl. notices) · `1` detection found · `2` usage (clap) · `3` runtime error.

## The 4-profile “True-Cause” matrix

| Profile | Verdict | Meaning |
| --- | --- | --- |
| 1 — Open-source / dev footprint | `CleanOpenSource` | Rust/Go/Python/.NET/Electron/AutoHotkey runtime markers **without** malicious behavior. Unsigned ≠ malware. |
| 2 — License bypass / unlicensed app | `NoticeUnlicensedApp` | Steam API hooks, KMS emulator strings, hosts redirection, byte-patching, licensing registry writes — **and no** theft/backdoor evidence. |
| 3 — System & registry optimizer | `NoticeSystemOptimizer` | Services/telemetry registry edits, `bcdedit`, `powercfg`, temp cleaning, `EmptyWorkingSet` — **and no** stealth/backdoor evidence. |
| 4 — True malicious threats | `MaliciousThreat` | Info-stealer (Chrome/Edge/Brave `Login Data`, Discord tokens, wallets, DPAPI, lsass + outbound), ransomware (`vssadmin`/`wmic` shadow deletion + encryption loops + notes), RAT/loader (hollowing, `CreateRemoteThread`, keylogging+C2, AMSI patching), cryptominer (`stratum+tcp://`), and **trojanized cracks** = Profile 2/3 surface **+** Profile 4 payload. |

`SuspiciousPacked` covers high-entropy packed/unknown PE sections as a distinct
non-malicious category. Every rule lives in `crates/vanguard-engine/src/matrix.rs`
and is unit-tested against real PE/script payloads.

**Anti-false-positive guards** (all regression-tested):

* bare `etc/hosts` path strings only count as hosts-modification inside scripts or
  alongside other patcher signals (system binaries resolve names through those paths);
* keylogging alone is never a backdoor (hotkey/accessibility tools share the APIs);
* AMSI/ETW strings only escalate unsigned binaries or ones with injection/C2 evidence;
* VanguardAV excludes its own executable (it embeds EICAR + AMSI symbols on purpose);
* restored files are hash-whitelisted so the vault can never create a scan loop.

## Architecture

```
crates/
├── vanguard-engine    zero-copy PE parser (goblin), Authenticode, Rich headers,
│                      section entropy (UPX/VMProtect/Themida/Electron/…),
│                      script & Base64 unpacker (.ps1/.bat/.vbs/.js/.cmd),
│                      aho-corasick EICAR + ~120 behavioral patterns,
│                      4-profile verdict matrix, in-memory sim payloads
├── vanguard-cache     (size, mtime, blake3-head/tail) cache < 50 µs,
│                      4096-entry LRU with atomic JSON persistence, hash whitelist
├── vanguard-vault     %ProgramData%\VanguardAV\Quarantine (0700/0600, NTFS ACLs
│                      on Windows), kills locking processes, reversible XOR 0x5A
│                      neutralization, UUID .locked + .meta.json, shred-on-delete
├── vanguard-realtime  debounced notify shield, WMI AntiVirusProduct sync,
│                      AMSI scanner, WinRT toasts with actionable buttons,
│                      process/module/memory inspector (procfs / ToolHelp)
└── vanguard-cli       the `vanguard` binary (clap)
```

Cross-platform by design: Windows is the production target; Linux/macOS run the same
engine, cache, vault and shield (notify/kqueue backends) with Windows-only surfaces
(WSC, AMSI, toasts) reporting `UnsupportedPlatform` gracefully.

## Verification

```bash
cargo check --workspace   # zero errors, zero warnings
cargo test  --workspace   # 38 tests: engine 17, cache 6, vault 4, realtime 11
```

The release profile is tuned for the size/speed budget:
`opt-level=3`, fat LTO, `codegen-units=1`, `strip=symbols`, `panic=abort`.

## Security notes

* Coexists with Microsoft Defender — the shield reads `root\SecurityCenter2`
  (`AntiVirusProduct`) and reports state instead of disabling anything.
* AMSI integration double-checks script content with the OS anti-malware provider.
* The vault neutralizes threats with reversible XOR while stored and zero-fills on
  purge; restore verifies blake3 integrity before writing anything back.
* No telemetry, no network calls, no background daemon — `vanguard shield` is an
  ordinary process you start and stop.
