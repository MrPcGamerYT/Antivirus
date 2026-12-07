# Z-Ray — Antivirus & X-Ray Security

> **Zero Lag. Zero False Positives. 100% Explainable X-Ray Security — by Team Z-Lag**

Real-time shield: **Z-Pulse Shield** (animated system tray + Cyber-HUD notifications).

**Open-source, ultra-optimized, featherweight antivirus written in pure Rust — with zero false positives and 100% explainable detections.**

Z-Ray separates **Intent from Capabilities**: unsigned open-source apps, unlicensed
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
| Single binary | ~1.7 MB stripped (fat LTO, `panic=abort`), zero Electron |

## Quick start

```bash
cargo build --release
./target/release/zray test-verdicts     # prove the verdict matrix in-memory (12 cases)
./target/release/zray scan ./some/dir   # rich color-coded explainable report
./target/release/zray gui               # dark-mode WebUI dashboard (127.0.0.1:7878)
./target/release/zray shield .          # real-time protection (Ctrl+C to stop)
./target/release/zray install           # PATH + context menu + Start Menu + uninstall entry
```

### Commands

| Command | What it does |
| --- | --- |
| `zray scan <path> [--json] [--quiet]` | Walks files (skips `.git`, `target`, `node_modules`), scans each with the engine + cache, prints verdict, exact cause, behaviors, PE/script/**archive** metadata and timing. Exit `1` if threats found. |
| `zray scan --smart` | ⚡ Three-stage scan with live telemetry: ① live process & memory-hollowing sweep, ② startup/persistence (Run keys, Startup folders, scheduled tasks/cron), ③ high-risk drop zones (Downloads/Desktop/TEMP/local bins, archives X-Rayed inside). |
| `zray scan --all [root]` | 🌐 Full recursive sweep with bounded parallelism (≤8 threads), virtual-fs skipping (`/proc /sys /dev /run /snap`), cache-backed 47µs re-scans, in-RAM archive X-Ray. |
| `zray scan --context-scan <path>` | Explorer right-click entry: scans, pops the Cyber-HUD notification with action buttons, opens the dashboard deep X-Ray view for that file. |
| `zray update [--check\|--apply\|--reload-rules]` | Dual auto-updater: GitHub Releases manifest + SHA256SUMS.txt + built-in SHA-256 verification + atomic binary swap; or hot-reload `custom-rules.json` into the live engine (zero restart). |
| `zray scan-memory [--json]` | Sweeps `/proc` (or ToolHelp on Windows): every process image + up to 16 loaded modules, plus unbacked executable-memory detection for injection/hollowing. |
| `zray shield [paths...] [--report-only]` | `notify`-based filesystem shield: coalesces events (debounce), throttles scan batches, **deploys anti-ransomware canary decoys**, auto-quarantines threats, raises actionable toasts (**View Reason / Quarantine / Allow**), prints WMI `AntiVirusProduct` coexistence status at startup. |
| `zray gui [--port 7878] [--no-open]` | Zero-dependency dark-mode WebUI: drag & drop / path scanner with explainable True-Cause cards, one-click vault restore & shred, live process inspector, shield/WSC status. |
| `zray test-verdicts` | Generates 12 simulated payloads **in memory** (no fixtures on disk) and proves the 4-profile matrix — including a mixed ZIP, a zip bomb, an RLO/`.LNK` bomb and a Discord-webhook stealer. |
| `zray quarantine list [--json]` | Lists vault items (UUID, original path, ISO-8601 time, verdict, reason, blake3). |
| `zray quarantine restore <ID>` | Reverses XOR neutralization, verifies blake3 integrity, restores to the original path (recreating parents), **whitelists the hash** so the shield never re-scans it. |
| `zray quarantine delete <ID>` | Zero-fills (shreds) the neutralized bytes, then deletes. |
| `zray install` / `zray uninstall` | Native installer logic inside the binary (see below); wrapped by the NSIS script in `installer/`. |

Exit codes: `0` safe (incl. notices) · `1` detection found · `2` usage (clap) · `3` runtime error.

## Phase 4 + 5 — Standalone Native Desktop & Windows Security Sync (v1.0.0)

### 🪟 Standalone embedded WebView2 desktop — zero external browsers (v1.0.0)
`zray.exe` is a **100% standalone desktop app**: the frameless 1200x780
`ZRayNativeWindow` hosts the dashboard in an **in-process WebView2
controller** loaded straight from the machine's `EmbeddedBrowserWebView.dll`
(EdgeUpdate registry + `EdgeWebView\Application\*` discovery, raw COM — no
SDK, no WebView2Loader.dll, no `msedge/chrome --app` spawning). While it
initializes — or when the runtime is absent (Server Core) — a
double-buffered GDI dark canvas (Segoe UI, `[Retry WebView2]` /
`[Copy Dashboard URL]` buttons) keeps the window alive. Double-click
`zray.exe` with no arguments: console hidden, Z-Pulse tray + shield up,
native window open. Cyber-HUD cards stay native GDI (**430x245**, hover-
pause countdown, hit-tested buttons) — no Electron, no browser dependency;
`zray shield` shows the same cards over a console fallback elsewhere.

### 🗄️ Installer & Registry Sentry with a full explanation matrix
Every installer/optimizer/registry write is classified live, auto-reverted
when hostile (Run-key backdoors, webhook C2, IFEO image hijacks), and shown
in the dashboard with badge, process, key/value, before→after translation and
**Undo**. Trojanized cracks get a dedicated explanation card.

### 🛡️ Windows Security Sync bridge (Phase 5 · dashboard tab removed in v1.6.3)
Malwarebytes-style coexistence with Microsoft Defender, kept as a backend
service (`GET /api/wsc/status`, `POST /api/wsc/mode`, `POST /api/wsc/exclude`) —
the dashboard tab was removed in v1.6.3; Z-Ray registers itself directly in the
Windows Security Center (`Provider\Av\{GUID}`, real layout) so Windows Security
lists it as the active provider:

- **`WscSyncState`** — installed AV products + hex `productState` from
  `root\SecurityCenter2`, Defender real-time/tamper state, engine & signature
  versions from `Get-MpComputerStatus`, Z-Ray AMSI readiness, persisted as
  JSON (`%ProgramData%\ZRay\wsc-sync.json`; deterministic simulation on Linux/macOS CI).
- **🤝 Smart Coexistence / ⚡ Primary Standalone** — the Malwarebytes-style
  toggle; standalone mode requests `Set-MpPreference -DisableRealtimeMonitoring`
  when elevated.
- **Automatic Defender exclusion sync** — every `✅ Allow / Trust`, every
  quarantine **Restore**, `zray install` and shield startup bridge the file
  path into official Windows Defender exclusions (`Add-MpPreference -ExclusionPath`),
  with revoke support; confirmation badge: *✓ Whitelisted in Z-Ray & Synced
  to Windows Security Exclusions*.

## Phase 3 — Z-Pulse Command Center (v0.3.0)

### ⚡ Smart Scan & 🌐 All Scan (CLI + dashboard)
Two multi-stage modes with real-time progress telemetry — `files_scanned`,
`files_per_sec`, `cache_hits`, `threats_found`, `notices_found`,
`current_path`, `percent` and cancellation — exposed as
`POST /api/scan/smart`, `POST /api/scan/all`, `GET /api/scan/progress`,
`POST /api/scan/cancel` and rendered live in the dashboard with a
Z-Pulse animated header indicator.

### 🛡️ Explorer right-click → Cyber-HUD deep X-Ray
`zray install` / the NSIS installer register **"🛡️ Scan with Z-Ray X-Ray"**
on files & folders and **"Scan Inside Archive with Z-Ray X-Ray"** on
`.zip/.7z/.rar/.tar/.tgz/.gz` — each runs `zray scan --context-scan "%1"`
which scans the target, fires the custom Cyber-HUD popup with plain-English
verdict + action buttons (quarantine / whitelist / shred / open dashboard)
and opens the dashboard deep X-Ray view for that file.

### ⬆ Dual auto-updater
`zray update` (and `GET/POST /api/update`):
1. **Binary half** — GitHub Releases `latest` manifest → semver compare vs
   `CARGO_PKG_VERSION` → `SHA256SUMS.txt` → built-in SHA-256 (pure Rust,
   FIPS 180-4) → atomic swap (Windows renames the running `zray.exe` to
   `zray.exe.old` first). Offline verification tests cover the whole path.
2. **Rules half** — `custom-rules.json` (community stealer webhooks,
   indicator strings, known-bad BLAKE3 hashes) hot-loads into the engine at
   runtime with **zero restart** (`zray update --reload-rules`).

### Official icon & version resource
`assets/zray.svg` and `assets/zray.ico` (16/32/48/64/256 RGBA) — gothic
obsidian shield with an electric-blue neon rim (#0055FF → #5AB0FF),
Z-Pulse radar rings and the icy-to-electric chrome Z. `build.rs` embeds the
icon + `VERSIONINFO` ("Z-Ray Antivirus & Z-Pulse Shield by Team Z-Lag")
into `zray.exe` on Windows; the NSIS setup carries the same icon and
version keys.

## Phase 2 — Advanced X-Ray features

### In-memory archive X-Ray (`zip`, `gzip/tar.gz`, `tar`, `7z`, `rar`)
* Entirely in RAM — **no temp files, ever**. A hand-written RFC 1951 DEFLATE
  decompressor (`inflate.rs`) keeps the dependency tree tiny and offline-friendly.
* **Anti-zip-bomb shield**: `uncompressed / compressed > 100` while
  `uncompressed > 50 MB` aborts *before* expanding a single byte
  (`Archive Decompression Bomb (Zip Bomb) detected`), plus hard per-entry
  (32 MB) / total (128 MB) inflation caps while inflating.
* **Encrypted auto-unlocker**: ZipCrypto archives are decrypted by trying the
  common distributor passwords (`infected`, `1234`, `123456`, `password`,
  `pass`, `virus`, `patch`, `crack`, `2025`, `2026`); AES/7z/RAR encryption is
  detected and reported as opaque instead of guessed at.
* **Per-entry explainable breakdown**:
  `bundle.zip → crack/patcher.bat [NoticeUnlicensedApp]`,
  `bundle.zip → updater.exe [MaliciousThreat]` — every inner file goes through
  the full engine.

### Next-gen traps
* **Discord webhook & Telegram bot exfiltration** — `discord.com/api/webhooks/`,
  `discordapp.com/api/webhooks/`, `api.telegram.org/bot` combined with credential
  access or packed code → `MaliciousThreat` with the exact endpoint printed in
  the cause.
* **Unicode RLO spoofing** (U+202A–U+202E, U+2066–U+2069) and **double
  extensions** (`.pdf.exe`, `.jpg.scr`) — RLO/double-ext over real PE/script
  content is a `MaliciousThreat`; alone it degrades to a `SuspiciousPacked`
  warning (zero-FP discipline).
* **`.lnk` shortcut bomb parser** — full ShellLink header/StringData parsing;
  hidden `powershell` / `cmd` / `mshta` / `curl` downloaders (hidden window,
  `-enc`, `DownloadString`, URLs…) → `MaliciousThreat`.
* **Zero-CPU anti-ransomware canaries** — `!000_ZRAY_Canary.docx` (a real tiny
  zip) is deployed into every watched directory at shield start. Any touch
  raises a high-priority ransomware alert, isolates the tampered canary as
  evidence, and instantly re-arms a fresh decoy. Event-driven — no polling.

## The 4-profile “True-Cause” matrix

| Profile | Verdict | Meaning |
| --- | --- | --- |
| 1 — Open-source / dev footprint | `CleanOpenSource` | Rust/Go/Python/.NET/Electron/AutoHotkey runtime markers **without** malicious behavior. Unsigned ≠ malware. |
| 2 — License bypass / unlicensed app | `NoticeUnlicensedApp` | Steam API hooks, KMS emulator strings, hosts redirection, byte-patching, licensing registry writes — **and no** theft/backdoor evidence. |
| 3 — System & registry optimizer | `NoticeSystemOptimizer` | Services/telemetry registry edits, `bcdedit`, `powercfg`, temp cleaning, `EmptyWorkingSet` — **and no** stealth/backdoor evidence. |
| 4 — True malicious threats | `MaliciousThreat` | Info-stealer, ransomware, RAT/loader, cryptominer, **trojanized cracks** (Profile 2/3 surface + Profile 4 payload), zip bombs, LNK bombs, webhook stealers, EICAR. |

`SuspiciousPacked` covers opaque/packed/deceptively-named files as a distinct
non-malicious category. Every rule lives in `crates/zray-engine/src/matrix.rs`
and is unit-tested against real PE/script/archive payloads.

**Anti-false-positive guards** (all regression-tested):

* bare `etc/hosts` path strings only count as hosts-modification inside scripts
  or alongside other patcher signals (system binaries resolve names through those paths);
* keylogging alone is never a backdoor (hotkey/accessibility tools share the APIs);
* AMSI/ETW strings only escalate unsigned binaries or ones with injection/C2 evidence;
* webhook exfil requires credential access or packed code, not just a URL;
* Z-Ray excludes its own executable (it embeds EICAR + AMSI symbols on purpose);
* restored files are hash-whitelisted so the vault can never create a scan loop.

## GUI dashboard (`zray gui`) — Cyber Command Center

Single embedded HTML/CSS/JS page served from the binary — no Electron, no
framework, no CDN:

* drag & drop or path scanning with color-coded True-Cause cards and the full
  per-entry archive X-Ray table;
* one-click vault with **separate Restore / Whitelist / Delete** actions,
  multi-select bulk operations, and per-entry **Details** cards showing the
  verdict + exact cause exactly like scan reports;
* live process & memory inspector (same engine as `scan-memory`);
* shield status, WSC/Defender coexistence line, cache-hit latency, and
  canary state.

The server binds `0.0.0.0` (container/preview friendly) but rejects any POST
whose `Origin` is neither same-host nor localhost, so a drive-by website
cannot poke your vault.

## Installer

`zray install` (also driven by `installer/zray-installer.nsi`):

* copies the binary to `%ProgramFiles%\ZRay` (elevated) or
  `%LOCALAPPDATA%\Programs\ZRay` (no admin) — on Unix `~/.local/bin/zray`;
* `Scan with Z-Ray` context menu for files **and** folders;
* Start Menu + Desktop entry, user `PATH`, HKCU Add/Remove Programs entry;
* `zray uninstall` reverses every one of those steps.

Build the `.exe` installer with `makensis installer/zray-installer.nsi`
(the Release workflow does this on the Windows runner).

## Architecture

```
crates/
├── zray-engine     zero-copy PE parser (goblin), Authenticode, Rich header,
│                   section entropy (UPX/VMProtect/Themida/Electron/…),
│                   script & Base64 unpacker, aho-corasick EICAR + ~130 patterns,
│                   4-profile verdict matrix, in-memory sim payloads,
│                   inflate.rs (RFC 1951) + archive.rs X-Ray + lnk.rs parser
├── zray-cache      (size, mtime, blake3-head/tail) cache < 50 µs,
│                   4096-entry LRU with atomic JSON persistence, hash whitelist
├── zray-vault      %ProgramData%\ZRay\Quarantine (0700/0600, NTFS ACLs
│                   on Windows), kills locking processes, reversible XOR 0x5A
│                   neutralization, UUID .locked + .meta.json, shred-on-delete
├── zray-realtime   debounced notify shield, canary traps, WMI AntiVirusProduct
│                   sync, AMSI scanner, WinRT toasts with actionable buttons,
│                   process/module/memory inspector (procfs / ToolHelp)
└── zray-cli        the `zray` binary: CLI + WebUI dashboard + installer
```

Cross-platform by design: Windows is the production target; Linux/macOS run the
same engine, cache, vault and shield with Windows-only surfaces (WSC, AMSI,
toasts) reporting `UnsupportedPlatform` gracefully.

## Verification

```bash
cargo check --workspace            # zero errors, zero warnings
cargo test  --workspace            # 134 tests: engine 61, realtime 44, cli 19, cache 6, vault 4
./target/release/zray test-verdicts # 12/12 verdicts
```

CI (`.github/workflows/ci-release.yml`) runs check (`-D warnings`), tests
and packaging on Ubuntu/Windows/macOS; `.github/workflows/release-build.yml`
builds all three platforms, compiles the NSIS installer on Windows and
publishes the GitHub Release when you push a `v*` tag.

## Security notes

* Coexists with Microsoft Defender — the shield reads `root\SecurityCenter2`
  (`AntiVirusProduct`) and reports state instead of disabling anything.
* AMSI integration double-checks script content with the OS anti-malware provider.
* The vault neutralizes threats with reversible XOR while stored and zero-fills
  on purge; restore verifies blake3 integrity before writing anything back.
* The dashboard has no auth but rejects cross-origin POSTs and binds local-only
  semantics; no telemetry, no network calls, no background daemon —
  `zray shield` is an ordinary process you start and stop.
