# Changelog

All notable changes to Z-Ray Antivirus & X-Ray Security.

## v0.4.0 — Native Chromium Desktop + Windows Security Sync

### Phase 4 — Native Chromium windows & registry matrix
- **Native Chromium Cyber-HUD** — threat/notification cards render in custom
  Win32 windows (DWM rounded corners, taskbar flash, hover-highlighted
  `Allow / Undo / Quarantine / Full Z-Ray` buttons); no WebView2 dependency.
- **Installer & Registry Sentry** — live classification of installer,
  optimizer and registry writes with a full explanation matrix (badge,
  process, key/value, before→after translation, Undo), auto-revert of hostile
  changes (Run-key backdoors, webhook C2, IFEO image hijacks) and
  trojanized-crack explanation cards.
- **Dashboard** — dedicated Registry Sentry panel with simulate controls,
  process inspector and vault reason cards.

### Phase 5 — Windows Security Sync bridge
- **`WscSyncState`** — two-way bridge state: installed AV products and hex
  `productState` from `root\SecurityCenter2`, Defender real-time + tamper
  protection, engine/signature versions (`Get-MpComputerStatus`), Z-Ray AMSI
  readiness, and the synced exclusion list — persisted as JSON with a
  deterministic simulation on non-Windows CI.
- **Malwarebytes-style mode toggle** — 🤝 Smart Coexistence (default) vs
  ⚡ Primary Standalone (requests `Set-MpPreference -DisableRealtimeMonitoring`
  when elevated), via `POST /api/wsc/mode`.
- **Automatic Defender exclusion sync** — Allow/Trust card clicks, quarantine
  restores, `zray install` and shield startup bridge paths into official
  Windows Defender exclusions (`Add-MpPreference -ExclusionPath` /
  `Remove-MpPreference`), with manual sync/revoke via `POST /api/wsc/exclude`.
- **Dashboard panel** — 🛡️ Windows Security Sync with live status line
  (`🟢 Synced · Coexistence Active`), engine list, AMSI state and the
  synced-exclusion list; confirmation badge *✓ Whitelisted in Z-Ray & Synced
  to Windows Security Exclusions*.
- **macOS release target** — universal `zray-macos-universal` binary
  (Apple Silicon + Intel) built and published by the release pipeline.

### Fixes
- Dashboard script: two pre-existing syntax errors (`vaultDetail` redeclared,
  unterminated string in the registry value-name prefix) that prevented the
  whole dashboard JavaScript from compiling in browsers.

## v0.3.0 — Z-Pulse Command Center

- Z-Pulse animated tray, Smart Scan / All Scan with live telemetry,
  Explorer right-click deep X-Ray, context-menu scan cards, quarantine vault
  with reason cards, self-updater with SHA256SUMS verification, portable
  Windows build without VCRUNTIME140.dll (static CRT).
