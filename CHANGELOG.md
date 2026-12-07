# Changelog

All notable changes to Z-Ray Antivirus & X-Ray Security.

## v1.6.3 — Windows Security now lists Z-Ray (real AV registration) + Security Sync tab removed

### Windows Defender steps aside — registration written the way Windows Security actually reads
- The old code wrote a single wrong key (`Security Center\Provider\Av_{GUID}`);
  Windows only ever reads `Av\{GUID}` **subkeys** (Defender's own entry lives at
  `Av\{D68DDC3A-…}`) — so Z-Ray never appeared in Windows Security and Defender
  kept running fully independently. Registration (installer + engine) now writes
  the real layout: `displayName`, `instanceGuid`, `pathToSignedProductExe`,
  `pathToSignedReportingExe`, `productState` **and** `STATE` = 266240 (enabled +
  definitions current + non-Microsoft — the state every third-party AV shows,
  Malwarebytes included).
- Windows 10/11 only accept AV registrations from protected (PPL) processes;
  the documented `Security Center\Feature\DisableAvCheck=1` switch lets a
  non-PPL AV register — written on every install, removed on uninstall.
  Obsolete `Av_{GUID}` leftovers are cleaned from both registry views.
- Installer shows a one-line note: **restart Windows once** so Windows Security
  lists Z-Ray as the provider and Microsoft Defender steps aside (the provider
  list refreshes after a reboot).

### Security Sync tab removed from the dashboard (user request)
- The **🛡️ Security Sync** tab — nav button, panel and all of its JS — is gone.
  Sync now runs entirely in the background: trust decisions silently keep
  Defender's exclusions in step, and the WSC endpoints (`/api/wsc/*`) remain for
  programmatic use and tests. Windows Security recognition comes from the
  registration above, not from a dashboard tab.

### Verification
- New regression test asserts the registry key is the `Av\{GUID}` layout — never
  the `Av_{GUID}` form Windows ignores.
- Full workspace suite green (151 tests); live dashboard exercised tab-by-tab.

## v1.6.2 — Notification buttons can't be white anymore, sync actually elevates, scans ACT on detections

### Notification action buttons — rebuilt so white boxes are impossible
- The popup's buttons were child owner-draw controls whose `WM_DRAWITEM`
  often never painted — leaving the blank white boxes you kept seeing.
  They are now drawn **inside the card's own double-buffered paint pass**
  (same pass as every other card element) and clicks are hit-tested on the
  card itself. There is no owner-draw path left to fail.
- Hover highlight included; record/close behavior unchanged.

### Windows Security sync now works from a normal (non-admin) session
- `Add-MpPreference` / `Set-MpPreference` require Administrator — the old
  code just failed and the sync stayed broken. Every user-initiated sync
  (Allow/Trust, exclusion Sync button, mode switch) now **retries through a
  real UAC prompt**; decline, timeout (60 s) and errors all surface with
  explicit text — never a silent no-op.
- Automatic registration (install/shield startup) never pops UAC.

### Scans ACT on what they detect
- **Confirmed threats (Malicious / Suspicious-packed) are moved into the
  quarantine vault immediately** during Smart Scan, All Scan, and the
  persistence stage — detection without action is not protection. Restorable
  from the Vault tab as always.
- New live **quarantined** counter on both scan panels + a finish summary
  ("N threat(s) moved to the quarantine vault automatically").
- A threat that *can't* be quarantined (locked/in use) is counted and shown
  as a visible `⚠ threat left in place` finding — never silent.
- Z-Ray's own binary and vault contents are never quarantined.

## v1.6.1 — Right-click menu appears, uninstall removes the exe, scans can't take the app down

### "Scan with Z-Ray" context menu — was never being written
- The binary registered menus with **relative keys** (`reg.exe ADD *\shell\ZRay`);
  reg.exe rejects those, and the error was discarded (`let _ =`) — so the menu
  never appeared. Now: full `HKCU\Software\Classes\…` paths, failures printed
  instead of swallowed. Unit-tested on every platform.
- NSIS wrote its copies into the **32-bit registry view**, where 64-bit Explorer
  never looks. Installer and uninstaller now stay in `SetRegView 64`; legacy
  WOW6432Node copies are cleaned on uninstall.
- New: right-click empty space inside a folder → **Scan Folder Here** (`%V`).
- A right-click with nothing scannable (locked or absent) now shows a **visible
  result card** — never a silent no-op.

### Uninstall actually removes the product
- The uninstaller **kills zray.exe / electron.exe first** — a live process kept
  its own image open, so "uninstall finished" left the exe on disk. After the
  handles drop it deletes with `/REBOOTOK` as a last resort.

### Scans can no longer take the app down
- Removed `panic = "abort"`: it turned *any* thread panic into total process
  death — the "scan freezes halfway, tray icon gone, UI dead" bug. With
  unwinding, the scan pipeline's crash-proof wrapper works as designed: the
  job ends with an error and the dashboard + tray stay alive.
- Locked / access-denied files are **counted and summarized once**
  (`N files skipped — locked or access denied`) instead of spraying per-file
  "OS error" lines during the scan.
- **Stall watchdog**: a job silent for 120 s (a file Windows refuses to
  release) is finished cleanly with its partial results and a visible reason —
  the dashboard can never hang mid-scan again.

### Windows Security — Malwarebytes-style listing
- `/api/wsc/status` now reports `zray_registered` (the Security Center
  `Av_{…}` provider key), and the WSC tab shows it explicitly — it also no
  longer mislabels the product (it matched only the exact string `Z-Ray AV`).
- New **🔎 Open Windows Security** button (launches `windowsdefender:`) so the
  official app can verify Z-Ray is listed in one click.

## v1.6.0 — Professional Notification UI, Working Tray Options, Zero Test Artifacts

### Notification cards (the exact issues in the screenshot)
- **Buttons painted properly**: the owner-draw handler compared against the
  wrong Win32 constant (`ODT_BUTTON` is 3, the code had 1 = `ODT_LISTBOX`),
  so every action button rendered as a blank white box. Fixed — buttons now
  draw in the dashboard's primary/ghost/danger styles with centered labels.
- **No more overlapping rows**: taller card (275px) with dedicated bands —
  cause box, brand watermark, button row and progress bar no longer collide.
- **Text wraps and ellipsizes correctly**: the "word ellipsis" flag held
  `DT_RTLREADING`'s value; cause/path now use `DT_WORDBREAK | DT_EDITCONTROL
  | DT_END_ELLIPSIS` so long summaries wrap inside the rounded box.
- **Professional button labels**: `Allow & Trust / Undo Changes / Quarantine /
  Inspect` (emoji removed — GDI renders them unreliably).
- Detection-cause badge emoji dropped for consistent rendering across the
  GDI card, HTML popup and dashboard.

### Tray options — actually work, look official
- Plain-text menu (no emoji tofu): Open Dashboard, Quick Scan (Processes),
  Scan File or Archive..., Pause Shield (15 minutes / 1 hour), Resume Shield,
  Open Quarantine Vault, Exit Z-Ray.
- **State-aware menu**: pause items gray out while paused, Resume grays out
  while running.
- **Options now show results**: scans open a visible report console instead
  of `CREATE_NO_WINDOW` (which made them look dead); Open Quarantine Vault
  opens the dashboard vault instead of an invisible console listing.
- Removed the "Test Custom Z-Ray Notification" entry.

### Zero test subjects in the product UI
- Removed the dashboard's Simulate Optimizer/Installer/Trojanized buttons,
  the /notify-popup preview buttons, their JS and the dead simulate API
  routes; empty states no longer say "press simulate".
- The HTML popup never falls back to a fake `fake_crack.bat` threat card —
  with nothing real to show it closes itself.
- Removed the demo notification card entirely.

## v1.5.0 — Working Title-Bar, Real Tray Icon & Crash-Proof Scans

### Fixed
- **Title-bar controls act on the right window**: min/max/close and window
  commands targeted the hidden native fallback HWND instead of the attached
  Electron shell — buttons now drive the visible window.
- **The window is actually draggable**: frameless drag via CSS
  `-webkit-app-region` on the dashboard title bar and the notification
  popup; buttons stay clickable inside the drag region.
- **Mid-scan freezes can't happen**: smart/all scan pipelines run inside
  `catch_unwind` and always reach `finish()` (even on panic), so the job
  state can never wedge `running`; a panicking file no longer kills its
  worker thread.
- **Tray icon = the real Z-Ray app icon**: the tray loads the shipped
  `zray.ico` once and uses it in every state (procedural icons remain only
  as a fallback) — the tray now matches the app window.
- **Notification progress bar** sits inside the rounded toast card instead
  of poking square edges past the corners.

### Auto-updater — checks and installs by itself, never a silent skip
- Background auto-check on start + every 6 hours: downloads the GitHub
  release, verifies SHA-256, swaps the binary (with rollback so a failed
  swap never leaves no program), then restarts through a detached waiter
  after the tray icon is closed cleanly (no ghost icons).
- **Permission problems are solved, not skipped**: when the install
  directory is not writable (e.g. Program Files) the verified download is
  handed to an elevated helper (UAC) that finishes the swap after exit;
  declining elevation shows a clear "needs Administrator — not skipped"
  notification card.
- Active scans defer the update cycle (a restart never kills a running
  job); network hiccups just retry next cycle.
- `zray gui` now logs Windows Security registration failures instead of
  swallowing them; the Update panel documents the behavior.

### Tests (CI realtime)
- Folder `/api/scan` returns a job instantly; `/api/scan/progress` and
  `/api/status` keep answering while it runs; cancel always drains it.
- Cancelled scans always finish; panic-wrapper payload reporting.
- Windows WSC provider register → visible → unregister round-trip
  (elevated runners; clean skip elsewhere).

## v1.4.0 — Windows Security Sync + Stuck-Scan Fixes

### Scan engine — never stuck
- **Non-regular files rejected before open**: directories, FIFOs, sockets
  and devices are skipped up front — opening a FIFO blocked forever (the
  classic "scan stuck").
- **Giant files scan a bounded head sample**: files >512 MB scan a 32 MB
  head window — multi-GB files return a verdict immediately instead of
  grinding for minutes with no feedback.
- **Folder paths run as a live job**: typing a folder in the dashboard
  starts the same pipeline as 🌐 All Scan (progress bar, findings, cancel)
  instead of blocking the HTTP request until the whole tree finishes.
- **Dropped files scan server-side in the Electron shell**: the shell
  preload passes the real path to the API — no gigabyte uploads into the
  renderer; >64 MB drops outside the shell get a clear "type the path"
  message instead of a spinner that never ends.

### Windows Security Center — realtime-protection sync (Malwarebytes-style)
- Z-Ray registers **`HKLM\SOFTWARE\Microsoft\Security Center\Provider\Av_{GUID}`**
  with `displayName` **Z-Ray Antivirus**, product paths and
  `productState = 266240` (enabled + up-to-date) — the exact registry API
  third-party AVs use to appear in Windows Security with a live state
  (the WMI `AntiVirusProduct` class is read-only for vendors).
- Registered by **Z-Ray Setup** (admin), **`zray install`**, and
  best-effort at dashboard start; removed on uninstall.
- The coexistence summary now reports whether the provider entry is live.

## v1.3.0 — Bundled Electron UI Shell (Electron-Only UI)

### Phase 5 v5 — Electron is THE UI engine (user decision)
- **Bundled Electron shell** (`ui/`, Electron 43.4.0): Z-Ray's own
  self-contained **frameless Chromium window**
  (`frame:false` + hidden titlebar, HTML titlebar is the titlebar,
  1400×900, min 980×620, `#070A12` background, menu-less dark theme)
  that needs **no WebView2 runtime and no installed browser**.
- **Electron-only UI**: the system-browser `--app` Chromium path and the
  whole legacy WebView2 host were removed from the engine — the chain is
  **bundled Electron shell → native canvas** (Retry / reinstall hint).
- Isolated profile `%LOCALAPPDATA%\ZRay\ElectronProfile`; dashboard
  loads with a cold-start retry loop; `/notify-popup` opens as a small
  frameless card; every other popup/navigation is denied.
- Packaging: release CI runs `npm ci` (lockfile committed), stages
  `electron/dist` + shell files as `dist/ui`, stamps the Z-Ray
  icon/description onto `electron.exe` (rcedit), and ships the folder
  in both the portable zip and the NSIS installer (`$INSTDIR\ui`).
- Closing the shell quits it — tray/double-click focus relaunches it
  (same contract as the other engines).

## v1.2.0 — Standalone Chromium Engine (No WebView2 Dependency)

### Phase 5 v4 — Chromium IS the engine (user decision)
- **Standalone `--app` Chromium launches first, always** — WebView2 is
  never probed when a Chromium-family browser exists, so a missing *or
  broken* WebView2 runtime (present registry key, dead install) can no
  longer hijack startup into the dead WebView2 path / fallback canvas.
  WebView2 remains only for machines with zero Chromium browsers; the
  GDI canvas with an install-a-browser hint is the last resort.
- **Browser discovery**: Edge / Chrome / Brave + Beta/Dev channels,
  Vivaldi, Chromium, Opera — system + per-user installs, `App Paths`
  registry, and `PATH` search.
- **Window size increased to 1400×900** (was 1240×800).
- Launch hook polls up to 15 s, re-applies the frameless style after the
  page settles (Chromium can re-add its own frame), and shows
  "Chromium window did not appear" on the shell if the launch fails.
- Reopening from the tray / second double-click **relaunches Chromium**
  when its window was closed (native shell shows the launching state).

## v1.1.0 — Zero Console · Frameless Chromium · Reason Banners

### Phase 5 v3
- **Zero Console**: `windows_subsystem = "windows"` + console re-attach
  only when args are present; `CREATE_NO_WINDOW` on every workspace
  `Command`.
- **Launch flow**: no-args / `zray gui` boots server + registry sentry +
  Z-Pulse tray + main window; tray click / **Open Z-Ray Dashboard**
  refocuses; window ✕ hides to tray.
- **Frameless main window** (1240×800) with HTML titlebar — glowing
  shield, `Z-RAY · EXPLAINABLE SECURITY BY TEAM Z-LAG`, radar pill, 🔔
  bell drawer, `─ □ ✕` → `/api/window/{minimize,maximize,close,drag}`.
- **Always-highlighted detection reason banners**
  (`.exact-reason-highlight`) in every view: severity neon borders,
  `🔍 EXACT DETECTION CAUSE — WHY Z-RAY FLAGGED THIS:` badge,
  `<mark class="reason-chip">` keyword chips.
- **Overview hero**: Z-Pulse radar orb + three glass action cards.
- **Notification popup**: 440×255 glass card, slide-in, hover-pause,
  four spec buttons incl. **🔎 Inspect in Z-Ray**.
- **NSIS**: finish-page launch prompt, `Z-Ray Antivirus.lnk` shortcuts,
  HKCU `ZRayShield` Run entry.

## v1.0.0 — Standalone Embedded WebView2 Desktop (Zero External Browsers)

### Phase 5 v2 — in-process WebView2 host
- **100% standalone desktop UI** — `zray.exe` no longer spawns
  `msedge/chrome/brave --app` windows. The main window is a frameless Win32
  `"ZRayNativeWindow"` (1200x780) hosting the dashboard in an **embedded
  WebView2 controller** loaded in-process from the machine's
  `EmbeddedBrowserWebView.dll` (EdgeUpdate `Clients\{F3017226-…}` registry +
  `Microsoft\EdgeWebView\Application\*\EBWebViewd\` discovery; raw COM
  `CreateWebViewEnvironmentWithOptionsInternal` → `CreateCoreWebView2Controller`
  → `Navigate`, `put_Bounds` on `WM_SIZE`).
- **GDI fallback canvas** — while WebView2 initializes (or when the runtime
  is absent, e.g. Server Core) a double-buffered `CreateDIBSection` dark
  canvas with Segoe UI renders live status and clickable
  `[Retry WebView2]` / `[Copy Dashboard URL]` buttons — the window ALWAYS
  opens and NEVER launches an external browser.
- **Custom frameless titlebar** — GDI `─ □ ✕` buttons, `WM_NCHITTEST` →
  `HTCAPTION` drag + edge resize, DWM dark mode,
  `DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND`, `WM_SETICON`
  (`assets/zray.ico`).
- **Double-click entry** — `zray.exe` with no arguments hides the console
  (`GetConsoleWindow` + `SW_HIDE`), starts the Z-Pulse animated tray +
  shield, and opens the native window + dashboard; a second double-click
  focuses the running window.
- **Cyber-HUD popup** — native borderless card at spec size **430x245**
  (`WS_POPUP`, `WS_EX_TOPMOST|TOOLWINDOW|NOACTIVATE`, above the taskbar via
  `SPI_GETWORKAREA`), now **GDI double-buffered** with hover-pause countdown
  and hit-tested buttons; `POST /api/notify/close` closes open cards.
- **Zero external browsers on Windows** — dashboard/scan links print the
  URL instead of `cmd /c start`.

### Verified
- Windows Security Sync (WSC) section from v0.4.0 unchanged: status/mode/
  exclude APIs, 🛡️ panel, Allow/Trust → `Add-MpPreference -ExclusionPath`.
- `RUSTFLAGS="-D warnings"` clean · **134 tests** green · Linux/macOS/
  Windows CI green.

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
