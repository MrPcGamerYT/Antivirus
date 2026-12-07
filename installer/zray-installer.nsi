; ============================================================================
;  Z-Ray — native Windows installer (NSIS)
; ----------------------------------------------------------------------------
;  Build (on Windows or with makensis available):
;      makensis installer/zray-installer.nsi
;  expects the release binary at ..\target\release\zray.exe
;
;  What it installs:
;    * %ProgramFiles%\ZRay\zray.exe   (system-wide, admin)
;    * Start Menu shortcut "Z-Ray"
;    * Desktop shortcut
;    * "🛡️ Scan with Z-Ray X-Ray" context menus (files/folders/archives →
;      `zray scan --context-scan` → Cyber-HUD popup + dashboard deep X-Ray view)
;    * Add/Remove Programs (Uninstall) entry with a full uninstaller
;    * optionally adds the install dir to the system PATH
;
;  The uninstaller reverses every one of those steps.
; ============================================================================

!include "MUI2.nsh"
!include "FileFunc.nsh"

!define PRODUCT_NAME        "Z-Ray"
!define PRODUCT_PUBLISHER   "Team Z-Lag"
!define PRODUCT_VERSION     "1.6.3"
!define PRODUCT_EXE         "zray.exe"
!define PRODUCT_UNINST_KEY  "Software\Microsoft\Windows\CurrentVersion\Uninstall\ZRay"
!define PRODUCT_CTX_MENU    "Software\Classes\*\shell\ZRay"
!define PRODUCT_CTX_DIR     "Software\Classes\Directory\shell\ZRay"
!define PRODUCT_CTX_BG      "Software\Classes\Directory\Background\shell\ZRay"

; --- Version info (Explorer → Properties) -----------------
VIProductVersion "${PRODUCT_VERSION}.0"
VIAddVersionKey "ProductName"      "Z-Ray Antivirus & Z-Pulse Shield"
VIAddVersionKey "FileDescription"  "Z-Ray Antivirus & Z-Pulse Shield by Team Z-Lag"
VIAddVersionKey "CompanyName"      "Team Z-Lag"
VIAddVersionKey "LegalCopyright"   "Copyright (c) Team Z-Lag"
VIAddVersionKey "ProductVersion"   "${PRODUCT_VERSION}"
VIAddVersionKey "FileVersion"      "${PRODUCT_VERSION}.0"
VIAddVersionKey "OriginalFilename" "ZRay-Setup-x86_64.exe"

Name "${PRODUCT_NAME}"
Icon "..\assets\zray.ico"
UninstallIcon "..\assets\zray.ico"
OutFile "ZRay-Setup-${PRODUCT_VERSION}.exe"
InstallDir "$PROGRAMFILES64\ZRay"
InstallDirRegKey HKLM "Software\ZRay" "InstallDir"
RequestExecutionLevel admin
Unicode True
SetCompressor /SOLID lzma

!define MUI_ABORTWARNING
!define MUI_ICON "..\assets\zray.ico"
!define MUI_UNICON "..\assets\zray.ico"
; Dark-ish brand colors
!define MUI_INSTFILESPAGES_COLORS "000000|FFFFFF"

Var StartMenuFolder

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_STARTMENU "Application" $StartMenuFolder
!insertmacro MUI_PAGE_INSTFILES
; Phase 5: offer launching the UI + Z-Pulse tray shield right after setup.
!define MUI_FINISHPAGE_RUN "$INSTDIR\zray.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch Z-Ray Antivirus & Z-Pulse Tray Shield now"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH

!insertmacro MUI_LANGUAGE "English"


Section "Z-Ray (required)" SEC_MAIN
  SectionIn RO

  ; --- Core binary --------------------------------------------------------
  SetOutPath "$INSTDIR"
  File "..\target\release\${PRODUCT_EXE}"
  File "..\assets\zray.ico"

  ; Windows Security Center — register Z-Ray as the realtime AV provider
  ; with the layout Windows Security ACTUALLY reads: the `Av` key
  ; CONTAINS a `{GUID}` subkey (Defender lives at Av\{D68DDC3A-…}).
  ; Older builds wrote one wrong key `Av_{GUID}` — Windows ignored it,
  ; so Z-Ray never appeared in Windows Security and Defender kept
  ; running independently. Explicit 64-bit view: this key lives in the
  ; real SOFTWARE hive, never under WOW6432Node.
  SetRegView 32
  DeleteRegKey HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av_{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}"
  SetRegView 64
  DeleteRegKey HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av_{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}"
  WriteRegStr HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av\{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}" "displayName" "Z-Ray Antivirus"
  WriteRegStr HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av\{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}" "instanceGuid" "{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}"
  WriteRegStr HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av\{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}" "pathToSignedProductExe" "$INSTDIR\${PRODUCT_EXE}"
  WriteRegStr HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av\{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}" "pathToSignedReportingExe" "$INSTDIR\${PRODUCT_EXE}"
  WriteRegDWORD HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av\{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}" "productState" 266240
  WriteRegDWORD HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av\{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}" "STATE" 266240
  ; Windows 10/11 only accept AV registrations from protected (PPL)
  ; processes unless this Feature switch is on — without it WSC ignores
  ; the key above and Defender keeps running independently.
  WriteRegDWORD HKLM "SOFTWARE\Microsoft\Security Center\Feature" "DisableAvCheck" 1
  ; STAY in the 64-bit view for the rest of the section: Explorer reads
  ; context menus from the 64-bit HKCR only — the old SetRegView 32 here
  ; landed every menu under WOW6432Node where nobody looks (the "context
  ; menu missing" bug).

  ; Bundled Electron UI shell — self-contained frameless Chromium engine
  ; (first-choice UI; no WebView2 runtime or installed browser needed).
  SetOutPath "$INSTDIR\ui"
  File /r "..\dist\ui\*.*"
  SetOutPath "$INSTDIR"

  ; --- Start Menu + Desktop shortcuts -------------------------------------
  CreateDirectory "$SMPROGRAMS\$StartMenuFolder"
  CreateShortCut "$SMPROGRAMS\$StartMenuFolder\Z-Ray Antivirus.lnk" "$INSTDIR\${PRODUCT_EXE}" "gui" "$INSTDIR\zray.ico"
  CreateShortCut "$SMPROGRAMS\$StartMenuFolder\Uninstall.lnk" "$INSTDIR\uninstall.exe"
  CreateShortCut "$DESKTOP\Z-Ray Antivirus.lnk" "$INSTDIR\${PRODUCT_EXE}" "gui" "$INSTDIR\zray.ico"

  ; --- Context menu: Scan with Z-Ray (files + folders) --------------
  WriteRegStr HKCR "${PRODUCT_CTX_MENU}" "" "🛡️ Scan with Z-Ray X-Ray"
  WriteRegStr HKCR "${PRODUCT_CTX_MENU}" "Icon" "$INSTDIR\${PRODUCT_EXE},0"
  WriteRegStr HKCR "${PRODUCT_CTX_MENU}\command" "" '"$INSTDIR\${PRODUCT_EXE}" scan --context-scan "%1"'
  WriteRegStr HKCR "${PRODUCT_CTX_DIR}" "" "🛡️ Scan with Z-Ray X-Ray"
  WriteRegStr HKCR "${PRODUCT_CTX_DIR}" "Icon" "$INSTDIR\${PRODUCT_EXE},0"
  WriteRegStr HKCR "${PRODUCT_CTX_DIR}\command" "" '"$INSTDIR\${PRODUCT_EXE}" scan --context-scan "%1"'
  ; Right-click empty space inside a folder → scan the folder (%V).
  WriteRegStr HKCR "${PRODUCT_CTX_BG}" "" "🛡️ Scan Folder Here with Z-Ray X-Ray"
  WriteRegStr HKCR "${PRODUCT_CTX_BG}" "Icon" "$INSTDIR\${PRODUCT_EXE},0"
  WriteRegStr HKCR "${PRODUCT_CTX_BG}\command" "" '"$INSTDIR\${PRODUCT_EXE}" scan --context-scan "%V"'

  ; Archive associations (.zip/.7z/.rar) get the X-Ray menu too
  WriteRegStr HKCR ".zip\shell\ZRay" "" "Scan Inside Archive with Z-Ray X-Ray"
  WriteRegStr HKCR ".zip\shell\ZRay" "Icon" "$INSTDIR\${PRODUCT_EXE},0"
  WriteRegStr HKCR ".zip\shell\ZRay\command" "" '"$INSTDIR\${PRODUCT_EXE}" scan --context-scan "%1"'
  WriteRegStr HKCR ".7z\shell\ZRay" "" "Scan Inside Archive with Z-Ray X-Ray"
  WriteRegStr HKCR ".7z\shell\ZRay" "Icon" "$INSTDIR\${PRODUCT_EXE},0"
  WriteRegStr HKCR ".7z\shell\ZRay\command" "" '"$INSTDIR\${PRODUCT_EXE}" scan --context-scan "%1"'
  WriteRegStr HKCR ".rar\shell\ZRay" "" "Scan Inside Archive with Z-Ray X-Ray"
  WriteRegStr HKCR ".rar\shell\ZRay" "Icon" "$INSTDIR\${PRODUCT_EXE},0"
  WriteRegStr HKCR ".rar\shell\ZRay\command" "" '"$INSTDIR\${PRODUCT_EXE}" scan --context-scan "%1"'

  ; Auto-start the Z-Pulse tray shield at logon (all users)
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "ZRayPulse" '"$INSTDIR\${PRODUCT_EXE}" tray'
  ; Spec ZRayShield: full Z-Ray boot (UI + tray) on user sign-in.
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "ZRayShield" '"$INSTDIR\${PRODUCT_EXE}"'

  ; --- Uninstaller + Add/Remove Programs entry ----------------------------
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "DisplayName" "${PRODUCT_NAME}"
  WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "Publisher" "${PRODUCT_PUBLISHER}"
  WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "DisplayIcon" "$INSTDIR\${PRODUCT_EXE}"
  WriteRegDWORD HKLM "${PRODUCT_UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${PRODUCT_UNINST_KEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKLM "${PRODUCT_UNINST_KEY}" "EstimatedSize" "$0"

  ; --- PATH (system): append-only, done by the binary's own installer ------
  ; The NSIS layer copies the binary first; `zray.exe install` then performs
  ; the registry/context-menu/PATH work with the same code paths as a
  ; manual install (keeps one source of truth and avoids plugin macros).
  nsExec::ExecToLog '"$INSTDIR\${PRODUCT_EXE}" install'

  WriteRegStr HKLM "Software\ZRay" "InstallDir" "$INSTDIR"
  MessageBox MB_ICONINFORMATION|MB_OK "Z-Ray is installed.$\r$\n$\r$\nRestart Windows once so Windows Security lists Z-Ray Antivirus as your provider and Microsoft Defender steps aside (the provider list refreshes after a reboot)."
SectionEnd

Section "Uninstall"
  ; A live zray.exe keeps its own image open: the old uninstaller
  ; "finished" while the exe stayed on disk. Kill the app (and its
  ; Electron shell) first, give the handles a moment to drop, then
  ; everything below deletes with /REBOOTOK as a last resort.
  nsExec::ExecToLog 'taskkill /F /IM zray.exe /T'
  nsExec::ExecToLog 'taskkill /F /IM electron.exe /T'
  Sleep 1500

  ; --- Reverse PATH/context-menu via the product binary first -------------
  IfFileExists "$INSTDIR\${PRODUCT_EXE}" 0 +2
    nsExec::ExecToLog '"$INSTDIR\${PRODUCT_EXE}" uninstall'

  ; --- Context menu — 64-bit view (what Explorer actually reads) ---------
  SetRegView 64
  DeleteRegKey HKCR "${PRODUCT_CTX_MENU}"
  DeleteRegKey HKCR "${PRODUCT_CTX_DIR}"
  DeleteRegKey HKCR "${PRODUCT_CTX_BG}"
  DeleteRegKey HKCR ".zip\shell\ZRay"
  DeleteRegKey HKCR ".7z\shell\ZRay"
  DeleteRegKey HKCR ".rar\shell\ZRay"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "ZRayPulse"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "ZRayPulse"

  ; --- Shortcuts ----------------------------------------------------------
  Delete "$DESKTOP\Z-Ray.lnk"
  RMDir /r "$SMPROGRAMS\$StartMenuFolder"

  ; --- Uninstall registry entry ------------------------------------------
  DeleteRegKey HKLM "${PRODUCT_UNINST_KEY}"

  ; --- Registry -----------------------------------------------------------
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "ZRayShield"
  DeleteRegKey HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av\{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}"
  DeleteRegKey HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av_{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}"
  DeleteRegValue HKLM "SOFTWARE\Microsoft\Security Center\Feature" "DisableAvCheck"
  DeleteRegKey HKLM "Software\ZRay"

  ; --- Legacy 32-bit-view cleanup (old builds wrote WOW6432Node copies) ---
  SetRegView 32
  DeleteRegKey HKCR "${PRODUCT_CTX_MENU}"
  DeleteRegKey HKCR "${PRODUCT_CTX_DIR}"
  DeleteRegKey HKCR "${PRODUCT_CTX_BG}"
  DeleteRegKey HKCR ".zip\shell\ZRay"
  DeleteRegKey HKCR ".7z\shell\ZRay"
  DeleteRegKey HKCR ".rar\shell\ZRay"
  DeleteRegKey HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av\{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}"
  DeleteRegKey HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av_{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}"
  DeleteRegKey HKLM "${PRODUCT_UNINST_KEY}"
  SetRegView 64

  ; --- Files — /REBOOTOK so a just-killed process can't strand the exe ----
  Delete /REBOOTOK "$INSTDIR\${PRODUCT_EXE}"
  Delete /REBOOTOK "$INSTDIR\zray.ico"
  Delete /REBOOTOK "$INSTDIR\uninstall.exe"
  RMDir /r "$INSTDIR\ui"
  RMDir "$INSTDIR"
SectionEnd

; The binary itself owns PATH / context-menu / uninstall-registry mutations
; (`zray install` / `zray uninstall`), so this script only needs to lay down
; files, shortcuts and the Add/Remove Programs entry.
