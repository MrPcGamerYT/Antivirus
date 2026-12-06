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
!define PRODUCT_VERSION     "1.6.0"
!define PRODUCT_EXE         "zray.exe"
!define PRODUCT_UNINST_KEY  "Software\Microsoft\Windows\CurrentVersion\Uninstall\ZRay"
!define PRODUCT_CTX_MENU    "Software\Classes\*\shell\ZRay"
!define PRODUCT_CTX_DIR     "Software\Classes\Directory\shell\ZRay"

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

  ; Windows Security Center — register Z-Ray as the realtime AV provider.
  ; Registry Security Center\Provider API: the mechanism Malwarebytes-style
  ; products use to appear in Windows Security with a live productState.
  ; Explicit 64-bit registry view: Windows Security reads the 64-bit view on
  ; x64; a 32-bit NSIS default would write into WOW6432Node where nobody looks.
  SetRegView 32
  DeleteRegKey HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av_{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}"
  SetRegView 64
  WriteRegStr HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av_{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}" "displayName" "Z-Ray Antivirus"
  WriteRegStr HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av_{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}" "pathToSignedProductExe" "$INSTDIR\${PRODUCT_EXE}"
  WriteRegStr HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av_{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}" "pathToSignedReportingExe" "$INSTDIR\${PRODUCT_EXE}"
  WriteRegDWORD HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av_{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}" "productState" 266240
  SetRegView 32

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
SectionEnd

Section "Uninstall"
  ; --- Reverse PATH/context-menu via the product binary first -------------
  IfFileExists "$INSTDIR\${PRODUCT_EXE}" 0 +2
    nsExec::ExecToLog '"$INSTDIR\${PRODUCT_EXE}" uninstall'

  ; --- Context menu (belt & braces) --------------------------------------
  DeleteRegKey HKCR "${PRODUCT_CTX_MENU}"
  DeleteRegKey HKCR "${PRODUCT_CTX_DIR}"
  DeleteRegKey HKCR ".zip\shell\ZRay"
  DeleteRegKey HKCR ".7z\shell\ZRay"
  DeleteRegKey HKCR ".rar\shell\ZRay"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "ZRayPulse"

  ; --- Shortcuts ----------------------------------------------------------
  Delete "$DESKTOP\Z-Ray.lnk"
  RMDir /r "$SMPROGRAMS\$StartMenuFolder"

  ; --- Uninstall registry entry ------------------------------------------
  DeleteRegKey HKLM "${PRODUCT_UNINST_KEY}"

  ; --- Registry -----------------------------------------------------------
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "ZRayShield"
  SetRegView 64
  DeleteRegKey HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av_{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}"
  SetRegView 32
  DeleteRegKey HKLM "SOFTWARE\Microsoft\Security Center\Provider\Av_{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}"
  DeleteRegKey HKLM "${PRODUCT_UNINST_KEY}"
  DeleteRegKey HKLM "Software\ZRay"

  ; --- Files --------------------------------------------------------------
  Delete "$INSTDIR\${PRODUCT_EXE}"
  Delete "$INSTDIR\zray.ico"
  Delete "$INSTDIR\uninstall.exe"
  RMDir /r "$INSTDIR\ui"
  RMDir "$INSTDIR"
SectionEnd

; The binary itself owns PATH / context-menu / uninstall-registry mutations
; (`zray install` / `zray uninstall`), so this script only needs to lay down
; files, shortcuts and the Add/Remove Programs entry.
