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
;    * "Scan with Z-Ray (Explainable X-Ray)" context menu for files AND folders
;    * Add/Remove Programs (Uninstall) entry with a full uninstaller
;    * optionally adds the install dir to the system PATH
;
;  The uninstaller reverses every one of those steps.
; ============================================================================

!include "MUI2.nsh"
!include "FileFunc.nsh"

!define PRODUCT_NAME        "Z-Ray"
!define PRODUCT_PUBLISHER   "Team Z-Lag"
!define PRODUCT_VERSION     "0.2.0"
!define PRODUCT_EXE         "zray.exe"
!define PRODUCT_UNINST_KEY  "Software\Microsoft\Windows\CurrentVersion\Uninstall\ZRay"
!define PRODUCT_CTX_MENU    "Software\Classes\*\shell\ZRay"
!define PRODUCT_CTX_DIR     "Software\Classes\Directory\shell\ZRay"

Name "${PRODUCT_NAME}"
OutFile "ZRay-Setup-${PRODUCT_VERSION}.exe"
InstallDir "$PROGRAMFILES64\ZRay"
InstallDirRegKey HKLM "Software\ZRay" "InstallDir"
RequestExecutionLevel admin
Unicode True
SetCompressor /SOLID lzma

!define MUI_ABORTWARNING
!define MUI_ICON "${NSISDIR}\Contrib\Graphics\Icons\modern-install.ico"
!define MUI_UNICON "${NSISDIR}\Contrib\Graphics\Icons\modern-uninstall.ico"
; Dark-ish brand colors
!define MUI_INSTFILESPAGES_COLORS "000000|FFFFFF"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_STARTMENU "Application" $StartMenuFolder
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH

!insertmacro MUI_LANGUAGE "English"

Var StartMenuFolder

Section "Z-Ray (required)" SEC_MAIN
  SectionIn RO

  ; --- Core binary --------------------------------------------------------
  SetOutPath "$INSTDIR"
  File "..\target\release\${PRODUCT_EXE}"

  ; --- Start Menu + Desktop shortcuts -------------------------------------
  CreateDirectory "$SMPROGRAMS\$StartMenuFolder"
  CreateShortCut "$SMPROGRAMS\$StartMenuFolder\Z-Ray.lnk" "$INSTDIR\${PRODUCT_EXE}" "gui"
  CreateShortCut "$SMPROGRAMS\$StartMenuFolder\Uninstall.lnk" "$INSTDIR\uninstall.exe"
  CreateShortCut "$DESKTOP\Z-Ray.lnk" "$INSTDIR\${PRODUCT_EXE}" "gui"

  ; --- Context menu: Scan with Z-Ray (files + folders) --------------
  WriteRegStr HKCR "${PRODUCT_CTX_MENU}" "" "Scan with Z-Ray (Explainable X-Ray)"
  WriteRegStr HKCR "${PRODUCT_CTX_MENU}" "Icon" "$INSTDIR\${PRODUCT_EXE}"
  WriteRegStr HKCR "${PRODUCT_CTX_MENU}\command" "" "\"$INSTDIR\${PRODUCT_EXE}\" scan \"%1\""
  WriteRegStr HKCR "${PRODUCT_CTX_DIR}" "" "Scan with Z-Ray (Explainable X-Ray)"
  WriteRegStr HKCR "${PRODUCT_CTX_DIR}" "Icon" "$INSTDIR\${PRODUCT_EXE}"
  WriteRegStr HKCR "${PRODUCT_CTX_DIR}\command" "" "\"$INSTDIR\${PRODUCT_EXE}\" scan \"%1\""

  ; Archive associations (.zip/.7z/.rar) get the X-Ray menu too
  WriteRegStr HKCR ".zip\shell\ZRay" "" "Scan with Z-Ray (Explainable X-Ray)"
  WriteRegStr HKCR ".zip\shell\ZRay\command" "" "\"$INSTDIR\${PRODUCT_EXE}\" scan \"%1\""
  WriteRegStr HKCR ".7z\shell\ZRay" "" "Scan with Z-Ray (Explainable X-Ray)"
  WriteRegStr HKCR ".7z\shell\ZRay\command" "" "\"$INSTDIR\${PRODUCT_EXE}\" scan \"%1\""
  WriteRegStr HKCR ".rar\shell\ZRay" "" "Scan with Z-Ray (Explainable X-Ray)"
  WriteRegStr HKCR ".rar\shell\ZRay\command" "" "\"$INSTDIR\${PRODUCT_EXE}\" scan \"%1\""

  ; Auto-start the Z-Pulse tray shield at logon (all users)
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "ZRayPulse" "\"$INSTDIR\${PRODUCT_EXE}\" tray"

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
  DeleteRegKey HKLM "${PRODUCT_UNINST_KEY}"
  DeleteRegKey HKLM "Software\ZRay"

  ; --- Files --------------------------------------------------------------
  Delete "$INSTDIR\${PRODUCT_EXE}"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd

; The binary itself owns PATH / context-menu / uninstall-registry mutations
; (`zray install` / `zray uninstall`), so this script only needs to lay down
; files, shortcuts and the Add/Remove Programs entry.
