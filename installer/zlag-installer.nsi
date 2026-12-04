; ============================================================================
;  ZLAG Shield — native Windows installer (NSIS)
; ----------------------------------------------------------------------------
;  Build (on Windows or with makensis available):
;      makensis installer/zlag-installer.nsi
;  expects the release binary at ..\target\release\zlag.exe
;
;  What it installs:
;    * %ProgramFiles%\ZLAGShield\zlag.exe   (system-wide, admin)
;    * Start Menu shortcut "ZLAG Shield"
;    * Desktop shortcut
;    * "Scan with ZLAG Shield" context menu for files AND folders
;    * Add/Remove Programs (Uninstall) entry with a full uninstaller
;    * optionally adds the install dir to the system PATH
;
;  The uninstaller reverses every one of those steps.
; ============================================================================

!include "MUI2.nsh"
!include "FileFunc.nsh"

!define PRODUCT_NAME        "ZLAG Shield"
!define PRODUCT_PUBLISHER   "ZLAG Team"
!define PRODUCT_VERSION     "0.2.0"
!define PRODUCT_EXE         "zlag.exe"
!define PRODUCT_UNINST_KEY  "Software\Microsoft\Windows\CurrentVersion\Uninstall\ZLAGShield"
!define PRODUCT_CTX_MENU    "Software\Classes\*\shell\ZLAGShield"
!define PRODUCT_CTX_DIR     "Software\Classes\Directory\shell\ZLAGShield"

Name "${PRODUCT_NAME}"
OutFile "zlag-installer-${PRODUCT_VERSION}.exe"
InstallDir "$PROGRAMFILES64\ZLAGShield"
InstallDirRegKey HKLM "Software\ZLAGShield" "InstallDir"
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

Section "ZLAG Shield (required)" SEC_MAIN
  SectionIn RO

  ; --- Core binary --------------------------------------------------------
  SetOutPath "$INSTDIR"
  File "..\target\release\${PRODUCT_EXE}"

  ; --- Start Menu + Desktop shortcuts -------------------------------------
  CreateDirectory "$SMPROGRAMS\$StartMenuFolder"
  CreateShortCut "$SMPROGRAMS\$StartMenuFolder\ZLAG Shield.lnk" "$INSTDIR\${PRODUCT_EXE}" "gui"
  CreateShortCut "$SMPROGRAMS\$StartMenuFolder\Uninstall.lnk" "$INSTDIR\uninstall.exe"
  CreateShortCut "$DESKTOP\ZLAG Shield.lnk" "$INSTDIR\${PRODUCT_EXE}" "gui"

  ; --- Context menu: Scan with ZLAG Shield (files + folders) --------------
  WriteRegStr HKCR "${PRODUCT_CTX_MENU}" "" "Scan with ZLAG Shield"
  WriteRegStr HKCR "${PRODUCT_CTX_MENU}" "Icon" "$INSTDIR\${PRODUCT_EXE}"
  WriteRegStr HKCR "${PRODUCT_CTX_MENU}\command" "" "\"$INSTDIR\${PRODUCT_EXE}\" scan \"%1\""
  WriteRegStr HKCR "${PRODUCT_CTX_DIR}" "" "Scan with ZLAG Shield"
  WriteRegStr HKCR "${PRODUCT_CTX_DIR}" "Icon" "$INSTDIR\${PRODUCT_EXE}"
  WriteRegStr HKCR "${PRODUCT_CTX_DIR}\command" "" "\"$INSTDIR\${PRODUCT_EXE}\" scan \"%1\""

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
  ; The NSIS layer copies the binary first; `zlag.exe install` then performs
  ; the registry/context-menu/PATH work with the same code paths as a
  ; manual install (keeps one source of truth and avoids plugin macros).
  nsExec::ExecToLog '"$INSTDIR\${PRODUCT_EXE}" install'

  WriteRegStr HKLM "Software\ZLAGShield" "InstallDir" "$INSTDIR"
SectionEnd

Section "Uninstall"
  ; --- Reverse PATH/context-menu via the product binary first -------------
  IfFileExists "$INSTDIR\${PRODUCT_EXE}" 0 +2
    nsExec::ExecToLog '"$INSTDIR\${PRODUCT_EXE}" uninstall'

  ; --- Context menu (belt & braces) --------------------------------------
  DeleteRegKey HKCR "${PRODUCT_CTX_MENU}"
  DeleteRegKey HKCR "${PRODUCT_CTX_DIR}"

  ; --- Shortcuts ----------------------------------------------------------
  Delete "$DESKTOP\ZLAG Shield.lnk"
  RMDir /r "$SMPROGRAMS\$StartMenuFolder"

  ; --- Uninstall registry entry ------------------------------------------
  DeleteRegKey HKLM "${PRODUCT_UNINST_KEY}"

  ; --- Registry -----------------------------------------------------------
  DeleteRegKey HKLM "${PRODUCT_UNINST_KEY}"
  DeleteRegKey HKLM "Software\ZLAGShield"

  ; --- Files --------------------------------------------------------------
  Delete "$INSTDIR\${PRODUCT_EXE}"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd

; The binary itself owns PATH / context-menu / uninstall-registry mutations
; (`zlag install` / `zlag uninstall`), so this script only needs to lay down
; files, shortcuts and the Add/Remove Programs entry.
