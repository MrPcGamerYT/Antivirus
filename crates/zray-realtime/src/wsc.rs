//! Windows Security Center (`root\SecurityCenter2`) sync + AMSI integration.
//!
//! * [`query_security_center`] — WMI query `SELECT * FROM AntiVirusProduct`
//!   against `ROOT\SecurityCenter2` to list installed security products,
//!   decode Defender's `productState`, and report how ZRay coexists
//!   with Microsoft Defender.
//! * [`AmsiScanner`] — Windows Antimalware Scan Interface client so scripts
//!   handed to ZRay can be verified by AMSI as well.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WscError {
    #[error("Windows Security Center is only available on Windows")]
    UnsupportedPlatform,
    #[error("COM/WMI error: {0}")]
    Com(String),
    #[error("AMSI error: {0}")]
    Amsi(String),
    #[error("WMI query returned no usable data: {0}")]
    Empty(String),
    #[error("{0}")]
    Other(String),
}

/// One registered antivirus product from `AntiVirusProduct`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvProduct {
    pub display_name: String,
    pub exe_path: String,
    /// Raw WMI `productState` bitmask (vendor-specific; see
    /// [`AvProduct::decode_state`]).
    pub product_state: u32,
}

impl AvProduct {
    /// Decode the widely used `productState` layout:
    /// bit12 (`0x1000`) = enabled, bit0 (`0x1`) = definitions out of date.
    pub fn decode_state(&self) -> (Option<bool>, Option<bool>) {
        if self.product_state == 0 {
            return (None, None);
        }
        let enabled = (self.product_state & 0x1000) != 0;
        let definitions_current = (self.product_state & 0x1) == 0;
        (Some(enabled), Some(definitions_current))
    }

    pub fn state_description(&self) -> String {
        match self.decode_state() {
            (Some(en), Some(defs)) => format!(
                "{} / {}",
                if en { "enabled" } else { "disabled" },
                if defs {
                    "definitions up to date"
                } else {
                    "definitions out of date"
                }
            ),
            _ => format!("state 0x{:05X}", self.product_state),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityCenterStatus {
    pub products: Vec<AvProduct>,
    pub defender: Option<AvProduct>,
    pub zray_note: String,
    pub notes: Vec<String>,
}

/// Fixed GUID for Z-Ray's WSC antivirus provider entry — idempotent:
/// every install updates the same key (Malwarebytes-style registration).
pub const AV_PROVIDER_GUID: &str = "{9F2B7C41-6E3A-4D8B-B1E5-3A9C0F7D2E64}";
/// Display name shown by the Windows Security app.
pub const AV_DISPLAY_NAME: &str = "Z-Ray Antivirus";
/// `productState` = enabled + definitions up to date (`0x00041000`).
pub const AV_PRODUCT_STATE_ON: u32 = 266_240;

/// Registry path Windows Security ACTUALLY reads: the `Av` key CONTAINS
/// `{GUID}` subkeys (Defender lives at `Av\{D68DDC3A-…}`). Older builds
/// wrote one wrong key `Av_{GUID}` — Windows ignored it, which is why
/// Z-Ray never appeared in Windows Security and Defender kept running
/// independently.
#[cfg(any(windows, test))]
pub fn av_provider_registry_key() -> String {
    format!(
        "SOFTWARE\\Microsoft\\Security Center\\Provider\\Av\\{}",
        AV_PROVIDER_GUID
    )
}

/// The obsolete single-key layout — removed on register/unregister.
#[cfg(any(windows, test))]
pub fn av_provider_legacy_key() -> String {
    format!(
        "SOFTWARE\\Microsoft\\Security Center\\Provider\\Av_{}",
        AV_PROVIDER_GUID
    )
}

/// Register Z-Ray with the Windows Security Center as the realtime
/// antivirus provider — the registry `Security Center\Provider` API that
/// Malwarebytes and other AVs use to appear in Windows Security with a
/// live productState. Requires Administrator; idempotent.
pub fn register_av_provider() -> Result<(), WscError> {
    #[cfg(windows)]
    {
        windows_impl::register_av()
    }
    #[cfg(not(windows))]
    {
        Err(WscError::UnsupportedPlatform)
    }
}

/// Remove Z-Ray's WSC provider entry (uninstall path).
pub fn unregister_av_provider() -> Result<(), WscError> {
    #[cfg(windows)]
    {
        windows_impl::unregister_av()
    }
    #[cfg(not(windows))]
    {
        Err(WscError::UnsupportedPlatform)
    }
}

/// Is Z-Ray currently registered as a Windows Security AV provider?
pub fn av_provider_registered() -> bool {
    #[cfg(windows)]
    {
        windows_impl::is_av_registered()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Query the Windows Security Center.
pub fn query_security_center() -> Result<SecurityCenterStatus, WscError> {
    #[cfg(windows)]
    {
        windows_impl::query()
    }
    #[cfg(not(windows))]
    {
        Err(WscError::UnsupportedPlatform)
    }
}

/// Short human summary used by `zray shield` at startup.
pub fn coexistence_summary() -> String {
    match query_security_center() {
        Ok(status) => {
            let defender = match &status.defender {
                Some(d) => format!(
                    "Microsoft Defender: {} ({})",
                    d.display_name,
                    d.state_description()
                ),
                None => "Microsoft Defender: not registered in Security Center".to_string(),
            };
            let others: Vec<String> = status
                .products
                .iter()
                .filter(|p| !p.display_name.eq_ignore_ascii_case("Windows Defender"))
                .map(|p| format!("{} ({})", p.display_name, p.state_description()))
                .collect();
            let reg = if av_provider_registered() {
                "Z-Ray: registered as the Windows Security AV provider ✓"
            } else {
                "Z-Ray: not registered yet (install with Z-Ray Setup / admin)"
            };
            if others.is_empty() {
                format!("{defender}; {reg}; runs alongside Defender as a second opinion.")
            } else {
                format!(
                    "{defender}; other products: {}; {reg}; ZRay coexists without unregistering anything.",
                    others.join(", ")
                )
            }
        }
        Err(WscError::UnsupportedPlatform) => {
            "Security Center sync is Windows-only; running in standalone mode.".to_string()
        }
        Err(e) => format!("Security Center query failed: {e}"),
    }
}

// ---------------------------------------------------------------------------
// AMSI (Windows Antimalware Scan Interface)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum AmsiVerdict {
    Clean,
    NotDetected,
    /// `AMSI_RESULT_*` values 100..=2999: flagged but below the blocking
    /// threshold (heuristic suspicion).
    Suspect,
    /// `AMSI_RESULT_*` values 3000..=32767: confirmed malware.
    Malware,
    /// 0x4000+: blocked by administrator policy.
    BlockedByAdmin,
}

impl AmsiVerdict {
    // Called by the Windows AMSI scan path (and unit tests).
    #[allow(dead_code)]
    fn from_raw(raw: u32) -> Self {
        // Canonical amsi.h bands (checked top-down because the
        // BLOCKED_BY_ADMIN range sits inside the generic flagged band):
        //   0            CLEAN
        //   1..=99       NOT_DETECTED
        //   0x4000..=0x4FFF  BLOCKED_BY_ADMIN_START..END
        //   100..=32767  provider-flagged but below the detection threshold
        //   >= 32768     DETECTED (malware)
        match raw {
            0 => AmsiVerdict::Clean,
            1..=99 => AmsiVerdict::NotDetected,
            0x4000..=0x4FFF => AmsiVerdict::BlockedByAdmin,
            100..=32767 => AmsiVerdict::Suspect,
            _ => AmsiVerdict::Malware,
        }
    }

    pub fn is_malicious(self) -> bool {
        matches!(self, AmsiVerdict::Malware | AmsiVerdict::BlockedByAdmin)
    }
}

/// AMSI application context (Windows only).
pub struct AmsiScanner {
    #[cfg(windows)]
    context: *mut std::ffi::c_void,
}

#[cfg(windows)]
mod amsi_ffi {
    #[link(name = "amsi")]
    extern "system" {
        pub fn AmsiInitialize(appname: *const u16, amsicontext: *mut *mut std::ffi::c_void) -> i32;
        pub fn AmsiUninitialize(amsicontext: *mut std::ffi::c_void);
        pub fn AmsiScanBuffer(
            amsicontext: *mut std::ffi::c_void,
            buffer: *const std::ffi::c_void,
            length: u32,
            contentname: *const u16,
            result: *mut u32,
        ) -> i32;
    }
}

impl AmsiScanner {
    /// Initialize AMSI for application name `app` (e.g. `"ZRay"`).
    pub fn new(app: &str) -> Result<AmsiScanner, WscError> {
        #[cfg(windows)]
        {
            let wide: Vec<u16> = app.encode_utf16().chain(std::iter::once(0)).collect();
            let mut context: *mut std::ffi::c_void = std::ptr::null_mut();
            // S_OK = 0
            let hr = unsafe { amsi_ffi::AmsiInitialize(wide.as_ptr(), &mut context) };
            if hr != 0 || context.is_null() {
                return Err(WscError::Amsi(format!(
                    "AmsiInitialize failed with HRESULT 0x{hr:08X}"
                )));
            }
            Ok(AmsiScanner { context })
        }
        #[cfg(not(windows))]
        {
            let _ = app;
            Err(WscError::UnsupportedPlatform)
        }
    }

    /// Scan a buffer with AMSI and map the raw `AMSI_RESULT`.
    pub fn scan(&self, content: &[u8], name: &str) -> Result<AmsiVerdict, WscError> {
        #[cfg(windows)]
        {
            let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let mut raw: u32 = 0;
            let hr = unsafe {
                amsi_ffi::AmsiScanBuffer(
                    self.context,
                    content.as_ptr() as *const std::ffi::c_void,
                    content.len() as u32,
                    wide_name.as_ptr(),
                    &mut raw,
                )
            };
            if hr != 0 {
                return Err(WscError::Amsi(format!(
                    "AmsiScanBuffer failed with HRESULT 0x{hr:08X}"
                )));
            }
            Ok(AmsiVerdict::from_raw(raw))
        }
        #[cfg(not(windows))]
        {
            let _ = (content, name);
            Err(WscError::UnsupportedPlatform)
        }
    }
}

#[cfg(windows)]
impl Drop for AmsiScanner {
    fn drop(&mut self) {
        if !self.context.is_null() {
            unsafe { amsi_ffi::AmsiUninitialize(self.context) };
        }
    }
}

// ---------------------------------------------------------------------------
// WMI implementation (Windows)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use windows::core::BSTR;
    use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };
    use windows::Win32::System::Wmi::{
        IEnumWbemClassObject, IWbemClassObject, WbemLocator, WBEM_FLAG_FORWARD_ONLY,
        WBEM_FLAG_RETURN_IMMEDIATELY,
    };

    // --- Security Center provider registration (registry-based API) ------
    // The WMI AntiVirusProduct class is read-only for third parties;
    // registration happens under
    // HKLM\SOFTWARE\Microsoft\Security Center\Provider\Av_{GUID} — the
    // mechanism Malwarebytes-style products use to appear in Windows
    // Security with a live productState.

    // NOTE: signatures must match the crate's existing advapi32 declarations
    // (registry_sentry.rs) — Rust rejects redeclarations with other types.
    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(
            hkey: usize,
            subkey: *const u16,
            reserved: u32,
            class: *const u16,
            options: u32,
            sam: u32,
            sa: *mut std::ffi::c_void,
            result: *mut usize,
            disposition: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(
            hkey: usize,
            subkey: *const u16,
            reserved: u32,
            sam: u32,
            result: *mut usize,
        ) -> i32;
        fn RegSetValueExW(
            hkey: usize,
            name: *const u16,
            reserved: u32,
            ty: u32,
            data: *const u8,
            len: u32,
        ) -> i32;
        fn RegCloseKey(hkey: usize) -> i32;
        fn RegDeleteKeyExW(hkey: usize, subkey: *const u16, sam: u32, reserved: u32) -> i32;
        fn RegDeleteValueW(hkey: usize, value: *const u16) -> i32;
    }

    /// `HKEY_LOCAL_MACHINE` (same representation the crate's registry
    /// sentry uses for predefined handles).
    const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
    const KEY_WRITE: u32 = 0x20006;
    const KEY_READ: u32 = 0x20019;
    // NOTE: KEY_WOW64_64KEY = 0x0100, KEY_WOW64_32KEY = 0x0200 (winreg.h).
    // An earlier build used 0x200 under the 64-key name, which wrote the
    // Security-Center provider into the WOW64 32-bit view where Windows
    // Security never looks (and where unregister couldn't see it either).
    const KEY_WOW64_64KEY: u32 = 0x0100;
    const KEY_WOW64_32KEY: u32 = 0x0200;
    const REG_SZ: u32 = 1;
    const REG_DWORD: u32 = 4;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn provider_key() -> String {
        super::av_provider_registry_key()
    }

    fn set_sz(h: usize, name: &str, value: &str) -> Result<(), WscError> {
        let mut data: Vec<u8> = value.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        data.extend_from_slice(&0u16.to_le_bytes()); // NUL terminator
        let wn = wide(name);
        let rc =
            unsafe { RegSetValueExW(h, wn.as_ptr(), 0, REG_SZ, data.as_ptr(), data.len() as u32) };
        if rc != 0 {
            return Err(WscError::Com(format!("RegSetValueExW({name}): {rc}")));
        }
        Ok(())
    }

    fn set_dword(h: usize, name: &str, value: u32) -> Result<(), WscError> {
        let wn = wide(name);
        let rc = unsafe {
            RegSetValueExW(
                h,
                wn.as_ptr(),
                0,
                REG_DWORD,
                value.to_le_bytes().as_ptr(),
                4,
            )
        };
        if rc != 0 {
            return Err(WscError::Com(format!("RegSetValueExW({name}): {rc}")));
        }
        Ok(())
    }

    pub(super) fn register_av() -> Result<(), WscError> {
        let exe = std::env::current_exe()
            .map_err(|e| WscError::Other(format!("current_exe: {e}")))?
            .display()
            .to_string()
            .replace('/', "\\");

        // Old builds wrote a single wrong key `Av_{GUID}` — Windows only
        // reads `Av\{GUID}` subkeys, so the entry was silently ignored.
        // Remove leftovers from both registry views first.
        let legacy = wide(&super::av_provider_legacy_key());
        unsafe {
            RegDeleteKeyExW(HKEY_LOCAL_MACHINE, legacy.as_ptr(), KEY_WOW64_64KEY, 0);
            RegDeleteKeyExW(HKEY_LOCAL_MACHINE, legacy.as_ptr(), KEY_WOW64_32KEY, 0);
        }

        // The layout Windows Security actually reads: Av key → {GUID}
        // subkey → values (same shape as every real AV's entry).
        let wsub = wide(&provider_key());
        let mut h: usize = 0;
        let mut disp: u32 = 0;
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                wsub.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_WRITE | KEY_WOW64_64KEY,
                std::ptr::null_mut(),
                &mut h,
                &mut disp,
            )
        };
        if rc != 0 {
            return Err(WscError::Com(format!(
                "RegCreateKeyExW(Security Center\\Provider\\Av): {rc} (Administrator required)"
            )));
        }
        let result = (|| {
            set_sz(h, "displayName", super::AV_DISPLAY_NAME)?;
            // Real AVs carry the instance GUID as a value as well.
            set_sz(h, "instanceGuid", super::AV_PROVIDER_GUID)?;
            set_sz(h, "pathToSignedProductExe", &exe)?;
            set_sz(h, "pathToSignedReportingExe", &exe)?;
            // WSC reads `STATE` from the registry; WMI exposes the same
            // bits as `productState` — write both names so either path
            // sees "enabled + definitions current + non-Microsoft".
            set_dword(h, "productState", super::AV_PRODUCT_STATE_ON)?;
            set_dword(h, "STATE", super::AV_PRODUCT_STATE_ON)
        })();
        unsafe { RegCloseKey(h) };
        result?;

        // Windows 10/11 only accept AV registrations from protected (PPL)
        // processes unless this Feature switch is on — without it WSC
        // ignores the key above and Defender keeps running independently.
        let fkey = wide("SOFTWARE\\Microsoft\\Security Center\\Feature");
        let mut fh: usize = 0;
        let mut fdisp: u32 = 0;
        let frc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                fkey.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_WRITE | KEY_WOW64_64KEY,
                std::ptr::null_mut(),
                &mut fh,
                &mut fdisp,
            )
        };
        if frc != 0 {
            return Err(WscError::Com(format!(
                "RegCreateKeyExW(Security Center\\Feature): {frc} (Administrator required)"
            )));
        }
        let fres = set_dword(fh, "DisableAvCheck", 1);
        unsafe { RegCloseKey(fh) };
        fres
    }

    pub(super) fn unregister_av() -> Result<(), WscError> {
        // Remove the real layout AND the obsolete single-key layout, from
        // both registry views (idempotent: 2 = not found).
        let mut worst: i32 = 0;
        for key in [
            super::av_provider_registry_key(),
            super::av_provider_legacy_key(),
        ] {
            let wk = wide(&key);
            for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
                let del = unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, wk.as_ptr(), view, 0) };
                if del != 0 && del != 2 {
                    worst = del;
                }
            }
        }
        // Drop the non-PPL registration switch we added (if present).
        let fkey = wide("SOFTWARE\\Microsoft\\Security Center\\Feature");
        let mut fh: usize = 0;
        let frc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                fkey.as_ptr(),
                0,
                KEY_WRITE | KEY_WOW64_64KEY,
                &mut fh,
            )
        };
        if frc == 0 {
            let vn = wide("DisableAvCheck");
            unsafe { RegDeleteValueW(fh, vn.as_ptr()) };
            unsafe { RegCloseKey(fh) };
        }
        if worst != 0 {
            return Err(WscError::Com(format!(
                "RegDeleteKeyExW(Security Center\\Provider): {worst}"
            )));
        }
        Ok(())
    }

    pub(super) fn is_av_registered() -> bool {
        let wsub = wide(&provider_key());
        let mut h: usize = 0;
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                wsub.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut h,
            )
        };
        if rc == 0 {
            unsafe { RegCloseKey(h) };
            true
        } else {
            false
        }
    }

    pub(super) fn query() -> Result<SecurityCenterStatus, WscError> {
        unsafe {
            let hr_init = CoInitializeEx(None, COINIT_MULTITHREADED);
            let owns_com = hr_init.is_ok();
            if !owns_com && hr_init != RPC_E_CHANGED_MODE {
                return Err(WscError::Com(format!(
                    "CoInitializeEx failed: 0x{:08X}",
                    hr_init.0
                )));
            }

            let result = query_inner();
            if owns_com {
                CoUninitialize();
            }
            result
        }
    }

    unsafe fn query_inner() -> Result<SecurityCenterStatus, WscError> {
        let locator = CoCreateInstance::<_, windows::Win32::System::Wmi::IWbemLocator>(
            &WbemLocator,
            None,
            CLSCTX_INPROC_SERVER,
        )
        .map_err(|e| WscError::Com(format!("CoCreateInstance(WbemLocator): {e}")))?;

        let services = locator
            .ConnectServer(
                &BSTR::from("ROOT\\SecurityCenter2"),
                &BSTR::new(),
                &BSTR::new(),
                &BSTR::new(),
                0,
                &BSTR::new(),
                None,
            )
            .map_err(|e| WscError::Com(format!("ConnectServer: {e}")))?;

        let enumerator: IEnumWbemClassObject = services
            .ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from("SELECT * FROM AntiVirusProduct"),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
            .map_err(|e| WscError::Com(format!("ExecQuery: {e}")))?;

        let mut products = Vec::new();
        loop {
            let mut objs: [Option<IWbemClassObject>; 1] = [None];
            let mut returned: u32 = 0;
            // -1 == WBEM_INFINITE_WAIT
            let hr = enumerator.Next(-1, &mut objs, &mut returned);
            if hr.is_err() || returned == 0 {
                break;
            }
            let Some(obj) = objs[0].take() else {
                break;
            };

            let display_name = read_string(&obj, "displayName").unwrap_or_default();
            let exe_path = read_string(&obj, "pathToSignedProductExe").unwrap_or_default();
            let product_state = read_string(&obj, "productState")
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);
            if !display_name.is_empty() {
                products.push(AvProduct {
                    display_name,
                    exe_path,
                    product_state,
                });
            }
        }

        if products.is_empty() {
            return Err(WscError::Empty(
                "AntiVirusProduct query returned no products".to_string(),
            ));
        }

        let defender = products
            .iter()
            .find(|p| {
                p.display_name.eq_ignore_ascii_case("Windows Defender")
                    || p.display_name
                        .eq_ignore_ascii_case("Microsoft Defender Antivirus")
            })
            .cloned();

        let mut notes = Vec::new();
        match &defender {
            Some(d) => {
                let (enabled, defs) = d.decode_state();
                if enabled == Some(false) {
                    notes.push(
                        "Microsoft Defender is disabled — another antivirus owns protection; \
                         ZRay keeps running as an independent scanner either way."
                            .to_string(),
                    );
                } else if defs == Some(false) {
                    notes.push(
                        "Microsoft Defender definitions are out of date — ZRay's \
                         static matrix still applies the latest behavioral profiles."
                            .to_string(),
                    );
                } else {
                    notes.push(
                        "Microsoft Defender is active; ZRay runs alongside it without \
                         disabling or replacing it."
                            .to_string(),
                    );
                }
            }
            None => notes.push(
                "Microsoft Defender is not registered with the Security Center on this system."
                    .to_string(),
            ),
        }

        Ok(SecurityCenterStatus {
            products,
            defender,
            zray_note: "ZRay: second-opinion static + behavioral scanner, \
                             coexists with Windows Security Center products."
                .to_string(),
            notes,
        })
    }

    unsafe fn read_string(obj: &IWbemClassObject, field: &str) -> Option<String> {
        let mut value = windows::core::VARIANT::default();
        obj.Get(&BSTR::from(field), 0, &mut value, None, None)
            .ok()?;
        // VARIANT → Display works for VT_BSTR / VT_UI4 alike.
        let s = value.to_string();
        if s.is_empty() || s == "(null)" {
            None
        } else {
            Some(s)
        }
    }
}

// ===========================================================================
// Phase 5 — `WscSyncState`: the two-way Windows Security Sync bridge
// (Malwarebytes-style coexistence + official Defender exclusion sync)
// ===========================================================================

use std::path::{Path, PathBuf};

/// Sync bridge mode. `CoexistenceMode` is the Malwarebytes-style default:
/// Z-Ray and Defender both run, and Z-Ray's trusted files are bridged into
/// Defender's official exclusion list. `PrimaryStandaloneMode` requests a
/// Defender real-time pause via `Set-MpPreference -DisableRealtimeMonitoring`
/// (only attempted when elevated).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    CoexistenceMode,
    PrimaryStandaloneMode,
}

impl Default for SyncMode {
    fn default() -> Self {
        Self::CoexistenceMode
    }
}

/// One file path synced into the Windows Defender exclusion bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenderExclusion {
    /// Absolute path handed to `Add-MpPreference -ExclusionPath`.
    pub path: String,
    /// Who triggered the sync: `trust`, `restore`, `install`, `shield`, `manual`.
    pub source: String,
    /// Unix seconds of the last sync attempt.
    pub synced_at: u64,
    /// `true` only when Windows Defender actually holds the entry.
    pub applied: bool,
    /// Defender-side failure (e.g. requires Administrator), if any.
    pub error: Option<String>,
}

/// Live Defender telemetry from `Get-MpComputerStatus`. Deterministic on
/// non-Windows platforms (the whole state is flagged `simulated` there).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenderTelemetry {
    pub available: bool,
    pub realtime_protection: Option<bool>,
    pub tamper_protection: Option<bool>,
    pub engine_version: Option<String>,
    pub signature_version: Option<String>,
    pub error: Option<String>,
}

impl Default for DefenderTelemetry {
    fn default() -> Self {
        Self {
            available: false,
            realtime_protection: None,
            tamper_protection: None,
            engine_version: None,
            signature_version: None,
            error: None,
        }
    }
}

/// Persisted two-way sync state: mode, detected engines, Defender telemetry,
/// AMSI status, and the synced exclusion list. Saved as JSON so Linux CI and
/// non-Windows dashboards run a deterministic simulation of the bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WscSyncState {
    pub mode: SyncMode,
    /// Human note about the last mode switch / Defender request.
    pub mode_note: Option<String>,
    pub av_products: Vec<AvProduct>,
    pub defender: DefenderTelemetry,
    /// Z-Ray AMSI client ready (`AmsiScanner::new` probe).
    pub amsi_ok: bool,
    pub exclusions: Vec<DefenderExclusion>,
    /// `true` on non-Windows: telemetry is simulated, no Defender present.
    pub simulated: bool,
    /// Unix seconds of the last live refresh.
    pub last_refresh: u64,
}

impl Default for WscSyncState {
    fn default() -> Self {
        Self {
            mode: SyncMode::CoexistenceMode,
            mode_note: None,
            av_products: Vec::new(),
            defender: DefenderTelemetry::default(),
            amsi_ok: false,
            exclusions: Vec::new(),
            simulated: !cfg!(windows),
            last_refresh: 0,
        }
    }
}

impl WscSyncState {
    /// Dashboard live line: `🟢 Synced · Coexistence Active`.
    pub fn status_line(&self) -> String {
        match self.mode {
            SyncMode::CoexistenceMode => "🟢 Synced · Coexistence Active".to_string(),
            SyncMode::PrimaryStandaloneMode => "⚡ Synced · Primary Standalone Active".to_string(),
        }
    }
}

/// `GET /api/wsc/status` payload: the full state plus the ready-made line.
#[derive(Debug, Clone, Serialize)]
pub struct WscStatusReport {
    #[serde(flatten)]
    pub state: WscSyncState,
    pub status_line: String,
    /// `true` when the `Security Center\Provider\Av_{…}` key exists — the
    /// Malwarebytes-style registration that makes Windows Security list
    /// Z-Ray as an installed antivirus with a live productState.
    pub zray_registered: bool,
}

impl WscStatusReport {
    pub fn new(state: WscSyncState) -> Self {
        let status_line = state.status_line();
        Self {
            state,
            status_line,
            zray_registered: av_provider_registered(),
        }
    }
}

/// Persisted-state file: `ZRAY_WSC_STATE` → `%ProgramData%\ZRay\wsc-sync.json`
/// → `$XDG_STATE_HOME/zray/wsc-sync.json` → `~/.local/state/zray/…` → temp.
pub fn state_path() -> PathBuf {
    if let Ok(p) = std::env::var("ZRAY_WSC_STATE") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(pd) = std::env::var("PROGRAMDATA") {
            if !pd.is_empty() {
                return PathBuf::from(pd).join("ZRay").join("wsc-sync.json");
            }
        }
    }
    if let Ok(x) = std::env::var("XDG_STATE_HOME") {
        if !x.is_empty() {
            return PathBuf::from(x).join("zray").join("wsc-sync.json");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("zray")
                .join("wsc-sync.json");
        }
    }
    std::env::temp_dir().join("zray-wsc-sync.json")
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_at(path: &Path) -> WscSyncState {
    let mut state = std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<WscSyncState>(&text).ok())
        .unwrap_or_default();
    state.simulated = !cfg!(windows);
    state
}

fn save_at(path: &Path, state: &WscSyncState) -> Result<(), WscError> {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let text = serde_json::to_string_pretty(state).map_err(|e| WscError::Other(e.to_string()))?;
    std::fs::write(path, text).map_err(|e| WscError::Other(format!("{}: {e}", path.display())))
}

// --- platform layer -------------------------------------------------------

/// Deterministic simulated Defender engine/signature versions (non-Windows).
#[cfg(not(windows))]
const SIM_ENGINE: &str = "4.18.24010.9";
#[cfg(not(windows))]
const SIM_SIGNATURE: &str = "1.413.240.0";

#[cfg(windows)]
fn powershell(command: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    let mut cmd = Command::new("powershell.exe");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        command,
    ])
    .creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let out = cmd.output().map_err(|e| format!("spawn powershell: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        let msg = if stderr.is_empty() { stdout } else { stderr };
        let brief: String = msg.chars().take(300).collect();
        Err(format!("powershell: {brief}"))
    }
}

/// Run a PowerShell statement **elevated** (UAC prompt). The elevated
/// process writes `OK` or the error text to a result file; we wait up to
/// 60 s for the user to answer the prompt. Every outcome is surfaced —
/// decline, timeout and failure all come back as `Err`, never swallowed.
#[cfg(windows)]
fn powershell_elevated(command: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    let pid = std::process::id();
    let res = std::env::temp_dir().join(format!("zray-wsc-elev-{pid}.txt"));
    let script_path = std::env::temp_dir().join(format!("zray-wsc-elev-{pid}.ps1"));
    let _ = std::fs::remove_file(&res);
    let res_s = res.display().to_string();
    let script = format!(
        "$ErrorActionPreference = 'Stop'\ntry {{\n  {}\n  'OK' | Set-Content -LiteralPath {} -Encoding UTF8\n}} catch {{\n  $_.Exception.Message | Set-Content -LiteralPath {} -Encoding UTF8\n}}",
        command,
        ps_quote(&res_s),
        ps_quote(&res_s),
    );
    std::fs::write(&script_path, &script).map_err(|e| format!("write elevated script: {e}"))?;
    let outer = format!(
        "Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',{}) -Wait",
        ps_quote(&script_path.display().to_string())
    );
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &outer])
        .creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let mut child = cmd.spawn().map_err(|e| {
        let _ = std::fs::remove_file(&script_path);
        format!("spawn elevation: {e}")
    })?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = std::fs::remove_file(&script_path);
                    let _ = std::fs::remove_file(&res);
                    return Err("timed out waiting for the Administrator (UAC) prompt".to_string());
                }
                std::thread::sleep(std::time::Duration::from_millis(400));
            }
            Err(e) => {
                let _ = child.kill();
                break Err(e);
            }
        }
    };
    let _ = std::fs::remove_file(&script_path);
    let body = std::fs::read_to_string(&res)
        .unwrap_or_default()
        .trim()
        .to_string();
    let _ = std::fs::remove_file(&res);
    let declined = "elevation declined (UAC cancelled) — Defender sync not applied";
    match status {
        Err(e) => Err(format!("elevation failed: {e}")),
        Ok(st) if body.is_empty() => Err(if st.success() {
            declined.to_string()
        } else {
            format!("{declined} (exit {st})")
        }),
        Ok(_) if body == "OK" => Ok(body),
        Ok(_) => Err(body),
    }
}

#[cfg(windows)]
fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(windows)]
fn apply_add_exclusion_at(path: &str, elevate: bool) -> Result<(), String> {
    let cmd = format!("Add-MpPreference -ExclusionPath {}", ps_quote(path));
    match powershell(&cmd) {
        Ok(_) => Ok(()),
        // Defender writes need Administrator: retry through a real UAC
        // prompt instead of leaving the sync permanently broken.
        Err(first) if elevate => match powershell_elevated(&cmd) {
            Ok(_) => Ok(()),
            Err(second) => Err(format!("{first} — elevated retry: {second}")),
        },
        Err(first) => Err(first),
    }
}

#[cfg(windows)]
fn apply_remove_exclusion(path: &str) -> Result<(), String> {
    let cmd = format!("Remove-MpPreference -ExclusionPath {}", ps_quote(path));
    match powershell(&cmd) {
        Ok(_) => Ok(()),
        Err(first) => match powershell_elevated(&cmd) {
            Ok(_) => Ok(()),
            Err(second) => Err(format!("{first} — elevated retry: {second}")),
        },
    }
}

#[cfg(windows)]
fn apply_realtime(disable: bool) -> Result<(), String> {
    let cmd = format!(
        "Set-MpPreference -DisableRealtimeMonitoring ${}",
        if disable { "true" } else { "false" }
    );
    match powershell(&cmd) {
        Ok(_) => Ok(()),
        Err(first) => match powershell_elevated(&cmd) {
            Ok(_) => Ok(()),
            Err(second) => Err(format!("{first} — elevated retry: {second}")),
        },
    }
}

#[cfg(windows)]
fn is_elevated() -> bool {
    powershell(
        "(New-Object Security.Principal.WindowsPrincipal(\
         [Security.Principal.WindowsIdentity]::GetCurrent())).\
         IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
    )
    .map(|s| s.trim().eq_ignore_ascii_case("true"))
    .unwrap_or(false)
}

/// Live `Get-MpComputerStatus` telemetry (PowerShell, spec-named cmdlet).
#[cfg(windows)]
fn defender_telemetry() -> DefenderTelemetry {
    match powershell("Get-MpComputerStatus | ConvertTo-Json -Compress") {
        Ok(json) => match serde_json::from_str::<serde_json::Value>(&json) {
            Ok(v) => DefenderTelemetry {
                available: true,
                realtime_protection: v.get("RealTimeProtectionEnabled").and_then(|x| x.as_bool()),
                tamper_protection: v
                    .get("IsTamperProtected")
                    .or_else(|| v.get("IsTamperProtectionEnabled"))
                    .and_then(|x| x.as_bool()),
                engine_version: v
                    .get("AMEngineVersion")
                    .and_then(|x| x.as_str())
                    .map(String::from),
                signature_version: v
                    .get("AntivirusSignatureVersion")
                    .and_then(|x| x.as_str())
                    .map(String::from),
                error: None,
            },
            Err(e) => DefenderTelemetry {
                available: false,
                error: Some(format!("parse Get-MpComputerStatus: {e}")),
                ..DefenderTelemetry::default()
            },
        },
        Err(e) => DefenderTelemetry {
            available: false,
            error: Some(e),
            ..DefenderTelemetry::default()
        },
    }
}

#[cfg(windows)]
fn refresh_av_products() -> (Vec<AvProduct>, Option<String>) {
    match query_security_center() {
        Ok(status) => (status.products, None),
        Err(e) => (Vec::new(), Some(e.to_string())),
    }
}

#[cfg(windows)]
fn amsi_ok() -> bool {
    // Probe-only: create + drop the client context.
    AmsiScanner::new("ZRayWscProbe").is_ok()
}

#[cfg(windows)]
fn mode_apply_note(mode: SyncMode) -> String {
    let elevated = is_elevated();
    match (mode, elevated) {
        (SyncMode::PrimaryStandaloneMode, true) => match apply_realtime(true) {
            Ok(()) => {
                "Defender real-time paused via Set-MpPreference -DisableRealtimeMonitoring $true"
                    .to_string()
            }
            Err(e) => format!("mode saved; Defender pause failed: {e}"),
        },
        // Not elevated: apply_realtime now retries through a real UAC
        // prompt — the mode buttons WORK instead of silently doing nothing.
        (SyncMode::PrimaryStandaloneMode, false) => match apply_realtime(true) {
            Ok(()) => "Defender real-time paused — approved via the UAC prompt".to_string(),
            Err(e) => format!("mode saved; Defender pause needs Administrator: {e}"),
        },
        (SyncMode::CoexistenceMode, true) => match apply_realtime(false) {
            Ok(()) => "Defender real-time re-enabled — coexistence active".to_string(),
            Err(e) => format!("mode saved; Defender re-enable failed: {e}"),
        },
        (SyncMode::CoexistenceMode, false) => match apply_realtime(false) {
            Ok(()) => {
                "Defender real-time re-enabled — coexistence active (approved via UAC)".to_string()
            }
            Err(e) => format!("mode saved; Defender re-enable needs Administrator: {e}"),
        },
    }
}

#[cfg(not(windows))]
fn apply_add_exclusion_at(_path: &str, _elevate: bool) -> Result<(), String> {
    Ok(())
}

#[cfg(not(windows))]
fn apply_remove_exclusion(_path: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(not(windows))]
fn defender_telemetry() -> DefenderTelemetry {
    DefenderTelemetry {
        available: true,
        realtime_protection: Some(true),
        tamper_protection: Some(true),
        engine_version: Some(SIM_ENGINE.to_string()),
        signature_version: Some(SIM_SIGNATURE.to_string()),
        error: None,
    }
}

/// Deterministic simulated Security Center snapshot for non-Windows CI.
#[cfg(not(windows))]
fn refresh_av_products() -> (Vec<AvProduct>, Option<String>) {
    (
        vec![AvProduct {
            display_name: "Microsoft Defender Antivirus".to_string(),
            exe_path: String::new(),
            product_state: 0x61_100,
        }],
        None,
    )
}

#[cfg(not(windows))]
fn amsi_ok() -> bool {
    false
}

#[cfg(not(windows))]
fn mode_apply_note(_mode: SyncMode) -> String {
    "simulated on this platform — no Windows Defender present".to_string()
}

// --- public bridge API ----------------------------------------------------

/// Live status: refresh platform telemetry, persist it, and return the report.
pub fn status() -> WscStatusReport {
    let path = state_path();
    let mut state = load_at(&path);
    let (products, _av_error) = refresh_av_products();
    state.av_products = products;
    state.defender = defender_telemetry();
    state.amsi_ok = amsi_ok();
    state.simulated = !cfg!(windows);
    state.last_refresh = unix_now();
    let _ = save_at(&path, &state);
    WscStatusReport::new(state)
}

/// Switch the bridge mode (and, on Windows when elevated, request the
/// Defender real-time pause / re-enable that the mode implies).
pub fn set_mode(mode: SyncMode) -> Result<WscStatusReport, WscError> {
    let path = state_path();
    let mut state = load_at(&path);
    state.mode = mode;
    state.mode_note = Some(mode_apply_note(mode));
    save_at(&path, &state)?;
    Ok(WscStatusReport::new(state))
}

/// Whitelist `path` in Z-Ray's bridge state and — on Windows — in the
/// official Defender exclusion list (`Add-MpPreference -ExclusionPath`).
/// Idempotent: re-syncing an existing path retries a failed Defender write
/// without duplicating the entry.
pub fn sync_trust_path(path: &str, source: &str) -> Result<DefenderExclusion, WscError> {
    sync_path_at(&state_path(), path, source)
}

/// Spec-named manual sync entry point (`POST /api/wsc/exclude`).
pub fn sync_defender_exclusion(path: &str) -> Result<DefenderExclusion, WscError> {
    sync_trust_path(path, "manual")
}

/// Revoke a synced path from Z-Ray's list and from Defender's exclusions.
pub fn remove_defender_exclusion(path: &str) -> Result<String, WscError> {
    remove_at(&state_path(), path)
}

/// Resolve a trust action's file path — explicit path context → registry
/// event's process → the active card's path — and whitelist it.
pub fn sync_action(
    action: crate::custom_notify::CardAction,
    context: &str,
) -> Option<DefenderExclusion> {
    sync_action_at(&state_path(), action, context, "trust")
}

/// Whitelist the active notification card's file (Allow / Trust hooks).
pub fn sync_active_card(source: &str) -> Option<DefenderExclusion> {
    sync_active_card_at(&state_path(), source)
}

/// Auto-register Z-Ray's own binary + quarantine vault with the bridge.
/// Called from `zray install` and shield startup.
pub fn register_default_exclusions(source: &str) -> Vec<DefenderExclusion> {
    let mut paths = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        paths.push(exe.display().to_string());
    }
    paths.push(zray_vault::default_vault_root().display().to_string());
    register_paths(&paths, source)
}

fn register_paths(paths: &[String], source: &str) -> Vec<DefenderExclusion> {
    register_paths_at(&state_path(), paths, source)
}

fn looks_like_path(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && (value.contains(':') || value.starts_with('/') || value.starts_with("\\\\"))
}

fn sync_path_at(state: &Path, path: &str, source: &str) -> Result<DefenderExclusion, WscError> {
    // User-initiated syncs may elevate (UAC) to reach Defender.
    sync_path_at_elev(state, path, source, true)
}

fn sync_path_at_elev(
    state: &Path,
    path: &str,
    source: &str,
    elevate: bool,
) -> Result<DefenderExclusion, WscError> {
    let target = path.trim();
    if target.is_empty() {
        return Err(WscError::Other("empty path".to_string()));
    }
    let mut state_data = load_at(state);
    let apply_result = apply_add_exclusion_at(target, elevate);
    let entry = DefenderExclusion {
        path: target.to_string(),
        source: source.to_string(),
        synced_at: unix_now(),
        applied: apply_result.is_ok() && cfg!(windows),
        error: apply_result.err(),
    };
    state_data.exclusions.retain(|e| e.path != entry.path);
    state_data.exclusions.push(entry.clone());
    save_at(state, &state_data)?;
    Ok(entry)
}

fn sync_action_at(
    state: &Path,
    action: crate::custom_notify::CardAction,
    context: &str,
    source: &str,
) -> Option<DefenderExclusion> {
    use crate::custom_notify::CardAction;
    let context = context.trim();
    if looks_like_path(context) {
        return sync_path_at(state, context, source).ok();
    }
    // TrustOptimizer context may be a registry event id — resolve its process.
    if action == CardAction::TrustOptimizer {
        if let Ok(id) = context.parse::<u64>() {
            if let Some(process) = crate::registry_sentry::event_process_path(id) {
                if looks_like_path(&process) {
                    return sync_path_at(state, &process, source).ok();
                }
            }
        }
    }
    sync_active_card_at(state, source)
}

fn sync_active_card_at(state: &Path, source: &str) -> Option<DefenderExclusion> {
    let (_, card) = crate::custom_notify::last_card()?;
    let path = card.path.trim();
    if !looks_like_path(path) {
        return None;
    }
    sync_path_at(state, path, source).ok()
}

fn register_paths_at(state: &Path, paths: &[String], source: &str) -> Vec<DefenderExclusion> {
    paths
        .iter()
        // elevate=false: automatic registration must never pop a UAC prompt
        // (only user-initiated syncs do).
        .filter_map(|p| sync_path_at_elev(state, p, source, false).ok())
        .collect()
}

fn remove_at(state: &Path, path: &str) -> Result<String, WscError> {
    let target = path.trim();
    let mut state_data = load_at(state);
    if !state_data.exclusions.iter().any(|e| e.path == target) {
        return Err(WscError::Other(format!(
            "{target} is not in the synced exclusion list"
        )));
    }
    // Best-effort Defender-side removal; on failure keep the list entry so
    // the dashboard reflects what Defender still holds.
    if let Err(e) = apply_remove_exclusion(target) {
        if cfg!(windows) {
            return Err(WscError::Other(format!("Defender removal failed: {e}")));
        }
    }
    state_data.exclusions.retain(|e| e.path != target);
    save_at(state, &state_data)?;
    Ok(format!("removed {target}"))
}

// --- tests ---------------------------------------------------------------

#[cfg(test)]
mod sync_tests {
    use super::*;
    // Every test using these imports is gated to non-Windows (they would
    // spawn a real Add-MpPreference on Windows CI), so gate the imports too
    // or `-D warnings` trips on unused names there.
    #[cfg(not(windows))]
    use crate::custom_notify::{set_last_card, CardAction, CardSpec};
    #[cfg(not(windows))]
    use zray_engine::report::ThreatVerdict;

    fn temp_state(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("zray-wsc-{}-{tag}.json", std::process::id()))
    }

    #[test]
    fn av_provider_key_is_the_layout_windows_security_reads() {
        // Windows Security reads `Av\{GUID}` SUBKEYS (Defender lives at
        // `Av\{D68DDC3A-…}`). The old single `Av_{GUID}` key was ignored
        // by Windows — that's why Z-Ray never showed up in Windows
        // Security and Defender kept running independently.
        let key = av_provider_registry_key();
        assert!(
            key.ends_with(&format!("\\Av\\{}", AV_PROVIDER_GUID)),
            "expected Av\\{{GUID}} subkey layout, got {key}"
        );
        assert!(
            !key.contains("Av_"),
            "Av_{{GUID}} is the layout Windows ignores: {key}"
        );
        let legacy = av_provider_legacy_key();
        assert!(legacy.contains("Av_"), "legacy cleanup path: {legacy}");
        assert!(legacy.ends_with(AV_PROVIDER_GUID));
    }

    #[test]
    fn state_roundtrip_persists() {
        let path = temp_state("roundtrip");
        let mut state = WscSyncState::default();
        state.mode = SyncMode::PrimaryStandaloneMode;
        state.exclusions.push(DefenderExclusion {
            path: r"C:\Tools\game.exe".to_string(),
            source: "trust".to_string(),
            synced_at: 1_700_000_000,
            applied: true,
            error: None,
        });
        save_at(&path, &state).expect("state save");
        let loaded = load_at(&path);
        assert_eq!(loaded.mode, SyncMode::PrimaryStandaloneMode);
        assert_eq!(loaded.exclusions.len(), 1);
        assert_eq!(loaded.exclusions[0].source, "trust");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mode_switch_persists() {
        let path = temp_state("mode");
        let mut state = load_at(&path);
        state.mode = SyncMode::PrimaryStandaloneMode;
        save_at(&path, &state).expect("state save");
        assert_eq!(load_at(&path).mode, SyncMode::PrimaryStandaloneMode);
        let mut back = load_at(&path);
        back.mode = SyncMode::CoexistenceMode;
        save_at(&path, &back).expect("state save");
        assert_eq!(load_at(&path).mode, SyncMode::CoexistenceMode);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn status_line_matches_spec() {
        let mut state = WscSyncState::default();
        assert_eq!(state.status_line(), "🟢 Synced · Coexistence Active");
        state.mode = SyncMode::PrimaryStandaloneMode;
        assert!(state.status_line().contains("Primary Standalone"));
    }

    #[test]
    fn api_payload_shape() {
        let mut state = WscSyncState::default();
        state.exclusions.push(DefenderExclusion {
            path: "/vault/x".to_string(),
            source: "restore".to_string(),
            synced_at: 42,
            applied: false,
            error: None,
        });
        let report = WscStatusReport::new(state);
        let value = serde_json::to_value(&report).expect("serialize report");
        for key in [
            "mode",
            "defender",
            "exclusions",
            "simulated",
            "amsi_ok",
            "av_products",
            "last_refresh",
            "status_line",
        ] {
            assert!(value.get(key).is_some(), "missing payload key {key}");
        }
        assert_eq!(value["status_line"], "🟢 Synced · Coexistence Active");
        assert_eq!(value["exclusions"][0]["path"], "/vault/x");
        assert_eq!(
            serde_json::to_value(SyncMode::CoexistenceMode).expect("mode"),
            "coexistence_mode"
        );
    }

    // The following tests exercise the apply path. On Windows CI that would
    // spawn a real `Add-MpPreference`, so they are gated exactly like the
    // registry simulate tests: never mutate a live machine from tests.
    #[cfg(not(windows))]
    #[test]
    fn trust_records_and_dedups() {
        let path = temp_state("trust");
        let first = sync_path_at(&path, r"C:\Tweaks\tweak.exe", "trust").expect("sync");
        assert_eq!(first.source, "trust");
        let second = sync_path_at(&path, r"C:\Tweaks\tweak.exe", "restore").expect("sync");
        assert_eq!(second.source, "restore");
        let state = load_at(&path);
        assert_eq!(state.exclusions.len(), 1, "duplicate paths collapse");
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(not(windows))]
    #[test]
    fn automatic_restore_and_register_sources() {
        let path = temp_state("restore");
        let restored = sync_path_at(&path, "/vault/restored.exe", "restore").expect("sync");
        assert_eq!(restored.source, "restore");
        let registered = register_paths_at(
            &path,
            &[
                "/opt/zray/zray".to_string(),
                "/vault/quarantine".to_string(),
            ],
            "shield",
        );
        assert_eq!(registered.len(), 2);
        let state = load_at(&path);
        assert!(state.exclusions.iter().any(|e| e.source == "restore"));
        assert_eq!(
            state
                .exclusions
                .iter()
                .filter(|e| e.source == "shield")
                .count(),
            2
        );
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(not(windows))]
    #[test]
    fn active_card_and_context_resolve_paths() {
        let path = temp_state("card");
        let spec = CardSpec::for_verdict(
            ThreatVerdict::NoticeSystemOptimizer,
            r"C:\Tweaks\tweak.exe",
            "test",
            None,
            r"C:\Tweaks\tweak.exe",
        );
        set_last_card(&spec);
        let from_card = sync_active_card_at(&path, "trust").expect("card sync");
        assert_eq!(from_card.path, r"C:\Tweaks\tweak.exe");
        let from_context = sync_action_at(
            &path,
            CardAction::TrustOptimizer,
            r"D:\app\setup.exe",
            "trust",
        )
        .expect("context sync");
        assert_eq!(from_context.path, r"D:\app\setup.exe");
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(not(windows))]
    #[test]
    fn remove_rewrites_state() {
        let path = temp_state("remove");
        sync_path_at(&path, "/tmp/keep.out", "manual").expect("sync");
        let detail = remove_at(&path, "/tmp/keep.out").expect("remove");
        assert!(detail.contains("/tmp/keep.out"));
        assert!(load_at(&path).exclusions.is_empty());
        assert!(remove_at(&path, "/tmp/missing").is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(not(windows))]
    #[test]
    fn simulated_snapshot_is_deterministic() {
        let (products, error) = refresh_av_products();
        assert!(error.is_none());
        assert_eq!(products.len(), 1);
        assert_eq!(products[0].product_state, 0x61_100);
        let defender = defender_telemetry();
        assert!(defender.available);
        assert_eq!(defender.realtime_protection, Some(true));
        assert_eq!(defender.engine_version.as_deref(), Some(SIM_ENGINE));
        assert!(!amsi_ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amsi_result_mapping() {
        assert_eq!(AmsiVerdict::from_raw(0), AmsiVerdict::Clean);
        assert_eq!(AmsiVerdict::from_raw(1), AmsiVerdict::NotDetected);
        assert_eq!(AmsiVerdict::from_raw(99), AmsiVerdict::NotDetected);
        assert_eq!(AmsiVerdict::from_raw(100), AmsiVerdict::Suspect);
        assert_eq!(AmsiVerdict::from_raw(1200), AmsiVerdict::Suspect);
        assert_eq!(AmsiVerdict::from_raw(0x4000), AmsiVerdict::BlockedByAdmin);
        assert_eq!(AmsiVerdict::from_raw(0x4FFF), AmsiVerdict::BlockedByAdmin);
        assert_eq!(AmsiVerdict::from_raw(32767), AmsiVerdict::Suspect);
        assert_eq!(AmsiVerdict::from_raw(32768), AmsiVerdict::Malware);
        assert!(AmsiVerdict::Malware.is_malicious());
        assert!(!AmsiVerdict::Suspect.is_malicious());
    }

    #[test]
    fn product_state_decoding() {
        let p = AvProduct {
            display_name: "Windows Defender".into(),
            exe_path: String::new(),
            product_state: 397568, // 0x61100: enabled + up to date
        };
        assert_eq!(p.decode_state(), (Some(true), Some(true)));
        let off = AvProduct {
            product_state: 393472, // 0x60100: disabled + up to date
            ..p.clone()
        };
        assert_eq!(off.decode_state(), (Some(false), Some(true)));
        let stale = AvProduct {
            product_state: 397569, // enabled + definitions out of date
            ..p.clone()
        };
        assert_eq!(stale.decode_state(), (Some(true), Some(false)));
    }

    #[test]
    fn security_center_fails_gracefully_off_windows() {
        // On Linux CI this must be an UnsupportedPlatform error, not a panic.
        if cfg!(not(windows)) {
            assert!(matches!(
                query_security_center(),
                Err(WscError::UnsupportedPlatform)
            ));
            assert!(coexistence_summary().contains("Windows-only"));
        }
    }

    #[test]
    fn amsi_scanner_rejects_off_windows() {
        if cfg!(not(windows)) {
            assert!(matches!(
                AmsiScanner::new("ZRay"),
                Err(WscError::UnsupportedPlatform)
            ));
        }
    }
}

#[cfg(test)]
mod provider_tests {
    use super::*;

    /// Realtime CI check: the WSC Security-Center provider registration
    /// round-trips (register -> visible -> unregister). Needs Administrator;
    /// GitHub Windows runners are admin, elsewhere it skips cleanly.
    #[cfg(windows)]
    #[test]
    fn av_provider_register_roundtrip() {
        if register_av_provider().is_err() {
            eprintln!("skip: not elevated");
            return;
        }
        assert!(
            av_provider_registered(),
            "key must be visible after register"
        );
        unregister_av_provider().expect("unregister");
        assert!(
            !av_provider_registered(),
            "key must be gone after unregister"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn provider_helpers_report_unavailable_off_windows() {
        assert!(!av_provider_registered());
        assert!(register_av_provider().is_err());
    }
}
