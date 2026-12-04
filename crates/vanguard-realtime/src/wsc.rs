//! Windows Security Center (`root\SecurityCenter2`) sync + AMSI integration.
//!
//! * [`query_security_center`] — WMI query `SELECT * FROM AntiVirusProduct`
//!   against `ROOT\SecurityCenter2` to list installed security products,
//!   decode Defender's `productState`, and report how VanguardAV coexists
//!   with Microsoft Defender.
//! * [`AmsiScanner`] — Windows Antimalware Scan Interface client so scripts
//!   handed to VanguardAV can be verified by AMSI as well.

use serde::Serialize;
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
}

/// One registered antivirus product from `AntiVirusProduct`.
#[derive(Debug, Clone, Serialize)]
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
    pub vanguard_note: String,
    pub notes: Vec<String>,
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

/// Short human summary used by `vanguard shield` at startup.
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
            if others.is_empty() {
                format!("{defender}; VanguardAV runs alongside it as a second opinion scanner.")
            } else {
                format!(
                    "{defender}; other products: {}. VanguardAV coexists without unregistering anything.",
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
        pub fn AmsiInitialize(
            appname: *const u16,
            amsicontext: *mut *mut std::ffi::c_void,
        ) -> i32;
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
    /// Initialize AMSI for application name `app` (e.g. `"VanguardAV"`).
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
    use windows::core::{BSTR, Interface};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED, RPC_E_CHANGED_MODE,
    };
    use windows::Win32::System::Wmi::{
        IWbemClassObject, IWbemEnumClassObject, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY,
        WbemLocator,
    };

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

        let enumerator: IWbemEnumClassObject = services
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
                    || p.display_name.eq_ignore_ascii_case("Microsoft Defender Antivirus")
            })
            .cloned();

        let mut notes = Vec::new();
        match &defender {
            Some(d) => {
                let (enabled, defs) = d.decode_state();
                if enabled == Some(false) {
                    notes.push(
                        "Microsoft Defender is disabled — another antivirus owns protection; \
                         VanguardAV keeps running as an independent scanner either way."
                            .to_string(),
                    );
                } else if defs == Some(false) {
                    notes.push(
                        "Microsoft Defender definitions are out of date — VanguardAV's \
                         static matrix still applies the latest behavioral profiles."
                            .to_string(),
                    );
                } else {
                    notes.push(
                        "Microsoft Defender is active; VanguardAV runs alongside it without \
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
            vanguard_note: "VanguardAV: second-opinion static + behavioral scanner, \
                             coexists with Windows Security Center products."
                .to_string(),
            notes,
        })
    }

    unsafe fn read_string(obj: &IWbemClassObject, field: &str) -> Option<String> {
        let value = obj
            .Get(&BSTR::from(field), 0)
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
                AmsiScanner::new("VanguardAV"),
                Err(WscError::UnsupportedPlatform)
            ));
        }
    }
}
