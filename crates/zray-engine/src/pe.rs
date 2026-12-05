use crate::report::{PeMetadata, PeSectionReport, RichHeaderEntry};
use goblin::pe::options::ParseOptions;
use goblin::pe::PE;

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;

/// Compute exact Shannon entropy in bits/byte [0.0, 8.0] over a slice with zero heap allocations.
#[inline]
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Checks whether a buffer begins with an MZ header and valid PE signature offset.
#[inline]
pub fn looks_like_pe(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return false;
    }
    let lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    lfanew
        .checked_add(4)
        .is_some_and(|end| end <= bytes.len() && &bytes[lfanew..end] == b"PE\0\0")
}

/// Parse Microsoft Rich Header between DOS header (0x80) and `e_lfanew`.
fn parse_rich_header(bytes: &[u8], lfanew: usize) -> (bool, Option<u32>, Vec<RichHeaderEntry>) {
    let stub_end = lfanew.min(bytes.len());
    if stub_end <= 0x88 {
        return (false, None, Vec::new());
    }
    let search_region = &bytes[0x40..stub_end];
    let Some(rel_rich) = search_region.windows(4).rposition(|w| w == b"Rich") else {
        return (false, None, Vec::new());
    };
    let rich_pos = 0x40 + rel_rich;
    if rich_pos + 8 > stub_end {
        return (false, None, Vec::new());
    }
    let xor_key = u32::from_le_bytes([
        bytes[rich_pos + 4],
        bytes[rich_pos + 5],
        bytes[rich_pos + 6],
        bytes[rich_pos + 7],
    ]);

    // Walk backwards 4 bytes at a time looking for XOR-encoded "DanS" (0x536E6144)
    let dans_magic = u32::from_le_bytes(*b"DanS");
    let mut cursor = rich_pos;
    let mut dans_pos = None;
    while cursor >= 0x48 {
        cursor -= 4;
        let word = u32::from_le_bytes([
            bytes[cursor],
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
        ]) ^ xor_key;
        if word == dans_magic {
            dans_pos = Some(cursor);
            break;
        }
    }

    let Some(start) = dans_pos else {
        return (true, Some(xor_key), Vec::new());
    };

    // Skip "DanS" + three zero-padded DWORDs (16 bytes total)
    let mut entries = Vec::new();
    let mut idx = start + 16;
    while idx + 8 <= rich_pos {
        let comp_id =
            u32::from_le_bytes([bytes[idx], bytes[idx + 1], bytes[idx + 2], bytes[idx + 3]])
                ^ xor_key;
        let use_count = u32::from_le_bytes([
            bytes[idx + 4],
            bytes[idx + 5],
            bytes[idx + 6],
            bytes[idx + 7],
        ]) ^ xor_key;
        let product_id = (comp_id >> 16) as u16;
        let build_id = (comp_id & 0xFFFF) as u16;
        if product_id != 0 || build_id != 0 {
            entries.push(RichHeaderEntry {
                product_id,
                build_id,
                use_count,
            });
        }
        idx += 8;
    }

    (true, Some(xor_key), entries)
}

/// Inspect the PE Security Data Directory (Authenticode WIN_CERTIFICATE table).
fn inspect_authenticode(
    bytes: &[u8],
    cert_offset: u32,
    cert_size: u32,
) -> (bool, Option<String>, u32) {
    if cert_offset == 0 || cert_size < 8 {
        return (false, None, 0);
    }
    let start = cert_offset as usize;
    let end = start.saturating_add(cert_size as usize).min(bytes.len());
    if start + 8 > end {
        return (false, None, 0);
    }
    let dw_length = u32::from_le_bytes([
        bytes[start],
        bytes[start + 1],
        bytes[start + 2],
        bytes[start + 3],
    ]);
    let w_cert_type = u16::from_le_bytes([bytes[start + 6], bytes[start + 7]]);
    if dw_length < 8 || w_cert_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA {
        return (false, None, 0);
    }

    let pkcs7_blob = &bytes[start + 8..end];
    let subject = extract_der_readable_subject(pkcs7_blob);
    (true, subject, dw_length)
}

/// Lightweight zero-copy ASN.1 DER UTF8String (0x0C) / PrintableString (0x13) scanner
/// to surface human-readable certificate subject / publisher names.
fn extract_der_readable_subject(der: &[u8]) -> Option<String> {
    let mut candidates: Vec<&str> = Vec::new();
    let mut i = 0;
    while i + 3 < der.len() {
        let tag = der[i];
        let len = der[i + 1] as usize;
        if (tag == 0x0C || tag == 0x13) && (4..=96).contains(&len) && i + 2 + len <= der.len() {
            if let Ok(s) = std::str::from_utf8(&der[i + 2..i + 2 + len]) {
                let valid = s.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, ' ' | '.' | ',' | '-' | '_' | '(' | ')')
                });
                if valid && s.chars().any(|c| c.is_ascii_alphabetic()) {
                    let lower = s.to_ascii_lowercase();
                    if !lower.starts_with("http") && !lower.contains("crl") {
                        candidates.push(s.trim());
                    }
                }
            }
            i += 2 + len;
            continue;
        }
        i += 1;
    }

    // Prefer well-known software publishers or descriptive organization names
    for preferred in [
        "Microsoft",
        "GitHub",
        "Mozilla",
        "Valve",
        "Python Software Foundation",
        "Open Source",
        "Corporation",
        "Inc",
        "Ltd",
    ] {
        if let Some(&hit) = candidates.iter().find(|&&c| c.contains(preferred)) {
            return Some(hit.to_string());
        }
    }
    candidates.last().map(|s| (*s).to_string())
}

#[derive(Debug)]
pub struct PeDeconstruction {
    pub metadata: PeMetadata,
    pub iat_behaviors: Vec<String>,
    pub has_process_injection_iat: bool,
    pub has_hollowing_iat: bool,
    pub has_keylogger_iat: bool,
    pub has_dpapi_iat: bool,
    pub has_crypto_encrypt_iat: bool,
    pub has_network_iat: bool,
    pub has_memory_trim_iat: bool,
    pub has_registry_write_iat: bool,
    pub has_service_control_iat: bool,
    pub is_opaque_packed: bool,
}

/// Zero-copy PE32/PE64 deep binary parser.
pub fn analyze_pe(bytes: &[u8]) -> Option<PeDeconstruction> {
    if !looks_like_pe(bytes) {
        return None;
    }

    let mut opts = ParseOptions::default();
    opts.resolve_rva = true;
    opts.parse_attribute_certificates = false;
    let pe = PE::parse_with_opts(bytes, &opts).ok()?;

    let lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    let (rich_present, rich_xor, rich_entries) = parse_rich_header(bytes, lfanew);

    let (cert_offset, cert_size, has_clr_header) = if let Some(opt) = pe.header.optional_header {
        let cert = opt
            .data_directories
            .get_certificate_table()
            .map(|d| (d.virtual_address, d.size))
            .unwrap_or((0, 0));
        let clr = opt
            .data_directories
            .get_clr_runtime_header()
            .is_some_and(|d| d.virtual_address != 0 && d.size != 0);
        (cert.0, cert.1, clr)
    } else {
        (0, 0, false)
    };

    let (authenticode_signed, signer_subject, certificate_size) =
        inspect_authenticode(bytes, cert_offset, cert_size);

    let mut sections = Vec::with_capacity(pe.sections.len());
    let mut max_section_entropy = 0.0f64;
    let mut has_rwx_section = false;
    let mut detected_packers = Vec::new();
    let mut detected_toolchains = Vec::new();

    if has_clr_header {
        detected_toolchains.push(".NET / CLR".to_string());
    }

    for sec in &pe.sections {
        let sec_name = sec
            .name()
            .unwrap_or("<non-utf8>")
            .trim_end_matches('\0')
            .to_string();
        let raw_offset = sec.pointer_to_raw_data as usize;
        let raw_size = sec.size_of_raw_data as usize;
        let entropy = if raw_size > 0 && raw_offset < bytes.len() {
            let end = raw_offset.saturating_add(raw_size).min(bytes.len());
            shannon_entropy(&bytes[raw_offset..end])
        } else {
            0.0
        };
        if entropy > max_section_entropy {
            max_section_entropy = entropy;
        }

        let ch = sec.characteristics;
        let readable = (ch & IMAGE_SCN_MEM_READ) != 0;
        let writable = (ch & IMAGE_SCN_MEM_WRITE) != 0;
        let executable = (ch & IMAGE_SCN_MEM_EXECUTE) != 0;
        let is_rwx = writable && executable;
        if is_rwx {
            has_rwx_section = true;
        }

        let upper_name = sec_name.to_ascii_uppercase();
        if upper_name.starts_with("UPX") && !detected_packers.iter().any(|p| p == "UPX") {
            detected_packers.push("UPX".to_string());
        } else if (upper_name.starts_with(".VMP") || upper_name.contains("VMPROT"))
            && !detected_packers.iter().any(|p| p == "VMProtect")
        {
            detected_packers.push("VMProtect".to_string());
        } else if (upper_name.contains("THEMIDA") || upper_name == ".WINLIC")
            && !detected_packers.iter().any(|p| p == "Themida/WinLicense")
        {
            detected_packers.push("Themida/WinLicense".to_string());
        } else if upper_name == ".ASPACK" && !detected_packers.iter().any(|p| p == "ASPack") {
            detected_packers.push("ASPack".to_string());
        } else if upper_name == ".MPRESS1" || upper_name == ".MPRESS2" {
            if !detected_packers.iter().any(|p| p == "MPRESS") {
                detected_packers.push("MPRESS".to_string());
            }
        }

        if (sec_name == ".gopclntab" || sec_name == ".go.buildinfo")
            && !detected_toolchains.iter().any(|t| t == "Go")
        {
            detected_toolchains.push("Go".to_string());
        }
        if sec_name == ".pydata"
            && !detected_toolchains
                .iter()
                .any(|t| t == "PyInstaller/Python")
        {
            detected_toolchains.push("PyInstaller/Python".to_string());
        }

        sections.push(PeSectionReport {
            name: sec_name,
            virtual_size: sec.virtual_size,
            raw_size: sec.size_of_raw_data,
            entropy,
            readable,
            writable,
            executable,
            is_rwx,
        });
    }

    // Analyze Import Address Table (IAT)
    let imported_dll_count = pe.libraries.len();
    let imported_symbol_count = pe.imports.len();
    let mut notable_imports = Vec::new();
    let mut iat_behaviors = Vec::new();

    let mut has_virtual_alloc_ex = false;
    let mut has_write_proc_mem = false;
    let mut has_create_remote_thread = false;
    let mut has_nt_unmap = false;
    let mut has_async_key = false;
    let mut has_win_hook = false;
    let mut has_dpapi = false;
    let mut has_crypto_encrypt = false;
    let mut has_network = false;
    let mut has_mem_trim = false;
    let mut has_reg_write = false;
    let mut has_svc_ctrl = false;
    let mut has_dynamic_loader_only = false;
    let mut has_load_library = false;
    let mut has_get_proc_address = false;

    for lib in &pe.libraries {
        let lower_lib = lib.to_ascii_lowercase();
        if lower_lib.starts_with("python3")
            && !detected_toolchains
                .iter()
                .any(|t| t == "PyInstaller/Python")
        {
            detected_toolchains.push("PyInstaller/Python".to_string());
        }
        if lower_lib == "mscoree.dll" && !detected_toolchains.iter().any(|t| t == ".NET / CLR") {
            detected_toolchains.push(".NET / CLR".to_string());
        }
        if (lower_lib == "winhttp.dll" || lower_lib == "wininet.dll" || lower_lib == "ws2_32.dll")
            && !has_network
        {
            has_network = true;
        }
    }

    for imp in &pe.imports {
        let name = imp.name.as_ref();
        match name {
            "VirtualAllocEx" | "NtAllocateVirtualMemory" => {
                has_virtual_alloc_ex = true;
                notable_imports.push(format!("{}!{}", imp.dll, name));
            }
            "WriteProcessMemory" | "NtWriteVirtualMemory" => {
                has_write_proc_mem = true;
                notable_imports.push(format!("{}!{}", imp.dll, name));
            }
            "CreateRemoteThread" | "CreateRemoteThreadEx" | "NtCreateThreadEx" | "QueueUserAPC" => {
                has_create_remote_thread = true;
                notable_imports.push(format!("{}!{}", imp.dll, name));
            }
            "NtUnmapViewOfSection" | "ZwUnmapViewOfSection" => {
                has_nt_unmap = true;
                notable_imports.push(format!("{}!{}", imp.dll, name));
            }
            "GetAsyncKeyState" => {
                has_async_key = true;
                notable_imports.push(format!("{}!{}", imp.dll, name));
            }
            "SetWindowsHookExA" | "SetWindowsHookExW" => {
                has_win_hook = true;
                notable_imports.push(format!("{}!{}", imp.dll, name));
            }
            "CryptUnprotectData" => {
                has_dpapi = true;
                notable_imports.push(format!("{}!{}", imp.dll, name));
            }
            "BCryptEncrypt" | "CryptEncrypt" => {
                has_crypto_encrypt = true;
                notable_imports.push(format!("{}!{}", imp.dll, name));
            }
            "WinHttpOpen" | "WinHttpConnect" | "WinHttpSendRequest" | "InternetOpenA"
            | "InternetOpenW" | "InternetOpenUrlA" | "InternetOpenUrlW" | "URLDownloadToFileA"
            | "URLDownloadToFileW" | "WSAStartup" | "connect" => {
                has_network = true;
                notable_imports.push(format!("{}!{}", imp.dll, name));
            }
            "EmptyWorkingSet" | "K32EmptyWorkingSet" | "SetProcessWorkingSetSize" => {
                has_mem_trim = true;
                notable_imports.push(format!("{}!{}", imp.dll, name));
            }
            "RegSetValueExA" | "RegSetValueExW" | "RegCreateKeyExA" | "RegCreateKeyExW"
            | "RegDeleteValueA" | "RegDeleteValueW" => {
                has_reg_write = true;
                notable_imports.push(format!("{}!{}", imp.dll, name));
            }
            "OpenSCManagerA"
            | "OpenSCManagerW"
            | "ChangeServiceConfigA"
            | "ChangeServiceConfigW"
            | "ControlService" => {
                has_svc_ctrl = true;
                notable_imports.push(format!("{}!{}", imp.dll, name));
            }
            "LoadLibraryA" | "LoadLibraryW" | "LoadLibraryExA" | "LoadLibraryExW" => {
                has_load_library = true;
            }
            "GetProcAddress" => {
                has_get_proc_address = true;
            }
            "_CorExeMain" | "_CorDllMain" => {
                if !detected_toolchains.iter().any(|t| t == ".NET / CLR") {
                    detected_toolchains.push(".NET / CLR".to_string());
                }
            }
            _ => {}
        }
    }

    if has_load_library && has_get_proc_address && imported_symbol_count <= 6 {
        has_dynamic_loader_only = true;
    }

    let has_process_injection_iat =
        (has_virtual_alloc_ex && has_write_proc_mem && has_create_remote_thread)
            || (has_nt_unmap && has_write_proc_mem);
    let has_hollowing_iat = has_nt_unmap && (has_virtual_alloc_ex || has_write_proc_mem);
    let has_keylogger_iat = has_async_key && has_win_hook;

    if has_hollowing_iat {
        iat_behaviors.push(
            "Imports Process Hollowing APIs (NtUnmapViewOfSection + VirtualAllocEx/WriteProcessMemory)"
                .to_string(),
        );
    } else if has_process_injection_iat {
        iat_behaviors.push(
            "Imports Remote Process Injection APIs (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread)"
                .to_string(),
        );
    }
    if has_keylogger_iat {
        iat_behaviors.push(
            "Imports Global Keystroke Interception APIs (GetAsyncKeyState + SetWindowsHookEx)"
                .to_string(),
        );
    }
    if has_dpapi {
        iat_behaviors
            .push("Imports Windows DPAPI Credential Decryption (CryptUnprotectData)".to_string());
    }
    if has_mem_trim {
        iat_behaviors.push(
            "Imports Windows Process Memory Trimming API (EmptyWorkingSet / SetProcessWorkingSetSize)"
                .to_string(),
        );
    }
    if has_reg_write {
        iat_behaviors.push(
            "Imports Windows Registry Modification APIs (RegSetValueEx / RegCreateKeyEx)"
                .to_string(),
        );
    }
    if has_svc_ctrl {
        iat_behaviors.push(
            "Imports Windows Service Control Manager APIs (OpenSCManager / ChangeServiceConfig)"
                .to_string(),
        );
    }
    if has_rwx_section {
        iat_behaviors.push(
            "Contains Writable + Executable (RWX) PE memory section capable of self-modifying code"
                .to_string(),
        );
    }

    // Opaque packing heuristic: commercial protector (VMProtect/Themida) OR
    // high-entropy (>7.25) executable/packed section combined with stripped IAT (<6 symbols or dynamic-only)
    let commercial_protector = detected_packers
        .iter()
        .any(|p| p == "VMProtect" || p == "Themida/WinLicense");
    let is_opaque_packed = commercial_protector
        || (max_section_entropy >= 7.25
            && (imported_symbol_count < 6 || has_dynamic_loader_only || has_rwx_section)
            && detected_toolchains.is_empty());

    let metadata = PeMetadata {
        is_64bit: pe.is_64,
        is_dll: pe.is_lib,
        entry_point: pe.entry as u64,
        image_base: pe.image_base as u64,
        authenticode_signed,
        signer_subject,
        certificate_size,
        rich_header_present: rich_present,
        rich_header_checksum: rich_xor,
        rich_entries,
        imported_dll_count,
        imported_symbol_count,
        notable_imports,
        detected_toolchains,
        detected_packers,
        max_section_entropy,
        has_rwx_section,
        sections,
    };

    Some(PeDeconstruction {
        metadata,
        iat_behaviors,
        has_process_injection_iat,
        has_hollowing_iat,
        has_keylogger_iat,
        has_dpapi_iat: has_dpapi,
        has_crypto_encrypt_iat: has_crypto_encrypt,
        has_network_iat: has_network,
        has_memory_trim_iat: has_mem_trim,
        has_registry_write_iat: has_reg_write,
        has_service_control_iat: has_svc_ctrl,
        is_opaque_packed,
    })
}
