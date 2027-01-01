//! Surfshark-One-inspired antivirus & network hardening plus Windows vulnerability mitigations.
//! Every toggle uses documented Windows Defender WMI, Firewall, DNS, and HKLM registry policy APIs,
//! and every individual protection remains cleanly reversible.

use super::defender::def_snapshot;
use super::ops::{set_firewall_profile, set_smartscreen};
use super::wmi::{wmi_set_mp_bool, wmi_set_mp_u8};
use super::*;

pub(super) const SMB1_KEY: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
pub(super) const SMB1_CLIENT_KEY: &str = r"SYSTEM\CurrentControlSet\Services\mrxsmb10";
pub(super) const SMB_SIGN_KEY: &str = r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters";
pub(super) const LLMNR_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
pub(super) const AUTORUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
pub(super) const PUBLIC_FW_KEY: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile";
pub(super) const COPILOT_POL: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot";
pub(super) const WINAI_POL: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI";
pub(super) const NOTEPAD_POL: &str = r"SOFTWARE\Policies\WindowsNotepad";
pub(super) const PAINT_POL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Paint";
pub(super) const QOS_POL: &str = r"SOFTWARE\Policies\Microsoft\Windows\Psched";
pub(super) const TELEMETRY_POL: &str = r"SOFTWARE\Policies\Microsoft\Windows\DataCollection";
pub(super) const CLASSIC_MENU_CLSID: &str = r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}";
pub(super) const CLASSIC_MENU_INPROC: &str = r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32";

/// Allowlisted hardening keys accepted by `--sec harden <key> <0|1>`.
pub(super) fn harden_key(s: &str) -> Option<&'static str> {
    match s {
        "lsa" => Some("lsa"),
        "smb1" => Some("smb1"),
        "llmnr" => Some("llmnr"),
        "autorun" => Some("autorun"),
        "publock" => Some("publock"),
        "winai" => Some("winai"),
        "qos" => Some("qos"),
        _ => None,
    }
}

pub(crate) fn net_prot_on() -> Option<bool> {
    def_snapshot().filter(|d| d.available).and_then(|d| d.net_prot).map(|v| v == 1)
}

pub(crate) fn cloud_high_on() -> Option<bool> {
    def_snapshot().filter(|d| d.available).and_then(|d| d.cloud_block).map(|v| v >= 2)
}

pub(crate) fn usb_scan_on() -> Option<bool> {
    def_snapshot().filter(|d| d.available).and_then(|d| d.removable_scan)
}

pub(crate) fn archive_scan_on() -> Option<bool> {
    def_snapshot().filter(|d| d.available).and_then(|d| d.archive_scan)
}

pub(crate) fn lsa_on() -> Option<bool> {
    Some(sys::dword(HKEY_LOCAL_MACHINE, LSA_KEY, "RunAsPPL").is_some_and(|v| v != 0))
}

pub(crate) fn smb1_disabled() -> Option<bool> {
    Some(sys::dword(HKEY_LOCAL_MACHINE, SMB1_KEY, "SMB1") == Some(0))
}

pub(crate) fn llmnr_disabled() -> Option<bool> {
    Some(sys::dword(HKEY_LOCAL_MACHINE, LLMNR_KEY, "EnableMulticast") == Some(0))
}

pub(crate) fn autorun_disabled() -> Option<bool> {
    Some(sys::dword(HKEY_LOCAL_MACHINE, AUTORUN_KEY, "NoDriveTypeAutoRun") == Some(0xFF))
}

pub(crate) fn public_lockdown_on() -> Option<bool> {
    Some(sys::dword(HKEY_LOCAL_MACHINE, PUBLIC_FW_KEY, "DoNotAllowExceptions") == Some(1))
}

pub(crate) fn winai_disabled() -> Option<bool> {
    Some(
        sys::dword(HKEY_LOCAL_MACHINE, COPILOT_POL, "TurnOffWindowsCopilot") == Some(1)
            && sys::dword(HKEY_LOCAL_MACHINE, WINAI_POL, "DisableAIDataAnalysis") == Some(1),
    )
}

pub(crate) fn qos_boost_on() -> Option<bool> {
    Some(sys::dword(HKEY_LOCAL_MACHINE, QOS_POL, "NonBestEffortLimit") == Some(0))
}

pub(crate) fn classic_menu_on() -> Option<bool> {
    Some(sys::string(HKEY_CURRENT_USER, CLASSIC_MENU_INPROC, "").is_some())
}

pub(crate) fn set_classic_menu(on: bool) -> bool {
    use windows_sys::Win32::System::Registry::{REG_SZ, RegDeleteTreeW, RegSetKeyValueW};
    unsafe {
        if on {
            let empty = [0u16];
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                wide(CLASSIC_MENU_INPROC).as_ptr(),
                wide("").as_ptr(),
                REG_SZ,
                empty.as_ptr().cast(),
                2,
            ) == ERROR_SUCCESS
        } else {
            let rc = RegDeleteTreeW(HKEY_CURRENT_USER, wide(CLASSIC_MENU_CLSID).as_ptr());
            rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND
        }
    }
}

pub(crate) fn open_toolkit_hub(hwnd: HWND) -> bool {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let hub = std::path::Path::new(r"d:\Apps\WinRust\開啟WinRust總匯工具箱.cmd");
    let dl = std::path::Path::new(r"C:\Users\chuan\Downloads\Assistant_Downloads");
    let target = if hub.exists() { hub } else if dl.exists() { dl } else { return false };
    let t = wide(&target.to_string_lossy());
    unsafe { ShellExecuteW(hwnd, wide("open").as_ptr(), t.as_ptr(), null(), null(), SW_SHOWNORMAL) as isize > 32 }
}

/// Counts active protections out of the 9 hardening checks for the one-click Shield summary.
pub(crate) fn shield_score() -> (usize, usize) {
    let flags = [
        net_prot_on(),
        cloud_high_on(),
        usb_scan_on(),
        archive_scan_on(),
        lsa_on(),
        smb1_disabled(),
        llmnr_disabled(),
        autorun_disabled(),
        public_lockdown_on(),
    ];
    (flags.into_iter().filter(|&x| x == Some(true)).count(), 9)
}

pub(super) fn apply_harden(key: &str, on: bool) -> bool {
    use std::os::windows::process::CommandExt;
    match key {
        "lsa" => sys::set_hklm_dword(LSA_KEY, "RunAsPPL", u32::from(on)),
        "smb1" => {
            let mut ok = sys::set_hklm_dword(SMB1_KEY, "SMB1", u32::from(!on));
            let _ = sys::set_hklm_dword(SMB1_CLIENT_KEY, "Start", if on { 4 } else { 3 });
            ok |= sys::set_hklm_dword(SMB_SIGN_KEY, "RequireSecuritySignature", u32::from(on));
            ok
        }
        "llmnr" => sys::set_hklm_dword(LLMNR_KEY, "EnableMulticast", u32::from(!on)),
        "autorun" => {
            let a = sys::set_hklm_dword(AUTORUN_KEY, "NoDriveTypeAutoRun", if on { 0xFF } else { 0x91 });
            let b = sys::set_hklm_dword(AUTORUN_KEY, "NoAutorun", u32::from(on));
            a || b
        }
        "publock" => {
            let reg_ok = sys::set_hklm_dword(PUBLIC_FW_KEY, "DoNotAllowExceptions", u32::from(on));
            let policy = if on { "blockinboundalways,allowoutbound" } else { "blockinbound,allowoutbound" };
            let netsh = winrust_common::launch::system_program("netsh.exe");
            let live_ok = std::process::Command::new(&netsh)
                .args(["advfirewall", "set", "publicprofile", "firewallpolicy", policy])
                .creation_flags(NO_WINDOW)
                .status()
                .is_ok_and(|s| s.success());
            reg_ok || live_ok
        }
        "winai" => {
            let v = u32::from(on);
            let mut ok = sys::set_hklm_dword(COPILOT_POL, "TurnOffWindowsCopilot", v);
            ok |= sys::set_hklm_dword(WINAI_POL, "DisableAIDataAnalysis", v);
            ok |= sys::set_hklm_dword(NOTEPAD_POL, "DisableAIFeatures", v);
            ok |= sys::set_hklm_dword(PAINT_POL, "DisableCocreator", v);
            ok |= sys::set_hklm_dword(PAINT_POL, "DisableGenerativeFill", v);
            ok
        }
        "qos" => {
            let a = sys::set_hklm_dword(QOS_POL, "NonBestEffortLimit", if on { 0 } else { 20 });
            let b = sys::set_hklm_dword(TELEMETRY_POL, "AllowTelemetry", if on { 0 } else { 1 });
            a || b
        }
        _ => false,
    }
}

/// One-click Surfshark-style full system shield: enables Defender network/cloud/USB/archive/PUA shields,
/// all three Windows Firewall profiles + public lockdown, SmartScreen, and patches LSA/SMBv1/LLMNR/AutoRun.
pub(super) fn apply_shield_all() -> bool {
    let mut ok = false;
    ok |= wmi_set_mp_u8("EnableNetworkProtection", 1);
    ok |= wmi_set_mp_u8("CloudBlockLevel", 2);
    ok |= wmi_set_mp_u8("PUAProtection", 1);
    ok |= wmi_set_mp_bool("DisableRemovableDriveScanning", false);
    ok |= wmi_set_mp_bool("DisableArchiveScanning", false);
    for profile in [1u8, 2, 4] {
        ok |= set_firewall_profile(profile, true);
    }
    ok |= set_smartscreen(true);
    for key in ["lsa", "smb1", "llmnr", "autorun", "publock"] {
        ok |= apply_harden(key, true);
    }
    ok
}

/// Returns true when any active connected adapter currently uses CleanWeb AdGuard DNS.
pub(crate) fn cleanweb_active() -> bool {
    crate::net::adapters().iter().any(|a| {
        a.up && a.dns.iter().any(|d| d == "94.140.14.14" || d == "94.140.15.15" || d.eq_ignore_ascii_case("2a10:50c0::ad1:ff"))
    })
}

/// Applies or reverts Surfshark-CleanWeb-style AdGuard malware & ad-blocking DNS (both IPv4 and IPv6
/// to prevent dual-stack DNS leaks) on all connected adapters using numeric interface indices.
pub(super) fn apply_cleanweb_dns(enable: bool) -> bool {
    use std::os::windows::process::CommandExt;
    let adapters = crate::net::adapters();
    let targets: Vec<_> = adapters.iter().filter(|a| a.up && (a.if_index > 0 || a.ipv6_if_index > 0)).collect();
    if targets.is_empty() {
        return false;
    }
    let netsh = winrust_common::launch::system_program("netsh.exe");
    let run = |args: &[&str]| {
        std::process::Command::new(&netsh)
            .args(args)
            .creation_flags(NO_WINDOW)
            .status()
            .is_ok_and(|s| s.success())
    };
    let mut any_ok = false;
    for a in targets {
        if a.if_index > 0 {
            let idx = format!("name={}", a.if_index);
            if enable {
                any_ok |= run(&["interface", "ipv4", "set", "dnsservers", &idx, "static", "94.140.14.14", "primary", "validate=no"]);
                let _ = run(&["interface", "ipv4", "add", "dnsservers", &idx, "94.140.15.15", "index=2", "validate=no"]);
            } else {
                any_ok |= run(&["interface", "ipv4", "set", "dnsservers", &idx, "source=dhcp"]);
            }
        }
        if a.ipv6_if_index > 0 {
            let idx6 = format!("name={}", a.ipv6_if_index);
            if enable {
                let _ = run(&["interface", "ipv6", "set", "dnsservers", &idx6, "static", "2a10:50c0::ad1:ff", "primary", "validate=no"]);
                let _ = run(&["interface", "ipv6", "add", "dnsservers", &idx6, "2a10:50c0::ad2:ff", "index=2", "validate=no"]);
            } else {
                let _ = run(&["interface", "ipv6", "set", "dnsservers", &idx6, "source=dhcp"]);
            }
        }
    }
    any_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harden_key_accepts_only_known_mitigations() {
        for k in ["lsa", "smb1", "llmnr", "autorun", "publock", "winai", "qos"] {
            assert_eq!(harden_key(k), Some(k));
        }
        assert_eq!(harden_key(""), None);
        assert_eq!(harden_key("unknown"), None);
    }
}
