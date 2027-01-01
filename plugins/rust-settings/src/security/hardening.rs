//! Surfshark-One-inspired antivirus & network hardening plus Windows vulnerability mitigations.
//! Every toggle uses documented Windows Defender WMI, Firewall, DNS, and HKLM registry policy APIs,
//! and every individual protection remains cleanly reversible.

use super::defender::def_snapshot;
use super::ops::{set_firewall_profile, set_smartscreen};
use super::wmi::{wmi_set_mp_bool, wmi_set_mp_u8};
use super::*;

pub(super) const SMB1_KEY: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
pub(super) const LLMNR_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
pub(super) const AUTORUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
pub(super) const PUBLIC_FW_KEY: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile";

/// Allowlisted hardening keys accepted by `--sec harden <key> <0|1>`.
pub(super) fn harden_key(s: &str) -> Option<&'static str> {
    match s {
        "lsa" => Some("lsa"),
        "smb1" => Some("smb1"),
        "llmnr" => Some("llmnr"),
        "autorun" => Some("autorun"),
        "publock" => Some("publock"),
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
    match key {
        "lsa" => sys::set_hklm_dword(LSA_KEY, "RunAsPPL", u32::from(on)),
        "smb1" => sys::set_hklm_dword(SMB1_KEY, "SMB1", u32::from(!on)),
        "llmnr" => sys::set_hklm_dword(LLMNR_KEY, "EnableMulticast", u32::from(!on)),
        "autorun" => sys::set_hklm_dword(AUTORUN_KEY, "NoDriveTypeAutoRun", if on { 0xFF } else { 0x91 }),
        "publock" => sys::set_hklm_dword(PUBLIC_FW_KEY, "DoNotAllowExceptions", u32::from(on)),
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

/// Applies or reverts Surfshark-CleanWeb-style AdGuard malware & ad-blocking DNS on all connected IPv4 adapters.
pub(super) fn apply_cleanweb_dns(enable: bool) -> bool {
    use std::os::windows::process::CommandExt;
    let adapters = crate::net::adapters();
    let targets: Vec<_> = adapters.iter().filter(|a| a.up && a.if_index > 0 && !a.ipv4.is_empty()).collect();
    if targets.is_empty() {
        return false;
    }
    let netsh = winrust_common::launch::system_program("netsh.exe");
    let mut any_ok = false;
    for a in targets {
        let name = format!("name={}", a.name);
        if enable {
            let s1 = std::process::Command::new(&netsh)
                .args(["interface", "ipv4", "set", "dnsservers", &name, "static", "94.140.14.14", "primary", "validate=no"])
                .creation_flags(NO_WINDOW)
                .status()
                .is_ok_and(|s| s.success());
            let _ = std::process::Command::new(&netsh)
                .args(["interface", "ipv4", "add", "dnsservers", &name, "94.140.15.15", "index=2", "validate=no"])
                .creation_flags(NO_WINDOW)
                .status();
            any_ok |= s1;
        } else {
            let s = std::process::Command::new(&netsh)
                .args(["interface", "ipv4", "set", "dnsservers", &name, "source=dhcp"])
                .creation_flags(NO_WINDOW)
                .status()
                .is_ok_and(|s| s.success());
            any_ok |= s;
        }
    }
    any_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harden_key_accepts_only_known_mitigations() {
        for k in ["lsa", "smb1", "llmnr", "autorun", "publock"] {
            assert_eq!(harden_key(k), Some(k));
        }
        assert_eq!(harden_key(""), None);
        assert_eq!(harden_key("unknown"), None);
    }
}
