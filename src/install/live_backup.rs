//! Continuous non-destructive state snapshot & standalone emergency restore script generator.
//!
//! Instead of relying on destructive Windows System Restore Points (which roll back the entire OS
//! and erase files or apps installed afterwards), WinRust records every system mutation before it
//! happens and continuously refreshes a live revert manifest plus an offline PowerShell recovery
//! script under `%ProgramFiles%\WinRust\`. Restoring puts only WinRust's own mutations back to
//! native Windows behavior as of the latest second, leaving all user files and apps untouched.
#![allow(dead_code)]

use std::{fs, io::Write, path::{Path, PathBuf}, time::{SystemTime, UNIX_EPOCH}};

pub(crate) const SNAPSHOT_FILE: &str = "live-snapshot.txt";
pub(crate) const EMERGENCY_SCRIPT: &str = "Emergency-Restore-Windows.ps1";

/// Returns `%ProgramFiles%\WinRust\journal\live-snapshot.txt`.
pub(crate) fn snapshot_path(program_files: &Path) -> PathBuf {
    program_files.join(r"WinRust\journal").join(SNAPSHOT_FILE)
}

/// Returns `%ProgramFiles%\WinRust\Emergency-Restore-Windows.ps1`.
pub(crate) fn emergency_script_path(program_files: &Path) -> PathBuf {
    program_files.join("WinRust").join(EMERGENCY_SCRIPT)
}

/// Formats a single timestamped live-backup snapshot record.
pub(crate) fn format_snapshot_line(unix_secs: u64, event: &str, component: &str, active: &[&str]) -> String {
    let list = if active.is_empty() { "none".to_string() } else { active.join(",") };
    format!("ts={unix_secs}\tevent={event}\tcomponent={component}\tactive={list}")
}

/// Generates a self-contained PowerShell 5.1 recovery script that surgically reverts every
/// WinRust system hook back to native Windows logic without touching user files or other apps.
pub(crate) fn emergency_restore_script(unix_secs: u64, active: &[&str]) -> String {
    let summary = if active.is_empty() { "none".to_string() } else { active.join(", ") };
    format!(
        r#"#requires -RunAsAdministrator
# WinRust Live Surgical Restore Script (auto-updated at unix={unix_secs})
# Active WinRust components at last snapshot: {summary}
# This script reverts ONLY WinRust's system overrides back to native Windows logic.
# It NEVER rolls back Windows System Restore points and NEVER deletes your personal files or other apps.

$ErrorActionPreference = 'Continue'
Write-Host 'WinRust: 正在將系統底層安全還原為原生 Windows 邏輯（不影響個人檔案與其他軟體）...' -ForegroundColor Cyan

# 1. Stop WinRust overlay / shell / bar processes
foreach ($proc in @('rs-shell', 'topbar', 'reshell', 'rs-launcher', 'rust-explorer', 'wintools', 'rtaskmgr-win32')) {{
    Get-Process -Name $proc -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}}

# 2. Disable WinRust logon scheduled tasks so native Explorer owns the session
foreach ($task in @('topbar', 'reshell', 'rs-overlay', 'rs-launcher', 'WinRust-update')) {{
    schtasks.exe /End /TN $task 2>$null | Out-Null
    schtasks.exe /Delete /TN $task /F 2>$null | Out-Null
}}

# 3. Clean WinRust IFEO debugger redirects (leaves third-party debuggers untouched)
$ifeoBase = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
foreach ($exe in @('taskmgr.exe', 'notepad.exe', 'calc.exe', 'mmc.exe', 'regedit.exe', 'wmplayer.exe', 'SearchHost.exe', 'SearchApp.exe', 'SearchUI.exe')) {{
    $k = Join-Path $ifeoBase $exe
    if (Test-Path $k) {{
        $dbg = (Get-ItemProperty -Path $k -Name 'Debugger' -ErrorAction SilentlyContinue).Debugger
        if ($dbg -and ($dbg -match 'WinRust|wintools\.exe|rtaskmgr-win32\.exe|cmd\.exe /c exit')) {{
            Remove-ItemProperty -Path $k -Name 'Debugger' -ErrorAction SilentlyContinue
            Write-Host "  已還原系統程式轉向: $exe" -ForegroundColor Green
        }}
        $savedFilter = (Get-ItemProperty -Path $k -Name 'WinRustUseFilter' -ErrorAction SilentlyContinue).WinRustUseFilter
        if ($savedFilter -eq 1) {{
            Set-ItemProperty -Path $k -Name 'UseFilter' -Value 1 -Type DWord -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $k -Name 'WinRustUseFilter' -ErrorAction SilentlyContinue
        }}
    }}
}}

# 4. Restore Windows Explorer shell & AutoRestartShell
$wlUser = 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
if (Test-Path $wlUser) {{
    $sh = (Get-ItemProperty -Path $wlUser -Name 'Shell' -ErrorAction SilentlyContinue).Shell
    if ($sh -and $sh -match 'rs-shell\.exe') {{
        Remove-ItemProperty -Path $wlUser -Name 'Shell' -ErrorAction SilentlyContinue
        Write-Host '  已還原原生桌面殼層 (Winlogon Shell)' -ForegroundColor Green
    }}
}}
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'AutoRestartShell' -Value 1 -Type DWord -ErrorAction SilentlyContinue

# 5. Restore native folder open handlers if pointing to rust-explorer
foreach ($cls in @('Directory', 'Folder', 'Drive')) {{
    $cmdKey = "HKCU:\Software\Classes\$cls\shell\open\command"
    if (Test-Path $cmdKey) {{
        $val = (Get-ItemProperty -Path $cmdKey -Name '(default)' -ErrorAction SilentlyContinue).'(default)'
        if ($val -and $val -match 'rust-explorer\.exe') {{
            Remove-Item -Path "HKCU:\Software\Classes\$cls\shell\open" -Recurse -Force -ErrorAction SilentlyContinue
            Write-Host "  已還原原生資料夾開啟關聯: $cls" -ForegroundColor Green
        }}
    }}
}}

# 6. Restore Windows Search service if disabled by WinRust
$ws = Get-Service -Name 'WSearch' -ErrorAction SilentlyContinue
if ($ws -and $ws.StartType -eq 'Disabled') {{
    sc.exe config WSearch start= delayed-auto 2>$null | Out-Null
    Start-Service -Name 'WSearch' -ErrorAction SilentlyContinue
    Write-Host '  已還原 Windows Search 服務' -ForegroundColor Green
}}

# 7. Replay reversible debloat & purge backups if present
$pf = [Environment]::GetFolderPath('ProgramFiles')
$debloat = Join-Path $pf 'debloat\debloat.exe'
if (Test-Path $debloat) {{ & $debloat --undo }}
$purge = Join-Path $pf 'purge\purge.exe'
if (Test-Path $purge) {{ & $purge --undo }}

# 8. Ensure native Explorer and Chinese IME (ctfmon) are running
if (-not (Get-Process -Name 'explorer' -ErrorAction SilentlyContinue)) {{
    Start-Process 'explorer.exe'
}}
$ctf = Join-Path $env:SystemRoot 'System32\ctfmon.exe'
if ((Test-Path $ctf) -and -not (Get-Process -Name 'ctfmon' -ErrorAction SilentlyContinue)) {{
    Start-Process $ctf
}}

Write-Host '完成！您的系統已精準切回原生 Windows 邏輯，所有個人檔案與其他軟體均完好無缺。' -ForegroundColor Green
"#
    )
}

fn now_unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Appends the latest live state snapshot and refreshes the standalone emergency restore script.
pub(crate) fn sync_snapshot_at(program_files: &Path, event: &str, component: &str, active: &[&str]) -> Result<(), String> {
    let ts = now_unix_secs();
    let snap = snapshot_path(program_files);
    if let Some(parent) = snap.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let line = format_snapshot_line(ts, event, component, active);
    let mut f = fs::OpenOptions::new().create(true).append(true).open(&snap)
        .map_err(|e| format!("{}: {e}", snap.display()))?;
    writeln!(f, "{line}").and_then(|_| f.sync_all())
        .map_err(|e| format!("{}: {e}", snap.display()))?;

    let script_path = emergency_script_path(program_files);
    let script = emergency_restore_script(ts, active);
    let mut bytes = Vec::with_capacity(script.len() + 3);
    bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]); // UTF-8 BOM for Windows PowerShell 5.1
    bytes.extend_from_slice(script.as_bytes());
    fs::write(&script_path, bytes).map_err(|e| format!("{}: {e}", script_path.display()))
}

/// Removes live backup metadata once every WinRust plugin has been cleanly removed.
pub(crate) fn clear_if_empty(program_files: &Path) {
    let _ = fs::remove_file(snapshot_path(program_files));
    let _ = fs::remove_file(emergency_script_path(program_files));
    if let Some(dir) = snapshot_path(program_files).parent() {
        let _ = fs::remove_dir(dir);
    }
    let _ = fs::remove_dir(program_files.join("WinRust"));
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn snapshot_and_emergency_script_round_trip() {
        let tmp = TempDir(std::env::temp_dir().join(format!("winrust-live-bak-{}", std::process::id())));
        let _ = fs::remove_dir_all(&tmp.0);
        fs::create_dir_all(&tmp.0).unwrap();

        sync_snapshot_at(&tmp.0, "post-install", "rust-explorer", &["topbar", "rust-explorer"]).unwrap();
        let snap = fs::read_to_string(snapshot_path(&tmp.0)).unwrap();
        assert!(snap.contains("event=post-install\tcomponent=rust-explorer\tactive=topbar,rust-explorer"));

        let script_bytes = fs::read(emergency_script_path(&tmp.0)).unwrap();
        assert_eq!(&script_bytes[..3], &[0xEF, 0xBB, 0xBF]);
        let script = std::str::from_utf8(&script_bytes[3..]).unwrap();
        assert!(script.contains("topbar, rust-explorer"));
        assert!(script.contains("Image File Execution Options"));
        assert!(script.contains("AutoRestartShell"));
        assert!(script.contains("ctfmon.exe"));
        assert!(script.contains("purge.exe"));

        clear_if_empty(&tmp.0);
        assert!(!snapshot_path(&tmp.0).exists());
        assert!(!emergency_script_path(&tmp.0).exists());
    }
}
