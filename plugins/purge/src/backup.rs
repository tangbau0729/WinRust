//! Reversible backup & undo journal for `purge`.
//!
//! Records every disabled telemetry scheduled task and every removed UWP AppX package's
//! `AppxManifest.xml` install path before touching anything, so `purge --undo` can cleanly
//! re-enable tasks and re-register apps without requiring a destructive Windows System Restore point.
use std::{fs, io::Write, path::{Path, PathBuf}};

pub(crate) const UNDO_FILE: &str = "undo.txt";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UndoEntry {
    /// A scheduled task disabled via `schtasks /Change /TN <path> /Disable`.
    Task(String),
    /// An AppX package removed for the current user whose manifest can be re-registered.
    Appx { name: String, manifest: String },
}

impl UndoEntry {
    pub(crate) fn format_line(&self) -> Option<String> {
        match self {
            Self::Task(t) if !t.contains(['\r', '\n', '|']) => Some(format!("task|{t}")),
            Self::Appx { name, manifest }
                if !name.contains(['\r', '\n', '|']) && !manifest.contains(['\r', '\n', '|']) =>
            {
                Some(format!("appx|{name}|{manifest}"))
            }
            _ => None,
        }
    }

    pub(crate) fn parse_line(line: &str) -> Option<Self> {
        let parts: Vec<&str> = line.trim().split('|').collect();
        match parts.as_slice() {
            ["task", path] if !path.is_empty() => Some(Self::Task((*path).to_string())),
            ["appx", name, manifest] if !name.is_empty() => Some(Self::Appx {
                name: (*name).to_string(),
                manifest: (*manifest).to_string(),
            }),
            _ => None,
        }
    }
}

pub(crate) fn undo_path(dir: &Path) -> PathBuf {
    dir.join(UNDO_FILE)
}

pub(crate) fn load_entries(dir: &Path) -> Vec<UndoEntry> {
    let Ok(text) = fs::read_to_string(undo_path(dir)) else { return Vec::new() };
    text.lines().filter_map(UndoEntry::parse_line).collect()
}

pub(crate) fn append_entry(dir: &Path, entry: &UndoEntry) -> Result<(), String> {
    let Some(line) = entry.format_line() else { return Ok(()) };
    if load_entries(dir).contains(entry) {
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = undo_path(dir);
    let mut f = fs::OpenOptions::new().create(true).append(true).open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    writeln!(f, "{line}").and_then(|_| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

pub(crate) fn save_remaining(dir: &Path, remaining: &[UndoEntry]) -> Result<(), String> {
    let path = undo_path(dir);
    if remaining.is_empty() {
        let _ = fs::remove_file(&path);
        return Ok(());
    }
    let body: String = remaining.iter().filter_map(UndoEntry::format_line).map(|l| l + "\n").collect();
    fs::write(&path, body).map_err(|e| format!("{}: {e}", path.display()))
}

/// Validates a manifest path before embedding it inside a single-quoted PowerShell command.
pub(crate) fn safe_manifest_path(p: &str) -> bool {
    !p.is_empty() && !p.contains('\'') && p.to_ascii_lowercase().ends_with("appxmanifest.xml")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn undo_entries_round_trip_and_deduplicate() {
        let tmp = TempDir(std::env::temp_dir().join(format!("winrust-purge-bak-{}", std::process::id())));
        let _ = fs::remove_dir_all(&tmp.0);

        let task = UndoEntry::Task(r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser".into());
        let app = UndoEntry::Appx {
            name: "Microsoft.BingNews".into(),
            manifest: r"C:\Program Files\WindowsApps\Microsoft.BingNews_1.0\AppxManifest.xml".into(),
        };
        append_entry(&tmp.0, &task).unwrap();
        append_entry(&tmp.0, &task).unwrap(); // duplicate ignored
        append_entry(&tmp.0, &app).unwrap();

        let loaded = load_entries(&tmp.0);
        assert_eq!(loaded, vec![task.clone(), app.clone()]);

        save_remaining(&tmp.0, std::slice::from_ref(&app)).unwrap();
        assert_eq!(load_entries(&tmp.0), vec![app]);

        save_remaining(&tmp.0, &[]).unwrap();
        assert!(!undo_path(&tmp.0).exists());
    }

    #[test]
    fn rejects_unsafe_manifest_paths() {
        assert!(safe_manifest_path(r"C:\Program Files\WindowsApps\Foo\AppxManifest.xml"));
        assert!(!safe_manifest_path(""));
        assert!(!safe_manifest_path(r"C:\Foo'Bar\AppxManifest.xml"));
        assert!(!safe_manifest_path(r"C:\Windows\System32\cmd.exe"));
    }
}
