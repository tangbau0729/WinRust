//! Optional, per-user palettes for the Normal shell. Never overwrite style.txt,
//! custom colours, UI font, bar geometry or an app's own style.
use super::{Pal, Style, rgb};
use std::{cell::RefCell, io, path::PathBuf, sync::{OnceLock, atomic::{AtomicU32, Ordering::Relaxed}}};
use windows_sys::Win32::{Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0},
    Storage::FileSystem::{FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
        FindCloseChangeNotification, FindFirstChangeNotificationW, FindNextChangeNotification},
    System::Threading::WaitForSingleObject};
mod paper;
mod bitmap;
mod presets;
mod scenery;
pub use paper::fill;
pub use presets::NAMES;
pub use scenery::scene;
use presets::THEMES;

pub const MAX_TRANSPARENCY: u8 = 35;
pub const ONLINE_TINT: f32 = 0.09;
pub const MAX_GRAIN: u16 = 500;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    pub preset: u8,
    pub scenery: bool,
    /// Percent of the desktop showing through, 0 means fully opaque.
    pub transparency: u8,
    /// Percent of the original texture amplitude. Stored in the high 16 bits.
    pub grain: u16,
}
impl Default for Config {
    fn default() -> Self {
        Self { preset: 0, scenery: true, transparency: 0, grain: 25 }
    }
}

impl Config {
    fn pack(self) -> u32 {
        u32::from(self.preset) | (u32::from(self.scenery) << 7)
            | (u32::from(self.transparency) << 8) | (u32::from(self.grain) << 16)
    }
    fn unpack(v: u32) -> Self {
        Self { preset: (v & 63) as u8, scenery: v & 128 != 0,
            transparency: (v >> 8) as u8, grain: (v >> 16) as u16 }
    }
    fn valid(self) -> bool {
        self.preset as usize <= NAMES.len() && self.transparency <= MAX_TRANSPARENCY && self.grain <= MAX_GRAIN
    }
    fn text(self) -> String {
        format!("theme={}\nscenery={}\ntransparency={}\ngrain={}\n",
            self.preset, self.scenery, self.transparency, self.grain)
    }
    fn parse(s: &str) -> Option<Self> {
        let mut c = Self::default();
        for line in s.trim_start_matches('\u{feff}').lines().filter(|l| !l.trim().is_empty()) {
            let (key, val) = line.trim().split_once('=')?;
            match key {
                "theme" => c.preset = val.parse().ok()?,
                "scenery" => c.scenery = val.parse().ok()?,
                "transparency" => c.transparency = val.parse().ok()?,
                "grain" => c.grain = val.parse().ok()?,
                _ => {}
            }
        }
        c.valid().then_some(c)
    }
}

#[derive(Clone, Copy)]
pub struct Theme {
    pub pal: Pal,
    pub surface: u32,
    pub good: u32,
    pub online: u32,
    pub warn: u32,
    pub bad: u32,
    pub exit: u32,
}

fn path() -> Option<PathBuf> {
    let root = PathBuf::from(std::env::var_os("APPDATA")?);
    root.is_absolute().then(|| root.join("WinRust").join("atmosphere.txt"))
}
fn read() -> Config {
    use std::io::Read;
    let load = || {
        let mut s = String::new();
        std::fs::File::open(path()?).ok()?.take(1025).read_to_string(&mut s).ok()?;
        if s.len() > 1024 { return None; }
        Config::parse(&s)
    };
    load().unwrap_or_default()
}
fn slot() -> &'static AtomicU32 {
    static CONFIG: OnceLock<AtomicU32> = OnceLock::new();
    CONFIG.get_or_init(|| AtomicU32::new(read().pack()))
}
pub fn config() -> Config { Config::unpack(slot().load(Relaxed)) }
pub fn current() -> Option<&'static Theme> {
    let id = config().preset.checked_sub(1)?;
    if super::style() != Style::Normal { return None; }
    THEMES.get(id as usize)
}
/// True when the active atmosphere preset uses a light surface (dark text on bright background).
pub fn is_light() -> bool {
    current().is_some_and(|t| {
        let (r, g, b) = (t.pal.bg & 255, (t.pal.bg >> 8) & 255, (t.pal.bg >> 16) & 255);
        r + g + b > 384
    })
}
pub(super) fn reload() { slot().store(read().pack(), Relaxed); }
pub fn set_config(c: Config) -> io::Result<()> {
    if !c.valid() { return Err(io::Error::from(io::ErrorKind::InvalidInput)); }
    let file = path().ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
    super::write_atomic_bytes(&file, c.text().as_bytes())?;
    slot().store(c.pack(), Relaxed);
    super::broadcast();
    Ok(())
}

// The taskbar may run elevated. Receive a plain directory-change notification
// without relaxing the elevated window's message filter or polling the disk.
struct Watch(HANDLE);
impl Drop for Watch {
    fn drop(&mut self) { unsafe { FindCloseChangeNotification(self.0); } }
}
fn watch() -> Option<Watch> {
    use std::os::windows::ffi::OsStrExt;
    let file = path()?;
    let dir = file.parent()?;
    std::fs::create_dir_all(dir).ok()?;
    let w: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let h = unsafe { FindFirstChangeNotificationW(w.as_ptr(), 0, FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE) };
    (h != INVALID_HANDLE_VALUE && !h.is_null()).then(|| Watch(h))
}

/// Called by the main taskbar from its existing slow tick.
pub fn changed() -> bool {
    thread_local! { static WATCH: RefCell<Option<Watch>> = const { RefCell::new(None) }; }
    WATCH.with_borrow_mut(|guard| {
        if let Some(w) = guard {
            if unsafe { WaitForSingleObject(w.0, 0) } != WAIT_OBJECT_0 { return false; }
            if unsafe { FindNextChangeNotification(w.0) } == 0 { *guard = None; }
        } else {
            *guard = watch();
        }
        read() != config()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disabled_without_settings_and_invalid_file_is_not_a_preset() {
        assert_eq!(Config::default().preset, 0);
        let oob = format!("theme={}", NAMES.len() + 1);
        for text in [oob.as_str(),"theme=1\ntransparency=36","grain=501","grain=-1","theme=x"] {
            assert!(Config::parse(text).is_none());
        }
    }
    #[test]
    fn settings_round_trip_and_preserve_inactive_choices() {
        for preset in 0..=NAMES.len() as u8 {
            for scenery in [false,true] {
                for grain in [0, 100, 255, 256, 300, 500] {
                    let c = Config { preset, scenery, transparency: 35, grain };
                    assert_eq!(Config::unpack(c.pack()), c);
                    assert_eq!(Config::parse(&c.text()), Some(c));
                    let legacy = format!("pixels=true\n{}", c.text());
                    assert_eq!(Config::parse(&legacy), Some(c));
                }
            }
        }
    }
    #[test]
    fn readable_surface_and_controls() {
        let luminance = |color: u32| {
            let ch = |n: u32| {
                let x = ((color >> n) & 255) as f32 / 255.;
                if x < 0.04045 { x/12.92 } else { ((x+0.055)/1.055).powf(2.4) }
            };
            0.2126*ch(0)+0.7152*ch(8)+0.0722*ch(16)
        };
        let contrast = |a: u32, b: u32| {
            let (la, lb) = (luminance(a), luminance(b));
            (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
        };
        for t in THEMES {
            // The active sidebar row also receives the badge tint.
            let mut pill = 0;
            for shift in [0u32, 8, 16] {
                let channel = |c: u32| ((c >> shift) & 255) as f32;
                let v = channel(t.pal.active)*(1.0-ONLINE_TINT) + channel(t.online)*ONLINE_TINT;
                pill |= (v.ceil() as u32) << shift;
            }
            assert!(contrast(t.online, pill) >= 4.5);
            for ink in [t.pal.text,t.pal.dim,t.exit,t.good,t.online,t.warn,t.bad] {
                assert!(contrast(ink, t.surface) >= 4.5);
            }
            assert!(contrast(t.pal.accent, t.pal.bg) >= 3.);
        }
    }
}
