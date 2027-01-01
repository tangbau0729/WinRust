//! Built-in colour theme presets for WinRust (`atmos`), organized into:
//! - Original (1..=5): Matrix, Glacier, Amber, Iris, Clay
//! - Modern Developer (6..=12): Catppuccin Mocha/Latte, Tokyo Night, Nord, Gruvbox Dark, Dracula, Rosé Pine
//! - Japanese & Natural Soft (13..=17): Matcha, Washi, Mist, Amber Sunset, Midnight Sea
//! - System-Inspired & Eye-Care (18..=21): Liquid Glass Light/Dark, Pure OLED, High Contrast
use super::{Pal, Theme, rgb};

pub const NAMES: [&str; 21] = [
    // Original 5 (indices 1..=5 preserved for backward compatibility)
    "Matrix",
    "Glacier",
    "Amber",
    "Iris",
    "Clay",
    // Modern Developer
    "Catppuccin Mocha",
    "Catppuccin Latte",
    "Tokyo Night",
    "Nord",
    "Gruvbox Dark",
    "Dracula",
    "Rosé Pine",
    // Japanese & Natural Soft
    "Matcha",
    "Washi",
    "Mist",
    "Amber Sunset",
    "Midnight Sea",
    // System-Inspired & Eye-Care
    "Liquid Glass Light",
    "Liquid Glass Dark",
    "Pure OLED",
    "High Contrast",
];

const fn hex(v: u32) -> u32 {
    rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

const fn dark_theme(online: u32, cs: [u32; 9]) -> Theme {
    let [base, surface, ink, accent, line, hover, active, dim, exit] = cs;
    Theme {
        pal: Pal {
            bg: hex(base),
            text: hex(ink),
            accent: hex(accent),
            line: hex(line),
            hover: hex(hover),
            active: hex(active),
            dim: hex(dim),
        },
        online: hex(online),
        surface: hex(surface),
        good: hex(0x84E7AB),
        warn: hex(0xFFD284),
        bad: hex(0xFF948C),
        exit: hex(exit),
    }
}

const fn light_theme(online: u32, cs: [u32; 9]) -> Theme {
    let [base, surface, ink, accent, line, hover, active, dim, exit] = cs;
    Theme {
        pal: Pal {
            bg: hex(base),
            text: hex(ink),
            accent: hex(accent),
            line: hex(line),
            hover: hex(hover),
            active: hex(active),
            dim: hex(dim),
        },
        online: hex(online),
        surface: hex(surface),
        good: hex(0x166534),
        warn: hex(0x854D0E),
        bad: hex(0xB91C1C),
        exit: hex(exit),
    }
}

pub(super) static THEMES: [Theme; 21] = [
    // 1..=5: Original themes
    dark_theme(0x76FF72, [0x2B2B2B, 0x323232, 0xB8FFCA, 0x53B559, 0x465048, 0x384139, 0x405344, 0x90BB9B, 0xE99C94]),
    dark_theme(0x71E8FF, [0x1A222C, 0x222D39, 0xC1E8FF, 0x66B7EE, 0x394857, 0x293D4F, 0x34536B, 0x92B4C9, 0xF59F9B]),
    dark_theme(0xFFE066, [0x2B2521, 0x352E27, 0xFFE0A6, 0xE9A94C, 0x524535, 0x463929, 0x5D452B, 0xCAB08B, 0xFF9C82]),
    dark_theme(0xEBBBFF, [0x25222F, 0x302A3B, 0xE6D7FF, 0xB192EE, 0x494257, 0x3D344D, 0x504366, 0xB7A9CE, 0xFFA3B9]),
    dark_theme(0x7EDC8C, [0x191919, 0x202020, 0xEFEFEF, 0xD97757, 0x303030, 0x2A2A2A, 0x404040, 0x9C9C9C, 0xF0A08C]),
    // 6: Catppuccin Mocha
    dark_theme(0xA6E3A1, [0x1E1E2E, 0x252538, 0xCDD6F4, 0x89B4FA, 0x45475A, 0x313244, 0x3B3D54, 0xA6ADC8, 0xF38BA8]),
    // 7: Catppuccin Latte (light)
    light_theme(0x11522A, [0xEFF1F5, 0xE6E9EF, 0x2B2E42, 0x1958D6, 0xBCC0CC, 0xDCE0E8, 0xD2D6E0, 0x52566B, 0xB91C1C]),
    // 8: Tokyo Night
    dark_theme(0x9ECE6A, [0x1A1B26, 0x24283B, 0xC0CAF5, 0x7AA2F7, 0x3B4261, 0x292E42, 0x343B58, 0x9AA5CE, 0xF7768E]),
    // 9: Nord
    dark_theme(0xB8D89E, [0x242933, 0x2E3440, 0xECEFF4, 0x88C0D0, 0x434C5E, 0x3B4252, 0x3A4252, 0xB6C2D4, 0xF09EA6]),
    // 10: Gruvbox Dark
    dark_theme(0xD5D94A, [0x282828, 0x32302F, 0xEBDBB2, 0xFABD2F, 0x504945, 0x3C3836, 0x453F3C, 0xBDAE93, 0xFB8B7E]),
    // 11: Dracula
    dark_theme(0x50FA7B, [0x21222C, 0x282A36, 0xF8F8F2, 0xBD93F9, 0x44475A, 0x343746, 0x44475A, 0xB0B7D6, 0xFF8599]),
    // 12: Rosé Pine
    dark_theme(0x9CCFD8, [0x191724, 0x1F1D2E, 0xE0DEF4, 0xEBBCBA, 0x403D52, 0x26233A, 0x312E47, 0xA8A3C4, 0xF294AF]),
    // 13: Matcha (抹茶青)
    dark_theme(0x9CE8A5, [0x1B241E, 0x222E26, 0xE3F0E5, 0x8CC084, 0x384A3E, 0x2B3A30, 0x36493C, 0xA6C4AB, 0xF2A09B]),
    // 14: Washi (和紙米白, light)
    light_theme(0x14532D, [0xF5F1E8, 0xECE6D8, 0x2C2824, 0x8C4F1C, 0xCFC6B4, 0xE5DEC9, 0xDFD7C4, 0x574F44, 0xA82424]),
    // 15: Mist (晨霧藍)
    dark_theme(0x8EE4C2, [0x1E252D, 0x262F3A, 0xE2ECF5, 0x7EB2DD, 0x3E4C5C, 0x303B48, 0x3A4858, 0xA4B8CC, 0xF29C9C]),
    // 16: Amber Sunset (琥珀夕陽)
    dark_theme(0xFFD27D, [0x261C1A, 0x312421, 0xFDE8D7, 0xF4935B, 0x4F3A35, 0x3E2E2A, 0x4E3933, 0xCFAEA0, 0xFF968A]),
    // 17: Midnight Sea (深夜藍)
    dark_theme(0x5EEAD4, [0x0E1A26, 0x152434, 0xDCEEFB, 0x38BDF8, 0x263D54, 0x1D3044, 0x263F59, 0x93B8D4, 0xFB8F9B]),
    // 18: Liquid Glass Light (macOS 液態玻璃亮, light)
    light_theme(0x11522A, [0xF2F4F8, 0xE7EBF2, 0x1C1E26, 0x1461B8, 0xC4CBD8, 0xDCE1EB, 0xD5DCE8, 0x4E5566, 0xB91C1C]),
    // 19: Liquid Glass Dark (macOS 液態玻璃暗)
    dark_theme(0x63E68B, [0x1C1E24, 0x252830, 0xF2F4F8, 0x4DA3FF, 0x3E4350, 0x303440, 0x3C4150, 0xA7AEBE, 0xFF8A85]),
    // 20: Pure OLED (純黑極致省電)
    dark_theme(0x4ADE80, [0x000000, 0x0B0B0D, 0xF5F5F7, 0x38BDF8, 0x27272A, 0x18181B, 0x242429, 0xA1A1AA, 0xFF8080]),
    // 21: High Contrast (高對比護眼清晰)
    dark_theme(0x52FF86, [0x0A0A0A, 0x141414, 0xFFFFFF, 0xFFD43B, 0x525252, 0x262626, 0x383838, 0xD4D4D4, 0xFF8585]),
];
