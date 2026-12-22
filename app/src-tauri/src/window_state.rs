//! Window modes and remembered state: full (680x920) or compact (~14% of the area), position,
//! always-on-top for the compact card, and whether minimize hides to the system tray.
//! Pure logic and file IO only, so it is testable without a window.

use std::path::Path;

use serde::{Deserialize, Serialize};

pub const FULL: (u32, u32) = (680, 920);
/// 340 x 256 = 87,040 px^2, 13.9% of the full window's 625,600 px^2.
pub const COMPACT: (u32, u32) = (340, 256);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ViewMode {
    #[serde(rename = "full")]
    Full,
    #[serde(rename = "compact_14")]
    Compact14,
}

impl ViewMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "full" => Some(Self::Full),
            "compact_14" => Some(Self::Compact14),
            _ => None,
        }
    }

    pub fn size(self) -> (u32, u32) {
        match self {
            Self::Full => FULL,
            Self::Compact14 => COMPACT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WindowSettings {
    pub x: Option<i32>,
    pub y: Option<i32>,
    pub view_mode: ViewMode,
    /// Pin the compact card above other windows (ignored in full mode).
    pub always_on_top: bool,
    /// Minimize hides to the system tray instead of the taskbar.
    pub tray_on_minimize: bool,
    /// Accounts file chosen by the operator instead of `docs/accounts.yaml` under the root.
    pub accounts_file: Option<String>,
    /// Opt-in: turning ON runs only the safe accounts; the others are EXCLUDED (and hard-blocked
    /// when their lane is known) instead of stopping the whole fleet.
    pub partial_opt_in: bool,
    /// Resolve proxy host names through the logged DNS cache when turning ON (default on).
    pub auto_dns: bool,
    /// Lab mode (Nâng cao): sample accounts + public proxies, with a warning banner.
    pub lab: bool,
}

impl Default for WindowSettings {
    fn default() -> Self {
        Self {
            x: None,
            y: None,
            view_mode: ViewMode::Full,
            always_on_top: false,
            tray_on_minimize: true,
            accounts_file: None,
            partial_opt_in: false,
            auto_dns: true,
            lab: false,
        }
    }
}

impl WindowSettings {
    /// Pinning only applies to the compact card.
    pub fn effective_on_top(&self) -> bool {
        self.always_on_top && self.view_mode == ViewMode::Compact14
    }
}

/// Read settings; a missing or corrupt file gives the defaults (never an error).
pub fn load(file: &Path) -> WindowSettings {
    std::fs::read_to_string(file)
        .ok()
        .and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).ok())
        .unwrap_or_default()
}

pub fn save(file: &Path, s: &WindowSettings) -> Result<(), String> {
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let tmp = file.with_extension("json.tmp");
    std::fs::write(
        &tmp,
        serde_json::to_vec_pretty(s).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, file).map_err(|e| e.to_string())
}

/// Full-window height for a content height: never smaller than the CSS min-height (so dialogs
/// fit) and never taller than the design height.
#[must_use]
pub fn fit_height(content: f64) -> u32 {
    let h = if content.is_finite() {
        content.ceil()
    } else {
        920.0
    };
    h.clamp(600.0, f64::from(FULL.1)) as u32
}

/// A monitor rectangle in physical pixels: x, y, width, height.
pub type Rect = (i32, i32, u32, u32);

/// Whether a window of `size` placed at `pos` has its title area on some monitor, so a remembered
/// position from a disconnected display never leaves the window unreachable.
pub fn is_visible(pos: (i32, i32), size: (u32, u32), monitors: &[Rect]) -> bool {
    let (px, py) = pos;
    let w = i64::from(size.0);
    monitors.iter().any(|&(mx, my, mw, mh)| {
        let (mx, my, mw, mh) = (i64::from(mx), i64::from(my), i64::from(mw), i64::from(mh));
        let (px, py) = (i64::from(px), i64::from(py));
        // at least 80 px of the top edge inside the monitor, and the top edge on it
        px + w > mx + 80 && px < mx + mw - 80 && py >= my - 10 && py < my + mh - 40
    })
}

/// Move `pos` so the whole window of `size` lies inside the monitor that holds most of it (or the
/// first monitor when none does). A window that is mostly off-screen is pulled fully back.
pub fn clamp_into(pos: (i32, i32), size: (u32, u32), monitors: &[Rect]) -> (i32, i32) {
    let Some(&(mx, my, mw, mh)) = monitors.iter().max_by_key(|&&(mx, my, mw, mh)| {
        let ox = (i64::from(pos.0) + i64::from(size.0)).min(i64::from(mx) + i64::from(mw))
            - i64::from(pos.0).max(i64::from(mx));
        let oy = (i64::from(pos.1) + i64::from(size.1)).min(i64::from(my) + i64::from(mh))
            - i64::from(pos.1).max(i64::from(my));
        ox.max(0) * oy.max(0)
    }) else {
        return pos;
    };
    let fit = |p: i32, s: u32, m: i32, ms: u32| {
        let max = i64::from(m) + i64::from(ms) - i64::from(s);
        i32::try_from(i64::from(p).min(max).max(i64::from(m))).unwrap_or(m)
    };
    (fit(pos.0, size.0, mx, mw), fit(pos.1, size.1, my, mh))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_is_about_14_percent_of_full() {
        let full = f64::from(FULL.0 * FULL.1);
        let compact = f64::from(COMPACT.0 * COMPACT.1);
        let ratio = compact / full;
        assert!((0.135..=0.145).contains(&ratio), "{ratio}");
        assert_eq!(FULL.0 * FULL.1, 625_600);
    }

    #[test]
    fn fit_height_hugs_content_within_600_and_920() {
        assert_eq!(fit_height(300.0), 600);
        assert_eq!(fit_height(742.2), 743);
        assert_eq!(fit_height(5000.0), 920);
        assert_eq!(fit_height(f64::NAN), 920);
    }

    #[test]
    fn modes_parse_and_size() {
        assert_eq!(ViewMode::parse("full"), Some(ViewMode::Full));
        assert_eq!(ViewMode::parse("compact_14"), Some(ViewMode::Compact14));
        assert_eq!(ViewMode::parse("mini"), None);
        assert_eq!(ViewMode::Compact14.size(), COMPACT);
    }

    #[test]
    fn pin_only_applies_in_compact_mode() {
        let mut s = WindowSettings {
            always_on_top: true,
            ..Default::default()
        };
        assert!(!s.effective_on_top());
        s.view_mode = ViewMode::Compact14;
        assert!(s.effective_on_top());
        s.always_on_top = false;
        assert!(!s.effective_on_top());
    }

    #[test]
    fn settings_roundtrip_and_survive_missing_or_corrupt_files() {
        let dir = std::env::temp_dir().join(format!("ipplane-ws-{}", std::process::id()));
        let f = dir.join("window-state.json");
        assert_eq!(load(&f), WindowSettings::default());
        let s = WindowSettings {
            x: Some(-1200),
            y: Some(40),
            view_mode: ViewMode::Compact14,
            always_on_top: true,
            tray_on_minimize: true,
            accounts_file: Some("D:\\x\\a.yaml".into()),
            partial_opt_in: true,
            auto_dns: false,
            lab: true,
        };
        save(&f, &s).unwrap();
        assert_eq!(load(&f), s);
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(text.contains("\"viewMode\": \"compact_14\""), "{text}");
        std::fs::write(&f, "{ not json").unwrap();
        assert_eq!(load(&f), WindowSettings::default());
        std::fs::write(&f, "{\"viewMode\":\"full\"}").unwrap();
        assert_eq!(
            load(&f).view_mode,
            ViewMode::Full,
            "missing fields use defaults"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_position_from_a_disconnected_monitor_is_not_visible() {
        let monitors = [(0, 0, 1920, 1080)];
        assert!(is_visible((100, 100), FULL, &monitors));
        assert!(
            !is_visible((-2500, 200), FULL, &monitors),
            "left monitor unplugged"
        );
        assert!(
            !is_visible((1900, 100), FULL, &monitors),
            "only a sliver on screen"
        );
        assert!(is_visible(
            (1800, 100),
            COMPACT,
            &[(0, 0, 1920, 1080), (1920, 0, 1920, 1080)]
        ));
        assert!(!is_visible((100, 5000), FULL, &monitors));
        assert!(
            is_visible(
                (-1800, 50),
                COMPACT,
                &[(-1920, 0, 1920, 1080), (0, 0, 1920, 1080)]
            ),
            "monitor to the left"
        );
    }

    #[test]
    fn half_offscreen_window_is_pulled_fully_back() {
        let mon = [(0, 0, 1920, 1080)];
        assert_eq!(clamp_into((1500, 100), (680, 920), &mon), (1240, 100));
        assert_eq!(clamp_into((-300, -50), (680, 920), &mon), (0, 0));
        assert_eq!(clamp_into((100, 500), (680, 920), &mon), (100, 160));
        assert_eq!(clamp_into((100, 100), (680, 920), &mon), (100, 100));
        assert_eq!(clamp_into((5, 5), (680, 920), &[]), (5, 5));
    }
}
