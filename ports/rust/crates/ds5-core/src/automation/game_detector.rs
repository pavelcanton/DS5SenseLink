//! Privacy-preserving game detector using an injected ProcessWindowProbe (0 OpenProcess, 0 titles)
//! with encapsulated mock state (`ARCH-002`), blank/PID-0 filtering (`BUG-019`), and arbitrary-EXE
//! Auto-Chain foreground/visible prioritization (`QW-FEAT-01`).

use std::collections::HashMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::automation::AutoChainStore;
use crate::config::AutoChainRule;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassthroughMode {
    NativeUsbYield,
    DirectHidModYield,
    #[default]
    Profile,
    Telemetry,
    DsxUdp,
    Dsu,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameCatalogEntry {
    pub id: String,
    pub title: String,
    pub exe_names: Vec<String>,
    #[serde(default = "default_profile")]
    pub profile_id: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default)]
    pub native_dualsense_usb: bool,
    #[serde(default)]
    pub native_dualsense_bt: bool,
    #[serde(default)]
    pub passthrough_mode: PassthroughMode,
    #[serde(default)]
    pub telemetry_source: Option<String>,
    #[serde(default)]
    pub recommended_mods: Vec<String>,
    #[serde(default)]
    pub steam_app_id: Option<u32>,
    #[serde(default)]
    pub notes: String,
}

fn default_profile() -> String {
    "default".to_string()
}
fn default_category() -> String {
    "Custom".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedGame {
    pub id: String,
    pub title: String,
    pub exe_name: String,
    pub pid: u32,
    pub is_foreground: bool,
    pub profile_id: String,
    pub passthrough_mode: PassthroughMode,
    pub native_dualsense_usb: bool,
    pub native_dualsense_bt: bool,
    pub telemetry_source: Option<String>,
}

/// Safe read-only OS probe contract (implemented in `ds5-doctor` via Toolhelp32 + EnumWindows,
/// strictly WITHOUT `OpenProcess` or `GetWindowTextW`).
pub trait ProcessWindowProbe: Send + Sync {
    fn list_running_exes(&self) -> Vec<(u32, String)>;
    fn foreground_pid(&self) -> Option<u32>;
    fn has_visible_window(&self, pid: u32) -> bool;
}

/// Encapsulated test probe (`ARCH-002`: private `Mutex` fields, zero `field-leak`).
#[derive(Debug, Default)]
pub struct MockProcessWindowProbe {
    processes: Mutex<Vec<(u32, String, bool)>>,
    foreground: Mutex<Option<u32>>,
}

impl MockProcessWindowProbe {
    pub fn new(procs: Vec<(u32, String, bool)>, fg: Option<u32>) -> Self {
        Self {
            processes: Mutex::new(procs),
            foreground: Mutex::new(fg),
        }
    }

    pub fn set_state(&self, procs: Vec<(u32, String, bool)>, fg: Option<u32>) {
        *self.processes.lock().unwrap_or_else(|p| p.into_inner()) = procs;
        *self.foreground.lock().unwrap_or_else(|p| p.into_inner()) = fg;
    }
}

impl ProcessWindowProbe for MockProcessWindowProbe {
    fn list_running_exes(&self) -> Vec<(u32, String)> {
        self.processes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(pid, exe, _)| (*pid, exe.clone()))
            .collect()
    }

    fn foreground_pid(&self) -> Option<u32> {
        *self.foreground.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn has_visible_window(&self, pid: u32) -> bool {
        self.processes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .any(|(p, _, vis)| *p == pid && *vis)
    }
}

fn build_exe_index(entries: &[GameCatalogEntry]) -> HashMap<String, usize> {
    let mut by_exe_lower = HashMap::new();
    for (idx, entry) in entries.iter().enumerate() {
        for exe in &entry.exe_names {
            let clean = exe.trim().to_ascii_lowercase();
            // BUG-019: ignore blank exe_names so "" never matches blank process entries.
            if !clean.is_empty() {
                by_exe_lower.insert(clean, idx);
            }
        }
    }
    by_exe_lower
}

pub struct GameDetector {
    entries: Vec<GameCatalogEntry>,
    by_exe_lower: HashMap<String, usize>,
    probe: Box<dyn ProcessWindowProbe>,
    current: Option<DetectedGame>,
}

impl GameDetector {
    pub fn new(entries: Vec<GameCatalogEntry>, probe: Box<dyn ProcessWindowProbe>) -> Self {
        let by_exe_lower = build_exe_index(&entries);
        Self {
            entries,
            by_exe_lower,
            probe,
            current: None,
        }
    }

    pub fn set_catalog(&mut self, entries: Vec<GameCatalogEntry>) {
        self.by_exe_lower = build_exe_index(&entries);
        self.entries = entries;
        // BUG-019: clear stale detected game snapshot when catalog changes.
        self.current = None;
    }

    pub fn current_snapshot(&self) -> Option<DetectedGame> {
        self.current.clone()
    }

    pub fn current_game_id(&self) -> Option<String> {
        self.current.as_ref().map(|g| g.id.clone())
    }

    pub fn list_running_exes(&self) -> Vec<(u32, String)> {
        self.probe.list_running_exes()
    }

    pub fn poll(&mut self) -> Option<DetectedGame> {
        let procs = self.probe.list_running_exes();
        self.poll_with_running(&procs)
    }

    pub fn poll_with_running(&mut self, procs: &[(u32, String)]) -> Option<DetectedGame> {
        let fg_pid = self.probe.foreground_pid().filter(|&p| p != 0);

        let mut best: Option<(u8, DetectedGame)> = None;
        for (pid, exe) in procs {
            let pid = *pid;
            if pid == 0 {
                continue;
            }
            let low = exe.trim().to_ascii_lowercase();
            if low.is_empty() {
                continue;
            }
            let Some(&idx) = self.by_exe_lower.get(&low) else {
                continue;
            };
            let entry = &self.entries[idx];
            let is_fg = fg_pid == Some(pid);
            let visible = is_fg || self.probe.has_visible_window(pid);
            let rank = if is_fg {
                3
            } else if visible {
                2
            } else {
                1
            };
            let candidate = DetectedGame {
                id: entry.id.clone(),
                title: entry.title.clone(),
                exe_name: exe.trim().to_string(),
                pid,
                is_foreground: is_fg,
                profile_id: entry.profile_id.clone(),
                passthrough_mode: entry.passthrough_mode,
                native_dualsense_usb: entry.native_dualsense_usb,
                native_dualsense_bt: entry.native_dualsense_bt,
                telemetry_source: entry.telemetry_source.clone(),
            };
            if best.as_ref().is_none_or(|(r, _)| rank > *r) {
                best = Some((rank, candidate));
            }
        }

        self.current = best.map(|(_, g)| g);
        self.current.clone()
    }

    /// Evaluates `AutoChainStore` across ALL running processes (including non-catalog arbitrary
    /// `.exe`s, `QW-FEAT-01` / `BUG-022`), prioritizing foreground (`3`) > visible (`2`) > background (`1`)
    /// with strictly zero `OpenProcess` calls.
    pub fn match_best_auto_chain<'a>(
        &self,
        procs: &[(u32, String)],
        chains: &'a AutoChainStore,
    ) -> Option<(u32, String, &'a AutoChainRule)> {
        let fg_pid = self.probe.foreground_pid().filter(|&p| p != 0);
        let mut best: Option<(u8, u32, String, &'a AutoChainRule)> = None;

        for (pid, exe) in procs {
            let pid = *pid;
            if pid == 0 {
                continue;
            }
            let trimmed = exe.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(rule) = chains.match_exe(trimmed) else {
                continue;
            };
            let is_fg = fg_pid == Some(pid);
            let visible = is_fg || self.probe.has_visible_window(pid);
            let rank = if is_fg {
                3
            } else if visible {
                2
            } else {
                1
            };
            if best.as_ref().is_none_or(|(r, _, _, _)| rank > *r) {
                best = Some((rank, pid, trimmed.to_string(), rule));
            }
        }

        best.map(|(_, pid, exe_name, rule)| (pid, exe_name, rule))
    }
}
