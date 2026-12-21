//! Win11 passive active-audio-session discovery (COM IAudioSessionManager2 + Toolhelp32, 0 OpenProcess)
//! and PPL/anti-cheat E_ACCESSDENIED PID cache.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessLoopbackMode {
    #[default]
    IncludeTree,
    ExcludeTree,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActiveAudioSession {
    pub pid: u32,
    pub exe_name: String,
    pub peak: f32,
    pub muted: bool,
}

/// Caches PIDs that returned `E_ACCESSDENIED` (PPL / anti-cheat protected processes) during
/// Win11 per-process WASAPI loopback activation so we fall back cleanly to System Loopback.
#[derive(Debug, Default)]
pub struct DeniedPidCache {
    denied: HashSet<u32>,
}

impl DeniedPidCache {
    pub fn mark_denied(&mut self, pid: u32) {
        if self.denied.len() >= 256 {
            self.denied.clear();
        }
        self.denied.insert(pid);
    }

    pub fn is_denied(&self, pid: u32) -> bool {
        self.denied.contains(&pid)
    }

    pub fn clear(&mut self, pid: Option<u32>) {
        match pid {
            Some(p) => {
                self.denied.remove(&p);
            }
            None => self.denied.clear(),
        }
    }

    pub fn snapshot(&self) -> Vec<u32> {
        let mut out: Vec<u32> = self.denied.iter().copied().collect();
        out.sort_unstable();
        out
    }
}

/// Enumerate active audio-rendering processes using pure COM (`IAudioSessionManager2` +
/// `IAudioMeterInformation`) joined against `CreateToolhelp32Snapshot` — strictly ZERO `OpenProcess`.
pub fn list_active_audio_sessions(min_peak: f32) -> Vec<ActiveAudioSession> {
    #[cfg(windows)]
    {
        win32_sessions::list_sessions_win32(min_peak)
    }
    #[cfg(not(windows))]
    {
        let _ = min_peak;
        Vec::new()
    }
}

/// Privacy-safe process snapshot (PID -> sanitized exe basename) via Toolhelp32 only (0 `OpenProcess`).
pub fn snapshot_process_basenames() -> HashMap<u32, String> {
    #[cfg(windows)]
    {
        win32_sessions::toolhelp_pid_map()
    }
    #[cfg(not(windows))]
    {
        HashMap::new()
    }
}

#[cfg(windows)]
mod win32_sessions {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Media::Audio::Endpoints::IAudioMeterInformation;
    use windows::Win32::Media::Audio::{
        AudioSessionStateActive, IAudioSessionControl2, IAudioSessionManager2, IMMDeviceEnumerator,
        ISimpleAudioVolume, MMDeviceEnumerator, eConsole, eRender,
    };
    use windows::Win32::System::Com::{
        CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows::core::Interface;

    use super::*;

    pub(crate) fn toolhelp_pid_map() -> HashMap<u32, String> {
        let mut map = HashMap::new();
        // SAFETY: Read-only Toolhelp32 snapshot of running process basenames (0 OpenProcess). (WAIVER-003)
        let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
            return map;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        // SAFETY: `snap` is valid and `entry.dwSize` is initialized. (WAIVER-003)
        if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
            for _ in 0..32_768 {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let raw = String::from_utf16_lossy(&entry.szExeFile[..end]);
                let clean: String = raw.chars().filter(|c| !c.is_control()).collect();
                let low = clean.to_ascii_lowercase();
                if entry.th32ProcessID > 4
                    && !clean.is_empty()
                    && low != "system"
                    && low != "system idle process"
                {
                    map.insert(entry.th32ProcessID, clean);
                }
                // SAFETY: Iterating Toolhelp32 entries on valid snapshot handle. (WAIVER-003)
                if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        // SAFETY: Matching cleanup for CreateToolhelp32Snapshot. (WAIVER-003)
        let _ = unsafe { CloseHandle(snap) };
        map
    }

    pub(crate) fn list_sessions_win32(min_peak: f32) -> Vec<ActiveAudioSession> {
        let pid_map = toolhelp_pid_map();
        if pid_map.is_empty() {
            return Vec::new();
        }
        // SAFETY: Balanced with CoUninitialize if S_OK/S_FALSE. (WAIVER-003)
        let co_hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let should_uninit = co_hr.is_ok();

        let result = (|| -> Vec<ActiveAudioSession> {
            // SAFETY: Creating standard Windows CoreAudio MMDeviceEnumerator COM object. (WAIVER-003)
            let Ok(enumerator): Result<IMMDeviceEnumerator, _> =
                (unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) })
            else {
                return Vec::new();
            };
            // SAFETY: Valid COM call on live `enumerator`. (WAIVER-003)
            let Ok(device) = (unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) })
            else {
                return Vec::new();
            };
            // SAFETY: Activating IAudioSessionManager2 on default render endpoint. (WAIVER-003)
            let Ok(mgr): Result<IAudioSessionManager2, _> =
                (unsafe { device.Activate(CLSCTX_ALL, None) })
            else {
                return Vec::new();
            };
            // SAFETY: Retrieving audio session enumerator. (WAIVER-003)
            let Ok(session_enum) = (unsafe { mgr.GetSessionEnumerator() }) else {
                return Vec::new();
            };
            // SAFETY: Querying session count. (WAIVER-003)
            let count = unsafe { session_enum.GetCount() }
                .unwrap_or(0)
                .clamp(0, 256);

            let mut by_pid: HashMap<u32, ActiveAudioSession> = HashMap::new();
            for i in 0..count {
                // SAFETY: Valid index in `0..count`. (WAIVER-003)
                let Ok(ctrl) = (unsafe { session_enum.GetSession(i) }) else {
                    continue;
                };
                // SAFETY: Checking active session state. (WAIVER-003)
                if unsafe { ctrl.GetState() }.ok() != Some(AudioSessionStateActive) {
                    continue;
                }
                let Ok(ctrl2) = ctrl.cast::<IAudioSessionControl2>() else {
                    continue;
                };
                // SAFETY: Checking whether session is System Sounds (`S_OK` = system sounds,
                // `S_FALSE` = normal app session; `HRESULT::is_ok()` is true for both!). (WAIVER-003)
                if unsafe { ctrl2.IsSystemSoundsSession() } == windows::Win32::Foundation::S_OK {
                    continue;
                }
                // SAFETY: Querying process ID directly from COM (0 OpenProcess!). (WAIVER-003)
                let Ok(pid) = (unsafe { ctrl2.GetProcessId() }) else {
                    continue;
                };
                let Some(exe_name) = pid_map.get(&pid) else {
                    continue;
                };

                let peak = ctrl
                    .cast::<IAudioMeterInformation>()
                    .ok()
                    .and_then(|m| {
                        // SAFETY: Valid COM call on IAudioMeterInformation. (WAIVER-003)
                        unsafe { m.GetPeakValue() }.ok()
                    })
                    .map(|p| {
                        if p.is_finite() {
                            p.clamp(0.0, 1.0)
                        } else {
                            0.0
                        }
                    })
                    .unwrap_or(0.0);

                let muted = ctrl
                    .cast::<ISimpleAudioVolume>()
                    .ok()
                    .and_then(|v| {
                        // SAFETY: Valid COM call on ISimpleAudioVolume. (WAIVER-003)
                        unsafe { v.GetMute() }.ok()
                    })
                    .map(|b| b.as_bool())
                    .unwrap_or(false);

                by_pid
                    .entry(pid)
                    .and_modify(|e| {
                        e.peak = e.peak.max(peak);
                        e.muted = e.muted && muted;
                    })
                    .or_insert_with(|| ActiveAudioSession {
                        pid,
                        exe_name: exe_name.clone(),
                        peak,
                        muted,
                    });
            }

            let mut out: Vec<ActiveAudioSession> = by_pid
                .into_values()
                .filter(|s| s.peak >= min_peak)
                .collect();
            out.sort_by(|a, b| {
                a.muted
                    .cmp(&b.muted)
                    .then_with(|| b.peak.total_cmp(&a.peak))
                    .then_with(|| a.pid.cmp(&b.pid))
            });
            out
        })();

        if should_uninit {
            // SAFETY: Paired with successful CoInitializeEx on this thread. (WAIVER-003)
            unsafe { CoUninitialize() };
        }
        result
    }
}
