//! Win11 passive active-audio-session discovery (COM `IAudioSessionManager2` + Toolhelp32, 0 `OpenProcess`)
//! and bounded FIFO PPL/anti-cheat `E_ACCESSDENIED` PID cache (`BUG-009`, `TEST-009`).

use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::error::AudioError;

const MAX_DENIED_PIDS: usize = 256;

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

/// Raw audio session record returned by an [`AudioSessionProbeBackend`] prior to PID join & filtering.
#[derive(Debug, Clone, PartialEq)]
pub struct RawAudioSession {
    pub pid: u32,
    pub active: bool,
    pub is_system_sounds: bool,
    pub peak: f32,
    pub muted: bool,
}

/// Injectable backend seam separating pure session aggregation/filtering from Win32 COM + Toolhelp32 (`TEST-009`).
pub trait AudioSessionProbeBackend {
    fn process_basenames(&self) -> HashMap<u32, String>;
    fn raw_sessions(&self) -> Result<Vec<RawAudioSession>, AudioError>;
}

/// Caches PIDs that returned `E_ACCESSDENIED` (PPL / anti-cheat protected processes) during
/// Win11 per-process WASAPI loopback activation so we fall back cleanly to System Loopback.
/// Uses bounded FIFO eviction without wiping the entire cache on duplicate marks (`BUG-009`).
#[derive(Debug, Default)]
pub struct DeniedPidCache {
    denied: HashSet<u32>,
    order: VecDeque<u32>,
}

impl DeniedPidCache {
    pub fn mark_denied(&mut self, pid: u32) {
        if self.denied.contains(&pid) {
            return;
        }
        if self.denied.len() >= MAX_DENIED_PIDS
            && let Some(oldest) = self.order.pop_front()
        {
            self.denied.remove(&oldest);
        }
        self.denied.insert(pid);
        self.order.push_back(pid);
    }

    pub fn is_denied(&self, pid: u32) -> bool {
        self.denied.contains(&pid)
    }

    pub fn clear(&mut self, pid: Option<u32>) {
        match pid {
            Some(p) => {
                if self.denied.remove(&p) {
                    self.order.retain(|&x| x != p);
                }
            }
            None => {
                self.denied.clear();
                self.order.clear();
            }
        }
    }

    pub fn snapshot(&self) -> Vec<u32> {
        let mut out: Vec<u32> = self.denied.iter().copied().collect();
        out.sort_unstable();
        out
    }
}

/// Sanitize a raw Toolhelp32 `(pid, szExeFile)` UTF-16 buffer into a user-process basename.
pub(crate) fn sanitize_toolhelp_entry(pid: u32, utf16_exe: &[u16]) -> Option<(u32, String)> {
    if pid <= 4 {
        return None;
    }
    let end = utf16_exe
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(utf16_exe.len());
    let raw = String::from_utf16_lossy(&utf16_exe[..end]);
    let clean: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return None;
    }
    let low = trimmed.to_ascii_lowercase();
    if low == "system" || low == "system idle process" {
        return None;
    }
    Some((pid, clean))
}

/// Deterministically join, deduplicate, sanitize, filter, and sort active audio sessions.
pub fn list_active_audio_sessions_with_backend(
    backend: &dyn AudioSessionProbeBackend,
    min_peak: f32,
) -> Vec<ActiveAudioSession> {
    let threshold = if min_peak.is_finite() {
        min_peak.max(0.0)
    } else {
        0.0
    };
    let pid_map = backend.process_basenames();
    if pid_map.is_empty() {
        return Vec::new();
    }
    let Ok(raw_list) = backend.raw_sessions() else {
        return Vec::new();
    };

    let mut by_pid: HashMap<u32, ActiveAudioSession> = HashMap::new();
    for s in raw_list {
        if !s.active || s.is_system_sounds {
            continue;
        }
        let Some(exe_name) = pid_map.get(&s.pid) else {
            continue;
        };
        let clean_peak = if s.peak.is_finite() {
            s.peak.clamp(0.0, 1.0)
        } else {
            0.0
        };
        by_pid
            .entry(s.pid)
            .and_modify(|e| {
                e.peak = e.peak.max(clean_peak);
                e.muted = e.muted && s.muted;
            })
            .or_insert_with(|| ActiveAudioSession {
                pid: s.pid,
                exe_name: exe_name.clone(),
                peak: clean_peak,
                muted: s.muted,
            });
    }

    let mut out: Vec<ActiveAudioSession> = by_pid
        .into_values()
        .filter(|s| s.peak >= threshold)
        .collect();
    out.sort_by(|a, b| {
        a.muted
            .cmp(&b.muted)
            .then_with(|| b.peak.total_cmp(&a.peak))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    out
}

/// Enumerate active audio-rendering processes using pure COM (`IAudioSessionManager2` +
/// `IAudioMeterInformation`) joined against `CreateToolhelp32Snapshot` — strictly ZERO `OpenProcess`.
pub fn list_active_audio_sessions(min_peak: f32) -> Vec<ActiveAudioSession> {
    #[cfg(windows)]
    {
        list_active_audio_sessions_with_backend(&win32_sessions::Win32AudioSessionBackend, min_peak)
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
    use std::marker::PhantomData;

    use ds5_safety::pii::sanitize_audio_error;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, RPC_E_CHANGED_MODE, S_OK};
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

    struct OwnedSnapshotHandle(HANDLE);

    impl Drop for OwnedSnapshotHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: Valid Toolhelp32 snapshot handle owned exclusively by this RAII guard. (WAIVER-003)
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    struct ScopedSessionComGuard {
        should_uninit: bool,
        _not_send: PhantomData<*const ()>,
    }

    impl ScopedSessionComGuard {
        fn enter() -> Result<Self, AudioError> {
            // SAFETY: Thread-local COM initialization paired with Drop on the same thread. (WAIVER-003)
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if hr.is_ok() {
                Ok(Self {
                    should_uninit: true,
                    _not_send: PhantomData,
                })
            } else if hr == RPC_E_CHANGED_MODE {
                // Thread is already initialized as STA (e.g. GUI thread); COM calls marshal safely
                // and we must NOT decrement the existing STA apartment reference count.
                Ok(Self {
                    should_uninit: false,
                    _not_send: PhantomData,
                })
            } else {
                Err(AudioError::Wasapi(sanitize_audio_error(&format!(
                    "CoInitializeEx failed in session probe: {hr}"
                ))))
            }
        }
    }

    impl Drop for ScopedSessionComGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Paired with S_OK/S_FALSE CoInitializeEx on this exact thread (`!Send`). (WAIVER-003)
                unsafe { CoUninitialize() };
            }
        }
    }

    pub(crate) struct Win32AudioSessionBackend;

    impl AudioSessionProbeBackend for Win32AudioSessionBackend {
        fn process_basenames(&self) -> HashMap<u32, String> {
            toolhelp_pid_map()
        }

        fn raw_sessions(&self) -> Result<Vec<RawAudioSession>, AudioError> {
            let _com = ScopedSessionComGuard::enter()?;
            // SAFETY: Standard Windows CoreAudio MMDeviceEnumerator COM instantiation. (WAIVER-003)
            let enumerator: IMMDeviceEnumerator =
                unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                    .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
            // SAFETY: Valid COM call on live `enumerator`. (WAIVER-003)
            let device = unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }
                .map_err(|e| AudioError::DeviceUnavailable(sanitize_audio_error(&e.to_string())))?;
            // SAFETY: Activating IAudioSessionManager2 on default render endpoint. (WAIVER-003)
            let mgr: IAudioSessionManager2 = unsafe { device.Activate(CLSCTX_ALL, None) }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
            // SAFETY: Retrieving audio session enumerator from valid session manager. (WAIVER-003)
            let session_enum = unsafe { mgr.GetSessionEnumerator() }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
            // SAFETY: Querying session count on valid enumerator. (WAIVER-003)
            let count = unsafe { session_enum.GetCount() }
                .unwrap_or(0)
                .clamp(0, 256);

            let mut out = Vec::with_capacity(count as usize);
            for i in 0..count {
                // SAFETY: Valid index `i` in `0..count`. (WAIVER-003)
                let Ok(ctrl) = (unsafe { session_enum.GetSession(i) }) else {
                    continue;
                };
                // SAFETY: Reading session state on valid IAudioSessionControl. (WAIVER-003)
                let active = unsafe { ctrl.GetState() }.ok() == Some(AudioSessionStateActive);
                let Ok(ctrl2) = ctrl.cast::<IAudioSessionControl2>() else {
                    continue;
                };
                // SAFETY: `S_OK` indicates system sounds session (`S_FALSE` = normal app session). (WAIVER-003)
                let is_system_sounds = unsafe { ctrl2.IsSystemSoundsSession() } == S_OK;
                // SAFETY: Querying owning PID directly from COM (0 OpenProcess!). (WAIVER-003)
                let Ok(pid) = (unsafe { ctrl2.GetProcessId() }) else {
                    continue;
                };
                let peak = ctrl
                    .cast::<IAudioMeterInformation>()
                    .ok()
                    .and_then(|m| {
                        // SAFETY: Reading scalar peak meter on valid IAudioMeterInformation. (WAIVER-003)
                        unsafe { m.GetPeakValue() }.ok()
                    })
                    .unwrap_or(0.0);
                let muted = ctrl
                    .cast::<ISimpleAudioVolume>()
                    .ok()
                    .and_then(|v| {
                        // SAFETY: Reading mute boolean on valid ISimpleAudioVolume. (WAIVER-003)
                        unsafe { v.GetMute() }.ok()
                    })
                    .map(|b| b.as_bool())
                    .unwrap_or(false);

                out.push(RawAudioSession {
                    pid,
                    active,
                    is_system_sounds,
                    peak,
                    muted,
                });
            }
            Ok(out)
        }
    }

    pub(crate) fn toolhelp_pid_map() -> HashMap<u32, String> {
        let mut map = HashMap::new();
        // SAFETY: Read-only Toolhelp32 snapshot of running process basenames (0 OpenProcess). (WAIVER-003)
        let Ok(raw_snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
            return map;
        };
        let snap = OwnedSnapshotHandle(raw_snap);
        if snap.0.is_invalid() {
            return map;
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        // SAFETY: `snap.0` is a valid non-invalid snapshot handle and `entry.dwSize` is set. (WAIVER-003)
        if unsafe { Process32FirstW(snap.0, &mut entry) }.is_ok() {
            for _ in 0..32_768 {
                if let Some((pid, clean)) =
                    sanitize_toolhelp_entry(entry.th32ProcessID, &entry.szExeFile)
                {
                    map.insert(pid, clean);
                }
                // SAFETY: Advancing Toolhelp32 cursor on valid snapshot handle owned by `snap`. (WAIVER-003)
                if unsafe { Process32NextW(snap.0, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        map
    }
}
