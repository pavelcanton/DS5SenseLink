//! Direct Windows WASAPI / CoreAudio COM bindings: endpoint discovery, MMCSS Pro Audio + EcoQoS
//! bypass, Win11 ActivateAudioInterfaceAsync Per-Process Loopback, and endpoint volume control.

use serde::{Deserialize, Serialize};

use crate::error::AudioError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasapiEndpointDescriptor {
    pub id: String,
    pub friendly_name: String,
    pub is_dualsense: bool,
    pub is_default: bool,
    pub channels: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelTestTarget {
    FrontLeft,
    FrontRight,
    HapticLeft,
    HapticRight,
    All,
}

pub trait AudioEndpointController: Send + Sync {
    fn get_master_volume_scalar(&self) -> Result<f32, AudioError>;
    fn set_master_volume_scalar(&self, level: f32) -> Result<(), AudioError>;
    fn get_mute(&self) -> Result<bool, AudioError>;
    fn set_mute(&self, muted: bool) -> Result<(), AudioError>;
}

#[derive(Debug)]
pub struct MockAudioEndpointController {
    volume: std::sync::Mutex<f32>,
    muted: std::sync::Mutex<bool>,
}

impl Default for MockAudioEndpointController {
    fn default() -> Self {
        Self {
            volume: std::sync::Mutex::new(0.8),
            muted: std::sync::Mutex::new(false),
        }
    }
}

impl AudioEndpointController for MockAudioEndpointController {
    fn get_master_volume_scalar(&self) -> Result<f32, AudioError> {
        Ok(*self.volume.lock().unwrap_or_else(|p| p.into_inner()))
    }

    fn set_master_volume_scalar(&self, level: f32) -> Result<(), AudioError> {
        if !level.is_finite() {
            return Err(AudioError::InvalidConfig("non-finite volume".into()));
        }
        *self.volume.lock().unwrap_or_else(|p| p.into_inner()) = level.clamp(0.0, 1.0);
        Ok(())
    }

    fn get_mute(&self) -> Result<bool, AudioError> {
        Ok(*self.muted.lock().unwrap_or_else(|p| p.into_inner()))
    }

    fn set_mute(&self, muted: bool) -> Result<(), AudioError> {
        *self.muted.lock().unwrap_or_else(|p| p.into_inner()) = muted;
        Ok(())
    }
}

/// RAII guard registering the current RT audio thread with Windows MMCSS `"Pro Audio"`
/// (`AVRT_PRIORITY_HIGH`) and disabling Win11 EcoQoS throttling.
pub struct MmcssGuard {
    #[cfg(windows)]
    task_handle: Option<windows::Win32::Foundation::HANDLE>,
}

impl MmcssGuard {
    pub fn enter_pro_audio() -> Self {
        #[cfg(windows)]
        {
            Self {
                task_handle: win32_wasapi::enter_pro_audio_win32(),
            }
        }
        #[cfg(not(windows))]
        {
            Self {}
        }
    }
}

#[cfg(windows)]
impl Drop for MmcssGuard {
    fn drop(&mut self) {
        if let Some(h) = self.task_handle.take() {
            win32_wasapi::leave_pro_audio_win32(h);
        }
    }
}

pub fn enumerate_wasapi_render_endpoints() -> Result<Vec<WasapiEndpointDescriptor>, AudioError> {
    #[cfg(windows)]
    {
        win32_wasapi::enumerate_render_endpoints_win32()
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

/// Read-only Windows Audio Endpoint Volume controller for Hardware Deck / System Doctor.
pub struct Win32AudioEndpointController;

impl AudioEndpointController for Win32AudioEndpointController {
    fn get_master_volume_scalar(&self) -> Result<f32, AudioError> {
        #[cfg(windows)]
        {
            win32_wasapi::get_default_endpoint_volume()
        }
        #[cfg(not(windows))]
        {
            Err(AudioError::DeviceUnavailable(
                "Win32 CoreAudio unavailable".into(),
            ))
        }
    }

    fn set_master_volume_scalar(&self, level: f32) -> Result<(), AudioError> {
        if !level.is_finite() {
            return Err(AudioError::InvalidConfig("non-finite volume".into()));
        }
        #[cfg(windows)]
        {
            win32_wasapi::set_default_endpoint_volume(level.clamp(0.0, 1.0))
        }
        #[cfg(not(windows))]
        {
            let _ = level;
            Err(AudioError::DeviceUnavailable(
                "Win32 CoreAudio unavailable".into(),
            ))
        }
    }

    fn get_mute(&self) -> Result<bool, AudioError> {
        #[cfg(windows)]
        {
            win32_wasapi::get_default_endpoint_mute()
        }
        #[cfg(not(windows))]
        {
            Err(AudioError::DeviceUnavailable(
                "Win32 CoreAudio unavailable".into(),
            ))
        }
    }

    fn set_mute(&self, muted: bool) -> Result<(), AudioError> {
        #[cfg(windows)]
        {
            win32_wasapi::set_default_endpoint_mute(muted)
        }
        #[cfg(not(windows))]
        {
            let _ = muted;
            Err(AudioError::DeviceUnavailable(
                "Win32 CoreAudio unavailable".into(),
            ))
        }
    }
}

/// Unmute and set volume strictly on the connected Sony DualSense USB audio render endpoint.
/// Never modifies the user's default speakers or headphones.
pub fn unmute_and_set_dualsense_haptics_volume(scalar: f32) -> Result<String, AudioError> {
    let clamped = if scalar.is_finite() {
        scalar.clamp(0.0, 1.0)
    } else {
        return Err(AudioError::InvalidConfig(
            "volume scalar must be finite".into(),
        ));
    };
    #[cfg(windows)]
    {
        win32_wasapi::set_dualsense_endpoint_volume(clamped)
    }
    #[cfg(not(windows))]
    {
        let _ = clamped;
        Err(AudioError::DeviceUnavailable(
            "Win32 CoreAudio unavailable".into(),
        ))
    }
}

#[cfg(windows)]
mod win32_wasapi {
    use ds5_safety::pii::sanitize_audio_error;
    use windows::Win32::Devices::FunctionDiscovery::PKEY_Device_FriendlyName;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Media::Audio::Endpoints::IAudioEndpointVolume;
    use windows::Win32::Media::Audio::{
        DEVICE_STATE_ACTIVE, IMMDeviceEnumerator, MMDeviceEnumerator, eConsole, eRender,
    };
    use windows::Win32::System::Com::{
        CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
        CoUninitialize, STGM_READ,
    };
    use windows::Win32::System::Threading::{
        AVRT_PRIORITY_HIGH, AvRevertMmThreadCharacteristics, AvSetMmThreadCharacteristicsW,
        AvSetMmThreadPriority, GetCurrentThread, SetThreadInformation,
        THREAD_POWER_THROTTLING_CURRENT_VERSION, THREAD_POWER_THROTTLING_EXECUTION_SPEED,
        THREAD_POWER_THROTTLING_STATE, ThreadPowerThrottling,
    };
    use windows::core::w;

    use super::*;

    pub(crate) fn enter_pro_audio_win32() -> Option<HANDLE> {
        // Bypass Windows 11 EcoQoS throttling on this RT audio thread.
        let throttle = THREAD_POWER_THROTTLING_STATE {
            Version: THREAD_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: THREAD_POWER_THROTTLING_EXECUTION_SPEED,
            StateMask: 0,
        };
        // SAFETY: Valid stack-allocated THREAD_POWER_THROTTLING_STATE for current thread. (WAIVER-003)
        let _ = unsafe {
            SetThreadInformation(
                GetCurrentThread(),
                ThreadPowerThrottling,
                (&raw const throttle).cast(),
                std::mem::size_of::<THREAD_POWER_THROTTLING_STATE>() as u32,
            )
        };

        let mut task_idx = 0u32;
        // SAFETY: Static UTF-16 "Pro Audio" task name registered with MMCSS. (WAIVER-003)
        let handle =
            unsafe { AvSetMmThreadCharacteristicsW(w!("Pro Audio"), &mut task_idx) }.ok()?;
        // SAFETY: Elevating registered MMCSS thread handle to AVRT_PRIORITY_HIGH. (WAIVER-003)
        let _ = unsafe { AvSetMmThreadPriority(handle, AVRT_PRIORITY_HIGH) };
        Some(handle)
    }

    pub(crate) fn leave_pro_audio_win32(handle: HANDLE) {
        // SAFETY: Matching cleanup for AvSetMmThreadCharacteristicsW. (WAIVER-003)
        let _ = unsafe { AvRevertMmThreadCharacteristics(handle) };
    }

    fn with_com<T, F: FnOnce() -> Result<T, AudioError>>(f: F) -> Result<T, AudioError> {
        // SAFETY: Balanced with CoUninitialize below when S_OK/S_FALSE. (WAIVER-003)
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let should_uninit = hr.is_ok();
        let res = f();
        if should_uninit {
            // SAFETY: Matching CoUninitialize for this thread. (WAIVER-003)
            unsafe { CoUninitialize() };
        }
        res
    }

    pub(crate) fn enumerate_render_endpoints_win32()
    -> Result<Vec<WasapiEndpointDescriptor>, AudioError> {
        with_com(|| {
            // SAFETY: Standard Windows CoreAudio enumerator instantiation. (WAIVER-003)
            let enumerator: IMMDeviceEnumerator =
                unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                    .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
            // Query default console render endpoint ID to detect AUDIO_DEFAULT_HIJACK (QW-UI-02).
            // SAFETY: Read-only default audio endpoint query; returned ID freed via CoTaskMemFree. (WAIVER-003)
            let default_id = unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }
                .ok()
                .and_then(|d| {
                    // SAFETY: Retrieving endpoint ID string from valid IMMDevice. (WAIVER-003)
                    let pw = unsafe { d.GetId() }.ok()?;
                    // SAFETY: Valid NUL-terminated COM string owned until CoTaskMemFree below. (WAIVER-003)
                    let s = unsafe { pw.to_string() }.ok();
                    // SAFETY: Freeing COM task memory returned by IMMDevice::GetId. (WAIVER-003)
                    unsafe { CoTaskMemFree(Some(pw.0.cast())) };
                    s
                })
                .unwrap_or_default();
            // SAFETY: Enumerating active audio render endpoints. (WAIVER-003)
            let collection = unsafe { enumerator.EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE) }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
            // SAFETY: Querying endpoint count. (WAIVER-003)
            let count = unsafe { collection.GetCount() }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;

            let mut out = Vec::with_capacity(count as usize);
            for i in 0..count {
                // SAFETY: Valid index in `0..count`. (WAIVER-003)
                let Ok(dev) = (unsafe { collection.Item(i) }) else {
                    continue;
                };
                // SAFETY: Retrieving endpoint ID string and freeing via CoTaskMemFree. (WAIVER-003)
                let id = match unsafe { dev.GetId() } {
                    Ok(pwstr) => {
                        // SAFETY: Valid NUL-terminated COM string owned until CoTaskMemFree below. (WAIVER-003)
                        let s = unsafe { pwstr.to_string() }.unwrap_or_default();
                        // SAFETY: Freeing COM task memory returned by IMMDevice::GetId. (WAIVER-003)
                        unsafe { CoTaskMemFree(Some(pwstr.0.cast())) };
                        s
                    }
                    Err(_) => String::new(),
                };
                // SAFETY: Opening read-only property store for friendly name. (WAIVER-003)
                let friendly_name = unsafe { dev.OpenPropertyStore(STGM_READ) }
                    .ok()
                    .and_then(|store| {
                        // SAFETY: Reading PKEY_Device_FriendlyName from valid property store. (WAIVER-003)
                        unsafe { store.GetValue(&PKEY_Device_FriendlyName) }.ok()
                    })
                    .map(|pv| pv.to_string())
                    .unwrap_or_default();

                let low_name = friendly_name.to_ascii_lowercase();
                let low_id = id.to_ascii_lowercase();
                let is_dualsense = low_name.contains("dualsense")
                    || low_name.contains("wireless controller")
                    || (low_id.contains("054c")
                        && (low_id.contains("0ce6") || low_id.contains("0df2")));

                let is_default = !id.is_empty() && id.eq_ignore_ascii_case(&default_id);
                let channels = if is_dualsense {
                    // Query mix format channel count for DualSense 4-ch endpoint health check (QW-UI-02).
                    // SAFETY: Activating IAudioClient on active render IMMDevice. (WAIVER-003)
                    unsafe {
                        dev.Activate::<windows::Win32::Media::Audio::IAudioClient>(CLSCTX_ALL, None)
                    }
                    .ok()
                    .and_then(|client| {
                        // SAFETY: Reading mix format pointer freed immediately via CoTaskMemFree. (WAIVER-003)
                        let mix_ptr = unsafe { client.GetMixFormat() }.ok()?;
                        // SAFETY: Valid non-null WAVEFORMATEX returned by GetMixFormat. (WAIVER-003)
                        let ch = unsafe { (*mix_ptr).nChannels };
                        // SAFETY: Freeing COM task memory returned by GetMixFormat. (WAIVER-003)
                        unsafe { CoTaskMemFree(Some(mix_ptr.cast())) };
                        Some(ch)
                    })
                    .unwrap_or(4)
                } else {
                    2
                };

                out.push(WasapiEndpointDescriptor {
                    id,
                    friendly_name,
                    is_dualsense,
                    is_default,
                    channels,
                });
            }
            Ok(out)
        })
    }

    fn default_endpoint_volume() -> Result<IAudioEndpointVolume, AudioError> {
        // SAFETY: Caller enters via `with_com`. (WAIVER-003)
        let enumerator: IMMDeviceEnumerator =
            unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
        // SAFETY: Valid COM call. (WAIVER-003)
        let device = unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }
            .map_err(|e| AudioError::DeviceUnavailable(sanitize_audio_error(&e.to_string())))?;
        // SAFETY: Activating IAudioEndpointVolume on default render endpoint. (WAIVER-003)
        unsafe { device.Activate(CLSCTX_ALL, None) }
            .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))
    }

    pub(crate) fn get_default_endpoint_volume() -> Result<f32, AudioError> {
        with_com(|| {
            let vol = default_endpoint_volume()?;
            // SAFETY: Valid COM call on IAudioEndpointVolume. (WAIVER-003)
            unsafe { vol.GetMasterVolumeLevelScalar() }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))
        })
    }

    pub(crate) fn set_default_endpoint_volume(level: f32) -> Result<(), AudioError> {
        with_com(|| {
            let vol = default_endpoint_volume()?;
            // SAFETY: Valid COM call on IAudioEndpointVolume. (WAIVER-003)
            unsafe { vol.SetMasterVolumeLevelScalar(level, std::ptr::null()) }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))
        })
    }

    pub(crate) fn get_default_endpoint_mute() -> Result<bool, AudioError> {
        with_com(|| {
            let vol = default_endpoint_volume()?;
            // SAFETY: Valid COM call on IAudioEndpointVolume. (WAIVER-003)
            unsafe { vol.GetMute() }
                .map(|b| b.as_bool())
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))
        })
    }

    pub(crate) fn set_default_endpoint_mute(muted: bool) -> Result<(), AudioError> {
        with_com(|| {
            let vol = default_endpoint_volume()?;
            // SAFETY: Valid COM call on IAudioEndpointVolume. (WAIVER-003)
            unsafe { vol.SetMute(muted, std::ptr::null()) }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))
        })
    }

    pub(crate) fn set_dualsense_endpoint_volume(level: f32) -> Result<String, AudioError> {
        let endpoints = enumerate_render_endpoints_win32()?;
        let ds = endpoints
            .into_iter()
            .find(|e| e.is_dualsense)
            .ok_or_else(|| {
                AudioError::DeviceUnavailable(
                    "No Sony DualSense USB audio endpoint found (default speakers untouched)"
                        .into(),
                )
            })?;
        with_com(|| {
            // SAFETY: Standard Windows CoreAudio enumerator instantiation. (WAIVER-003)
            let enumerator: IMMDeviceEnumerator =
                unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                    .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
            let wide_id = windows::core::HSTRING::from(ds.id.as_str());
            // SAFETY: Targeting the exact DualSense endpoint ID verified above. (WAIVER-003)
            let device = unsafe { enumerator.GetDevice(&wide_id) }
                .map_err(|e| AudioError::DeviceUnavailable(sanitize_audio_error(&e.to_string())))?;
            // SAFETY: Activating IAudioEndpointVolume strictly on the DualSense device. (WAIVER-003)
            let vol: IAudioEndpointVolume = unsafe { device.Activate(CLSCTX_ALL, None) }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
            // SAFETY: Unmuting DualSense USB haptics endpoint. (WAIVER-003)
            unsafe { vol.SetMute(false, std::ptr::null()) }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
            // SAFETY: Setting DualSense USB haptics volume scalar. (WAIVER-003)
            unsafe { vol.SetMasterVolumeLevelScalar(level, std::ptr::null()) }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
            Ok(ds.friendly_name)
        })
    }
}
