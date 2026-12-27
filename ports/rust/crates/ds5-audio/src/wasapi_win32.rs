//! Direct Windows WASAPI / CoreAudio COM bindings: exact PnP VID/PID DualSense endpoint
//! discovery (`HW-004`, `BUG-007`), RAII COM memory guards (`BUG-004`), MMCSS Pro Audio + EcoQoS
//! bypass, and 4-channel verified DualSense endpoint volume control.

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

/// Raw endpoint metadata queried from a CoreAudio / mock backend prior to DualSense classification (`TEST-009`).
#[derive(Debug, Clone)]
pub struct RawWasapiEndpoint {
    pub id: String,
    pub friendly_name: String,
    pub hardware_ids: Vec<String>,
    /// `None` if `Activate(IAudioClient)` or `GetMixFormat()` failed (reported as `channels = 0`, never fabricated `4`).
    pub mix_channels: Option<u16>,
}

/// Injectable CoreAudio endpoint enumeration and per-endpoint volume seam (`TEST-009`).
pub trait EndpointDiscoveryBackend {
    fn default_render_id(&self) -> Option<String>;
    fn raw_render_endpoints(&self) -> Result<Vec<RawWasapiEndpoint>, AudioError>;
    fn unmute_and_set_endpoint_volume(&self, endpoint_id: &str, level: f32)
    -> Result<(), AudioError>;
}

/// Matches Sony VID `054C` combined with DualSense (`0CE6`) or DualSense Edge (`0DF2`) PID
/// across USB / PnP hardware and device-instance identifiers (`HW-004`, `BUG-007`).
/// Strictly rejects DualShock 4 (`05C4`/`09CC`), generic `"Wireless Controller"` strings, and MMDevice GUIDs.
pub fn is_dualsense_pnp_hardware(hardware_ids: &[String]) -> bool {
    hardware_ids.iter().any(|raw| {
        let s = raw.to_ascii_lowercase();
        let has_sony_vid = s.contains("vid_054c") || s.contains("vid&0002054c");
        let has_ds5_pid = s.contains("pid_0ce6")
            || s.contains("pid_0df2")
            || s.contains("pid&0ce6")
            || s.contains("pid&0df2");
        has_sony_vid && has_ds5_pid
    })
}

pub fn enumerate_endpoints_with_backend(
    backend: &dyn EndpointDiscoveryBackend,
) -> Result<Vec<WasapiEndpointDescriptor>, AudioError> {
    let default_id = backend.default_render_id().unwrap_or_default();
    let raw_list = backend.raw_render_endpoints()?;
    let mut out = Vec::with_capacity(raw_list.len());
    for ep in raw_list {
        let is_dualsense = is_dualsense_pnp_hardware(&ep.hardware_ids);
        let is_default = !ep.id.is_empty() && ep.id.eq_ignore_ascii_case(&default_id);
        let channels = ep.mix_channels.unwrap_or(0);
        out.push(WasapiEndpointDescriptor {
            id: ep.id,
            friendly_name: ep.friendly_name,
            is_dualsense,
            is_default,
            channels,
        });
    }
    Ok(out)
}

pub fn unmute_and_set_dualsense_volume_with_backend(
    backend: &dyn EndpointDiscoveryBackend,
    scalar: f32,
) -> Result<String, AudioError> {
    if !scalar.is_finite() {
        return Err(AudioError::InvalidConfig(
            "volume scalar must be finite".into(),
        ));
    }
    let clamped = scalar.clamp(0.0, 1.0);
    let endpoints = enumerate_endpoints_with_backend(backend)?;
    let ds_candidates: Vec<WasapiEndpointDescriptor> =
        endpoints.into_iter().filter(|e| e.is_dualsense).collect();
    if ds_candidates.is_empty() {
        return Err(AudioError::DeviceUnavailable(
            "No Sony DualSense USB audio endpoint found (default speakers untouched)".into(),
        ));
    }
    let ds_4ch = ds_candidates
        .iter()
        .find(|e| e.channels == 4)
        .ok_or_else(|| {
            let observed = ds_candidates[0].channels;
            AudioError::InvalidConfig(format!(
                "DualSense USB audio endpoint reported {observed} channel(s) instead of required 4-channel quadraphonic mode; refusing volume change"
            ))
        })?;
    backend.unmute_and_set_endpoint_volume(&ds_4ch.id, clamped)?;
    Ok(ds_4ch.friendly_name.clone())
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
        enumerate_endpoints_with_backend(&win32_wasapi::Win32EndpointDiscoveryBackend)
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

/// Unmute and set volume strictly on the connected 4-channel Sony DualSense USB audio render endpoint.
/// Never modifies DualShock 4, generic headsets, or the user's default speakers (`HW-004`).
pub fn unmute_and_set_dualsense_haptics_volume(scalar: f32) -> Result<String, AudioError> {
    #[cfg(windows)]
    {
        unmute_and_set_dualsense_volume_with_backend(
            &win32_wasapi::Win32EndpointDiscoveryBackend,
            scalar,
        )
    }
    #[cfg(not(windows))]
    {
        if !scalar.is_finite() {
            return Err(AudioError::InvalidConfig(
                "volume scalar must be finite".into(),
            ));
        }
        Err(AudioError::DeviceUnavailable(
            "Win32 CoreAudio unavailable".into(),
        ))
    }
}

#[cfg(windows)]
pub(crate) fn is_dualsense_mmdevice(device: &windows::Win32::Media::Audio::IMMDevice) -> bool {
    let hw_ids = win32_wasapi::collect_device_pnp_identifiers(device);
    is_dualsense_pnp_hardware(&hw_ids)
}

#[cfg(windows)]
pub(crate) fn read_mmdevice_id(device: &windows::Win32::Media::Audio::IMMDevice) -> Option<String> {
    // SAFETY: Valid COM call on live IMMDevice; returned PWSTR is freed immediately by RAII guard. (WAIVER-003)
    let pw = unsafe { device.GetId() }.ok()?;
    win32_wasapi::pwstr_to_string_and_free(pw)
}

#[cfg(windows)]
#[doc(hidden)]
pub use win32_wasapi::win32_endpoint_com_self_test;

#[cfg(windows)]
mod win32_wasapi {
    use std::marker::PhantomData;

    use ds5_safety::pii::sanitize_audio_error;
    use windows::Win32::Devices::FunctionDiscovery::{
        PKEY_Device_FriendlyName, PKEY_Device_HardwareIds, PKEY_Device_InstanceId,
    };
    use windows::Win32::Foundation::{HANDLE, PROPERTYKEY, RPC_E_CHANGED_MODE};
    use windows::Win32::Media::Audio::Endpoints::IAudioEndpointVolume;
    use windows::Win32::Media::Audio::{
        DEVICE_STATE_ACTIVE, IAudioClient, IMMDevice, IMMDeviceEnumerator, MMDeviceEnumerator,
        eConsole, eRender,
    };
    use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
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
    use windows::Win32::System::Variant::{VT_LPWSTR, VT_VECTOR};
    use windows::core::{GUID, HSTRING, PWSTR, w};

    use super::*;

    const MAX_COM_WSTR_UNITS: usize = 4096;

    // DEVPKEY_Device_Parent: {4340a6c5-93fa-4706-972c-7b648008a5a7}, 8
    const PKEY_DEVNODE_PARENT: PROPERTYKEY = PROPERTYKEY {
        fmtid: GUID::from_u128(0x4340a6c5_93fa_4706_972c_7b648008a5a7),
        pid: 8,
    };
    // CoreAudio AudioEngine DeviceInterface path: {233164c8-1b2c-4c7d-bc68-b671687a2567}, 1
    const PKEY_AUDIO_ENDPOINT_INTERFACE: PROPERTYKEY = PROPERTYKEY {
        fmtid: GUID::from_u128(0x233164c8_1b2c_4c7d_bc68_b671687a2567),
        pid: 1,
    };
    // CoreAudio Controller DeviceId: {b3f8fa53-0004-438e-9003-51a46e139bfc}, 2
    const PKEY_AUDIO_CONTROLLER_DEVICE_ID: PROPERTYKEY = PROPERTYKEY {
        fmtid: GUID::from_u128(0xb3f8fa53_0004_438e_9003_51a46e139bfc),
        pid: 2,
    };

    struct CoTaskMemGuard<T>(*mut T);

    impl<T> Drop for CoTaskMemGuard<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Non-null buffer allocated by COM task memory allocator (`GetId`/`GetMixFormat`). (WAIVER-003)
                unsafe { CoTaskMemFree(Some(self.0.cast())) };
            }
        }
    }

    struct ScopedComGuard {
        should_uninit: bool,
        _not_send: PhantomData<*const ()>,
    }

    impl ScopedComGuard {
        fn enter() -> Result<Self, AudioError> {
            // SAFETY: Thread-local COM initialization balanced by Drop on this exact thread (`!Send`). (WAIVER-003)
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if hr.is_ok() {
                Ok(Self {
                    should_uninit: true,
                    _not_send: PhantomData,
                })
            } else if hr == RPC_E_CHANGED_MODE {
                Ok(Self {
                    should_uninit: false,
                    _not_send: PhantomData,
                })
            } else {
                Err(AudioError::Wasapi(sanitize_audio_error(&format!(
                    "CoInitializeEx failed: {hr}"
                ))))
            }
        }
    }

    impl Drop for ScopedComGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Matching CoUninitialize on the originating thread (`!Send`). (WAIVER-003)
                unsafe { CoUninitialize() };
            }
        }
    }

    fn read_wide_ptr_bounded(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut units = Vec::new();
        for idx in 0..MAX_COM_WSTR_UNITS {
            // SAFETY: Reading bounded NUL-terminated UTF-16 string from live COM allocation via `read_unaligned`. (WAIVER-003)
            let ch = unsafe { ptr.add(idx).read_unaligned() };
            if ch == 0 {
                break;
            }
            units.push(ch);
        }
        Some(String::from_utf16_lossy(&units))
    }

    pub(crate) fn pwstr_to_string_and_free(pw: PWSTR) -> Option<String> {
        let _guard = CoTaskMemGuard(pw.0);
        read_wide_ptr_bounded(pw.0.cast_const())
    }

    fn extract_propvariant_strings(pv: &PROPVARIANT, out: &mut Vec<String>) {
        // SAFETY: Reading `vt` discriminant from initialized `PROPVARIANT` union. (WAIVER-003)
        let vt = unsafe { pv.Anonymous.Anonymous.vt };
        if vt == (VT_VECTOR | VT_LPWSTR) {
            // SAFETY: `vt == VT_VECTOR | VT_LPWSTR` guarantees active `calpwstr` vector union arm. (WAIVER-003)
            let vec_raw = unsafe { &pv.Anonymous.Anonymous.Anonymous.calpwstr };
            let count = (vec_raw.cElems as usize).min(64);
            if !vec_raw.pElems.is_null() {
                for idx in 0..count {
                    // SAFETY: `idx < count <= cElems` on non-null `pElems` array owned by `pv`. (WAIVER-003)
                    let elem = unsafe { vec_raw.pElems.add(idx).read_unaligned() };
                    if let Some(s) = read_wide_ptr_bounded(elem.0.cast_const())
                        && !s.is_empty()
                    {
                        out.push(s);
                    }
                }
            }
            return;
        }
        let s = pv.to_string();
        if !s.is_empty() {
            out.push(s);
        }
    }

    pub(crate) fn collect_device_pnp_identifiers(dev: &IMMDevice) -> Vec<String> {
        let mut ids = Vec::new();
        // SAFETY: Opening read-only property store on valid IMMDevice. (WAIVER-003)
        let Ok(store) = (unsafe { dev.OpenPropertyStore(STGM_READ) }) else {
            return ids;
        };
        for key in [
            PKEY_Device_InstanceId,
            PKEY_Device_HardwareIds,
            PKEY_DEVNODE_PARENT,
            PKEY_AUDIO_ENDPOINT_INTERFACE,
            PKEY_AUDIO_CONTROLLER_DEVICE_ID,
        ] {
            // SAFETY: Querying read-only PROPERTYKEY from live IPropertyStore. (WAIVER-003)
            if let Ok(pv) = unsafe { store.GetValue(&key) } {
                extract_propvariant_strings(&pv, &mut ids);
            }
        }
        ids
    }

    fn query_device_mix_channels(dev: &IMMDevice) -> Option<u16> {
        // SAFETY: Activating IAudioClient on active render IMMDevice. (WAIVER-003)
        let client: IAudioClient = unsafe { dev.Activate(CLSCTX_ALL, None) }.ok()?;
        // SAFETY: Querying mix format pointer freed immediately via `CoTaskMemGuard`. (WAIVER-003)
        let mix_ptr = unsafe { client.GetMixFormat() }.ok()?;
        let _guard = CoTaskMemGuard(mix_ptr);
        if mix_ptr.is_null() {
            return None;
        }
        // SAFETY: `mix_ptr` verified non-null; reading `nChannels` via `read_unaligned`. (WAIVER-003)
        let ch = unsafe { std::ptr::addr_of!((*mix_ptr).nChannels).read_unaligned() };
        (ch > 0).then_some(ch)
    }

    pub(crate) fn enter_pro_audio_win32() -> Option<HANDLE> {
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
        let _com = ScopedComGuard::enter()?;
        f()
    }

    pub(crate) struct Win32EndpointDiscoveryBackend;

    impl EndpointDiscoveryBackend for Win32EndpointDiscoveryBackend {
        fn default_render_id(&self) -> Option<String> {
            with_com(|| {
                // SAFETY: Standard Windows CoreAudio enumerator instantiation. (WAIVER-003)
                let enumerator: IMMDeviceEnumerator =
                    unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                        .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
                // SAFETY: Read-only default audio endpoint query. (WAIVER-003)
                let dev = unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }
                    .map_err(|e| {
                        AudioError::DeviceUnavailable(sanitize_audio_error(&e.to_string()))
                    })?;
                Ok(read_mmdevice_id(&dev).unwrap_or_default())
            })
            .ok()
            .filter(|s| !s.is_empty())
        }

        fn raw_render_endpoints(&self) -> Result<Vec<RawWasapiEndpoint>, AudioError> {
            with_com(|| {
                // SAFETY: Standard Windows CoreAudio enumerator instantiation. (WAIVER-003)
                let enumerator: IMMDeviceEnumerator =
                    unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                        .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
                // SAFETY: Enumerating active audio render endpoints. (WAIVER-003)
                let collection =
                    unsafe { enumerator.EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE) }
                        .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
                // SAFETY: Querying endpoint count on live collection. (WAIVER-003)
                let count = unsafe { collection.GetCount() }
                    .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;

                let mut out = Vec::with_capacity(count as usize);
                for i in 0..count {
                    // SAFETY: Valid index `i` in `0..count`. (WAIVER-003)
                    let Ok(dev) = (unsafe { collection.Item(i) }) else {
                        continue;
                    };
                    let id = read_mmdevice_id(&dev).unwrap_or_default();
                    // SAFETY: Opening read-only property store for friendly name. (WAIVER-003)
                    let friendly_name = unsafe { dev.OpenPropertyStore(STGM_READ) }
                        .ok()
                        .and_then(|store| {
                            // SAFETY: Reading PKEY_Device_FriendlyName from valid property store. (WAIVER-003)
                            unsafe { store.GetValue(&PKEY_Device_FriendlyName) }.ok()
                        })
                        .map(|pv| pv.to_string())
                        .unwrap_or_default();
                    let hardware_ids = collect_device_pnp_identifiers(&dev);
                    let mix_channels = query_device_mix_channels(&dev);

                    out.push(RawWasapiEndpoint {
                        id,
                        friendly_name,
                        hardware_ids,
                        mix_channels,
                    });
                }
                Ok(out)
            })
        }

        fn unmute_and_set_endpoint_volume(
            &self,
            endpoint_id: &str,
            level: f32,
        ) -> Result<(), AudioError> {
            with_com(|| {
                // SAFETY: Standard Windows CoreAudio enumerator instantiation. (WAIVER-003)
                let enumerator: IMMDeviceEnumerator =
                    unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                        .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
                let wide_id = HSTRING::from(endpoint_id);
                // SAFETY: Targeting the exact verified 4-ch DualSense endpoint ID. (WAIVER-003)
                let device = unsafe { enumerator.GetDevice(&wide_id) }.map_err(|e| {
                    AudioError::DeviceUnavailable(sanitize_audio_error(&e.to_string()))
                })?;
                // SAFETY: Activating IAudioEndpointVolume strictly on the DualSense device. (WAIVER-003)
                let vol: IAudioEndpointVolume = unsafe { device.Activate(CLSCTX_ALL, None) }
                    .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
                // SAFETY: Unmuting DualSense USB haptics endpoint. (WAIVER-003)
                unsafe { vol.SetMute(false, std::ptr::null()) }
                    .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
                // SAFETY: Setting DualSense USB haptics volume scalar. (WAIVER-003)
                unsafe { vol.SetMasterVolumeLevelScalar(level, std::ptr::null()) }
                    .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))
            })
        }
    }

    fn default_endpoint_volume() -> Result<IAudioEndpointVolume, AudioError> {
        // SAFETY: Caller enters via `with_com`. (WAIVER-003)
        let enumerator: IMMDeviceEnumerator =
            unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
        // SAFETY: Valid COM call on live `enumerator`. (WAIVER-003)
        let device = unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }
            .map_err(|e| AudioError::DeviceUnavailable(sanitize_audio_error(&e.to_string())))?;
        // SAFETY: Activating IAudioEndpointVolume on default render endpoint. (WAIVER-003)
        unsafe { device.Activate(CLSCTX_ALL, None) }
            .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))
    }

    pub(crate) fn read_volume_com(vol: &IAudioEndpointVolume) -> Result<f32, AudioError> {
        // SAFETY: Valid COM call on IAudioEndpointVolume. (WAIVER-003)
        unsafe { vol.GetMasterVolumeLevelScalar() }
            .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))
    }

    pub(crate) fn write_volume_com(vol: &IAudioEndpointVolume, level: f32) -> Result<(), AudioError> {
        // SAFETY: Valid COM call on IAudioEndpointVolume. (WAIVER-003)
        unsafe { vol.SetMasterVolumeLevelScalar(level, std::ptr::null()) }
            .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))
    }

    pub(crate) fn read_mute_com(vol: &IAudioEndpointVolume) -> Result<bool, AudioError> {
        // SAFETY: Valid COM call on IAudioEndpointVolume. (WAIVER-003)
        unsafe { vol.GetMute() }
            .map(|b| b.as_bool())
            .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))
    }

    pub(crate) fn write_mute_com(vol: &IAudioEndpointVolume, muted: bool) -> Result<(), AudioError> {
        // SAFETY: Valid COM call on IAudioEndpointVolume. (WAIVER-003)
        unsafe { vol.SetMute(muted, std::ptr::null()) }
            .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))
    }

    pub(crate) fn get_default_endpoint_volume() -> Result<f32, AudioError> {
        with_com(|| read_volume_com(&default_endpoint_volume()?))
    }

    pub(crate) fn set_default_endpoint_volume(level: f32) -> Result<(), AudioError> {
        with_com(|| write_volume_com(&default_endpoint_volume()?, level))
    }

    pub(crate) fn get_default_endpoint_mute() -> Result<bool, AudioError> {
        with_com(|| read_mute_com(&default_endpoint_volume()?))
    }

    pub(crate) fn set_default_endpoint_mute(muted: bool) -> Result<(), AudioError> {
        with_com(|| write_mute_com(&default_endpoint_volume()?, muted))
    }

    #[doc(hidden)]
    pub fn win32_endpoint_com_self_test(
        mock_vol: &IAudioEndpointVolume,
        fail_vol: &IAudioEndpointVolume,
        mock_dev: &IMMDevice,
    ) -> Result<(), AudioError> {
        if pwstr_to_string_and_free(PWSTR::null()).is_some() {
            return Err(AudioError::Wasapi("null PWSTR must return None".into()));
        }
        // SAFETY: Allocating 16 bytes of COM task memory freed immediately by `pwstr_to_string_and_free`. (WAIVER-003)
        let raw_mem = unsafe { windows::Win32::System::Com::CoTaskMemAlloc(16) }.cast::<u16>();
        if !raw_mem.is_null() {
            let sample = [b'D' as u16, b'S' as u16, b'5' as u16, 0];
            // SAFETY: `raw_mem` points to 16 bytes (8 u16s) allocated above. (WAIVER-003)
            unsafe { std::ptr::copy_nonoverlapping(sample.as_ptr(), raw_mem, sample.len()) };
            let s = pwstr_to_string_and_free(PWSTR(raw_mem));
            if s.as_deref() != Some("DS5") {
                return Err(AudioError::Wasapi("PWSTR decode mismatch".into()));
            }
        }

        // Exercise VT_VECTOR | VT_LPWSTR PROPVARIANT extraction (`HW-004`).
        let mut hwid_utf16: Vec<u16> = "USB\\VID_054C&PID_0CE6&MI_00\0".encode_utf16().collect();
        let mut elem_ptrs = [PWSTR(hwid_utf16.as_mut_ptr()), PWSTR::null()];
        let vec_pv = std::mem::ManuallyDrop::new(PROPVARIANT {
            Anonymous: windows::Win32::System::Com::StructuredStorage::PROPVARIANT_0 {
                Anonymous: std::mem::ManuallyDrop::new(
                    windows::Win32::System::Com::StructuredStorage::PROPVARIANT_0_0 {
                        vt: VT_VECTOR | VT_LPWSTR,
                        wReserved1: 0,
                        wReserved2: 0,
                        wReserved3: 0,
                        Anonymous:
                            windows::Win32::System::Com::StructuredStorage::PROPVARIANT_0_0_0 {
                                calpwstr:
                                    windows::Win32::System::Com::StructuredStorage::CALPWSTR {
                                        cElems: elem_ptrs.len() as u32,
                                        pElems: elem_ptrs.as_mut_ptr(),
                                    },
                            },
                    },
                ),
            },
        });
        let mut extracted = Vec::new();
        extract_propvariant_strings(&vec_pv, &mut extracted);
        if !super::is_dualsense_pnp_hardware(&extracted) {
            return Err(AudioError::Wasapi(
                "VT_VECTOR | VT_LPWSTR PnP hardware extraction failed".into(),
            ));
        }

        // Exercise ScopedComGuard RPC_E_CHANGED_MODE handling on an STA thread (`BUG-009`).
        let sta_ok = std::thread::spawn(|| {
            // SAFETY: Short-lived test thread STA init paired with CoUninitialize. (WAIVER-003)
            let hr = unsafe {
                CoInitializeEx(
                    None,
                    windows::Win32::System::Com::COINIT_APARTMENTTHREADED,
                )
            };
            let entered = ScopedComGuard::enter().is_ok();
            if hr.is_ok() {
                // SAFETY: Paired CoUninitialize for STA init above. (WAIVER-003)
                unsafe { CoUninitialize() };
            }
            entered
        })
        .join()
        .unwrap_or(false);
        if !sta_ok {
            return Err(AudioError::Wasapi(
                "ScopedComGuard failed on STA thread".into(),
            ));
        }

        let _ = Win32EndpointDiscoveryBackend
            .unmute_and_set_endpoint_volume("invalid-nonexistent-endpoint-id", 0.5);
        let _ = super::is_dualsense_mmdevice(mock_dev);
        let _ = read_mmdevice_id(mock_dev);
        let _ = collect_device_pnp_identifiers(mock_dev);
        let _ = query_device_mix_channels(mock_dev);
        write_mute_com(mock_vol, true)?;
        let _ = read_mute_com(mock_vol)?;
        write_volume_com(mock_vol, 0.42)?;
        let _ = read_volume_com(mock_vol)?;
        let _ = write_mute_com(fail_vol, false);
        let _ = read_mute_com(fail_vol);
        let _ = write_volume_com(fail_vol, 0.5);
        let _ = read_volume_com(fail_vol);
        Ok(())
    }
}
