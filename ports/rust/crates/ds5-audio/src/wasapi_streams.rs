//! Live Win32 WASAPI loopback capture (System + Win11 Per-Process Loopback),
//! 4-channel 0x0033 DualSense USB render sink, channel test, and default-device watcher.

use std::f32::consts::TAU;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crate::dsp_haptics::BT_HAPTICS_TLV_BYTES;
use crate::error::AudioError;
use crate::session_probe::ProcessLoopbackMode;
use crate::wasapi_win32::ChannelTestTarget;

pub trait CaptureSource: Send {
    fn sample_rate(&self) -> u32;
    fn read_stereo(&mut self, out_l: &mut [f32], out_r: &mut [f32]) -> Result<usize, AudioError>;
}

pub trait UsbRenderSink: Send {
    fn write_4ch_pcm16(&mut self, interleaved: &[i16]) -> Result<(), AudioError>;
}

pub trait BtHapticsSink: Send {
    fn send_bt_tlv(&mut self, payload: &[u8; BT_HAPTICS_TLV_BYTES]) -> Result<(), AudioError>;
}

pub struct MockCaptureSource {
    sample_rate: u32,
    freq_hz: f32,
    phase: f32,
}

impl MockCaptureSource {
    pub fn new(sample_rate: u32, freq_hz: f32) -> Self {
        Self {
            sample_rate: sample_rate.max(1000),
            freq_hz,
            phase: 0.0,
        }
    }
}

impl CaptureSource for MockCaptureSource {
    fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    fn read_stereo(&mut self, out_l: &mut [f32], out_r: &mut [f32]) -> Result<usize, AudioError> {
        let n = out_l.len().min(out_r.len()).min(480);
        let inc = TAU * self.freq_hz / (self.sample_rate as f32);
        for i in 0..n {
            let s = self.phase.sin() * 0.45;
            out_l[i] = s;
            out_r[i] = s;
            self.phase = (self.phase + inc) % TAU;
        }
        thread::sleep(Duration::from_millis(10));
        Ok(n)
    }
}

#[derive(Default)]
pub struct MockUsbSink {
    pub frames_written: u64,
}

impl UsbRenderSink for MockUsbSink {
    fn write_4ch_pcm16(&mut self, interleaved: &[i16]) -> Result<(), AudioError> {
        self.frames_written = self
            .frames_written
            .saturating_add((interleaved.len() / 4) as u64);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasapiCaptureTarget {
    SystemLoopback,
    ProcessLoopback { pid: u32, mode: ProcessLoopbackMode },
}

/// Watches Windows default render audio endpoint changes via `IMMNotificationClient`.
pub struct DefaultAudioDeviceWatcher {
    generation: Arc<AtomicU64>,
    #[cfg(windows)]
    _inner: Option<win32_streams::Win32DeviceWatcherInner>,
}

impl DefaultAudioDeviceWatcher {
    pub fn start() -> Result<Self, AudioError> {
        let generation = Arc::new(AtomicU64::new(0));
        #[cfg(windows)]
        {
            let inner = win32_streams::Win32DeviceWatcherInner::register(Arc::clone(&generation))?;
            Ok(Self {
                generation,
                _inner: Some(inner),
            })
        }
        #[cfg(not(windows))]
        {
            Ok(Self { generation })
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
}

/// Run a short safe sine-wave channel test on the DualSense 4-channel (`0x0033`) WASAPI endpoint.
pub fn run_channel_test(
    target: ChannelTestTarget,
    duration_ms: u32,
    device_id: Option<&str>,
) -> Result<(), AudioError> {
    #[cfg(windows)]
    {
        win32_streams::run_channel_test_win32(target, duration_ms, device_id)
    }
    #[cfg(not(windows))]
    {
        let _ = (target, duration_ms, device_id);
        Err(AudioError::DeviceUnavailable(
            "Win32 WASAPI channel test unavailable on this platform".into(),
        ))
    }
}

#[cfg(windows)]
pub(crate) struct ThreadComMtaGuard {
    _guard: win32_streams::ComMtaGuard,
}

#[cfg(not(windows))]
pub(crate) struct ThreadComMtaGuard;

pub(crate) fn enter_com_mta_on_thread() -> ThreadComMtaGuard {
    #[cfg(windows)]
    {
        ThreadComMtaGuard {
            _guard: win32_streams::ComMtaGuard::enter(),
        }
    }
    #[cfg(not(windows))]
    {
        ThreadComMtaGuard
    }
}

#[cfg(windows)]
pub(crate) fn open_capture_on_mta(
    target: WasapiCaptureTarget,
) -> Result<Box<dyn CaptureSource>, AudioError> {
    win32_streams::open_capture_mta_win32(target)
}

#[cfg(not(windows))]
pub(crate) fn open_capture_on_mta(
    _target: WasapiCaptureTarget,
) -> Result<Box<dyn CaptureSource>, AudioError> {
    Err(AudioError::DeviceUnavailable(
        "Win32 WASAPI capture unavailable".into(),
    ))
}

#[cfg(windows)]
pub(crate) fn open_dualsense_render_on_mta(
    device_id: Option<&str>,
) -> Result<Box<dyn UsbRenderSink>, AudioError> {
    win32_streams::open_dualsense_render_mta_win32(device_id)
}

#[cfg(not(windows))]
pub(crate) fn open_dualsense_render_on_mta(
    _device_id: Option<&str>,
) -> Result<Box<dyn UsbRenderSink>, AudioError> {
    Err(AudioError::DeviceUnavailable(
        "Win32 WASAPI DualSense render unavailable".into(),
    ))
}

#[cfg(windows)]
mod win32_streams {
    use std::f32::consts::TAU;
    use std::mem::{ManuallyDrop, size_of};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use ds5_protocol::constants::USB_AUDIO_SAMPLE_RATE;
    use ds5_safety::pii::sanitize_audio_error;
    use windows::Win32::Foundation::{
        CloseHandle, E_ACCESSDENIED, HANDLE, PROPERTYKEY, WAIT_OBJECT_0,
    };
    use windows::Win32::Media::Audio::{
        AUDCLNT_BUFFERFLAGS_SILENT, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM,
        AUDCLNT_STREAMFLAGS_EVENTCALLBACK, AUDCLNT_STREAMFLAGS_LOOPBACK,
        AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY, AUDIOCLIENT_ACTIVATION_PARAMS,
        AUDIOCLIENT_ACTIVATION_PARAMS_0, AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK,
        AUDIOCLIENT_PROCESS_LOOPBACK_PARAMS, ActivateAudioInterfaceAsync, DEVICE_STATE, EDataFlow,
        ERole, IActivateAudioInterfaceAsyncOperation, IActivateAudioInterfaceCompletionHandler,
        IActivateAudioInterfaceCompletionHandler_Impl, IAudioCaptureClient, IAudioClient,
        IAudioRenderClient, IMMDevice, IMMDeviceEnumerator, IMMNotificationClient,
        IMMNotificationClient_Impl, MMDeviceEnumerator,
        PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE,
        PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE, VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK,
        WAVE_FORMAT_PCM, WAVEFORMATEX, WAVEFORMATEXTENSIBLE, WAVEFORMATEXTENSIBLE_0, eConsole,
        eRender,
    };
    use windows::Win32::Media::KernelStreaming::{
        KSDATAFORMAT_SUBTYPE_PCM, WAVE_FORMAT_EXTENSIBLE,
    };
    use windows::Win32::Media::Multimedia::{
        KSDATAFORMAT_SUBTYPE_IEEE_FLOAT, WAVE_FORMAT_IEEE_FLOAT,
    };
    use windows::Win32::System::Com::StructuredStorage::{
        PROPVARIANT, PROPVARIANT_0, PROPVARIANT_0_0, PROPVARIANT_0_0_0,
    };
    use windows::Win32::System::Com::{
        BLOB, CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
        CoUninitialize, IAgileObject, IAgileObject_Impl,
    };
    use windows::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject};
    use windows::Win32::System::Variant::VT_BLOB;
    use windows::core::{HSTRING, Interface, PCWSTR, Ref, implement};

    use crate::error::AudioError;
    use crate::resampler::StereoLinearResampler;
    use crate::session_probe::ProcessLoopbackMode;
    use crate::wasapi_streams::{CaptureSource, UsbRenderSink, WasapiCaptureTarget};
    use crate::wasapi_win32::{ChannelTestTarget, enumerate_wasapi_render_endpoints};

    const DUALSENSE_4CH_MASK: u32 = 0x0033;
    const BUFFER_HNS_20MS: i64 = 200_000;

    #[derive(Clone, Copy)]
    enum SampleFormat {
        Float32,
        Pcm16,
    }

    pub(crate) struct ComMtaGuard {
        should_uninit: bool,
    }

    impl ComMtaGuard {
        pub(crate) fn enter() -> Self {
            // SAFETY: Balanced with CoUninitialize in Drop when S_OK/S_FALSE. (WAIVER-003)
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            Self {
                should_uninit: hr.is_ok(),
            }
        }
    }

    impl Drop for ComMtaGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Matching CoUninitialize for this thread. (WAIVER-003)
                unsafe { CoUninitialize() };
            }
        }
    }

    struct Win32Event(HANDLE);

    // SAFETY: Win32 Event kernel handles are thread-safe for SetEvent / WaitForSingleObject. (WAIVER-003)
    unsafe impl Send for Win32Event {}
    // SAFETY: Win32 Event kernel handles are safe to share across threads. (WAIVER-003)
    unsafe impl Sync for Win32Event {}

    impl Win32Event {
        fn new_auto_reset() -> Result<Self, AudioError> {
            // SAFETY: Standard Win32 auto-reset anonymous event. (WAIVER-003)
            let h = unsafe { CreateEventW(None, false, false, None) }.map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!("CreateEventW failed: {e}")))
            })?;
            Ok(Self(h))
        }

        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for Win32Event {
        fn drop(&mut self) {
            // SAFETY: Owned event handle created by CreateEventW. (WAIVER-003)
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    #[implement(IActivateAudioInterfaceCompletionHandler, IAgileObject)]
    struct ActivationHandler {
        event: Arc<Win32Event>,
    }

    impl IAgileObject_Impl for ActivationHandler_Impl {}

    impl IActivateAudioInterfaceCompletionHandler_Impl for ActivationHandler_Impl {
        fn ActivateCompleted(
            &self,
            _activateoperation: Ref<'_, IActivateAudioInterfaceAsyncOperation>,
        ) -> windows::core::Result<()> {
            // SAFETY: `Arc<Win32Event>` guarantees handle stays alive even if caller timed out. (WAIVER-003)
            let _ = unsafe { SetEvent(self.event.raw()) };
            Ok(())
        }
    }

    struct Win32LoopbackCapture {
        audio_client: IAudioClient,
        capture_client: IAudioCaptureClient,
        channels: usize,
        sample_format: SampleFormat,
        resampler: StereoLinearResampler,
        raw_l: Vec<f32>,
        raw_r: Vec<f32>,
        out_l_q: Vec<f32>,
        out_r_q: Vec<f32>,
    }

    // SAFETY: Constructed and used on MTA COM apartments (`COINIT_MULTITHREADED`) where the
    // owning worker thread holds a stack-bound `ComMtaGuard` dropped strictly after this struct. (WAIVER-003)
    unsafe impl Send for Win32LoopbackCapture {}

    impl Drop for Win32LoopbackCapture {
        fn drop(&mut self) {
            // SAFETY: Clean stream stop prior to COM interface release. (WAIVER-003)
            let _ = unsafe { self.audio_client.Stop() };
        }
    }

    fn parse_wave_format(fmt: &WAVEFORMATEX) -> Result<(u32, usize, SampleFormat), AudioError> {
        let sr = fmt.nSamplesPerSec;
        let ch = usize::from(fmt.nChannels).max(1);
        let tag = fmt.wFormatTag;
        let bits = fmt.wBitsPerSample;
        let cb_size = fmt.cbSize;
        let min_ext_cb = (size_of::<WAVEFORMATEXTENSIBLE>() - size_of::<WAVEFORMATEX>()) as u16;
        let sample_format = if tag == WAVE_FORMAT_IEEE_FLOAT as u16 && bits == 32 {
            SampleFormat::Float32
        } else if tag == WAVE_FORMAT_PCM as u16 && bits == 16 {
            SampleFormat::Pcm16
        } else if tag == WAVE_FORMAT_EXTENSIBLE as u16 {
            if cb_size < min_ext_cb {
                return Err(AudioError::Wasapi(format!(
                    "truncated WAVEFORMATEXTENSIBLE cbSize={cb_size} (< {min_ext_cb})"
                )));
            }
            // SAFETY: `wFormatTag == WAVE_FORMAT_EXTENSIBLE` and `cbSize >= 22` guarantee layout. (WAIVER-003)
            let ext = unsafe { &*(fmt as *const WAVEFORMATEX).cast::<WAVEFORMATEXTENSIBLE>() };
            let sub = ext.SubFormat;
            if sub == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT && bits == 32 {
                SampleFormat::Float32
            } else if sub == KSDATAFORMAT_SUBTYPE_PCM && bits == 16 {
                SampleFormat::Pcm16
            } else {
                return Err(AudioError::Wasapi(format!(
                    "unsupported extensible capture format ({bits} bits)"
                )));
            }
        } else {
            return Err(AudioError::Wasapi(format!(
                "unsupported capture format tag=0x{tag:04X} bits={bits}"
            )));
        };
        Ok((sr, ch, sample_format))
    }

    fn build_stereo_float_48k() -> WAVEFORMATEX {
        WAVEFORMATEX {
            wFormatTag: WAVE_FORMAT_IEEE_FLOAT as u16,
            nChannels: 2,
            nSamplesPerSec: USB_AUDIO_SAMPLE_RATE,
            nAvgBytesPerSec: USB_AUDIO_SAMPLE_RATE * 8,
            nBlockAlign: 8,
            wBitsPerSample: 32,
            cbSize: 0,
        }
    }

    fn build_dualsense_4ch_pcm16() -> WAVEFORMATEXTENSIBLE {
        WAVEFORMATEXTENSIBLE {
            Format: WAVEFORMATEX {
                wFormatTag: WAVE_FORMAT_EXTENSIBLE as u16,
                nChannels: 4,
                nSamplesPerSec: USB_AUDIO_SAMPLE_RATE,
                nAvgBytesPerSec: USB_AUDIO_SAMPLE_RATE * 8,
                nBlockAlign: 8,
                wBitsPerSample: 16,
                cbSize: (size_of::<WAVEFORMATEXTENSIBLE>() - size_of::<WAVEFORMATEX>()) as u16,
            },
            Samples: WAVEFORMATEXTENSIBLE_0 {
                wValidBitsPerSample: 16,
            },
            dwChannelMask: DUALSENSE_4CH_MASK,
            SubFormat: KSDATAFORMAT_SUBTYPE_PCM,
        }
    }

    fn activate_process_loopback_client(
        pid: u32,
        mode: ProcessLoopbackMode,
    ) -> Result<IAudioClient, AudioError> {
        let event = Arc::new(Win32Event::new_auto_reset()?);
        let pl_mode = match mode {
            ProcessLoopbackMode::IncludeTree => PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE,
            ProcessLoopbackMode::ExcludeTree => PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE,
        };
        let mut params = AUDIOCLIENT_ACTIVATION_PARAMS {
            ActivationType: AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK,
            Anonymous: AUDIOCLIENT_ACTIVATION_PARAMS_0 {
                ProcessLoopbackParams: AUDIOCLIENT_PROCESS_LOOPBACK_PARAMS {
                    TargetProcessId: pid,
                    ProcessLoopbackMode: pl_mode,
                },
            },
        };

        // Wrapped in ManuallyDrop so PropVariantClear never calls CoTaskMemFree on stack `params`.
        let prop = ManuallyDrop::new(PROPVARIANT {
            Anonymous: PROPVARIANT_0 {
                Anonymous: ManuallyDrop::new(PROPVARIANT_0_0 {
                    vt: VT_BLOB,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    Anonymous: PROPVARIANT_0_0_0 {
                        blob: BLOB {
                            cbSize: size_of::<AUDIOCLIENT_ACTIVATION_PARAMS>() as u32,
                            pBlobData: (&raw mut params).cast::<u8>(),
                        },
                    },
                }),
            },
        });

        let handler: IActivateAudioInterfaceCompletionHandler = ActivationHandler {
            event: Arc::clone(&event),
        }
        .into();

        // SAFETY: `prop` references live stack `params` until `WaitForSingleObject` completes below. (WAIVER-003)
        let op = unsafe {
            ActivateAudioInterfaceAsync(
                VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK,
                &IAudioClient::IID,
                Some(&*prop),
                &handler,
            )
        }
        .map_err(|e| {
            AudioError::Wasapi(sanitize_audio_error(&format!(
                "ActivateAudioInterfaceAsync failed: {e}"
            )))
        })?;

        // SAFETY: Waiting up to 5 s for async activation completion event. (WAIVER-003)
        let wait = unsafe { WaitForSingleObject(event.raw(), 5_000) };
        if wait != WAIT_OBJECT_0 {
            return Err(AudioError::Wasapi(
                "ActivateAudioInterfaceAsync timed out".into(),
            ));
        }

        let mut hr = windows::core::HRESULT(0);
        let mut iface = None;
        // SAFETY: Operation completed cleanly after event signaled. (WAIVER-003)
        unsafe { op.GetActivateResult(&mut hr, &mut iface) }.map_err(|e| {
            AudioError::Wasapi(sanitize_audio_error(&format!(
                "GetActivateResult failed: {e}"
            )))
        })?;

        if hr == E_ACCESSDENIED {
            return Err(AudioError::AccessDenied(pid));
        }
        hr.ok()
            .map_err(|e| AudioError::Wasapi(format!("Process loopback activation error: {e}")))?;

        let unknown = iface
            .ok_or_else(|| AudioError::Wasapi("Process loopback returned null interface".into()))?;
        unknown
            .cast::<IAudioClient>()
            .map_err(|e| AudioError::Wasapi(format!("IAudioClient cast failed: {e}")))
    }

    pub(crate) fn open_capture_mta_win32(
        target: WasapiCaptureTarget,
    ) -> Result<Box<dyn CaptureSource>, AudioError> {
        let (audio_client, src_sr, channels, sample_format) = match target {
            WasapiCaptureTarget::SystemLoopback => {
                // SAFETY: Standard CoreAudio enumerator instantiation. (WAIVER-003)
                let enumerator: IMMDeviceEnumerator =
                    unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                        .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
                // SAFETY: Querying default render endpoint for loopback capture. (WAIVER-003)
                let device = unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }
                    .map_err(|e| {
                        AudioError::DeviceUnavailable(sanitize_audio_error(&e.to_string()))
                    })?;
                // SAFETY: Activating IAudioClient on default render endpoint. (WAIVER-003)
                let client: IAudioClient = unsafe { device.Activate(CLSCTX_ALL, None) }
                    .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
                // SAFETY: Querying mix format pointer (freed via CoTaskMemFree below). (WAIVER-003)
                let mix_ptr = unsafe { client.GetMixFormat() }
                    .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
                // SAFETY: mix_ptr is non-null valid WAVEFORMATEX returned by GetMixFormat. (WAIVER-003)
                let parsed = parse_wave_format(unsafe { &*mix_ptr });
                // SAFETY: Initialize shared loopback capture using endpoint mix format. (WAIVER-003)
                let init_res = unsafe {
                    client.Initialize(
                        AUDCLNT_SHAREMODE_SHARED,
                        AUDCLNT_STREAMFLAGS_LOOPBACK,
                        BUFFER_HNS_20MS,
                        0,
                        mix_ptr,
                        None,
                    )
                };
                // SAFETY: Freeing mix format returned by GetMixFormat. (WAIVER-003)
                unsafe { CoTaskMemFree(Some(mix_ptr.cast())) };
                let (sr, ch, fmt) = parsed?;
                init_res.map_err(|e| {
                    AudioError::Wasapi(sanitize_audio_error(&format!(
                        "Loopback Initialize failed: {e}"
                    )))
                })?;
                (client, sr, ch, fmt)
            }
            WasapiCaptureTarget::ProcessLoopback { pid, mode } => {
                let client = activate_process_loopback_client(pid, mode)?;
                let fmt = build_stereo_float_48k();
                // SAFETY: Process loopback requires caller-supplied PCM/float WAVEFORMATEX. (WAIVER-003)
                unsafe {
                    client.Initialize(
                        AUDCLNT_SHAREMODE_SHARED,
                        AUDCLNT_STREAMFLAGS_LOOPBACK,
                        BUFFER_HNS_20MS,
                        0,
                        &fmt,
                        None,
                    )
                }
                .map_err(|e| {
                    AudioError::Wasapi(sanitize_audio_error(&format!("PPL Initialize failed: {e}")))
                })?;
                (client, USB_AUDIO_SAMPLE_RATE, 2, SampleFormat::Float32)
            }
        };

        // SAFETY: Obtaining IAudioCaptureClient service from initialized IAudioClient. (WAIVER-003)
        let capture_client: IAudioCaptureClient =
            unsafe { audio_client.GetService() }.map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!(
                    "GetService(IAudioCaptureClient) failed: {e}"
                )))
            })?;
        // SAFETY: Starting loopback audio stream. (WAIVER-003)
        unsafe { audio_client.Start() }.map_err(|e| {
            AudioError::Wasapi(sanitize_audio_error(&format!("Capture Start failed: {e}")))
        })?;

        let resampler = StereoLinearResampler::new(src_sr, USB_AUDIO_SAMPLE_RATE)?;
        Ok(Box::new(Win32LoopbackCapture {
            audio_client,
            capture_client,
            channels,
            sample_format,
            resampler,
            raw_l: Vec::with_capacity(2048),
            raw_r: Vec::with_capacity(2048),
            out_l_q: Vec::with_capacity(2048),
            out_r_q: Vec::with_capacity(2048),
        }))
    }

    impl CaptureSource for Win32LoopbackCapture {
        fn sample_rate(&self) -> u32 {
            USB_AUDIO_SAMPLE_RATE
        }

        fn read_stereo(
            &mut self,
            out_l: &mut [f32],
            out_r: &mut [f32],
        ) -> Result<usize, AudioError> {
            let max_frames = out_l.len().min(out_r.len());
            if max_frames == 0 {
                return Ok(0);
            }

            while self.out_l_q.len() < max_frames {
                // SAFETY: Querying pending packet size on live capture client. (WAIVER-003)
                let packet_len =
                    unsafe { self.capture_client.GetNextPacketSize() }.map_err(|e| {
                        AudioError::Wasapi(sanitize_audio_error(&format!(
                            "GetNextPacketSize failed: {e}"
                        )))
                    })?;
                if packet_len == 0 {
                    break;
                }
                let mut data_ptr: *mut u8 = std::ptr::null_mut();
                let mut num_frames = 0u32;
                let mut flags = 0u32;
                // SAFETY: Valid COM call returning temporary capture buffer released immediately below. (WAIVER-003)
                unsafe {
                    self.capture_client.GetBuffer(
                        &mut data_ptr,
                        &mut num_frames,
                        &mut flags,
                        None,
                        None,
                    )
                }
                .map_err(|e| {
                    AudioError::Wasapi(sanitize_audio_error(&format!(
                        "Capture GetBuffer failed: {e}"
                    )))
                })?;

                let frames = num_frames as usize;
                self.raw_l.clear();
                self.raw_r.clear();
                let is_silent =
                    (flags & AUDCLNT_BUFFERFLAGS_SILENT.0 as u32) != 0 || data_ptr.is_null();
                if is_silent {
                    self.raw_l.resize(frames, 0.0);
                    self.raw_r.resize(frames, 0.0);
                } else {
                    let ch = self.channels;
                    match self.sample_format {
                        SampleFormat::Float32 => {
                            // SAFETY: WASAPI buffer contains `frames * ch` f32 samples. (WAIVER-003)
                            let slice = unsafe {
                                std::slice::from_raw_parts(data_ptr.cast::<f32>(), frames * ch)
                            };
                            for f in 0..frames {
                                let base = f * ch;
                                let l = slice[base];
                                let r = if ch >= 2 { slice[base + 1] } else { l };
                                self.raw_l.push(l);
                                self.raw_r.push(r);
                            }
                        }
                        SampleFormat::Pcm16 => {
                            // SAFETY: WASAPI buffer contains `frames * ch` i16 samples. (WAIVER-003)
                            let slice = unsafe {
                                std::slice::from_raw_parts(data_ptr.cast::<i16>(), frames * ch)
                            };
                            for f in 0..frames {
                                let base = f * ch;
                                let l = f32::from(slice[base]) / 32768.0;
                                let r = if ch >= 2 {
                                    f32::from(slice[base + 1]) / 32768.0
                                } else {
                                    l
                                };
                                self.raw_l.push(l);
                                self.raw_r.push(r);
                            }
                        }
                    }
                }
                // SAFETY: Releasing buffer acquired from GetBuffer above. (WAIVER-003)
                let _ = unsafe { self.capture_client.ReleaseBuffer(num_frames) };

                self.resampler.process_into(
                    &self.raw_l,
                    &self.raw_r,
                    &mut self.out_l_q,
                    &mut self.out_r_q,
                );
            }

            let avail = self.out_l_q.len().min(self.out_r_q.len()).min(max_frames);
            if avail > 0 {
                out_l[..avail].copy_from_slice(&self.out_l_q[..avail]);
                out_r[..avail].copy_from_slice(&self.out_r_q[..avail]);
                self.out_l_q.drain(..avail);
                self.out_r_q.drain(..avail);
            }
            Ok(avail)
        }
    }

    struct Win32DualSenseRender {
        audio_client: IAudioClient,
        render_client: IAudioRenderClient,
        event: Win32Event,
        buffer_frames: u32,
    }

    // SAFETY: Created and used on an MTA COM thread owning a stack-bound `ComMtaGuard`. (WAIVER-003)
    unsafe impl Send for Win32DualSenseRender {}

    impl Drop for Win32DualSenseRender {
        fn drop(&mut self) {
            // SAFETY: Stop render stream cleanly before releasing COM references. (WAIVER-003)
            let _ = unsafe { self.audio_client.Stop() };
        }
    }

    fn resolve_dualsense_device(
        enumerator: &IMMDeviceEnumerator,
        device_id: Option<&str>,
    ) -> Result<IMMDevice, AudioError> {
        let target_id = if let Some(id) = device_id {
            id.to_string()
        } else {
            let endpoints = enumerate_wasapi_render_endpoints()?;
            endpoints
                .into_iter()
                .find(|e| e.is_dualsense)
                .map(|e| e.id)
                .ok_or_else(|| {
                    AudioError::DeviceUnavailable(
                        "No DualSense 4-ch USB audio endpoint found".into(),
                    )
                })?
        };
        let wide = HSTRING::from(target_id);
        // SAFETY: Valid COM call retrieving IMMDevice by endpoint ID string. (WAIVER-003)
        unsafe { enumerator.GetDevice(&wide) }.map_err(|e| {
            AudioError::DeviceUnavailable(sanitize_audio_error(&format!("GetDevice failed: {e}")))
        })
    }

    pub(crate) fn open_dualsense_render_mta_win32(
        device_id: Option<&str>,
    ) -> Result<Box<dyn UsbRenderSink>, AudioError> {
        // SAFETY: Standard CoreAudio enumerator instantiation on caller's MTA thread. (WAIVER-003)
        let enumerator: IMMDeviceEnumerator =
            unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
        let device = resolve_dualsense_device(&enumerator, device_id)?;
        // SAFETY: Activating IAudioClient on DualSense render endpoint. (WAIVER-003)
        let audio_client: IAudioClient = unsafe { device.Activate(CLSCTX_ALL, None) }
            .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;

        let fmt = build_dualsense_4ch_pcm16();
        let primary_flags = AUDCLNT_STREAMFLAGS_EVENTCALLBACK;
        let fallback_flags = AUDCLNT_STREAMFLAGS_EVENTCALLBACK
            | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
            | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;

        // SAFETY: Initializing 4-channel 0x0033 48 kHz 16-bit PCM shared event-driven stream. (WAIVER-003)
        let init = unsafe {
            audio_client.Initialize(
                AUDCLNT_SHAREMODE_SHARED,
                primary_flags,
                BUFFER_HNS_20MS,
                0,
                &fmt.Format,
                None,
            )
        };
        if init.is_err() {
            // SAFETY: Fallback with WASAPI AUTOCONVERTPCM when driver mixer expects float conversion. (WAIVER-003)
            unsafe {
                audio_client.Initialize(
                    AUDCLNT_SHAREMODE_SHARED,
                    fallback_flags,
                    BUFFER_HNS_20MS,
                    0,
                    &fmt.Format,
                    None,
                )
            }
            .map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!(
                    "DualSense 4-ch Initialize failed: {e}"
                )))
            })?;
        }

        let event = Win32Event::new_auto_reset()?;
        // SAFETY: Registering owned event handle with WASAPI audio client. (WAIVER-003)
        unsafe { audio_client.SetEventHandle(event.raw()) }.map_err(|e| {
            AudioError::Wasapi(sanitize_audio_error(&format!("SetEventHandle failed: {e}")))
        })?;
        // SAFETY: Querying allocated endpoint buffer size in frames. (WAIVER-003)
        let buffer_frames = unsafe { audio_client.GetBufferSize() }.map_err(|e| {
            AudioError::Wasapi(sanitize_audio_error(&format!("GetBufferSize failed: {e}")))
        })?;
        // SAFETY: Obtaining IAudioRenderClient service. (WAIVER-003)
        let render_client: IAudioRenderClient =
            unsafe { audio_client.GetService() }.map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!(
                    "GetService(IAudioRenderClient) failed: {e}"
                )))
            })?;
        // SAFETY: Starting render stream. (WAIVER-003)
        unsafe { audio_client.Start() }.map_err(|e| {
            AudioError::Wasapi(sanitize_audio_error(&format!("Render Start failed: {e}")))
        })?;

        Ok(Box::new(Win32DualSenseRender {
            audio_client,
            render_client,
            event,
            buffer_frames,
        }))
    }

    impl UsbRenderSink for Win32DualSenseRender {
        fn write_4ch_pcm16(&mut self, interleaved: &[i16]) -> Result<(), AudioError> {
            let total_frames = interleaved.len() / 4;
            let mut offset = 0usize;
            let deadline = Instant::now() + Duration::from_millis(250);
            while offset < total_frames {
                // SAFETY: Querying current unread frame padding. (WAIVER-003)
                let padding = unsafe { self.audio_client.GetCurrentPadding() }.map_err(|e| {
                    AudioError::Wasapi(sanitize_audio_error(&format!(
                        "GetCurrentPadding failed: {e}"
                    )))
                })?;
                let avail = self.buffer_frames.saturating_sub(padding) as usize;
                if avail == 0 {
                    if Instant::now() >= deadline {
                        return Err(AudioError::Wasapi(
                            "WASAPI 4-ch render buffer stalled/timed out".into(),
                        ));
                    }
                    // SAFETY: Waiting for WASAPI event callback up to 40 ms. (WAIVER-003)
                    let _ = unsafe { WaitForSingleObject(self.event.raw(), 40) };
                    continue;
                }
                let to_write = (total_frames - offset).min(avail);
                // SAFETY: Acquiring render buffer for `to_write` 4-channel 16-bit frames. (WAIVER-003)
                let ptr =
                    unsafe { self.render_client.GetBuffer(to_write as u32) }.map_err(|e| {
                        AudioError::Wasapi(sanitize_audio_error(&format!(
                            "Render GetBuffer failed: {e}"
                        )))
                    })?;
                let src = &interleaved[offset * 4..(offset + to_write) * 4];
                // SAFETY: Copying `to_write * 4` i16 samples into WASAPI render buffer. (WAIVER-003)
                unsafe {
                    std::ptr::copy_nonoverlapping(src.as_ptr(), ptr.cast::<i16>(), src.len());
                    self.render_client.ReleaseBuffer(to_write as u32, 0)
                }
                .map_err(|e| {
                    AudioError::Wasapi(sanitize_audio_error(&format!(
                        "Render ReleaseBuffer failed: {e}"
                    )))
                })?;
                offset += to_write;
            }
            Ok(())
        }
    }

    pub(crate) fn run_channel_test_win32(
        target: ChannelTestTarget,
        duration_ms: u32,
        device_id: Option<&str>,
    ) -> Result<(), AudioError> {
        let _com = ComMtaGuard::enter();
        let mut sink = open_dualsense_render_mta_win32(device_id)?;
        let dur_ms = duration_ms.clamp(50, 3_000);
        let total_frames = (u64::from(USB_AUDIO_SAMPLE_RATE) * u64::from(dur_ms) / 1000) as usize;
        let freq_hz: f32 = match target {
            ChannelTestTarget::FrontLeft | ChannelTestTarget::FrontRight => 440.0,
            ChannelTestTarget::HapticLeft | ChannelTestTarget::HapticRight => 85.0,
            ChannelTestTarget::All => 110.0,
        };
        let amp = 0.35_f32 * 32767.0_f32;
        let mut chunk = [0i16; 480 * 4];
        let mut phase = 0.0_f32;
        let inc = TAU * freq_hz / (USB_AUDIO_SAMPLE_RATE as f32);
        let mut written = 0usize;
        while written < total_frames {
            let n = (total_frames - written).min(480);
            for i in 0..n {
                let s = (phase.sin() * amp).round() as i16;
                phase = (phase + inc) % TAU;
                let base = i * 4;
                chunk[base] = matches!(
                    target,
                    ChannelTestTarget::FrontLeft | ChannelTestTarget::All
                )
                .then_some(s)
                .unwrap_or(0);
                chunk[base + 1] = matches!(
                    target,
                    ChannelTestTarget::FrontRight | ChannelTestTarget::All
                )
                .then_some(s)
                .unwrap_or(0);
                chunk[base + 2] = matches!(
                    target,
                    ChannelTestTarget::HapticLeft | ChannelTestTarget::All
                )
                .then_some(s)
                .unwrap_or(0);
                chunk[base + 3] = matches!(
                    target,
                    ChannelTestTarget::HapticRight | ChannelTestTarget::All
                )
                .then_some(s)
                .unwrap_or(0);
            }
            sink.write_4ch_pcm16(&chunk[..n * 4])?;
            written += n;
        }
        Ok(())
    }

    #[implement(IMMNotificationClient)]
    struct DeviceChangeCallback {
        generation: Arc<AtomicU64>,
    }

    impl IMMNotificationClient_Impl for DeviceChangeCallback_Impl {
        fn OnDeviceStateChanged(
            &self,
            _pwstrdeviceid: &PCWSTR,
            _dwnewstate: DEVICE_STATE,
        ) -> windows::core::Result<()> {
            Ok(())
        }

        fn OnDeviceAdded(&self, _pwstrdeviceid: &PCWSTR) -> windows::core::Result<()> {
            Ok(())
        }

        fn OnDeviceRemoved(&self, _pwstrdeviceid: &PCWSTR) -> windows::core::Result<()> {
            Ok(())
        }

        fn OnDefaultDeviceChanged(
            &self,
            flow: EDataFlow,
            role: ERole,
            _pwstrdefaultdeviceid: &PCWSTR,
        ) -> windows::core::Result<()> {
            if flow == eRender && role == eConsole {
                self.generation.fetch_add(1, Ordering::AcqRel);
            }
            Ok(())
        }

        fn OnPropertyValueChanged(
            &self,
            _pwstrdeviceid: &PCWSTR,
            _key: &PROPERTYKEY,
        ) -> windows::core::Result<()> {
            Ok(())
        }
    }

    /// Owns COM MTA initialization, `IMMDeviceEnumerator`, and `IMMNotificationClient`
    /// exclusively on a dedicated parked OS thread so `UnregisterEndpointNotificationCallback`,
    /// COM `Release()`, and `CoUninitialize()` always run on the exact originating thread.
    pub(crate) struct Win32DeviceWatcherInner {
        stop_tx: Option<std::sync::mpsc::SyncSender<()>>,
        join_handle: Option<thread::JoinHandle<()>>,
    }

    impl Win32DeviceWatcherInner {
        pub(crate) fn register(generation: Arc<AtomicU64>) -> Result<Self, AudioError> {
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), AudioError>>(1);
            let (stop_tx, stop_rx) = std::sync::mpsc::sync_channel::<()>(1);

            let jh = thread::Builder::new()
                .name("ds5-audio-devwatch".to_string())
                .spawn(move || {
                    let _com = ComMtaGuard::enter();
                    // SAFETY: Standard CoreAudio enumerator instantiation on this thread's MTA. (WAIVER-003)
                    let enumerator: IMMDeviceEnumerator =
                        match unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) } {
                            Ok(e) => e,
                            Err(err) => {
                                let _ = ready_tx.send(Err(AudioError::Wasapi(
                                    sanitize_audio_error(&err.to_string()),
                                )));
                                return;
                            }
                        };
                    let callback: IMMNotificationClient =
                        DeviceChangeCallback { generation }.into();
                    // SAFETY: Registering COM notification callback (unregistered before thread exit). (WAIVER-003)
                    if let Err(err) =
                        unsafe { enumerator.RegisterEndpointNotificationCallback(&callback) }
                    {
                        let _ = ready_tx.send(Err(AudioError::Wasapi(sanitize_audio_error(
                            &format!("RegisterEndpointNotificationCallback failed: {err}"),
                        ))));
                        return;
                    }
                    let _ = ready_tx.send(Ok(()));
                    // Park with 0% CPU until Drop closes or signals `stop_tx`.
                    let _ = stop_rx.recv();
                    // SAFETY: Matching unregister BEFORE releasing `callback`/`enumerator`/`_com`. (WAIVER-003)
                    let _ = unsafe { enumerator.UnregisterEndpointNotificationCallback(&callback) };
                    drop(callback);
                    drop(enumerator);
                    // `_com` drops strictly last on the same thread that entered COM MTA.
                })
                .map_err(|e| AudioError::Wasapi(format!("spawn audio watcher thread: {e}")))?;

            match ready_rx.recv() {
                Ok(Ok(())) => Ok(Self {
                    stop_tx: Some(stop_tx),
                    join_handle: Some(jh),
                }),
                Ok(Err(err)) => {
                    let _ = jh.join();
                    Err(err)
                }
                Err(_) => {
                    let _ = jh.join();
                    Err(AudioError::Wasapi(
                        "audio device watcher exited unexpectedly during startup".into(),
                    ))
                }
            }
        }
    }

    impl Drop for Win32DeviceWatcherInner {
        fn drop(&mut self) {
            if let Some(tx) = self.stop_tx.take() {
                let _ = tx.send(());
            }
            if let Some(jh) = self.join_handle.take() {
                let _ = jh.join();
            }
        }
    }
}
