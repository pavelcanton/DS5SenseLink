//! Deterministic in-process Win32 COM vtable mocks (`#[implement(IMMDevice, IAudioClient,
//! IAudioCaptureClient, IAudioRenderClient, IAudioEndpointVolume)]`) verifying WASAPI COM memory
//! safety (`BUG-004`), single-Initialize retry contract (`PROTO-007`), `AUDCLNT_S_BUFFER_EMPTY`
//! non-spinning (`CONCURRENCY-004`), and adapter coverage (`TEST-009`).

#![cfg(windows)]

use std::collections::VecDeque;
use std::error::Error;
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ds5_audio::wasapi_streams::win32_streams_com_self_test;
use ds5_audio::wasapi_win32::win32_endpoint_com_self_test;
use windows::Win32::Foundation::{E_FAIL, E_INVALIDARG, E_NOTIMPL, HANDLE};
use windows::Win32::Media::Audio::Endpoints::{
    IAudioEndpointVolume, IAudioEndpointVolume_Impl, IAudioEndpointVolumeCallback,
};
use windows::Win32::Media::Audio::{
    AUDCLNT_BUFFERFLAGS_SILENT, AUDCLNT_SHAREMODE, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM,
    DEVICE_STATE, DEVICE_STATE_ACTIVE, IAudioCaptureClient, IAudioCaptureClient_Impl, IAudioClient,
    IAudioClient_Impl, IAudioRenderClient, IAudioRenderClient_Impl, IMMDevice, IMMDevice_Impl,
    WAVE_FORMAT_PCM, WAVEFORMATEX,
};
use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
use windows::Win32::System::Com::{CLSCTX, CoTaskMemAlloc, STGM};
use windows::Win32::System::Threading::SetEvent;
use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
use windows::core::{BOOL, GUID, HRESULT, Interface, PWSTR, Ref, implement};

const AUDCLNT_S_BUFFER_EMPTY_HR: HRESULT = HRESULT(0x0889_0001);

#[implement(IAudioRenderClient)]
struct MockComRenderClient {
    buf: Mutex<Vec<u8>>,
    return_null: bool,
}

impl IAudioRenderClient_Impl for MockComRenderClient_Impl {
    fn GetBuffer(&self, numframesrequested: u32) -> windows::core::Result<*mut u8> {
        if self.return_null {
            return Ok(std::ptr::null_mut());
        }
        let mut g = self.buf.lock().unwrap_or_else(|p| p.into_inner());
        let needed = (numframesrequested as usize) * 8;
        if g.len() < needed {
            g.resize(needed, 0);
        }
        Ok(g.as_mut_ptr())
    }

    fn ReleaseBuffer(&self, _numframeswritten: u32, _dwflags: u32) -> windows::core::Result<()> {
        Ok(())
    }
}

enum MockCapStep {
    Silent(u32),
    ValidData,
    ZeroFramesOk,
    BufferEmptySuccess,
    NullDataError,
    GetBufferFail,
}

#[implement(IAudioCaptureClient)]
struct MockComCaptureClient {
    steps: Mutex<VecDeque<MockCapStep>>,
    pcm_data: [u8; 32 * 4],
}

impl IAudioCaptureClient_Impl for MockComCaptureClient_Impl {
    fn GetNextPacketSize(&self) -> windows::core::Result<u32> {
        let g = self.steps.lock().unwrap_or_else(|p| p.into_inner());
        Ok(if g.is_empty() { 0 } else { 32 })
    }

    fn GetBuffer(
        &self,
        ppdata: *mut *mut u8,
        pnumframestoread: *mut u32,
        pdwflags: *mut u32,
        _pu64deviceposition: *mut u64,
        _pu64qpcposition: *mut u64,
    ) -> windows::core::Result<()> {
        let step = self
            .steps
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front();
        unsafe {
            match step {
                Some(MockCapStep::Silent(frames)) => {
                    *ppdata = std::ptr::null_mut();
                    *pnumframestoread = frames;
                    *pdwflags = AUDCLNT_BUFFERFLAGS_SILENT.0 as u32;
                    Ok(())
                }
                Some(MockCapStep::ValidData) => {
                    *ppdata = self.pcm_data.as_ptr().cast_mut();
                    *pnumframestoread = 32;
                    *pdwflags = 0;
                    Ok(())
                }
                Some(MockCapStep::ZeroFramesOk) => {
                    *ppdata = std::ptr::null_mut();
                    *pnumframestoread = 0;
                    *pdwflags = 0;
                    Ok(())
                }
                Some(MockCapStep::BufferEmptySuccess) => {
                    *ppdata = std::ptr::null_mut();
                    *pnumframestoread = 0;
                    *pdwflags = 0;
                    Err(windows::core::Error::from(AUDCLNT_S_BUFFER_EMPTY_HR))
                }
                Some(MockCapStep::NullDataError) => {
                    *ppdata = std::ptr::null_mut();
                    *pnumframestoread = 16;
                    *pdwflags = 0;
                    Ok(())
                }
                Some(MockCapStep::GetBufferFail) => {
                    Err(windows::core::Error::from(E_FAIL))
                }
                None => {
                    *ppdata = std::ptr::null_mut();
                    *pnumframestoread = 0;
                    *pdwflags = 0;
                    Ok(())
                }
            }
        }
    }

    fn ReleaseBuffer(&self, _numframesread: u32) -> windows::core::Result<()> {
        Ok(())
    }
}

#[implement(IAudioClient)]
struct MockComAudioClient {
    init_called: AtomicBool,
    require_autoconvert: bool,
    mix_format_tag: u16,
    null_render_buf: bool,
    paddings: Mutex<VecDeque<u32>>,
}

impl IAudioClient_Impl for MockComAudioClient_Impl {
    fn Initialize(
        &self,
        _sharemode: AUDCLNT_SHAREMODE,
        streamflags: u32,
        _hnsbufferduration: i64,
        _hnsperiodicity: i64,
        _pformat: *const WAVEFORMATEX,
        _audiosessionguid: *const GUID,
    ) -> windows::core::Result<()> {
        // PROTO-007 mechanical enforcement: Initialize MUST NEVER be called twice on one instance!
        if self.init_called.swap(true, Ordering::SeqCst) {
            return Err(windows::core::Error::from(E_FAIL));
        }
        if self.require_autoconvert && (streamflags & AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM) == 0 {
            return Err(windows::core::Error::from(E_INVALIDARG));
        }
        Ok(())
    }

    fn GetBufferSize(&self) -> windows::core::Result<u32> {
        Ok(960)
    }

    fn GetStreamLatency(&self) -> windows::core::Result<i64> {
        Ok(0)
    }

    fn GetCurrentPadding(&self) -> windows::core::Result<u32> {
        let mut g = self.paddings.lock().unwrap_or_else(|p| p.into_inner());
        Ok(g.pop_front().unwrap_or(0))
    }

    fn IsFormatSupported(
        &self,
        _sharemode: AUDCLNT_SHAREMODE,
        _pformat: *const WAVEFORMATEX,
        _ppclosestmatch: *mut *mut WAVEFORMATEX,
    ) -> HRESULT {
        HRESULT(0)
    }

    fn GetMixFormat(&self) -> windows::core::Result<*mut WAVEFORMATEX> {
        let ptr = unsafe { CoTaskMemAlloc(size_of::<WAVEFORMATEX>()) }.cast::<WAVEFORMATEX>();
        if ptr.is_null() {
            return Err(windows::core::Error::from(E_FAIL));
        }
        unsafe {
            ptr.write(WAVEFORMATEX {
                wFormatTag: self.mix_format_tag,
                nChannels: 4,
                nSamplesPerSec: 48_000,
                nAvgBytesPerSec: 48_000 * 8,
                nBlockAlign: 8,
                wBitsPerSample: 16,
                cbSize: 0,
            });
        }
        Ok(ptr)
    }

    fn GetDevicePeriod(
        &self,
        _phnsdefaultdeviceperiod: *mut i64,
        _phnsminimumdeviceperiod: *mut i64,
    ) -> windows::core::Result<()> {
        Ok(())
    }

    fn Start(&self) -> windows::core::Result<()> {
        Ok(())
    }

    fn Stop(&self) -> windows::core::Result<()> {
        Ok(())
    }

    fn Reset(&self) -> windows::core::Result<()> {
        Ok(())
    }

    fn SetEventHandle(&self, eventhandle: HANDLE) -> windows::core::Result<()> {
        unsafe {
            let _ = SetEvent(eventhandle);
        }
        Ok(())
    }

    fn GetService(&self, riid: *const GUID, ppv: *mut *mut c_void) -> windows::core::Result<()> {
        unsafe {
            if !riid.is_null() && *riid == IAudioRenderClient::IID {
                let render: IAudioRenderClient = MockComRenderClient {
                    buf: Mutex::new(vec![0u8; 960 * 8]),
                    return_null: self.null_render_buf,
                }
                .into();
                *ppv = render.into_raw();
                return Ok(());
            }
        }
        Err(windows::core::Error::from(E_NOTIMPL))
    }
}

#[implement(IMMDevice)]
struct MockComDevice {
    activates: Arc<AtomicUsize>,
    mix_format_tag: u16,
    null_render_buf: bool,
}

impl IMMDevice_Impl for MockComDevice_Impl {
    fn Activate(
        &self,
        iid: *const GUID,
        _dwclsctx: CLSCTX,
        _pactivationparams: *const PROPVARIANT,
        ppinterface: *mut *mut c_void,
    ) -> windows::core::Result<()> {
        self.activates.fetch_add(1, Ordering::SeqCst);
        unsafe {
            if !iid.is_null() && *iid == IAudioClient::IID {
                let client: IAudioClient = MockComAudioClient {
                    init_called: AtomicBool::new(false),
                    require_autoconvert: true,
                    mix_format_tag: self.mix_format_tag,
                    null_render_buf: self.null_render_buf,
                    paddings: Mutex::new(VecDeque::from([960, 0])),
                }
                .into();
                *ppinterface = client.into_raw();
                return Ok(());
            }
        }
        Err(windows::core::Error::from(E_NOTIMPL))
    }

    fn OpenPropertyStore(&self, _stgmaccess: STGM) -> windows::core::Result<IPropertyStore> {
        Err(windows::core::Error::from(E_NOTIMPL))
    }

    fn GetId(&self) -> windows::core::Result<PWSTR> {
        let wide: Vec<u16> = "{0.0.0.00000000}.{11111111-2222-3333-4444-555555555555}\0"
            .encode_utf16()
            .collect();
        let bytes = wide.len() * 2;
        let mem = unsafe { CoTaskMemAlloc(bytes) }.cast::<u16>();
        if mem.is_null() {
            return Err(windows::core::Error::from(E_FAIL));
        }
        unsafe {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), mem, wide.len());
        }
        Ok(PWSTR(mem))
    }

    fn GetState(&self) -> windows::core::Result<DEVICE_STATE> {
        Ok(DEVICE_STATE_ACTIVE)
    }
}

#[implement(IAudioEndpointVolume)]
struct MockComEndpointVolume {
    scalar: Mutex<f32>,
    muted: AtomicBool,
    fail: bool,
}

impl IAudioEndpointVolume_Impl for MockComEndpointVolume_Impl {
    fn RegisterControlChangeNotify(
        &self,
        _pnotify: Ref<IAudioEndpointVolumeCallback>,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn UnregisterControlChangeNotify(
        &self,
        _pnotify: Ref<IAudioEndpointVolumeCallback>,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn GetChannelCount(&self) -> windows::core::Result<u32> {
        Ok(4)
    }
    fn SetMasterVolumeLevel(&self, _fleveldb: f32, _ctx: *const GUID) -> windows::core::Result<()> {
        Ok(())
    }
    fn SetMasterVolumeLevelScalar(
        &self,
        flevel: f32,
        _ctx: *const GUID,
    ) -> windows::core::Result<()> {
        if self.fail {
            return Err(windows::core::Error::from(E_FAIL));
        }
        *self.scalar.lock().unwrap_or_else(|p| p.into_inner()) = flevel;
        Ok(())
    }
    fn GetMasterVolumeLevel(&self) -> windows::core::Result<f32> {
        Ok(0.0)
    }
    fn GetMasterVolumeLevelScalar(&self) -> windows::core::Result<f32> {
        if self.fail {
            return Err(windows::core::Error::from(E_FAIL));
        }
        Ok(*self.scalar.lock().unwrap_or_else(|p| p.into_inner()))
    }
    fn SetChannelVolumeLevel(
        &self,
        _ch: u32,
        _db: f32,
        _ctx: *const GUID,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn SetChannelVolumeLevelScalar(
        &self,
        _ch: u32,
        _lvl: f32,
        _ctx: *const GUID,
    ) -> windows::core::Result<()> {
        Ok(())
    }
    fn GetChannelVolumeLevel(&self, _ch: u32) -> windows::core::Result<f32> {
        Ok(0.0)
    }
    fn GetChannelVolumeLevelScalar(&self, _ch: u32) -> windows::core::Result<f32> {
        Ok(1.0)
    }
    fn SetMute(&self, bmute: BOOL, _ctx: *const GUID) -> windows::core::Result<()> {
        if self.fail {
            return Err(windows::core::Error::from(E_FAIL));
        }
        self.muted.store(bmute.as_bool(), Ordering::SeqCst);
        Ok(())
    }
    fn GetMute(&self) -> windows::core::Result<BOOL> {
        if self.fail {
            return Err(windows::core::Error::from(E_FAIL));
        }
        Ok(BOOL::from(self.muted.load(Ordering::SeqCst)))
    }
    fn GetVolumeStepInfo(&self, _s: *mut u32, _c: *mut u32) -> windows::core::Result<()> {
        Ok(())
    }
    fn VolumeStepUp(&self, _ctx: *const GUID) -> windows::core::Result<()> {
        Ok(())
    }
    fn VolumeStepDown(&self, _ctx: *const GUID) -> windows::core::Result<()> {
        Ok(())
    }
    fn QueryHardwareSupport(&self) -> windows::core::Result<u32> {
        Ok(0)
    }
    fn GetVolumeRange(
        &self,
        _min: *mut f32,
        _max: *mut f32,
        _inc: *mut f32,
    ) -> windows::core::Result<()> {
        Ok(())
    }
}

#[test]
fn win32_com_vtable_mocks_exercise_streams_and_endpoint_adapters() -> Result<(), Box<dyn Error>> {
    let activates = Arc::new(AtomicUsize::new(0));
    let mock_dev: IMMDevice = MockComDevice {
        activates: Arc::clone(&activates),
        mix_format_tag: WAVE_FORMAT_PCM as u16,
        null_render_buf: false,
    }
    .into();
    let null_render_dev: IMMDevice = MockComDevice {
        activates: Arc::new(AtomicUsize::new(0)),
        mix_format_tag: WAVE_FORMAT_PCM as u16,
        null_render_buf: true,
    }
    .into();
    let esoteric_dev: IMMDevice = MockComDevice {
        activates: Arc::new(AtomicUsize::new(0)),
        mix_format_tag: 0x0055,
        null_render_buf: false,
    }
    .into();
    let mock_audio_client: IAudioClient = MockComAudioClient {
        init_called: AtomicBool::new(false),
        require_autoconvert: false,
        mix_format_tag: WAVE_FORMAT_PCM as u16,
        null_render_buf: false,
        paddings: Mutex::new(VecDeque::new()),
    }
    .into();
    let mock_capture_client: IAudioCaptureClient = MockComCaptureClient {
        steps: Mutex::new(VecDeque::from([
            MockCapStep::Silent(16),
            MockCapStep::ValidData,
            MockCapStep::ZeroFramesOk,
            MockCapStep::BufferEmptySuccess,
            MockCapStep::NullDataError,
            MockCapStep::GetBufferFail,
        ])),
        pcm_data: [0x12u8; 32 * 4],
    }
    .into();

    win32_streams_com_self_test(
        &mock_dev,
        &null_render_dev,
        &esoteric_dev,
        mock_audio_client,
        mock_capture_client,
    )?;
    assert!(
        activates.load(Ordering::SeqCst) >= 3,
        "expected fresh Activate per Initialize attempt, got {}",
        activates.load(Ordering::SeqCst)
    );

    let mock_vol: IAudioEndpointVolume = MockComEndpointVolume {
        scalar: Mutex::new(0.8),
        muted: AtomicBool::new(false),
        fail: false,
    }
    .into();
    let fail_vol: IAudioEndpointVolume = MockComEndpointVolume {
        scalar: Mutex::new(0.8),
        muted: AtomicBool::new(false),
        fail: true,
    }
    .into();
    win32_endpoint_com_self_test(&mock_vol, &fail_vol, &mock_dev)?;
    Ok(())
}
