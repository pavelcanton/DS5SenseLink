//! Zero-alloc Studio Audio-to-Haptics DSP v2, Mic DSP, and Win11 WASAPI RT layer (Layer 1).

pub mod biquad;
pub mod dsp_haptics;
pub mod dsp_mic;
pub mod error;
pub mod fft;
pub mod live_worker;
pub mod resampler;
pub mod session_probe;
pub mod wasapi_streams;
pub mod wasapi_win32;
pub mod wav_guard;

pub use dsp_haptics::{
    AudioToHapticsProcessor, HapticsConfig, HapticsMode, RumbleToVcmSynthesizer,
};
pub use dsp_mic::{MicDspConfig, MicDspProcessor, MicDspTelemetry};
pub use error::AudioError;
pub use fft::SpectrumAnalyzer16;
pub use live_worker::{
    BtHapticsSink, LiveHapticsStatus, LiveHapticsWorker, LiveSinkMode, LiveStreamFactory,
};
pub use resampler::StereoLinearResampler;
pub use session_probe::{
    ActiveAudioSession, DeniedPidCache, ProcessLoopbackMode, list_active_audio_sessions,
};
pub use wasapi_streams::{DefaultAudioDeviceWatcher, WasapiCaptureTarget, run_channel_test};
pub use wasapi_win32::{
    AudioEndpointController, ChannelTestTarget, MockAudioEndpointController,
    WasapiEndpointDescriptor, Win32AudioEndpointController, enumerate_wasapi_render_endpoints,
    unmute_and_set_dualsense_haptics_volume,
};
