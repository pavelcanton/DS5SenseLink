//! Zero-alloc Studio Audio-to-Haptics DSP v2, Mic DSP, and Win11 WASAPI RT layer (Layer 1).

pub mod biquad;
pub mod burst;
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

pub use burst::{
    BT_0X32_PACKET_CADENCE, DEFAULT_CHANNEL_TEST_DURATION_MS, MAX_BT_0X32_BURST_PACKETS,
    MAX_VCM_BURST_FRAMES, encode_stereo_48k_to_bt_0x32_packets, encode_stereo_48k_to_bt_tlv_chunks,
    play_usb_vcm_burst_stereo_48k, play_usb_vcm_burst_stereo_48k_on_device,
    render_channel_test_bt_0x32_packets, render_channel_test_bt_tlv_chunks, run_channel_test,
    run_channel_test_cancellable, write_channel_test_waveform,
    write_channel_test_waveform_cancellable, write_usb_vcm_burst_stereo_48k,
};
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
pub use wasapi_streams::{DefaultAudioDeviceWatcher, WasapiCaptureTarget};
pub use wasapi_win32::{
    AudioEndpointController, ChannelTestTarget, MockAudioEndpointController,
    WasapiEndpointDescriptor, Win32AudioEndpointController, enumerate_wasapi_render_endpoints,
    unmute_and_set_dualsense_haptics_volume,
};
