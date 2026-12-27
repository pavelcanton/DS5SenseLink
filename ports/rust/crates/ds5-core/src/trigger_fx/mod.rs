//! Dynamic trigger FX subsystems: Audio-to-Trigger recoil, micro-detents, reactive ADS, and recorder.

mod audio_trigger;
mod detents;
mod reactive;
mod recorder;

pub use audio_trigger::{
    AudioTriggerConfig, AudioTriggerEngine, AudioTriggerStyle, AudioTriggerTarget,
};
pub use detents::{TriggerDetentsConfig, TriggerDetentsEngine};
pub use reactive::{
    DEFAULT_MIN_BT_INTERVAL_S, MAX_MIN_BT_INTERVAL_S, ReactiveEvalMeta, ReactiveTriggerConfig,
    ReactiveTriggerEngine,
};
pub use recorder::{
    MAX_RECORDING_EVENTS, RecordedEvent, RecordingReplayer, SessionRecorder, TriggerRecording,
};
