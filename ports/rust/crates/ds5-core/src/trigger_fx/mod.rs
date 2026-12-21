//! Dynamic trigger FX subsystems: Audio-to-Trigger recoil, micro-detents, reactive ADS, and recorder.

mod audio_trigger;
mod detents;
mod reactive;
mod recorder;

pub use audio_trigger::{
    AudioTriggerConfig, AudioTriggerEngine, AudioTriggerStyle, AudioTriggerTarget,
};
pub use detents::TriggerDetentsConfig;
pub(crate) use detents::TriggerDetentsEngine;
pub use reactive::{ReactiveEvalMeta, ReactiveTriggerConfig, ReactiveTriggerEngine};
pub use recorder::TriggerRecording;
pub(crate) use recorder::{RecordingReplayer, SessionRecorder};
