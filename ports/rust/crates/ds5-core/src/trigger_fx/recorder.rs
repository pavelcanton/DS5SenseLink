//! Bounded trigger & output session recorder and deterministic replayer.

use ds5_protocol::reports::OutputCommand;
use serde::{Deserialize, Serialize};

use crate::profiles::TriggerConfig;

const MAX_RECORDING_EVENTS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordedEvent {
    pub offset_s: f64,
    pub left_trigger: Option<TriggerConfig>,
    pub right_trigger: Option<TriggerConfig>,
    pub lightbar_rgb: Option<[u8; 3]>,
    pub motor_left: u8,
    pub motor_right: u8,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct TriggerRecording {
    pub name: String,
    pub events: Vec<RecordedEvent>,
}

#[derive(Debug, Default)]
pub struct SessionRecorder {
    recording: bool,
    started_at_s: f64,
    current: TriggerRecording,
}

impl SessionRecorder {
    pub fn is_recording(&self) -> bool {
        self.recording
    }

    pub fn event_count(&self) -> usize {
        self.current.events.len()
    }

    pub fn start(&mut self, name: impl Into<String>, now_s: f64) {
        self.recording = true;
        self.started_at_s = now_s;
        self.current = TriggerRecording {
            name: name.into(),
            events: Vec::new(),
        };
    }

    pub fn capture(&mut self, cmd: &OutputCommand, now_s: f64) {
        if !self.recording || self.current.events.len() >= MAX_RECORDING_EVENTS {
            return;
        }
        self.current.events.push(RecordedEvent {
            offset_s: (now_s - self.started_at_s).max(0.0),
            left_trigger: cmd.left_trigger.as_ref().map(TriggerConfig::from_effect),
            right_trigger: cmd.right_trigger.as_ref().map(TriggerConfig::from_effect),
            lightbar_rgb: cmd.lightbar_rgb,
            motor_left: cmd.motor_left,
            motor_right: cmd.motor_right,
        });
    }

    pub fn stop(&mut self) -> TriggerRecording {
        self.recording = false;
        std::mem::take(&mut self.current)
    }
}

#[derive(Debug, Default)]
pub struct RecordingReplayer {
    active: Option<TriggerRecording>,
    started_at_s: f64,
    cursor: usize,
    prev_had_rumble: bool,
}

impl RecordingReplayer {
    pub fn is_playing(&self) -> bool {
        self.active.is_some()
    }

    pub fn start(&mut self, recording: TriggerRecording, now_s: f64) {
        self.active = if recording.events.is_empty() {
            None
        } else {
            Some(recording)
        };
        self.started_at_s = now_s;
        self.cursor = 0;
        self.prev_had_rumble = false;
    }

    pub fn stop(&mut self) {
        self.active = None;
        self.cursor = 0;
        self.prev_had_rumble = false;
    }

    pub fn poll(&mut self, now_s: f64) -> Option<OutputCommand> {
        let rec = self.active.as_ref()?;
        let elapsed = (now_s - self.started_at_s).max(0.0);
        let mut latest = None;
        while self.cursor < rec.events.len() && rec.events[self.cursor].offset_s <= elapsed {
            let ev = &rec.events[self.cursor];
            let has_rumble = ev.motor_left > 0 || ev.motor_right > 0;
            let mut cmd = OutputCommand::new();
            cmd.left_trigger = ev.left_trigger.as_ref().and_then(|t| t.to_effect().ok());
            cmd.right_trigger = ev.right_trigger.as_ref().and_then(|t| t.to_effect().ok());
            cmd.lightbar_rgb = ev.lightbar_rgb;
            cmd.motor_left = ev.motor_left;
            cmd.motor_right = ev.motor_right;
            cmd.enable_rumble = has_rumble || self.prev_had_rumble;
            self.prev_had_rumble = has_rumble;
            latest = Some(cmd);
            self.cursor += 1;
        }
        if self.cursor >= rec.events.len() {
            self.active = None;
            self.prev_had_rumble = false;
        }
        latest
    }
}
