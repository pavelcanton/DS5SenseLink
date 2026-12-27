//! Bounded trigger & output session recorder and validated deterministic replayer
//! (`BUG-021`, `CONCURRENCY-010`, `ARCH-002`).

use ds5_protocol::reports::OutputCommand;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, is_disallowed_text_char};
use crate::profiles::TriggerConfig;

pub const MAX_RECORDING_EVENTS: usize = 4096;
const MAX_RECORDING_DURATION_S: f64 = 3600.0;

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

impl TriggerRecording {
    /// Strictly validates event count (`<= 4096`), finite monotonic `offset_s`, name safety,
    /// and Trigger Opcode Firewall compliance (`BUG-021`, `CONCURRENCY-010`).
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.name.chars().count() > 128 || self.name.chars().any(is_disallowed_text_char) {
            return Err(CoreError::InvalidInput(
                "TriggerRecording.name exceeds 128 chars or contains disallowed characters".into(),
            ));
        }
        if self.events.len() > MAX_RECORDING_EVENTS {
            return Err(CoreError::InvalidInput(format!(
                "TriggerRecording exceeds {MAX_RECORDING_EVENTS} event cap"
            )));
        }
        let mut prev_offset = 0.0_f64;
        for ev in &self.events {
            if !ev.offset_s.is_finite()
                || !(0.0..=MAX_RECORDING_DURATION_S).contains(&ev.offset_s)
                || ev.offset_s < prev_offset
            {
                return Err(CoreError::InvalidInput(
                    "TriggerRecording event offset_s must be finite, non-negative, <= 3600s, and monotonic".into(),
                ));
            }
            prev_offset = ev.offset_s;
            if let Some(ref lt) = ev.left_trigger {
                lt.to_effect()?;
            }
            if let Some(ref rt) = ev.right_trigger {
                rt.to_effect()?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct SessionRecorder {
    recording: bool,
    started_at_s: f64,
    last_offset_s: f64,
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
        if !now_s.is_finite() {
            return;
        }
        let raw_name: String = name.into();
        let clean_name: String = raw_name
            .chars()
            .filter(|c| !is_disallowed_text_char(*c))
            .take(128)
            .collect();
        self.recording = true;
        self.started_at_s = now_s;
        self.last_offset_s = 0.0;
        self.current = TriggerRecording {
            name: clean_name,
            events: Vec::new(),
        };
    }

    pub fn capture(&mut self, cmd: &OutputCommand, now_s: f64) {
        if !self.recording || !now_s.is_finite() || self.current.events.len() >= MAX_RECORDING_EVENTS
        {
            return;
        }
        let raw_off = (now_s - self.started_at_s).clamp(0.0, MAX_RECORDING_DURATION_S);
        let offset_s = raw_off.max(self.last_offset_s);
        self.last_offset_s = offset_s;
        self.current.events.push(RecordedEvent {
            offset_s,
            left_trigger: cmd.left_trigger.as_ref().map(TriggerConfig::from_effect),
            right_trigger: cmd.right_trigger.as_ref().map(TriggerConfig::from_effect),
            lightbar_rgb: cmd.lightbar_rgb,
            motor_left: cmd.motor_left,
            motor_right: cmd.motor_right,
        });
    }

    pub fn stop(&mut self) -> TriggerRecording {
        self.recording = false;
        self.last_offset_s = 0.0;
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

    pub fn try_start(&mut self, recording: TriggerRecording, now_s: f64) -> Result<(), CoreError> {
        if !now_s.is_finite() {
            return Err(CoreError::InvalidInput("now_s must be finite".into()));
        }
        recording.validate()?;
        self.active = if recording.events.is_empty() {
            None
        } else {
            Some(recording)
        };
        self.started_at_s = now_s;
        self.cursor = 0;
        self.prev_had_rumble = false;
        Ok(())
    }

    pub fn start(&mut self, recording: TriggerRecording, now_s: f64) {
        if self.try_start(recording, now_s).is_err() {
            self.stop();
        }
    }

    pub fn stop(&mut self) {
        self.active = None;
        self.cursor = 0;
        self.prev_had_rumble = false;
    }

    pub fn poll(&mut self, now_s: f64) -> Option<OutputCommand> {
        if !now_s.is_finite() {
            return None;
        }
        let rec = self.active.as_ref()?;
        let elapsed = (now_s - self.started_at_s).max(0.0);
        let mut latest = None;
        while self.cursor < rec.events.len() {
            let ev = &rec.events[self.cursor];
            if !ev.offset_s.is_finite() {
                self.stop();
                return None;
            }
            if ev.offset_s > elapsed {
                break;
            }
            let has_rumble = ev.motor_left > 0 || ev.motor_right > 0;
            let mut cmd = OutputCommand::new();
            cmd.left_trigger = ev.left_trigger.as_ref().and_then(|t| t.to_effect().ok());
            cmd.right_trigger = ev.right_trigger.as_ref().and_then(|t| t.to_effect().ok());
            cmd.allow_unofficial_triggers = cmd
                .left_trigger
                .as_ref()
                .is_some_and(|t| t.mode.is_unofficial())
                || cmd
                    .right_trigger
                    .as_ref()
                    .is_some_and(|t| t.mode.is_unofficial());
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
