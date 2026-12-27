//! Read-only Controller Health Lab: 36-sector Stick Circularity Lab, opposite-cone Snapback &
//! Rest Drift (`MATH-011`, `MATH-012`), safe Actuator Bench, and Zero-PII Health Passport export.

use ds5_protocol::reports::{InputState, OutputCommand};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode};
use ds5_safety::pii::{scrub_json_value, scrub_pii};
use ds5_transport::JitterSnapshot;
use serde::{Deserialize, Serialize};

const NUM_SECTORS: usize = 36;
const MIN_REQUIRED_SECTORS: u8 = 18;
const MIN_REQUIRED_REST_SAMPLES: u64 = 30;
const REST_THRESHOLD: f64 = 0.25;
const OUTER_THRESHOLD: f64 = 0.50;
const SNAPBACK_ARM_THRESHOLD: f64 = 0.85;
const SNAPBACK_WINDOW_S: f64 = 0.120;
const SNAPBACK_OVERSHOOT: f64 = 0.12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthGrade {
    #[default]
    InsufficientData,
    Excellent,
    Good,
    Warn,
    Degraded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActuatorBenchStep {
    Off,
    L2Soft,
    R2Soft,
    BothMedium,
    RumbleLeft,
    RumbleRight,
}

/// Strictly official-only, audio-haptics-preserving safe actuator bench commands.
pub fn actuator_bench_command(step: ActuatorBenchStep) -> OutputCommand {
    let mut cmd = OutputCommand::new();
    cmd.preserve_audio_haptics = Some(true);
    cmd.allow_unofficial_triggers = false;
    let soft = TriggerEffect {
        mode: TriggerMode::Feedback,
        position: 2,
        strength: 3,
        ..TriggerEffect::off()
    };
    let med = TriggerEffect {
        mode: TriggerMode::Feedback,
        position: 2,
        strength: 5,
        ..TriggerEffect::off()
    };
    match step {
        ActuatorBenchStep::Off => {
            cmd.left_trigger = Some(TriggerEffect::off());
            cmd.right_trigger = Some(TriggerEffect::off());
            cmd.enable_rumble = true;
        }
        ActuatorBenchStep::L2Soft => {
            cmd.left_trigger = Some(soft);
            cmd.right_trigger = Some(TriggerEffect::off());
            cmd.enable_rumble = true;
        }
        ActuatorBenchStep::R2Soft => {
            cmd.left_trigger = Some(TriggerEffect::off());
            cmd.right_trigger = Some(soft);
            cmd.enable_rumble = true;
        }
        ActuatorBenchStep::BothMedium => {
            cmd.left_trigger = Some(med.clone());
            cmd.right_trigger = Some(med);
            cmd.enable_rumble = true;
        }
        ActuatorBenchStep::RumbleLeft => {
            cmd.left_trigger = Some(TriggerEffect::off());
            cmd.right_trigger = Some(TriggerEffect::off());
            cmd.motor_left = 128;
            cmd.enable_rumble = true;
        }
        ActuatorBenchStep::RumbleRight => {
            cmd.left_trigger = Some(TriggerEffect::off());
            cmd.right_trigger = Some(TriggerEffect::off());
            cmd.motor_right = 128;
            cmd.enable_rumble = true;
        }
    }
    cmd
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct StickCircularityMetrics {
    pub sector_max_radius: Vec<f32>,
    pub sectors_hit: u8,
    pub avg_circularity_error_pct: f32,
    pub max_rest_drift: f32,
    pub snapback_events: u32,
    pub grade: HealthGrade,
}

#[derive(Debug, Clone)]
struct StickTracker {
    sector_max: [f64; NUM_SECTORS],
    max_rest_drift: f64,
    rest_samples: u64,
    prev_raw: Option<(u8, u8)>,
    stationary_streak: u32,
    armed_axis: Option<(f64, f64, f64)>, // (dir_x, dir_y, armed_at_s)
    snapback_events: u32,
}

impl Default for StickTracker {
    fn default() -> Self {
        Self {
            sector_max: [0.0; NUM_SECTORS],
            max_rest_drift: 0.0,
            rest_samples: 0,
            prev_raw: None,
            stationary_streak: 0,
            armed_axis: None,
            snapback_events: 0,
        }
    }
}

impl StickTracker {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn disarm_snapback(&mut self) {
        self.armed_axis = None;
    }

    fn record(&mut self, raw_x: u8, raw_y: u8, now_s: f64) {
        let nx = (f64::from(raw_x) - 127.5) / 127.5;
        let ny = (f64::from(raw_y) - 127.5) / 127.5;
        let r = (nx * nx + ny * ny).sqrt();

        let is_still = self
            .prev_raw
            .is_some_and(|(px, py)| raw_x.abs_diff(px) <= 1 && raw_y.abs_diff(py) <= 1);
        self.prev_raw = Some((raw_x, raw_y));
        if r <= REST_THRESHOLD && is_still {
            self.stationary_streak = self.stationary_streak.saturating_add(1);
            if self.stationary_streak >= 3 {
                self.rest_samples = self.rest_samples.saturating_add(1);
                self.max_rest_drift = self.max_rest_drift.max(r);
            }
        } else {
            self.stationary_streak = 0;
        }

        if r >= OUTER_THRESHOLD {
            let angle = ny.atan2(nx);
            let deg = angle.to_degrees().rem_euclid(360.0);
            let sector = ((deg / 10.0).floor() as usize).min(NUM_SECTORS - 1);
            if r > self.sector_max[sector] {
                self.sector_max[sector] = r;
            }
        }

        // MATH-012: Evaluate opposite-cone snapback BEFORE re-arming on r >= 0.85 so violent
        // opposite-rim snapbacks (r >= 0.85) are counted rather than overwritten, while
        // tangential 100-degree circular sweeps (|perp| > opp) are never counted as snapback.
        let mut snapback_counted = false;
        if let Some((ax, ay, armed_ts)) = self.armed_axis {
            if now_s - armed_ts > SNAPBACK_WINDOW_S {
                self.armed_axis = None;
            } else {
                let opp = -(nx * ax + ny * ay);
                let perp = (nx * ay - ny * ax).abs();
                if opp >= SNAPBACK_OVERSHOOT && opp >= perp {
                    self.snapback_events = self.snapback_events.saturating_add(1);
                    self.armed_axis = None;
                    snapback_counted = true;
                }
            }
        }

        if !snapback_counted && r >= SNAPBACK_ARM_THRESHOLD {
            self.armed_axis = Some((nx / r, ny / r, now_s));
        }
    }

    fn snapshot(&self) -> StickCircularityMetrics {
        let mut sectors = vec![0.0_f32; NUM_SECTORS];
        let mut hit = 0u8;
        let mut err_sum = 0.0_f64;
        for (idx, &val) in self.sector_max.iter().enumerate() {
            sectors[idx] = val as f32;
            if val >= OUTER_THRESHOLD {
                hit += 1;
                err_sum += (val - 1.0).abs() * 100.0;
            }
        }
        let avg_err = if hit > 0 {
            (err_sum / f64::from(hit)) as f32
        } else {
            0.0
        };
        // MATH-011: Require BOTH sufficient rest samples (>= 30) AND minimum circularity
        // coverage (sectors_hit >= 18) before awarding Excellent/Good/Warn/Degraded.
        let grade = if hit < MIN_REQUIRED_SECTORS || self.rest_samples < MIN_REQUIRED_REST_SAMPLES {
            HealthGrade::InsufficientData
        } else if self.max_rest_drift > 0.14 || avg_err > 15.0 || self.snapback_events >= 5 {
            HealthGrade::Degraded
        } else if self.max_rest_drift > 0.09 || avg_err > 10.0 || self.snapback_events >= 2 {
            HealthGrade::Warn
        } else if self.max_rest_drift <= 0.05 && avg_err <= 7.0 && self.snapback_events == 0 {
            HealthGrade::Excellent
        } else {
            HealthGrade::Good
        };

        StickCircularityMetrics {
            sector_max_radius: sectors,
            sectors_hit: hit,
            avg_circularity_error_pct: avg_err,
            max_rest_drift: self.max_rest_drift as f32,
            snapback_events: self.snapback_events,
            grade,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct HealthSummary {
    pub samples: u64,
    pub left_stick: StickCircularityMetrics,
    pub right_stick: StickCircularityMetrics,
    pub overall_grade: HealthGrade,
}

fn sanitize_polling_hz(hz: f64) -> f64 {
    if hz.is_finite() && hz >= 0.0 {
        hz
    } else {
        0.0
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthPassport {
    pub schema_version: u32,
    pub model: String,
    pub connection_mode: String,
    #[serde(default)]
    pub is_edge: bool,
    #[serde(default)]
    pub is_ds5_dongle: bool,
    pub firmware_version: Option<String>,
    pub battery_percent: u8,
    pub polling_hz: f64,
    pub jitter_p99_us: u64,
    pub health: HealthSummary,
}

impl HealthPassport {
    /// Export strictly Zero-PII JSON (scrubbed for paths, MACs, serials, IPs, emails, tokens).
    pub fn to_scrubbed_json(&self) -> Result<String, String> {
        let mut safe = self.clone();
        safe.polling_hz = sanitize_polling_hz(safe.polling_hz);
        let val = serde_json::to_value(&safe).map_err(|e| e.to_string())?;
        let scrubbed = scrub_json_value(&val);
        serde_json::to_string_pretty(&scrubbed).map_err(|e| e.to_string())
    }

    /// Export strictly Zero-PII Markdown summary for sharing/diagnostics.
    pub fn to_scrubbed_markdown(&self) -> String {
        let safe_hz = sanitize_polling_hz(self.polling_hz);
        let raw = format!(
            "# DS5SenseLink Controller Health Passport (Zero-PII)\n\
             - **Model:** {}\n\
             - **Mode:** {}\n\
             - **Firmware:** {}\n\
             - **Battery:** {}%\n\
             - **Polling / P99 Jitter:** {:.1} Hz / {} us\n\
             - **Left Stick Circularity Error:** {:.2}% (drift {:.3}, snapback {}, grade {:?})\n\
             - **Right Stick Circularity Error:** {:.2}% (drift {:.3}, snapback {}, grade {:?})\n\
             - **Overall Grade:** {:?}\n",
            self.model,
            self.connection_mode,
            self.firmware_version.as_deref().unwrap_or("unknown"),
            self.battery_percent,
            safe_hz,
            self.jitter_p99_us,
            self.health.left_stick.avg_circularity_error_pct,
            self.health.left_stick.max_rest_drift,
            self.health.left_stick.snapback_events,
            self.health.left_stick.grade,
            self.health.right_stick.avg_circularity_error_pct,
            self.health.right_stick.max_rest_drift,
            self.health.right_stick.snapback_events,
            self.health.right_stick.grade,
            self.health.overall_grade,
        );
        scrub_pii(&raw)
    }
}

/// Structured Zero-PII device link metadata for Health Passport generation (`QW-UI-05`).
#[derive(Debug, Clone, Copy)]
pub struct PassportDeviceMeta<'a> {
    pub model: &'a str,
    pub connection_mode: &'a str,
    pub is_edge: bool,
    pub is_ds5_dongle: bool,
    pub firmware_version: Option<&'a str>,
    pub battery_percent: u8,
}

#[derive(Debug, Default)]
pub struct HealthBench {
    samples: u64,
    last_now_s: Option<f64>,
    left: StickTracker,
    right: StickTracker,
}

impl HealthBench {
    pub fn reset(&mut self) {
        self.samples = 0;
        self.last_now_s = None;
        self.left.reset();
        self.right.reset();
    }

    pub fn record(&mut self, input: &InputState, now_s: f64) {
        // MATH-012: guard non-finite or non-monotonic now_s without leaving snapback armed indefinitely.
        if !now_s.is_finite() || self.last_now_s.is_some_and(|prev| now_s < prev) {
            self.left.disarm_snapback();
            self.right.disarm_snapback();
            return;
        }
        self.last_now_s = Some(now_s);
        self.samples = self.samples.saturating_add(1);
        self.left.record(input.lx, input.ly, now_s);
        self.right.record(input.rx, input.ry, now_s);
    }

    pub fn summary(&self) -> HealthSummary {
        let left_stick = self.left.snapshot();
        let right_stick = self.right.snapshot();
        let overall_grade = worse_grade(left_stick.grade, right_stick.grade);
        HealthSummary {
            samples: self.samples,
            left_stick,
            right_stick,
            overall_grade,
        }
    }

    pub fn build_passport(
        &self,
        model: &str,
        connection_mode: &str,
        firmware_version: Option<String>,
        battery_percent: u8,
        jitter: &JitterSnapshot,
    ) -> HealthPassport {
        self.build_passport_with_meta(
            PassportDeviceMeta {
                model,
                connection_mode,
                is_edge: false,
                is_ds5_dongle: false,
                firmware_version: firmware_version.as_deref(),
                battery_percent,
            },
            jitter,
        )
    }

    pub fn build_passport_with_meta(
        &self,
        meta: PassportDeviceMeta<'_>,
        jitter: &JitterSnapshot,
    ) -> HealthPassport {
        HealthPassport {
            schema_version: 1,
            model: scrub_pii(meta.model),
            connection_mode: scrub_pii(meta.connection_mode),
            is_edge: meta.is_edge,
            is_ds5_dongle: meta.is_ds5_dongle,
            firmware_version: meta.firmware_version.map(scrub_pii),
            battery_percent: meta.battery_percent.min(100),
            polling_hz: sanitize_polling_hz(jitter.polling_hz),
            jitter_p99_us: jitter.p99_us,
            health: self.summary(),
        }
    }
}

/// Combines stick grades so passing grades (`Excellent`/`Good`) never mask `InsufficientData`
/// on an untested opposite stick, while confirmed faults (`Warn`/`Degraded`) still surface (`MATH-011`).
fn worse_grade(a: HealthGrade, b: HealthGrade) -> HealthGrade {
    let rank = |g| match g {
        HealthGrade::Excellent => 1,
        HealthGrade::Good => 2,
        HealthGrade::InsufficientData => 3,
        HealthGrade::Warn => 4,
        HealthGrade::Degraded => 5,
    };
    if rank(a) >= rank(b) { a } else { b }
}
