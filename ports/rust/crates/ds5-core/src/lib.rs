#![forbid(unsafe_code)]

//! Deep application engine, 6-level priority arbiter, profile repository, and automation (Layer 3).

pub mod arbiter;
pub mod automation;
pub mod config;
pub mod device_fx;
pub mod easy_preset;
pub mod engine;
pub mod error;
pub mod hardware_deck;
pub mod health_bench;
pub(crate) mod pnp_runtime;
pub mod profiles;
pub mod snapshot;
pub mod trigger_fx;

pub use arbiter::{
    CommandArbiter, PrioritySource, ResolvedArbitration, TRIGGER_GEAR_SAFE_THRESHOLD,
};
pub use automation::{
    AutoChainStore, DetectedGame, GameCatalogEntry, GameDetector, MockProcessWindowProbe,
    PassthroughMode, PowerAction, PowerEvent, PowerGuardian, ProcessWindowProbe,
    YieldPolicyController, YieldReason, YieldSignal, YieldState,
};
pub use config::{
    AppSettings, AutoChainRule, BackupImportDiff, BackupImportMode, CONFIG_BACKUP_KIND,
    ConfigBackup, DesktopPrefs, EasyModeState, EasyPresetId, check_json_depth_iterative,
};
pub use device_fx::{
    DynamicLightbarMode, PadSlotId, PadSlotStatus, battery_percent_to_fuel_bar,
    mirror_player_led_mask,
};
pub use easy_preset::{
    EasyPresetController, PlaygroundOutcome, PlaygroundSensation, evaluate_playground_safety,
    scale_trigger_effect,
};
pub use engine::{
    EngineConfig, EngineHandle, EnginePlatform, EngineRuntime, Win32EnginePlatform,
};
pub use error::CoreError;
pub use hardware_deck::{DeckOverrideEvaluator, DeckOverrideOutcome, HardwareDeckState};
pub use health_bench::{
    ActuatorBenchStep, HealthBench, HealthGrade, HealthPassport, HealthSummary, PassportDeviceMeta,
    StickCircularityMetrics,
};
pub use pnp_runtime::{WiretapEntry, coerce_mute_led};
pub use profiles::{
    DeckAction, DeckOverrides, ProfileConfig, ProfileOrigin, ProfileStore, TriggerConfig,
    derive_unique_profile_slug, sanitize_profile_id,
};
pub use snapshot::{EngineCommand, EngineSnapshot, SharedList};
pub use trigger_fx::{
    AudioTriggerConfig, AudioTriggerEngine, AudioTriggerStyle, AudioTriggerTarget,
    ReactiveEvalMeta, ReactiveTriggerConfig, ReactiveTriggerEngine, RecordedEvent,
    TriggerDetentsConfig, TriggerRecording,
};
