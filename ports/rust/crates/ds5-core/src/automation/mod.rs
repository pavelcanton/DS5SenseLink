//! Game detection, Auto-Chains, Yield Policy, and OS Power Guardian.

mod auto_chains;
pub mod game_detector;
mod power_guardian;
mod yield_policy;

pub use auto_chains::AutoChainStore;
pub use game_detector::{
    DetectedGame, GameCatalogEntry, GameDetector, MockProcessWindowProbe, PassthroughMode,
    ProcessWindowProbe,
};
pub use power_guardian::{PowerAction, PowerEvent, PowerGuardian};
pub use yield_policy::{YieldPolicyController, YieldReason, YieldSignal, YieldState};
