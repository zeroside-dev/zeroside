pub mod config;
pub mod error;
pub mod ledger;
pub mod model;
pub mod policy;
pub mod trash;

pub use config::{
    ZerosideConfig, ZerosideConfigOverride, cleanup_stale_snapshots, effective_home_dir,
};
pub use error::{CoreError, Result};
pub use ledger::Ledger;
pub use model::*;
pub use policy::{PolicyDecision, PolicyEngine};
pub use trash::{PruneReport, RestoreOutcome, TrashEntryInfo, TrashManager, TrashManifest};

/// Environment variable injected into agent sessions to tag descendant processes.
pub const SESSION_ENV_KEY: &str = "ZEROSIDE_SESSION_ID";

/// Environment variable set on zeroside's own probe subprocesses to prevent self-tracking.
pub const INTERNAL_ENV_KEY: &str = "ZEROSIDE_INTERNAL";
