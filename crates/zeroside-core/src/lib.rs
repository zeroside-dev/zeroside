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

/// Normalizes a session ID into the safe directory/filename component used under `sessions/`.
pub fn sanitize_session_dir_name(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "default".to_string()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::sanitize_session_dir_name;

    #[test]
    fn sanitize_session_dir_name_handles_special_chars_and_dot_segments() {
        assert_eq!(
            sanitize_session_dir_name("claude:sess/42@host"),
            "claude_sess_42_host"
        );
        assert_eq!(sanitize_session_dir_name("abc-123_45.6"), "abc-123_45.6");
        assert_eq!(sanitize_session_dir_name(""), "default");
        assert_eq!(sanitize_session_dir_name("."), "default");
        assert_eq!(sanitize_session_dir_name(".."), "default");
    }
}
