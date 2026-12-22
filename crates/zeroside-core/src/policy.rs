use crate::model::{Confidence, RiskLevel};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecision {
    /// Safe to clean automatically after the session grace period.
    AutoClean,
    /// Move into quarantine trash (`~/.zeroside/trash/`) with an undo receipt.
    SoftTrash,
    /// Require explicit user confirmation in CLI / TUI.
    PromptReview,
    /// Display in reports only; never execute automatically.
    ReportOnly,
}

#[derive(Debug, Clone, Default)]
pub struct PolicyEngine;

impl PolicyEngine {
    pub fn new() -> Self {
        Self
    }

    /// Evaluates the default `Confidence × RiskLevel` policy matrix.
    pub fn evaluate(&self, confidence: Confidence, risk: RiskLevel) -> PolicyDecision {
        match (confidence, risk) {
            (Confidence::Exact | Confidence::High, RiskLevel::Low) => PolicyDecision::AutoClean,
            (Confidence::Exact, RiskLevel::Medium) => PolicyDecision::SoftTrash,
            (Confidence::High, RiskLevel::Medium) => PolicyDecision::PromptReview,
            (Confidence::Exact | Confidence::High, RiskLevel::High) => PolicyDecision::PromptReview,
            (Confidence::Medium | Confidence::Heuristic, RiskLevel::Low | RiskLevel::Medium) => {
                PolicyDecision::PromptReview
            }
            (Confidence::Medium | Confidence::Heuristic, RiskLevel::High) => {
                PolicyDecision::ReportOnly
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_policy_matrix() {
        let engine = PolicyEngine::new();
        assert_eq!(
            engine.evaluate(Confidence::Exact, RiskLevel::Low),
            PolicyDecision::AutoClean
        );
        assert_eq!(
            engine.evaluate(Confidence::Exact, RiskLevel::Medium),
            PolicyDecision::SoftTrash
        );
        assert_eq!(
            engine.evaluate(Confidence::Exact, RiskLevel::High),
            PolicyDecision::PromptReview
        );
        assert_eq!(
            engine.evaluate(Confidence::Heuristic, RiskLevel::Low),
            PolicyDecision::PromptReview
        );
        assert_eq!(
            engine.evaluate(Confidence::Heuristic, RiskLevel::High),
            PolicyDecision::ReportOnly
        );
    }
}
