pub mod forward_secrecy;
pub mod group_security;
pub mod identity_verification;
pub mod key_exchange;
pub mod metadata;
pub mod multi_device;
pub mod post_compromise;
pub mod primitives;
pub mod server_trust;

use serde::{Deserialize, Serialize};

/// Result of a single test within a dimension.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Result of an entire audit dimension (e.g., "Forward Secrecy").
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DimensionResult {
    pub name: String,
    pub weight_percent: u8,
    pub max_score: f64,
    pub score: f64,
    pub tests: Vec<TestResult>,
}

impl DimensionResult {
    pub fn weighted_score(&self) -> f64 {
        if self.max_score == 0.0 {
            return 0.0;
        }
        (self.score / self.max_score) * self.weight_percent as f64
    }
}

/// The full audit result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditResult {
    pub protocol: String,
    pub version: String,
    pub timestamp: String,
    pub run_id: String,
    pub overall_score: f64,
    pub dimensions: Vec<DimensionResult>,
}
