use sha2::{Digest, Sha256};

use crate::suites::{AuditResult, DimensionResult};

/// Calculate the overall weighted score from dimension results.
pub fn calculate_overall_score(dimensions: &[DimensionResult]) -> f64 {
    dimensions.iter().map(|d| d.weighted_score()).sum()
}

/// Generate a unique run ID as a SHA256 hex string.
pub fn generate_run_id(
    timestamp: &str,
    protocol: &str,
    version: &str,
    dimensions: &[DimensionResult],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(timestamp.as_bytes());
    hasher.update(protocol.as_bytes());
    hasher.update(version.as_bytes());
    for dim in dimensions {
        hasher.update(dim.score.to_le_bytes());
        for test in &dim.tests {
            hasher.update(if test.passed { &[1u8] } else { &[0u8] });
        }
    }
    hex::encode(hasher.finalize())
}

/// Build a complete AuditResult.
pub fn build_audit_result(
    protocol: &str,
    version: &str,
    dimensions: Vec<DimensionResult>,
) -> AuditResult {
    let timestamp = chrono::Utc::now().to_rfc3339();
    let overall_score = calculate_overall_score(&dimensions);
    let run_id = generate_run_id(&timestamp, protocol, version, &dimensions);

    AuditResult {
        protocol: protocol.to_string(),
        version: version.to_string(),
        timestamp,
        run_id,
        overall_score,
        dimensions,
    }
}
