use std::path::Path;

use anyhow::{Context, Result};

use crate::suites::AuditResult;

/// Write the audit result as a JSON file.
pub fn write_json_report(result: &AuditResult, output_dir: &Path) -> Result<String> {
    std::fs::create_dir_all(output_dir).context("Failed to create output directory")?;

    let filename = format!("{}_audit.json", result.protocol.to_lowercase());
    let path = output_dir.join(&filename);

    let json = serde_json::to_string_pretty(result).context("Failed to serialize to JSON")?;
    std::fs::write(&path, &json).context("Failed to write JSON file")?;

    Ok(path.to_string_lossy().to_string())
}
