pub mod adapters;
pub mod report;
pub mod scoring;
pub mod suites;
pub mod traits;
pub mod types;

use anyhow::Result;

#[cfg(feature = "fourier")]
use adapters::fourier::FourierAdapter;
use adapters::signal::SignalAdapter;
use suites::AuditResult;
use traits::ProtocolAdapter;

/// Run a full audit of the specified protocol.
pub fn run_audit(protocol: &str) -> Result<AuditResult> {
    let mut adapter: Box<dyn ProtocolAdapter> = match protocol {
        #[cfg(feature = "fourier")]
        "fourier" => Box::new(FourierAdapter::new()),
        "signal" => Box::new(SignalAdapter::new()),
        other => anyhow::bail!(
            "Unknown protocol: '{}'. Available: {}",
            other,
            available_protocols().join(", ")
        ),
    };

    let adapter = adapter.as_mut();

    let dimensions = vec![
        suites::key_exchange::run(adapter),
        suites::forward_secrecy::run(adapter),
        suites::post_compromise::run(adapter),
        suites::server_trust::run(adapter),
        suites::group_security::run(adapter),
        suites::metadata::run(adapter),
        suites::primitives::run(adapter),
        suites::identity_verification::run(adapter),
        suites::multi_device::run(adapter),
    ];

    let result = scoring::build_audit_result(
        adapter.protocol_name(),
        adapter.protocol_version(),
        dimensions,
    );

    Ok(result)
}

/// List all protocols that have registered adapters.
pub fn available_protocols() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut protocols = vec!["signal"];
    #[cfg(feature = "fourier")]
    protocols.push("fourier");
    protocols
}
