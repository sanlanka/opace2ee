use crate::suites::{DimensionResult, TestResult};
use crate::traits::ProtocolAdapter;

/// Dimension 8: Identity Verification (10%) — 4 tests
pub fn run(adapter: &mut dyn ProtocolAdapter) -> DimensionResult {
    let mut tests = Vec::new();

    tests.push(test_safety_numbers(adapter));
    tests.push(test_safety_number_changes_on_rekey(adapter));
    tests.push(test_safety_number_symmetry(adapter));
    tests.push(test_key_transparency(adapter));

    let score = tests.iter().filter(|t| t.passed).count() as f64 * 2.5;

    DimensionResult {
        name: "Identity Verification".to_string(),
        weight_percent: 10,
        max_score: 10.0,
        score,
        tests,
    }
}

fn test_safety_numbers(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let _alice = adapter.generate_identity("iv-sn-alice")?;
        let _bob = adapter.generate_identity("iv-sn-bob")?;

        let sn = adapter.safety_number("iv-sn-alice", "iv-sn-bob")?;

        if sn.is_empty() {
            return Err(anyhow::anyhow!("Empty safety number"));
        }

        Ok(())
    })();

    TestResult {
        name: "Safety number generation".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Safety numbers generated from identity keys for out-of-band verification"
                .to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_safety_number_changes_on_rekey(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let _alice = adapter.generate_identity("iv-rekey-alice")?;
        let _bob = adapter.generate_identity("iv-rekey-bob")?;

        let sn1 = adapter.safety_number("iv-rekey-alice", "iv-rekey-bob")?;

        // Bob re-generates identity (simulating key change)
        let _bob2 = adapter.generate_identity("iv-rekey-bob2")?;
        let sn2 = adapter.safety_number("iv-rekey-alice", "iv-rekey-bob2")?;

        if sn1 == sn2 {
            return Err(anyhow::anyhow!(
                "Safety number unchanged after identity key change"
            ));
        }

        Ok(())
    })();

    TestResult {
        name: "Safety number changes on re-key".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => {
                "Identity key change produces different safety number, alerting users".to_string()
            }
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_safety_number_symmetry(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let _alice = adapter.generate_identity("iv-sym-alice")?;
        let _bob = adapter.generate_identity("iv-sym-bob")?;

        let sn_ab = adapter.safety_number("iv-sym-alice", "iv-sym-bob")?;
        let sn_ba = adapter.safety_number("iv-sym-bob", "iv-sym-alice")?;

        if sn_ab != sn_ba {
            return Err(anyhow::anyhow!(
                "Safety number not symmetric: {} vs {}",
                sn_ab,
                sn_ba
            ));
        }

        Ok(())
    })();

    TestResult {
        name: "Safety number symmetry".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => {
                "Safety number is symmetric — both parties compute the same value".to_string()
            }
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_key_transparency(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let _ = adapter;
    // Key transparency is a server-side/infrastructure feature not part of the
    // base Signal protocol implementation.
    TestResult {
        name: "Key transparency".to_string(),
        passed: false,
        detail: "Key transparency (auditable key directory) not implemented. \
                 Users rely on manual safety number verification."
            .to_string(),
    }
}
