use crate::suites::{DimensionResult, TestResult};
use crate::traits::ProtocolAdapter;

/// Dimension 9: Multi-Device Security (8%) — 4 tests
pub fn run(adapter: &mut dyn ProtocolAdapter) -> DimensionResult {
    let mut tests = Vec::new();

    tests.push(test_per_device_keys(adapter));
    tests.push(test_independent_sessions(adapter));
    tests.push(test_device_isolation(adapter));
    tests.push(test_cross_device_sync(adapter));

    let score = tests.iter().filter(|t| t.passed).count() as f64 * 2.5;

    DimensionResult {
        name: "Multi-Device Security".to_string(),
        weight_percent: 8,
        max_score: 10.0,
        score,
        tests,
    }
}

fn test_per_device_keys(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        // Each device generates its own identity — test that two "devices" for
        // the same user produce different keys.
        let device1 = adapter.generate_identity("md-user-device1")?;
        let device2 = adapter.generate_identity("md-user-device2")?;

        if device1.public_key == device2.public_key {
            return Err(anyhow::anyhow!("Two devices generated same identity key"));
        }
        if device1.x25519_public == device2.x25519_public {
            return Err(anyhow::anyhow!("Two devices generated same X25519 key"));
        }

        Ok(())
    })();

    TestResult {
        name: "Per-device identity keys".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Each device generates unique identity and DH keys".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_independent_sessions(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        // Alice has two devices, Bob sends to both — each session is independent
        let alice_d1 = adapter.generate_identity("md-ind-alice-d1")?;
        let alice_d2 = adapter.generate_identity("md-ind-alice-d2")?;
        let _bob = adapter.generate_identity("md-ind-bob")?;

        let bundle_d1 = adapter.publish_prekey_bundle("md-ind-alice-d1")?;
        let bundle_d2 = adapter.publish_prekey_bundle("md-ind-alice-d2")?;

        let bob_sess_d1 = adapter.initiate_session("md-ind-bob", &bundle_d1)?;
        let bob_sess_d2 = adapter.initiate_session("md-ind-bob", &bundle_d2)?;

        let snap1 = adapter.session_snapshot(&bob_sess_d1)?;
        let snap2 = adapter.session_snapshot(&bob_sess_d2)?;

        if snap1.root_key == snap2.root_key {
            return Err(anyhow::anyhow!("Sessions share root key"));
        }

        let _ = (alice_d1, alice_d2);
        Ok(())
    })();

    TestResult {
        name: "Independent per-device sessions".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Each device maintains an independent ratchet session".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_device_isolation(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let _alice_d1 = adapter.generate_identity("md-iso-alice-d1")?;
        let _alice_d2 = adapter.generate_identity("md-iso-alice-d2")?;
        let _bob = adapter.generate_identity("md-iso-bob")?;

        let bundle_d1 = adapter.publish_prekey_bundle("md-iso-alice-d1")?;
        let bundle_d2 = adapter.publish_prekey_bundle("md-iso-alice-d2")?;

        let bob_sess_d1 = adapter.initiate_session("md-iso-bob", &bundle_d1)?;
        let bob_sess_d2 = adapter.initiate_session("md-iso-bob", &bundle_d2)?;

        let eph_d1 = adapter.get_ephemeral_key(&bob_sess_d1)?;

        // Device 1 receives the message
        let bob_x25519 = adapter.get_identity_x25519("md-iso-bob")?;
        let d1_session = adapter.respond_to_session("md-iso-alice-d1", &bob_x25519, &eph_d1)?;

        // Bob sends via device-1 session
        let ct = adapter.encrypt(&bob_sess_d1, b"for device 1 only")?;
        let pt = adapter.decrypt(&d1_session, &ct)?;
        if pt != b"for device 1 only" {
            return Err(anyhow::anyhow!("Decryption failed on target device"));
        }

        // Device 2's session cannot decrypt device 1's message (different session)
        let eph_d2 = adapter.get_ephemeral_key(&bob_sess_d2)?;
        let d2_session = adapter.respond_to_session("md-iso-alice-d2", &bob_x25519, &eph_d2)?;

        match adapter.decrypt(&d2_session, &ct) {
            Ok(_) => Err(anyhow::anyhow!(
                "Device 2 decrypted message meant for device 1"
            )),
            Err(_) => Ok(()),
        }
    })();

    TestResult {
        name: "Device compromise isolation".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => {
                "Compromising one device doesn't expose another device's sessions".to_string()
            }
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_cross_device_sync(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let _ = adapter;
    // Cross-device message sync requires a higher-level protocol
    // (e.g., linked devices with pairwise sessions). The base Signal
    // crypto protocol doesn't include this.
    TestResult {
        name: "Cross-device sync protocol".to_string(),
        passed: false,
        detail: "No built-in cross-device message synchronization protocol. \
                 Each device maintains independent sessions."
            .to_string(),
    }
}
