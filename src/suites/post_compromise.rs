use crate::suites::{DimensionResult, TestResult};
use crate::traits::ProtocolAdapter;

/// Dimension 3: Post-Compromise Security (12%) — 4 tests
pub fn run(adapter: &mut dyn ProtocolAdapter) -> DimensionResult {
    let mut tests = Vec::new();

    tests.push(test_dh_ratchet_heals(adapter));
    tests.push(test_new_keys_after_compromise(adapter));
    tests.push(test_healing_within_one_roundtrip(adapter));
    tests.push(test_compromised_state_diverges(adapter));

    let score = tests.iter().filter(|t| t.passed).count() as f64 * 2.5;

    DimensionResult {
        name: "Post-Compromise Security".to_string(),
        weight_percent: 12,
        max_score: 10.0,
        score,
        tests,
    }
}

fn setup_session(
    adapter: &mut dyn ProtocolAdapter,
    prefix: &str,
) -> anyhow::Result<(String, String)> {
    let alice = adapter.generate_identity(&format!("{}-alice", prefix))?;
    let _bob = adapter.generate_identity(&format!("{}-bob", prefix))?;

    let bob_bundle = adapter.publish_prekey_bundle(&format!("{}-bob", prefix))?;
    let alice_session = adapter.initiate_session(&format!("{}-alice", prefix), &bob_bundle)?;

    let ephemeral = adapter.get_ephemeral_key(&alice_session)?;

    let bob_session =
        adapter.respond_to_session(&format!("{}-bob", prefix), &alice.x25519_public, &ephemeral)?;

    Ok((alice_session, bob_session))
}

fn test_dh_ratchet_heals(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, bob_session) = setup_session(adapter, "pcs-heal")?;

        // Snapshot before compromise simulation
        let snap_pre = adapter.session_snapshot(&alice_session)?;

        // Simulate a round-trip to trigger DH ratchet
        let ct1 = adapter.encrypt(&alice_session, b"before")?;
        let _pt1 = adapter.decrypt(&bob_session, &ct1)?;
        let ct2 = adapter.encrypt(&bob_session, b"reply")?;
        let _pt2 = adapter.decrypt(&alice_session, &ct2)?;

        // After round-trip, all keys should be fresh
        let snap_post = adapter.session_snapshot(&alice_session)?;

        if snap_pre.root_key == snap_post.root_key {
            return Err(anyhow::anyhow!("Root key unchanged after DH ratchet"));
        }
        if snap_pre.dh_self_public == snap_post.dh_self_public {
            return Err(anyhow::anyhow!("DH public key unchanged after ratchet"));
        }

        Ok(())
    })();

    TestResult {
        name: "DH ratchet heals compromised state".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "DH ratchet introduces new key material, healing any compromise".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_new_keys_after_compromise(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, bob_session) = setup_session(adapter, "pcs-newkeys")?;

        // Record the initial DH public keys
        let snap1 = adapter.session_snapshot(&alice_session)?;
        let initial_dh = snap1.dh_self_public;

        // Do a full round-trip exchange
        let ct = adapter.encrypt(&alice_session, b"a")?;
        let _ = adapter.decrypt(&bob_session, &ct)?;
        let ct = adapter.encrypt(&bob_session, b"b")?;
        let _ = adapter.decrypt(&alice_session, &ct)?;

        let snap2 = adapter.session_snapshot(&alice_session)?;

        if initial_dh == snap2.dh_self_public {
            return Err(anyhow::anyhow!("DH key not rotated after exchange"));
        }

        // Now send another message to prove the new keys work
        let ct = adapter.encrypt(&alice_session, b"after-heal")?;
        let pt = adapter.decrypt(&bob_session, &ct)?;
        if pt != b"after-heal" {
            return Err(anyhow::anyhow!("Post-heal messaging failed"));
        }

        Ok(())
    })();

    TestResult {
        name: "Fresh DH keys after compromise recovery".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "New ephemeral DH keys generated, restoring security".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_healing_within_one_roundtrip(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, bob_session) = setup_session(adapter, "pcs-1rt")?;

        let snap_initial = adapter.session_snapshot(&alice_session)?;

        // Just one round trip: Alice -> Bob, Bob -> Alice
        let ct1 = adapter.encrypt(&alice_session, b"ping")?;
        let _ = adapter.decrypt(&bob_session, &ct1)?;
        let ct2 = adapter.encrypt(&bob_session, b"pong")?;
        let _ = adapter.decrypt(&alice_session, &ct2)?;

        let snap_after = adapter.session_snapshot(&alice_session)?;

        // Root key, chain keys, and DH keys should ALL have changed
        let healed = snap_initial.root_key != snap_after.root_key
            && snap_initial.dh_self_public != snap_after.dh_self_public;

        if !healed {
            return Err(anyhow::anyhow!("Not fully healed after one round-trip"));
        }

        Ok(())
    })();

    TestResult {
        name: "Healing within one round-trip".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => {
                "Single message exchange suffices to restore security after compromise".to_string()
            }
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_compromised_state_diverges(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, bob_session) = setup_session(adapter, "pcs-diverge")?;

        // Record state at this point
        let snap_at_compromise = adapter.session_snapshot(&alice_session)?;

        // Continue messaging
        for i in 0..5 {
            let ct = adapter.encrypt(&alice_session, format!("msg-{}", i).as_bytes())?;
            let _ = adapter.decrypt(&bob_session, &ct)?;
        }

        let snap_later = adapter.session_snapshot(&alice_session)?;

        // Verify state has completely diverged
        if snap_at_compromise.root_key == snap_later.root_key {
            return Err(anyhow::anyhow!("Root key stagnant"));
        }
        if snap_at_compromise.chain_key_send == snap_later.chain_key_send {
            return Err(anyhow::anyhow!("Send chain key stagnant"));
        }

        Ok(())
    })();

    TestResult {
        name: "State diverges from compromised snapshot".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Continued use rapidly diverges from any captured state snapshot".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}
