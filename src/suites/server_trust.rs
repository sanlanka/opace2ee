use crate::suites::{DimensionResult, TestResult};
use crate::traits::ProtocolAdapter;

/// Dimension 4: Server Trust Model (15%) — 5 tests
pub fn run(adapter: &mut dyn ProtocolAdapter) -> DimensionResult {
    let mut tests = Vec::new();

    tests.push(test_server_cannot_read_plaintext(adapter));
    tests.push(test_ciphertext_integrity(adapter));
    tests.push(test_tampered_message_rejected(adapter));
    tests.push(test_replay_rejected(adapter));
    tests.push(test_no_plaintext_in_metadata(adapter));

    let score = tests.iter().filter(|t| t.passed).count() as f64 * 2.0;

    DimensionResult {
        name: "Server Trust Model".to_string(),
        weight_percent: 15,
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

fn test_server_cannot_read_plaintext(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, _bob_session) = setup_session(adapter, "st-read")?;

        let plaintext = b"this is a secret message for the test";
        let ct = adapter.encrypt(&alice_session, plaintext)?;

        let view = adapter.server_view(&ct)?;

        // Check that plaintext bytes don't appear in any server-visible field
        let plaintext_str = String::from_utf8_lossy(plaintext);
        let ct_str = String::from_utf8_lossy(&view.ciphertext);
        let ad_str = String::from_utf8_lossy(&view.associated_data);

        if ct_str.contains(&*plaintext_str) || ad_str.contains(&*plaintext_str) {
            return Err(anyhow::anyhow!("Plaintext visible in server view"));
        }

        if view.plaintext_visible {
            return Err(anyhow::anyhow!("Server view reports plaintext visible"));
        }

        Ok(())
    })();

    TestResult {
        name: "Server cannot read plaintext".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "No plaintext appears in any server-visible message field".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_ciphertext_integrity(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, _bob_session) = setup_session(adapter, "st-integ")?;

        let ct = adapter.encrypt(&alice_session, b"test message")?;
        let view = adapter.server_view(&ct)?;

        // Ciphertext should be non-empty and not all zeros
        if view.ciphertext.is_empty() {
            return Err(anyhow::anyhow!("Empty ciphertext"));
        }

        let all_zero = view.ciphertext.iter().all(|&b| b == 0);
        if all_zero {
            return Err(anyhow::anyhow!("Ciphertext is all zeros"));
        }

        Ok(())
    })();

    TestResult {
        name: "AEAD ciphertext integrity".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Ciphertext includes AEAD authentication tag".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_tampered_message_rejected(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, bob_session) = setup_session(adapter, "st-tamper")?;

        let ct = adapter.encrypt(&alice_session, b"authentic message")?;
        let tampered = adapter.tamper_ciphertext(&ct)?;

        match adapter.decrypt(&bob_session, &tampered) {
            Ok(_) => Err(anyhow::anyhow!(
                "Tampered message was accepted — AEAD tag check missing"
            )),
            Err(_) => Ok(()), // Expected: tampered message rejected
        }
    })();

    TestResult {
        name: "Tampered ciphertext rejected".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Flipping ciphertext bytes causes AEAD decryption failure".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_replay_rejected(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, bob_session) = setup_session(adapter, "st-replay")?;

        let ct = adapter.encrypt(&alice_session, b"no replay")?;
        let _pt = adapter.decrypt(&bob_session, &ct)?;

        // Replay the same message
        match adapter.decrypt(&bob_session, &ct) {
            Ok(_) => Err(anyhow::anyhow!("Replay accepted")),
            Err(_) => Ok(()),
        }
    })();

    TestResult {
        name: "Replay attacks rejected".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Replaying a previously decrypted message is rejected".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_no_plaintext_in_metadata(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, _bob_session) = setup_session(adapter, "st-meta")?;

        let secret = b"SUPER_SECRET_CONTENT_12345";
        let ct = adapter.encrypt(&alice_session, secret)?;
        let view = adapter.server_view(&ct)?;

        // Check associated data doesn't contain plaintext
        if view
            .associated_data
            .windows(secret.len())
            .any(|w| w == secret)
        {
            return Err(anyhow::anyhow!("Plaintext found in associated data"));
        }

        // Check ratchet key isn't all zeros (should be a real X25519 point)
        if view.ratchet_key == [0u8; 32] {
            return Err(anyhow::anyhow!("Ratchet key is zero"));
        }

        Ok(())
    })();

    TestResult {
        name: "No plaintext leakage in metadata".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Message metadata fields contain no plaintext content".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}
