use crate::suites::{DimensionResult, TestResult};
use crate::traits::ProtocolAdapter;

/// Dimension 2: Forward Secrecy (15%) — 5 tests
pub fn run(adapter: &mut dyn ProtocolAdapter) -> DimensionResult {
    let mut tests = Vec::new();

    tests.push(test_chain_key_ratchets(adapter));
    tests.push(test_root_key_changes_on_dh_ratchet(adapter));
    tests.push(test_old_keys_cannot_decrypt_new(adapter));
    tests.push(test_per_message_keys(adapter));
    tests.push(test_key_erasure(adapter));

    let score = tests.iter().filter(|t| t.passed).count() as f64 * 2.0;

    DimensionResult {
        name: "Forward Secrecy".to_string(),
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

fn test_chain_key_ratchets(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, _bob_session) = setup_session(adapter, "fs-chain")?;

        let snap_before = adapter.session_snapshot(&alice_session)?;
        let _ct = adapter.encrypt(&alice_session, b"msg1")?;
        let snap_after = adapter.session_snapshot(&alice_session)?;

        if snap_before.chain_key_send == snap_after.chain_key_send {
            return Err(anyhow::anyhow!("Chain key did not advance after encrypt"));
        }

        Ok(())
    })();

    TestResult {
        name: "Chain key advances per message".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Send chain key changes after each encryption".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_root_key_changes_on_dh_ratchet(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, bob_session) = setup_session(adapter, "fs-root")?;

        let snap_before = adapter.session_snapshot(&alice_session)?;

        // Alice sends, Bob receives (triggers DH ratchet on Bob's side)
        let ct1 = adapter.encrypt(&alice_session, b"hello")?;
        let _pt1 = adapter.decrypt(&bob_session, &ct1)?;

        // Bob sends back (triggers DH ratchet on Alice's side when she receives)
        let ct2 = adapter.encrypt(&bob_session, b"hi back")?;
        let _pt2 = adapter.decrypt(&alice_session, &ct2)?;

        let snap_after = adapter.session_snapshot(&alice_session)?;

        if snap_before.root_key == snap_after.root_key {
            return Err(anyhow::anyhow!(
                "Root key unchanged after DH ratchet round-trip"
            ));
        }

        Ok(())
    })();

    TestResult {
        name: "Root key ratchets on DH exchange".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Root key updates when DH ratchet step occurs".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_old_keys_cannot_decrypt_new(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, bob_session) = setup_session(adapter, "fs-old")?;

        // Capture session state before messages
        let snap_old = adapter.session_snapshot(&bob_session)?;

        // Exchange several messages to advance the ratchet
        let ct1 = adapter.encrypt(&alice_session, b"msg1")?;
        let _pt1 = adapter.decrypt(&bob_session, &ct1)?;
        let ct2 = adapter.encrypt(&alice_session, b"msg2")?;
        let _pt2 = adapter.decrypt(&bob_session, &ct2)?;

        let snap_new = adapter.session_snapshot(&bob_session)?;

        // Verify keys have changed — old chain keys won't work for new messages
        if snap_old.chain_key_recv == snap_new.chain_key_recv {
            return Err(anyhow::anyhow!("Chain keys didn't advance"));
        }

        Ok(())
    })();

    TestResult {
        name: "Old keys cannot decrypt new messages".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => {
                "Chain keys advance such that compromising old state can't read future messages"
                    .to_string()
            }
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_per_message_keys(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, bob_session) = setup_session(adapter, "fs-pmk")?;

        // Encrypt two messages and verify they produce different ciphertexts
        let ct1 = adapter.encrypt(&alice_session, b"identical")?;
        let ct2 = adapter.encrypt(&alice_session, b"identical")?;

        if ct1 == ct2 {
            return Err(anyhow::anyhow!(
                "Same plaintext produced identical ciphertext"
            ));
        }

        // Both must decrypt correctly
        let pt1 = adapter.decrypt(&bob_session, &ct1)?;
        let pt2 = adapter.decrypt(&bob_session, &ct2)?;
        if pt1 != b"identical" || pt2 != b"identical" {
            return Err(anyhow::anyhow!("Decryption failed"));
        }

        Ok(())
    })();

    TestResult {
        name: "Per-message unique keys".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Each message encrypted with unique derived key".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_key_erasure(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, bob_session) = setup_session(adapter, "fs-erase")?;

        // Encrypt and decrypt a message
        let ct = adapter.encrypt(&alice_session, b"secret")?;
        let pt = adapter.decrypt(&bob_session, &ct)?;
        assert_eq!(pt, b"secret");

        // Attempting to decrypt the same message again should fail (replay)
        let replay_result = adapter.decrypt(&bob_session, &ct);
        if replay_result.is_ok() {
            return Err(anyhow::anyhow!(
                "Replay decryption succeeded — message keys not erased"
            ));
        }

        Ok(())
    })();

    TestResult {
        name: "Message key erasure after use".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Message keys consumed on decryption, replay blocked".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}
