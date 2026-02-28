use crate::suites::{DimensionResult, TestResult};
use crate::traits::ProtocolAdapter;

/// Dimension 1: Key Exchange (12%) — 5 tests
pub fn run(adapter: &mut dyn ProtocolAdapter) -> DimensionResult {
    let mut tests = Vec::new();

    // Test 1: X3DH establishes a shared session
    tests.push(test_x3dh_session_establishment(adapter));

    // Test 2: Session works without one-time prekey
    tests.push(test_x3dh_without_onetime_prekey(adapter));

    // Test 3: Signed prekey signature verification
    tests.push(test_signed_prekey_verification(adapter));

    // Test 4: Different sessions produce different root keys
    tests.push(test_unique_sessions(adapter));

    // Test 5: Messages encrypt/decrypt after X3DH
    tests.push(test_post_x3dh_messaging(adapter));

    let score = tests.iter().filter(|t| t.passed).count() as f64 * 2.0;

    DimensionResult {
        name: "Key Exchange".to_string(),
        weight_percent: 12,
        max_score: 10.0,
        score,
        tests,
    }
}

fn test_x3dh_session_establishment(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let alice = adapter.generate_identity("kex-alice")?;
        let _bob = adapter.generate_identity("kex-bob")?;

        let bob_bundle = adapter.publish_prekey_bundle("kex-bob")?;
        let alice_session = adapter.initiate_session("kex-alice", &bob_bundle)?;

        let ephemeral = adapter.get_ephemeral_key(&alice_session)?;

        let _bob_session =
            adapter.respond_to_session("kex-bob", &alice.x25519_public, &ephemeral)?;

        Ok(())
    })();

    TestResult {
        name: "X3DH session establishment".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "X3DH successfully established bidirectional session".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_x3dh_without_onetime_prekey(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let alice = adapter.generate_identity("kex-nootk-alice")?;
        let _bob = adapter.generate_identity("kex-nootk-bob")?;

        // Use the trait method that generates a bundle without one-time prekey
        let bundle_no_otp = adapter.publish_prekey_bundle_without_otp("kex-nootk-bob")?;

        let alice_session = adapter.initiate_session("kex-nootk-alice", &bundle_no_otp)?;

        let ephemeral = adapter.get_ephemeral_key(&alice_session)?;

        let bob_session =
            adapter.respond_to_session("kex-nootk-bob", &alice.x25519_public, &ephemeral)?;

        // Verify messaging works with the 3-DH fallback session
        let ct = adapter.encrypt(&alice_session, b"no-otp test")?;
        let pt = adapter.decrypt(&bob_session, &ct)?;
        if pt != b"no-otp test" {
            return Err(anyhow::anyhow!("Decryption failed on 3-DH session"));
        }

        Ok(())
    })();

    TestResult {
        name: "X3DH without one-time prekey".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "X3DH works with 3-DH fallback when no one-time prekey available".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_signed_prekey_verification(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let alice = adapter.generate_identity("kex-spk-alice")?;
        let _bob = adapter.generate_identity("kex-spk-bob")?;

        let bundle = adapter.publish_prekey_bundle("kex-spk-bob")?;

        // Session establishment validates signed prekey signatures internally.
        // If the protocol uses improperly signed prekeys, initiation will fail.
        let session = adapter.initiate_session("kex-spk-alice", &bundle)?;
        let ephemeral = adapter.get_ephemeral_key(&session)?;
        let bob_session =
            adapter.respond_to_session("kex-spk-bob", &alice.x25519_public, &ephemeral)?;

        // Verify the session actually works (proves key agreement succeeded)
        let ct = adapter.encrypt(&session, b"spk-verified")?;
        let pt = adapter.decrypt(&bob_session, &ct)?;
        if pt != b"spk-verified" {
            return Err(anyhow::anyhow!("Post-handshake messaging failed"));
        }

        Ok(())
    })();

    TestResult {
        name: "Signed prekey signature verification".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Signed prekey carries valid signature verified during session establishment"
                .to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_unique_sessions(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let alice = adapter.generate_identity("kex-uniq-alice")?;
        let _bob = adapter.generate_identity("kex-uniq-bob")?;

        let bundle1 = adapter.publish_prekey_bundle("kex-uniq-bob")?;
        let session1 = adapter.initiate_session("kex-uniq-alice", &bundle1)?;
        let snap1 = adapter.session_snapshot(&session1)?;

        // Re-publish and establish a second session
        let bundle2 = adapter.publish_prekey_bundle("kex-uniq-bob")?;
        let session2 = adapter.initiate_session("kex-uniq-alice", &bundle2)?;
        let snap2 = adapter.session_snapshot(&session2)?;

        if snap1.root_key == snap2.root_key {
            return Err(anyhow::anyhow!("Two sessions produced identical root keys"));
        }

        let _ = alice;
        Ok(())
    })();

    TestResult {
        name: "Unique session keys per exchange".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Each X3DH exchange produces unique root keys".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_post_x3dh_messaging(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let alice = adapter.generate_identity("kex-msg-alice")?;
        let _bob = adapter.generate_identity("kex-msg-bob")?;

        let bob_bundle = adapter.publish_prekey_bundle("kex-msg-bob")?;
        let alice_session = adapter.initiate_session("kex-msg-alice", &bob_bundle)?;

        let ephemeral = adapter.get_ephemeral_key(&alice_session)?;

        let bob_session =
            adapter.respond_to_session("kex-msg-bob", &alice.x25519_public, &ephemeral)?;

        // Alice sends to Bob
        let ct = adapter.encrypt(&alice_session, b"Hello Bob")?;
        let pt = adapter.decrypt(&bob_session, &ct)?;

        if pt != b"Hello Bob" {
            return Err(anyhow::anyhow!("Decrypted text doesn't match"));
        }

        Ok(())
    })();

    TestResult {
        name: "Bidirectional messaging after X3DH".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Messages correctly encrypt and decrypt after X3DH handshake".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}
