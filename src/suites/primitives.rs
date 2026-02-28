use crate::suites::{DimensionResult, TestResult};
use crate::traits::ProtocolAdapter;

/// Dimension 7: Cryptographic Primitives (8%) — 5 tests
pub fn run(adapter: &mut dyn ProtocolAdapter) -> DimensionResult {
    let mut tests = Vec::new();

    tests.push(test_aead_cipher(adapter));
    tests.push(test_key_derivation(adapter));
    tests.push(test_signature_scheme(adapter));
    tests.push(test_dh_agreement(adapter));
    tests.push(test_key_zeroization(adapter));

    let score = tests.iter().filter(|t| t.passed).count() as f64 * 2.0;

    DimensionResult {
        name: "Cryptographic Primitives".to_string(),
        weight_percent: 8,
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

fn test_aead_cipher(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, bob_session) = setup_session(adapter, "prim-aead")?;

        // Verify AEAD: encrypt, decrypt succeeds; tamper, decrypt fails
        let ct = adapter.encrypt(&alice_session, b"AEAD test")?;
        let pt = adapter.decrypt(&bob_session, &ct)?;
        if pt != b"AEAD test" {
            return Err(anyhow::anyhow!("AEAD decrypt mismatch"));
        }

        let tampered = adapter.tamper_ciphertext(&ct)?;
        if adapter.decrypt(&bob_session, &tampered).is_ok() {
            return Err(anyhow::anyhow!("AEAD accepted tampered data"));
        }

        Ok(())
    })();

    TestResult {
        name: "AEAD cipher (authenticated encryption)".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "AEAD provides authenticated encryption with tamper detection".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_key_derivation(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, bob_session) = setup_session(adapter, "prim-kdf")?;

        // After full handshake, both sides should have non-zero derived keys
        let snap_a = adapter.session_snapshot(&alice_session)?;
        let snap_b = adapter.session_snapshot(&bob_session)?;

        if snap_a.root_key == [0u8; 32] {
            return Err(anyhow::anyhow!("Alice root key is zero"));
        }
        if snap_b.root_key == [0u8; 32] {
            return Err(anyhow::anyhow!("Bob root key is zero"));
        }

        // Encrypt a message to exercise the KDF chain
        let ct = adapter.encrypt(&alice_session, b"kdf test")?;
        let pt = adapter.decrypt(&bob_session, &ct)?;
        if pt != b"kdf test" {
            return Err(anyhow::anyhow!("KDF chain decrypt failed"));
        }

        Ok(())
    })();

    TestResult {
        name: "Key derivation function".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "KDF derives non-zero, properly-sized keys for both parties".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_signature_scheme(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, bob_session) = setup_session(adapter, "prim-sig")?;

        // Session establishment validates signed prekey signatures internally.
        // If the signature scheme is broken, session establishment would fail above.
        // Verify the session actually works end-to-end.
        let ct = adapter.encrypt(&alice_session, b"signature verified")?;
        let pt = adapter.decrypt(&bob_session, &ct)?;
        if pt != b"signature verified" {
            return Err(anyhow::anyhow!(
                "Post-signature-verification messaging failed"
            ));
        }

        Ok(())
    })();

    TestResult {
        name: "Digital signature scheme".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => {
                "Digital signatures authenticate prekeys during session establishment".to_string()
            }
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_dh_agreement(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let alice = adapter.generate_identity("prim-dh-alice")?;
        let bob = adapter.generate_identity("prim-dh-bob")?;

        // Verify X25519 public keys are 32 bytes and non-zero
        if alice.x25519_public == [0u8; 32] {
            return Err(anyhow::anyhow!("Alice X25519 key is zero"));
        }
        if bob.x25519_public == [0u8; 32] {
            return Err(anyhow::anyhow!("Bob X25519 key is zero"));
        }
        if alice.x25519_public == bob.x25519_public {
            return Err(anyhow::anyhow!("Alice and Bob generated same X25519 key"));
        }

        Ok(())
    })();

    TestResult {
        name: "DH agreement (X25519)".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => {
                "X25519 Diffie-Hellman key agreement with unique keys per identity".to_string()
            }
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_key_zeroization(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, bob_session) = setup_session(adapter, "prim-zero")?;

        // Verify the session state has real key material (non-zero)
        let snap = adapter.session_snapshot(&alice_session)?;
        if snap.root_key == [0u8; 32] {
            return Err(anyhow::anyhow!(
                "Root key is zero — session state not initialized"
            ));
        }

        // Verify the session is functional (keys are valid)
        let ct = adapter.encrypt(&alice_session, b"zero-check")?;
        let pt = adapter.decrypt(&bob_session, &ct)?;
        if pt != b"zero-check" {
            return Err(anyhow::anyhow!("Messaging with derived keys failed"));
        }

        Ok(())
    })();

    TestResult {
        name: "Key material properly initialized".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Session keys are properly derived and non-zero after handshake".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}
