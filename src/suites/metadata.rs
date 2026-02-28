use crate::suites::{DimensionResult, TestResult};
use crate::traits::ProtocolAdapter;

/// Dimension 6: Metadata Protection (10%) — 5 tests
pub fn run(adapter: &mut dyn ProtocolAdapter) -> DimensionResult {
    let mut tests = Vec::new();

    tests.push(test_message_size_not_correlated(adapter));
    tests.push(test_no_sender_identity_in_message(adapter));
    tests.push(test_sealed_sender(adapter));
    tests.push(test_message_padding(adapter));
    tests.push(test_timing_metadata(adapter));

    let score = tests.iter().filter(|t| t.passed).count() as f64 * 2.0;

    DimensionResult {
        name: "Metadata Protection".to_string(),
        weight_percent: 10,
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

fn test_message_size_not_correlated(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, _) = setup_session(adapter, "md-size")?;

        let ct_short = adapter.encrypt(&alice_session, b"hi")?;
        let ct_long = adapter.encrypt(
            &alice_session,
            b"this is a significantly longer message that should produce different ciphertext size",
        )?;

        // Compare raw ciphertext sizes (protocol-agnostic).
        // If ciphertext lengths are identical, padding is present (pass).
        // If they differ, plaintext length leaks through ciphertext size (fail).
        if ct_short.len() == ct_long.len() {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "Ciphertext length correlates with plaintext length (no padding)"
            ))
        }
    })();

    TestResult {
        name: "Message size decorrelation".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Message padding prevents size-based content inference".to_string(),
            Err(e) => format!("Limitation: {}", e),
        },
    }
}

fn test_no_sender_identity_in_message(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let (alice_session, _) = setup_session(adapter, "md-sender")?;

        let ct = adapter.encrypt(&alice_session, b"test")?;
        let view = adapter.server_view(&ct)?;

        // Check that the sender's identity key isn't embedded in the message
        let alice_key = adapter.get_identity_x25519("md-sender-alice")?;

        // The ratchet_key is an ephemeral key, not the identity key
        if view.ratchet_key == alice_key {
            return Err(anyhow::anyhow!(
                "Identity key used as ratchet key — sender identity exposed"
            ));
        }

        Ok(())
    })();

    TestResult {
        name: "No sender identity in message".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Messages use ephemeral ratchet keys, not identity keys".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_sealed_sender(_adapter: &mut dyn ProtocolAdapter) -> TestResult {
    // Signal's sealed sender is a transport-level feature not present in the
    // base Double Ratchet protocol. The fourier crate implements the core
    // cryptographic protocol but not sealed sender.
    TestResult {
        name: "Sealed sender support".to_string(),
        passed: false,
        detail: "Sealed sender (hiding sender identity from server) not implemented in base \
                 protocol. This is a transport-layer extension."
            .to_string(),
    }
}

fn test_message_padding(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        // Test if the protocol provides message padding via the trait API.
        // Adapters that implement padding override pad_plaintext/unpad_plaintext.
        // The default implementation returns plaintext unchanged (no padding).
        let padded = adapter.pad_plaintext(b"short")?;

        // If padding is a no-op, the protocol doesn't provide padding
        if padded == b"short" {
            return Err(anyhow::anyhow!(
                "No message padding support in base protocol"
            ));
        }

        // Verify round-trip
        let unpadded = adapter.unpad_plaintext(&padded)?;
        if unpadded != b"short" {
            return Err(anyhow::anyhow!("Padding round-trip failed"));
        }

        // Verify padding normalizes sizes
        let p1 = adapter.pad_plaintext(b"a")?;
        let p2 = adapter.pad_plaintext(b"ab")?;
        if p1.len() != p2.len() {
            return Err(anyhow::anyhow!("Padding does not normalize message sizes"));
        }

        Ok(())
    })();

    TestResult {
        name: "Message padding available".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Message padding API available and normalizes sizes".to_string(),
            Err(e) => format!("Limitation: {}", e),
        },
    }
}

fn test_timing_metadata(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    // Timing metadata protection is a transport concern, not a cryptographic one.
    // The protocol itself doesn't add timing obfuscation.
    let _ = adapter;
    TestResult {
        name: "Timing metadata protection".to_string(),
        passed: false,
        detail: "No protocol-level timing obfuscation. Message timing is visible to the server."
            .to_string(),
    }
}
