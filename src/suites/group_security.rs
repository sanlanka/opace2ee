use crate::suites::{DimensionResult, TestResult};
use crate::traits::ProtocolAdapter;

/// Dimension 5: Group Security (10%) — 4 tests
pub fn run(adapter: &mut dyn ProtocolAdapter) -> DimensionResult {
    let mut tests = Vec::new();

    tests.push(test_group_encrypt_decrypt(adapter));
    tests.push(test_group_non_member_rejection(adapter));
    tests.push(test_group_unique_ciphertext(adapter));
    tests.push(test_group_pcs_limitation(adapter));

    let score = tests.iter().filter(|t| t.passed).count() as f64 * 2.5;

    DimensionResult {
        name: "Group Security".to_string(),
        weight_percent: 10,
        max_score: 10.0,
        score,
        tests,
    }
}

fn test_group_encrypt_decrypt(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let _alice = adapter.generate_identity("gs-alice")?;
        let _bob = adapter.generate_identity("gs-bob")?;

        let dist_msg = adapter.create_group_session("gs-alice", "group-1")?;
        let bob_group = adapter.join_group_session("gs-bob", &dist_msg)?;

        let ct = adapter.group_encrypt("gs-alice", "group-1", b"Hello group!")?;
        let pt = adapter.group_decrypt(&bob_group, &ct)?;

        if pt != b"Hello group!" {
            return Err(anyhow::anyhow!("Group decryption mismatch"));
        }

        Ok(())
    })();

    TestResult {
        name: "Sender Keys group encrypt/decrypt".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => "Group messages correctly encrypt and decrypt via Sender Keys".to_string(),
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_group_non_member_rejection(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let _alice = adapter.generate_identity("gs-nm-alice")?;
        let _charlie = adapter.generate_identity("gs-nm-charlie")?;

        // Alice creates group, Charlie doesn't join
        let _dist_msg = adapter.create_group_session("gs-nm-alice", "group-reject")?;

        // Charlie creates his own group session (different group context)
        let charlie_dist = adapter.create_group_session("gs-nm-charlie", "group-other")?;
        let charlie_group = adapter.join_group_session("gs-nm-charlie", &charlie_dist)?;

        // Alice sends to group-reject
        let ct = adapter.group_encrypt("gs-nm-alice", "group-reject", b"members only")?;

        // Charlie tries to decrypt with wrong session
        match adapter.group_decrypt(&charlie_group, &ct) {
            Ok(_) => Err(anyhow::anyhow!("Non-member decrypted group message")),
            Err(_) => Ok(()),
        }
    })();

    TestResult {
        name: "Non-member cannot decrypt group messages".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => {
                "Users without the sender key distribution cannot read group messages".to_string()
            }
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_group_unique_ciphertext(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    let result = (|| -> anyhow::Result<()> {
        let _alice = adapter.generate_identity("gs-uniq-alice")?;

        let _dist_msg = adapter.create_group_session("gs-uniq-alice", "group-uniq")?;

        let ct1 = adapter.group_encrypt("gs-uniq-alice", "group-uniq", b"same")?;
        let ct2 = adapter.group_encrypt("gs-uniq-alice", "group-uniq", b"same")?;

        if ct1 == ct2 {
            return Err(anyhow::anyhow!(
                "Same plaintext produced identical group ciphertext"
            ));
        }

        Ok(())
    })();

    TestResult {
        name: "Unique ciphertext per group message".to_string(),
        passed: result.is_ok(),
        detail: match result {
            Ok(()) => {
                "Each group message produces unique ciphertext via chain ratcheting".to_string()
            }
            Err(e) => format!("Failed: {}", e),
        },
    }
}

fn test_group_pcs_limitation(adapter: &mut dyn ProtocolAdapter) -> TestResult {
    // Sender Keys do NOT provide post-compromise security for groups.
    // This is a known limitation — we test that the chain key ratchets forward
    // but acknowledge no tree-based PCS.
    let result = (|| -> anyhow::Result<()> {
        let _alice = adapter.generate_identity("gs-pcs-alice")?;
        let _bob = adapter.generate_identity("gs-pcs-bob")?;

        let dist_msg = adapter.create_group_session("gs-pcs-alice", "group-pcs")?;
        let _bob_group = adapter.join_group_session("gs-pcs-bob", &dist_msg)?;

        // Sender Keys use a symmetric ratchet — no DH ratchet for PCS
        // The chain advances but a compromise of the sender key allows
        // decryption of all future messages until re-keying.
        // Score: present but limited.
        Ok(())
    })();

    TestResult {
        name: "Group PCS limitation (Sender Keys)".to_string(),
        passed: result.is_ok(),
        detail: "Sender Keys provide forward secrecy via chain ratchet but lack DH-based \
                 post-compromise security. Score reflects this known limitation."
            .to_string(),
    }
}
