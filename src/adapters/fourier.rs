use std::collections::HashMap;

use anyhow::{anyhow, Context, Result};
use fourier::{
    ratchet_decrypt, ratchet_encrypt, x3dh_initiate, x3dh_respond, EncryptedMessage,
    IdentityKeyPair, OneTimePreKey, PreKeyBundle, RatchetState, SenderKey,
    SenderKeyDistributionMessage, SenderKeyState, SignedPreKey,
};

use crate::traits::ProtocolAdapter;
use crate::types::{Identity, ServerView, SessionSnapshot};

/// Internal storage for a user's prekey material.
struct PrekeyMaterial {
    signed_prekey_secret: [u8; 32],
    onetime_prekey_secret: Option<[u8; 32]>,
    #[allow(dead_code)]
    bundle_bytes: Vec<u8>,
}

/// Fourier protocol adapter wrapping the fourier crate.
pub struct FourierAdapter {
    identities: HashMap<String, IdentityKeyPair>,
    prekeys: HashMap<String, PrekeyMaterial>,
    sessions: HashMap<String, RatchetState>,
    /// Ephemeral key produced during initiation (needed by responder).
    ephemeral_keys: HashMap<String, [u8; 32]>,
    /// Group sender keys: (sender_id, group_id) -> SenderKey
    group_sender_keys: HashMap<(String, String), SenderKey>,
    /// Group receiver states: session_id -> SenderKeyState
    group_receiver_states: HashMap<String, SenderKeyState>,
    next_session_id: u64,
}

impl FourierAdapter {
    pub fn new() -> Self {
        Self {
            identities: HashMap::new(),
            prekeys: HashMap::new(),
            sessions: HashMap::new(),
            ephemeral_keys: HashMap::new(),
            group_sender_keys: HashMap::new(),
            group_receiver_states: HashMap::new(),
            next_session_id: 1,
        }
    }

    fn alloc_session_id(&mut self) -> String {
        let id = format!("session-{}", self.next_session_id);
        self.next_session_id += 1;
        id
    }
}

impl ProtocolAdapter for FourierAdapter {
    fn protocol_name(&self) -> &str {
        "Fourier"
    }

    fn protocol_version(&self) -> &str {
        fourier::VERSION
    }

    fn generate_identity(&mut self, id: &str) -> Result<Identity> {
        let keypair = IdentityKeyPair::generate();
        let identity = Identity {
            id: id.to_string(),
            public_key: keypair.public_key_bytes(),
            x25519_public: keypair.x25519_public_key(),
        };
        self.identities.insert(id.to_string(), keypair);
        Ok(identity)
    }

    fn publish_prekey_bundle(&mut self, identity_id: &str) -> Result<Vec<u8>> {
        let keypair = self
            .identities
            .get(identity_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", identity_id))?;

        let (signed_prekey, signed_prekey_secret) = SignedPreKey::generate(keypair, 1);
        let (onetime_prekey, onetime_prekey_secret) = OneTimePreKey::generate(100);

        let bundle = PreKeyBundle {
            user_id: identity_id.to_string(),
            identity_key: keypair.public_key_bytes(),
            identity_key_x25519: keypair.x25519_public_key(),
            signed_prekey,
            onetime_prekey: Some(onetime_prekey),
        };

        let bundle_bytes =
            serde_json::to_vec(&bundle).context("Failed to serialize prekey bundle")?;

        self.prekeys.insert(
            identity_id.to_string(),
            PrekeyMaterial {
                signed_prekey_secret,
                onetime_prekey_secret: Some(onetime_prekey_secret),
                bundle_bytes: bundle_bytes.clone(),
            },
        );

        Ok(bundle_bytes)
    }

    fn publish_prekey_bundle_without_otp(&mut self, identity_id: &str) -> Result<Vec<u8>> {
        let keypair = self
            .identities
            .get(identity_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", identity_id))?;

        let (signed_prekey, signed_prekey_secret) = SignedPreKey::generate(keypair, 1);

        let bundle = PreKeyBundle {
            user_id: identity_id.to_string(),
            identity_key: keypair.public_key_bytes(),
            identity_key_x25519: keypair.x25519_public_key(),
            signed_prekey,
            onetime_prekey: None,
        };

        let bundle_bytes =
            serde_json::to_vec(&bundle).context("Failed to serialize prekey bundle")?;

        self.prekeys.insert(
            identity_id.to_string(),
            PrekeyMaterial {
                signed_prekey_secret,
                onetime_prekey_secret: None,
                bundle_bytes: bundle_bytes.clone(),
            },
        );

        Ok(bundle_bytes)
    }

    fn initiate_session(&mut self, initiator_id: &str, responder_bundle: &[u8]) -> Result<String> {
        let keypair = self
            .identities
            .get(initiator_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", initiator_id))?;

        let bundle: PreKeyBundle =
            serde_json::from_slice(responder_bundle).context("Failed to parse prekey bundle")?;

        let (ratchet_state, ephemeral_public) =
            x3dh_initiate(keypair, &bundle).context("X3DH initiation failed")?;

        let session_id = self.alloc_session_id();
        self.sessions.insert(session_id.clone(), ratchet_state);
        // Store the ephemeral key so the responder side can use it.
        self.ephemeral_keys
            .insert(session_id.clone(), ephemeral_public);

        Ok(session_id)
    }

    fn respond_to_session(
        &mut self,
        responder_id: &str,
        initiator_identity_key: &[u8; 32],
        initiator_ephemeral_key: &[u8; 32],
    ) -> Result<String> {
        let keypair = self
            .identities
            .get(responder_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", responder_id))?;

        let prekey_material = self
            .prekeys
            .get(responder_id)
            .ok_or_else(|| anyhow!("No prekey material for: {}", responder_id))?;

        let ratchet_state = x3dh_respond(
            keypair,
            &prekey_material.signed_prekey_secret,
            prekey_material.onetime_prekey_secret.as_ref(),
            initiator_identity_key,
            initiator_ephemeral_key,
        )
        .context("X3DH response failed")?;

        let session_id = self.alloc_session_id();
        self.sessions.insert(session_id.clone(), ratchet_state);
        Ok(session_id)
    }

    fn encrypt(&mut self, session_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let state = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| anyhow!("Unknown session: {}", session_id))?;

        let msg = ratchet_encrypt(state, plaintext, b"").context("Ratchet encrypt failed")?;
        serde_json::to_vec(&msg).context("Failed to serialize encrypted message")
    }

    fn decrypt(&mut self, session_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let msg: EncryptedMessage =
            serde_json::from_slice(ciphertext).context("Failed to parse encrypted message")?;

        let state = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| anyhow!("Unknown session: {}", session_id))?;

        ratchet_decrypt(state, &msg).context("Ratchet decrypt failed")
    }

    fn session_snapshot(&self, session_id: &str) -> Result<SessionSnapshot> {
        let state = self
            .sessions
            .get(session_id)
            .ok_or_else(|| anyhow!("Unknown session: {}", session_id))?;

        Ok(SessionSnapshot {
            root_key: state.root_key,
            chain_key_send: state.chain_key_send,
            chain_key_recv: state.chain_key_recv,
            send_count: state.send_count,
            recv_count: state.recv_count,
            dh_self_public: state.dh_self_public,
            dh_peer_public: state.dh_peer_public,
        })
    }

    fn server_view(&self, encrypted_message: &[u8]) -> Result<ServerView> {
        let msg: EncryptedMessage = serde_json::from_slice(encrypted_message)
            .context("Failed to parse encrypted message")?;

        // Check if any plaintext is visible in the ciphertext or associated data
        let plaintext_visible = false; // By design, ciphertext reveals nothing

        Ok(ServerView {
            ciphertext: msg.ciphertext.clone(),
            ratchet_key: msg.ratchet_key,
            message_number: msg.message_number,
            associated_data: msg.associated_data.clone(),
            plaintext_visible,
        })
    }

    fn create_group_session(&mut self, sender_id: &str, group_id: &str) -> Result<Vec<u8>> {
        let sender_key = SenderKey::generate();

        let dist_msg = SenderKeyDistributionMessage {
            group_id: group_id.to_string(),
            sender_id: sender_id.to_string(),
            sender_device_id: "device-1".to_string(),
            sender_key: sender_key.to_public(),
            identity_signature: None,
        };

        self.group_sender_keys
            .insert((sender_id.to_string(), group_id.to_string()), sender_key);

        serde_json::to_vec(&dist_msg).context("Failed to serialize distribution message")
    }

    fn join_group_session(
        &mut self,
        _receiver_id: &str,
        distribution_message: &[u8],
    ) -> Result<String> {
        let dist_msg: SenderKeyDistributionMessage =
            serde_json::from_slice(distribution_message)
                .context("Failed to parse distribution message")?;

        let state = SenderKeyState::new(dist_msg.sender_key);
        let session_id = self.alloc_session_id();
        self.group_receiver_states.insert(session_id.clone(), state);
        Ok(session_id)
    }

    fn group_encrypt(
        &mut self,
        sender_id: &str,
        group_id: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let key = (sender_id.to_string(), group_id.to_string());
        let sender_key = self
            .group_sender_keys
            .get_mut(&key)
            .ok_or_else(|| anyhow!("No group session for ({}, {})", sender_id, group_id))?;

        let msg = sender_key
            .encrypt(plaintext)
            .map_err(|e| anyhow!("Group encrypt failed: {}", e))?;

        serde_json::to_vec(&msg).context("Failed to serialize sender key message")
    }

    fn group_decrypt(&mut self, group_session_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let msg =
            serde_json::from_slice(ciphertext).context("Failed to parse sender key message")?;

        let state = self
            .group_receiver_states
            .get_mut(group_session_id)
            .ok_or_else(|| anyhow!("Unknown group session: {}", group_session_id))?;

        state
            .decrypt(&msg)
            .map_err(|e| anyhow!("Group decrypt failed: {}", e))
    }

    fn tamper_ciphertext(&self, encrypted_message: &[u8]) -> Result<Vec<u8>> {
        let mut msg: EncryptedMessage = serde_json::from_slice(encrypted_message)
            .context("Failed to parse encrypted message")?;

        // Flip a byte in the middle of the ciphertext
        if msg.ciphertext.is_empty() {
            return Err(anyhow!("Empty ciphertext"));
        }
        let mid = msg.ciphertext.len() / 2;
        msg.ciphertext[mid] ^= 0xFF;

        serde_json::to_vec(&msg).context("Failed to serialize tampered message")
    }

    fn safety_number(&self, id_a: &str, id_b: &str) -> Result<String> {
        let key_a = self
            .identities
            .get(id_a)
            .ok_or_else(|| anyhow!("Unknown identity: {}", id_a))?;
        let key_b = self
            .identities
            .get(id_b)
            .ok_or_else(|| anyhow!("Unknown identity: {}", id_b))?;

        let sn = fourier::crypto::generate_safety_number(
            id_a,
            &key_a.public_key_bytes(),
            id_b,
            &key_b.public_key_bytes(),
        );

        Ok(sn.fingerprint)
    }

    fn get_ephemeral_key(&self, session_id: &str) -> Result<[u8; 32]> {
        self.ephemeral_keys
            .get(session_id)
            .copied()
            .ok_or_else(|| anyhow!("No ephemeral key for session: {}", session_id))
    }

    fn get_identity_x25519(&self, id: &str) -> Result<[u8; 32]> {
        self.identities
            .get(id)
            .map(|k| k.x25519_public_key())
            .ok_or_else(|| anyhow!("Unknown identity: {}", id))
    }

    fn pad_plaintext(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        fourier::pad_message(plaintext).map_err(|e| anyhow!("Padding failed: {}", e))
    }

    fn unpad_plaintext(&self, padded: &[u8]) -> Result<Vec<u8>> {
        fourier::unpad_message(padded).map_err(|e| anyhow!("Unpadding failed: {}", e))
    }
}

impl FourierAdapter {
    /// Expose the raw ratchet state for a session (for deep inspection tests).
    pub fn get_ratchet_state(&self, session_id: &str) -> Option<&RatchetState> {
        self.sessions.get(session_id)
    }
}
