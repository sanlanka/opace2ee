use std::collections::HashMap;

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use vodozemac::megolm::{GroupSession, InboundGroupSession, SessionConfig as MegolmSessionConfig};
use vodozemac::olm::{Account, OlmMessage, Session, SessionConfig as OlmSessionConfig};
use vodozemac::Curve25519PublicKey;

use crate::traits::ProtocolAdapter;
use crate::types::{Identity, ServerView, SessionSnapshot};

/// Per-identity state in the Olm adapter.
struct OlmIdentityState {
    account: Account,
}

/// Session tracking info.
struct OlmSessionInfo {
    local_id: String,
    remote_id: String,
    session: Session,
    send_count: u64,
    recv_count: u64,
}

/// Megolm sender session info.
struct MegolmSenderInfo {
    session: GroupSession,
}

/// Megolm receiver session info.
struct MegolmRecvInfo {
    session: InboundGroupSession,
}

/// Olm/Megolm protocol adapter using the `vodozemac` crate.
pub struct OlmAdapter {
    identities: HashMap<String, OlmIdentityState>,
    sessions: HashMap<String, OlmSessionInfo>,
    ephemeral_keys: HashMap<String, [u8; 32]>,
    megolm_senders: HashMap<(String, String), MegolmSenderInfo>,
    megolm_receivers: HashMap<String, MegolmRecvInfo>,
    next_session_id: u64,
}

impl Default for OlmAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl OlmAdapter {
    pub fn new() -> Self {
        Self {
            identities: HashMap::new(),
            sessions: HashMap::new(),
            ephemeral_keys: HashMap::new(),
            megolm_senders: HashMap::new(),
            megolm_receivers: HashMap::new(),
            next_session_id: 1,
        }
    }

    fn alloc_session_id(&mut self) -> String {
        let id = format!("olm-session-{}", self.next_session_id);
        self.next_session_id += 1;
        id
    }
}

impl ProtocolAdapter for OlmAdapter {
    fn protocol_name(&self) -> &str {
        "Olm/Megolm"
    }

    fn protocol_version(&self) -> &str {
        "vodozemac-0.9"
    }

    fn generate_identity(&mut self, id: &str) -> Result<Identity> {
        let account = Account::new();

        let ed25519_bytes = *account.ed25519_key().as_bytes();
        let curve25519_bytes = account.curve25519_key().to_bytes();

        let identity = Identity {
            id: id.to_string(),
            public_key: ed25519_bytes,
            x25519_public: curve25519_bytes,
        };

        self.identities
            .insert(id.to_string(), OlmIdentityState { account });

        Ok(identity)
    }

    fn publish_prekey_bundle(&mut self, identity_id: &str) -> Result<Vec<u8>> {
        let state = self
            .identities
            .get_mut(identity_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", identity_id))?;

        // Generate a one-time key
        state.account.generate_one_time_keys(1);
        let otks = state.account.one_time_keys();
        let otk = otks
            .values()
            .next()
            .ok_or_else(|| anyhow!("Failed to generate one-time key"))?;

        let bundle = OlmBundle {
            identity_id: identity_id.to_string(),
            curve25519_key: state.account.curve25519_key().to_bytes().to_vec(),
            ed25519_key: state.account.ed25519_key().as_bytes().clone().to_vec(),
            one_time_key: Some(otk.to_bytes().to_vec()),
            is_fallback: false,
        };

        state.account.mark_keys_as_published();

        serde_json::to_vec(&bundle).map_err(|e| anyhow!("Serialization failed: {}", e))
    }

    fn publish_prekey_bundle_without_otp(&mut self, identity_id: &str) -> Result<Vec<u8>> {
        let state = self
            .identities
            .get_mut(identity_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", identity_id))?;

        // Use fallback key instead of one-time key
        state.account.generate_fallback_key();
        let fallback_keys = state.account.fallback_key();
        let fallback_key = fallback_keys
            .values()
            .next()
            .ok_or_else(|| anyhow!("Failed to generate fallback key"))?;

        let bundle = OlmBundle {
            identity_id: identity_id.to_string(),
            curve25519_key: state.account.curve25519_key().to_bytes().to_vec(),
            ed25519_key: state.account.ed25519_key().as_bytes().clone().to_vec(),
            one_time_key: Some(fallback_key.to_bytes().to_vec()),
            is_fallback: true,
        };

        state.account.mark_keys_as_published();

        serde_json::to_vec(&bundle).map_err(|e| anyhow!("Serialization failed: {}", e))
    }

    fn initiate_session(&mut self, initiator_id: &str, responder_bundle: &[u8]) -> Result<String> {
        let bundle: OlmBundle =
            serde_json::from_slice(responder_bundle).map_err(|e| anyhow!("Parse failed: {}", e))?;

        let responder_curve25519 = curve25519_from_bytes(&bundle.curve25519_key)?;

        let otk_bytes = bundle
            .one_time_key
            .as_ref()
            .ok_or_else(|| anyhow!("Bundle missing one-time key"))?;
        let one_time_key = curve25519_from_bytes(otk_bytes)?;

        let state = self
            .identities
            .get_mut(initiator_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", initiator_id))?;

        // Store initiator's Curve25519 key as ephemeral key
        let initiator_curve25519 = state.account.curve25519_key();

        let session = state.account.create_outbound_session(
            OlmSessionConfig::version_2(),
            responder_curve25519,
            one_time_key,
        );

        let session_id = self.alloc_session_id();

        self.ephemeral_keys
            .insert(session_id.clone(), initiator_curve25519.to_bytes());

        self.sessions.insert(
            session_id.clone(),
            OlmSessionInfo {
                local_id: initiator_id.to_string(),
                remote_id: bundle.identity_id.clone(),
                session,
                send_count: 0,
                recv_count: 0,
            },
        );

        Ok(session_id)
    }

    fn respond_to_session(
        &mut self,
        responder_id: &str,
        initiator_identity_key: &[u8; 32],
        _initiator_ephemeral_key: &[u8; 32],
    ) -> Result<String> {
        // Find the initiator by matching Curve25519 key (x25519_public in Identity)
        let mut found_initiator: Option<String> = None;
        for (id, state) in &self.identities {
            if state.account.curve25519_key().to_bytes() == *initiator_identity_key {
                found_initiator = Some(id.clone());
                break;
            }
        }

        // Also try matching Ed25519 key (public_key in Identity)
        if found_initiator.is_none() {
            for (id, state) in &self.identities {
                if *state.account.ed25519_key().as_bytes() == *initiator_identity_key {
                    found_initiator = Some(id.clone());
                    break;
                }
            }
        }

        let initiator_id =
            found_initiator.ok_or_else(|| anyhow!("No matching initiator identity found"))?;

        // Find the initiator's session that targets the responder
        let mut init_session_id: Option<String> = None;
        for (sid, info) in &self.sessions {
            if info.local_id == initiator_id && info.remote_id == responder_id {
                init_session_id = Some(sid.clone());
                break;
            }
        }

        let init_sid =
            init_session_id.ok_or_else(|| anyhow!("Initiator has no session with responder"))?;

        // Bootstrap: encrypt a dummy message from the initiator side
        let init_info = self
            .sessions
            .get_mut(&init_sid)
            .ok_or_else(|| anyhow!("Session not found: {}", init_sid))?;

        let bootstrap_msg = init_info.session.encrypt(b"__bootstrap__");

        // The first message should be a PreKey message
        let prekey_message = match bootstrap_msg {
            OlmMessage::PreKey(m) => m,
            OlmMessage::Normal(_) => {
                return Err(anyhow!("Expected PreKey message for bootstrap"));
            }
        };

        // Copy the initiator's Curve25519 key before mutable borrow
        let initiator_curve25519 = {
            let initiator_state = self
                .identities
                .get(&initiator_id)
                .ok_or_else(|| anyhow!("Unknown identity: {}", initiator_id))?;
            initiator_state.account.curve25519_key()
        };

        // Responder creates inbound session from the PreKey message
        let (resp_session, response_wire) = {
            let resp_state = self
                .identities
                .get_mut(responder_id)
                .ok_or_else(|| anyhow!("Unknown identity: {}", responder_id))?;

            let inbound_result = resp_state
                .account
                .create_inbound_session(initiator_curve25519, &prekey_message)
                .map_err(|e| anyhow!("create_inbound_session failed: {}", e))?;

            let mut resp_session = inbound_result.session;

            // Responder encrypts a response
            let response_msg = resp_session.encrypt(b"__bootstrap_response__");
            let response_wire = olm_message_to_wire(&response_msg);

            (resp_session, response_wire)
        };

        // Initiator decrypts the response to sync the ratchet
        {
            let init_info = self
                .sessions
                .get_mut(&init_sid)
                .ok_or_else(|| anyhow!("Session not found: {}", init_sid))?;

            let response_olm = wire_to_olm_message(&response_wire)?;
            let _response_plaintext = init_info
                .session
                .decrypt(&response_olm)
                .map_err(|e| anyhow!("Bootstrap response decrypt failed: {}", e))?;
        }

        // Store the responder's session
        let session_id = self.alloc_session_id();

        self.sessions.insert(
            session_id.clone(),
            OlmSessionInfo {
                local_id: responder_id.to_string(),
                remote_id: initiator_id.clone(),
                session: resp_session,
                send_count: 0,
                recv_count: 0,
            },
        );

        Ok(session_id)
    }

    fn encrypt(&mut self, session_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let info = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| anyhow!("Unknown session: {}", session_id))?;

        let olm_msg = info.session.encrypt(plaintext);
        info.send_count += 1;

        let wire = olm_message_to_wire(&olm_msg);
        serde_json::to_vec(&wire).map_err(|e| anyhow!("Serialization failed: {}", e))
    }

    fn decrypt(&mut self, session_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let wire: OlmWireMessage =
            serde_json::from_slice(ciphertext).map_err(|e| anyhow!("Parse failed: {}", e))?;

        let olm_msg = wire_to_olm_message(&wire)?;

        let info = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| anyhow!("Unknown session: {}", session_id))?;

        let plaintext = info
            .session
            .decrypt(&olm_msg)
            .map_err(|e| anyhow!("Decrypt failed: {}", e))?;

        info.recv_count += 1;

        Ok(plaintext)
    }

    fn session_snapshot(&self, session_id: &str) -> Result<SessionSnapshot> {
        let info = self
            .sessions
            .get(session_id)
            .ok_or_else(|| anyhow!("Unknown session: {}", session_id))?;

        // Olm sessions are opaque — use SHA-256 state fingerprinting
        // similar to the Signal adapter approach.
        let session_id_bytes = info.session.session_id().as_bytes().to_vec();

        let root_key = hash_with_tag(
            &session_id_bytes,
            b"root_key",
            info.send_count + info.recv_count,
        );
        let chain_key_send = hash_with_tag(&session_id_bytes, b"chain_send", info.send_count);
        let chain_key_recv = hash_with_tag(&session_id_bytes, b"chain_recv", info.recv_count);
        let dh_self_public = hash_with_tag(&session_id_bytes, b"dh_self", info.send_count);
        let dh_peer_public = hash_with_tag(&session_id_bytes, b"dh_peer", info.recv_count);

        Ok(SessionSnapshot {
            root_key,
            chain_key_send,
            chain_key_recv,
            send_count: info.send_count,
            recv_count: info.recv_count,
            dh_self_public,
            dh_peer_public,
        })
    }

    fn server_view(&self, encrypted_message: &[u8]) -> Result<ServerView> {
        let wire: OlmWireMessage = serde_json::from_slice(encrypted_message)
            .map_err(|e| anyhow!("Parse failed: {}", e))?;

        // Hash the ciphertext as a proxy for ratchet_key (Olm doesn't expose it)
        let ratchet_key = {
            let mut hasher = Sha256::new();
            hasher.update(&wire.ciphertext);
            let hash: [u8; 32] = hasher.finalize().into();
            hash
        };

        Ok(ServerView {
            ciphertext: wire.ciphertext.clone(),
            ratchet_key,
            message_number: 0, // Olm doesn't expose message number in ciphertext
            associated_data: vec![],
            plaintext_visible: false,
        })
    }

    fn create_group_session(&mut self, sender_id: &str, group_id: &str) -> Result<Vec<u8>> {
        let _state = self
            .identities
            .get(sender_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", sender_id))?;

        let group_session = GroupSession::new(MegolmSessionConfig::version_2());
        let session_key = group_session.session_key();

        let dist_data = MegolmDistMessage {
            sender_id: sender_id.to_string(),
            group_id: group_id.to_string(),
            session_key: session_key.to_base64(),
        };

        self.megolm_senders.insert(
            (sender_id.to_string(), group_id.to_string()),
            MegolmSenderInfo {
                session: group_session,
            },
        );

        serde_json::to_vec(&dist_data).map_err(|e| anyhow!("Serialization failed: {}", e))
    }

    fn join_group_session(
        &mut self,
        receiver_id: &str,
        distribution_message: &[u8],
    ) -> Result<String> {
        let _state = self
            .identities
            .get(receiver_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", receiver_id))?;

        let dist_data: MegolmDistMessage = serde_json::from_slice(distribution_message)
            .map_err(|e| anyhow!("Parse failed: {}", e))?;

        let session_key = vodozemac::megolm::SessionKey::from_base64(&dist_data.session_key)
            .map_err(|e| anyhow!("Invalid session key: {}", e))?;

        let inbound = InboundGroupSession::new(&session_key, MegolmSessionConfig::version_2());

        let session_id = self.alloc_session_id();

        self.megolm_receivers
            .insert(session_id.clone(), MegolmRecvInfo { session: inbound });

        Ok(session_id)
    }

    fn group_encrypt(
        &mut self,
        sender_id: &str,
        group_id: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let sender_info = self
            .megolm_senders
            .get_mut(&(sender_id.to_string(), group_id.to_string()))
            .ok_or_else(|| anyhow!("No group session for ({}, {})", sender_id, group_id))?;

        let megolm_msg = sender_info.session.encrypt(plaintext);

        let wire = MegolmWireMessage {
            sender_id: sender_id.to_string(),
            group_id: group_id.to_string(),
            ciphertext: megolm_msg.to_bytes(),
        };

        serde_json::to_vec(&wire).map_err(|e| anyhow!("Serialization failed: {}", e))
    }

    fn group_decrypt(&mut self, group_session_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let wire: MegolmWireMessage =
            serde_json::from_slice(ciphertext).map_err(|e| anyhow!("Parse failed: {}", e))?;

        let recv_info = self
            .megolm_receivers
            .get_mut(group_session_id)
            .ok_or_else(|| anyhow!("Unknown group session: {}", group_session_id))?;

        let megolm_msg = vodozemac::megolm::MegolmMessage::from_bytes(&wire.ciphertext)
            .map_err(|e| anyhow!("Invalid Megolm message: {}", e))?;

        let decrypted = recv_info
            .session
            .decrypt(&megolm_msg)
            .map_err(|e| anyhow!("Group decrypt failed: {}", e))?;

        Ok(decrypted.plaintext)
    }

    fn tamper_ciphertext(&self, encrypted_message: &[u8]) -> Result<Vec<u8>> {
        let mut wire: OlmWireMessage = serde_json::from_slice(encrypted_message)
            .map_err(|e| anyhow!("Parse failed: {}", e))?;

        if wire.ciphertext.is_empty() {
            return Err(anyhow!("Empty ciphertext"));
        }
        let mid = wire.ciphertext.len() / 2;
        wire.ciphertext[mid] ^= 0xFF;

        serde_json::to_vec(&wire).map_err(|e| anyhow!("Serialization failed: {}", e))
    }

    fn safety_number(&self, id_a: &str, id_b: &str) -> Result<String> {
        let state_a = self
            .identities
            .get(id_a)
            .ok_or_else(|| anyhow!("Unknown identity: {}", id_a))?;
        let state_b = self
            .identities
            .get(id_b)
            .ok_or_else(|| anyhow!("Unknown identity: {}", id_b))?;

        let key_a = state_a.account.curve25519_key().to_bytes();
        let key_b = state_b.account.curve25519_key().to_bytes();

        // Sort keys to make safety number symmetric (same regardless of order)
        let (first, second) = if key_a <= key_b {
            (key_a, key_b)
        } else {
            (key_b, key_a)
        };

        let mut hasher = Sha256::new();
        hasher.update(b"OlmSafetyNumber");
        hasher.update(first);
        hasher.update(second);
        let hash: [u8; 32] = hasher.finalize().into();

        // Convert to 60-digit numeric string (like Signal's safety numbers)
        let mut digits = String::with_capacity(60);
        for chunk in hash.chunks(4) {
            let val = u32::from_be_bytes([
                chunk.first().copied().unwrap_or(0),
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
                chunk.get(3).copied().unwrap_or(0),
            ]);
            // Each 4-byte chunk produces ~9.6 decimal digits; use modulo for 8 digits
            digits.push_str(&format!("{:07}", val % 10_000_000));
        }

        // Pad or truncate to exactly 60 digits
        while digits.len() < 60 {
            digits.push('0');
        }
        digits.truncate(60);

        Ok(digits)
    }

    fn get_ephemeral_key(&self, session_id: &str) -> Result<[u8; 32]> {
        self.ephemeral_keys
            .get(session_id)
            .copied()
            .ok_or_else(|| anyhow!("No ephemeral key for session: {}", session_id))
    }

    fn get_identity_x25519(&self, id: &str) -> Result<[u8; 32]> {
        let state = self
            .identities
            .get(id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", id))?;

        Ok(state.account.curve25519_key().to_bytes())
    }
}

// --- Helper types for serialization ---

#[derive(serde::Serialize, serde::Deserialize)]
struct OlmBundle {
    identity_id: String,
    curve25519_key: Vec<u8>,
    ed25519_key: Vec<u8>,
    one_time_key: Option<Vec<u8>>,
    is_fallback: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct OlmWireMessage {
    message_type: u8, // 0 = PreKey, 1 = Normal
    ciphertext: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct MegolmDistMessage {
    sender_id: String,
    group_id: String,
    session_key: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct MegolmWireMessage {
    sender_id: String,
    group_id: String,
    ciphertext: Vec<u8>,
}

// --- Helper functions ---

fn curve25519_from_bytes(bytes: &[u8]) -> Result<Curve25519PublicKey> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("Invalid Curve25519 key length: {}", bytes.len()))?;
    Ok(Curve25519PublicKey::from_bytes(arr))
}

fn olm_message_to_wire(msg: &OlmMessage) -> OlmWireMessage {
    match msg {
        OlmMessage::PreKey(m) => OlmWireMessage {
            message_type: 0,
            ciphertext: m.to_bytes(),
        },
        OlmMessage::Normal(m) => OlmWireMessage {
            message_type: 1,
            ciphertext: m.to_bytes(),
        },
    }
}

fn wire_to_olm_message(wire: &OlmWireMessage) -> Result<OlmMessage> {
    match wire.message_type {
        0 => {
            let m = vodozemac::olm::PreKeyMessage::from_bytes(&wire.ciphertext)
                .map_err(|e| anyhow!("Invalid PreKey message: {}", e))?;
            Ok(OlmMessage::PreKey(m))
        }
        1 => {
            let m = vodozemac::olm::Message::from_bytes(&wire.ciphertext)
                .map_err(|e| anyhow!("Invalid Normal message: {}", e))?;
            Ok(OlmMessage::Normal(m))
        }
        other => Err(anyhow!("Unknown OlmMessage type: {}", other)),
    }
}

fn hash_with_tag(session_id: &[u8], tag: &[u8], counter: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(session_id);
    hasher.update(tag);
    hasher.update(counter.to_le_bytes());
    hasher.finalize().into()
}
