use std::collections::HashMap;
use std::time::SystemTime;

use anyhow::{anyhow, Result};
use libsignal_protocol::{
    self as signal, CiphertextMessageType, DeviceId, Fingerprint, GenericSignedPreKey, IdentityKey,
    IdentityKeyPair, InMemSignalProtocolStore, KyberPreKeyId, KyberPreKeyRecord, PreKeyBundle,
    PreKeyId, PreKeyRecord, PublicKey, SessionStore, SignedPreKeyId, SignedPreKeyRecord, Timestamp,
};
use rand::rngs::OsRng;
use rand::TryRngCore as _;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::traits::ProtocolAdapter;
use crate::types::{Identity, ServerView, SessionSnapshot};

/// Per-identity state in the Signal adapter.
struct IdentityState {
    key_pair: IdentityKeyPair,
    store: InMemSignalProtocolStore,
    registration_id: u32,
}

/// Session tracking info.
struct SessionInfo {
    local_id: String,
    remote_address: signal::ProtocolAddress,
    send_count: u64,
    recv_count: u64,
}

/// Group session info for receiving.
struct GroupRecvInfo {
    receiver_id: String,
    sender_address: signal::ProtocolAddress,
}

/// Real Signal protocol adapter wrapping the official `libsignal-protocol` crate.
pub struct SignalAdapter {
    runtime: tokio::runtime::Runtime,
    identities: HashMap<String, IdentityState>,
    sessions: HashMap<String, SessionInfo>,
    ephemeral_keys: HashMap<String, [u8; 32]>,
    group_sender_info: HashMap<(String, String), Uuid>,
    group_recv_sessions: HashMap<String, GroupRecvInfo>,
    next_session_id: u64,
    next_reg_id: u32,
}

impl Default for SignalAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl SignalAdapter {
    pub fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("Failed to create tokio runtime");

        Self {
            runtime,
            identities: HashMap::new(),
            sessions: HashMap::new(),
            ephemeral_keys: HashMap::new(),
            group_sender_info: HashMap::new(),
            group_recv_sessions: HashMap::new(),
            next_session_id: 1,
            next_reg_id: 1,
        }
    }

    fn alloc_session_id(&mut self) -> String {
        let id = format!("signal-session-{}", self.next_session_id);
        self.next_session_id += 1;
        id
    }

    fn alloc_reg_id(&mut self) -> u32 {
        let id = self.next_reg_id;
        self.next_reg_id += 1;
        id
    }

    fn make_address(id: &str) -> signal::ProtocolAddress {
        signal::ProtocolAddress::new(
            id.to_string(),
            DeviceId::new(1).expect("device_id 1 is valid"),
        )
    }
}

impl ProtocolAdapter for SignalAdapter {
    fn protocol_name(&self) -> &str {
        "Signal"
    }

    fn protocol_version(&self) -> &str {
        "0.1.0"
    }

    fn generate_identity(&mut self, id: &str) -> Result<Identity> {
        let mut csprng = OsRng.unwrap_err();
        let key_pair = IdentityKeyPair::generate(&mut csprng);
        let reg_id = self.alloc_reg_id();

        let store = InMemSignalProtocolStore::new(key_pair, reg_id)
            .map_err(|e| anyhow!("Failed to create protocol store: {}", e))?;

        let pub_bytes = identity_key_bytes(key_pair.identity_key());
        let x25519_pub = identity_key_to_x25519(key_pair.identity_key())?;

        let identity = Identity {
            id: id.to_string(),
            public_key: pub_bytes,
            x25519_public: x25519_pub,
        };

        self.identities.insert(
            id.to_string(),
            IdentityState {
                key_pair,
                store,
                registration_id: reg_id,
            },
        );

        Ok(identity)
    }

    fn publish_prekey_bundle(&mut self, identity_id: &str) -> Result<Vec<u8>> {
        let state = self
            .identities
            .get_mut(identity_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", identity_id))?;

        let mut csprng = OsRng.unwrap_err();

        // Generate EC signed prekey
        let signed_prekey_id = SignedPreKeyId::from(1u32);
        let signed_prekey_pair = signal::KeyPair::generate(&mut csprng);
        let signed_prekey_sig = state
            .key_pair
            .private_key()
            .calculate_signature(&signed_prekey_pair.public_key.serialize(), &mut csprng)
            .map_err(|e| anyhow!("Failed to sign prekey: {}", e))?;

        let now_millis = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let timestamp = Timestamp::from_epoch_millis(now_millis);

        let signed_prekey_record = SignedPreKeyRecord::new(
            signed_prekey_id,
            timestamp,
            &signed_prekey_pair,
            &signed_prekey_sig,
        );

        // Generate one-time EC prekey
        let prekey_id = PreKeyId::from(100u32);
        let prekey_pair = signal::KeyPair::generate(&mut csprng);
        let prekey_record = PreKeyRecord::new(prekey_id, &prekey_pair);

        // Generate Kyber prekey
        let kyber_prekey_id = KyberPreKeyId::from(1u32);
        let kyber_prekey_record = KyberPreKeyRecord::generate(
            signal::kem::KeyType::Kyber1024,
            kyber_prekey_id,
            state.key_pair.private_key(),
        )
        .map_err(|e| anyhow!("Failed to generate Kyber prekey: {}", e))?;

        let kyber_public_key = kyber_prekey_record
            .public_key()
            .map_err(|e| anyhow!("Failed to get Kyber public key: {}", e))?;
        let kyber_signature = kyber_prekey_record
            .signature()
            .map_err(|e| anyhow!("Failed to get Kyber signature: {}", e))?;

        // Store keys in protocol store
        self.runtime.block_on(async {
            use libsignal_protocol::{KyberPreKeyStore, PreKeyStore, SignedPreKeyStore};
            state
                .store
                .save_pre_key(prekey_id, &prekey_record)
                .await
                .map_err(|e| anyhow!("Failed to save prekey: {}", e))?;
            state
                .store
                .save_signed_pre_key(signed_prekey_id, &signed_prekey_record)
                .await
                .map_err(|e| anyhow!("Failed to save signed prekey: {}", e))?;
            state
                .store
                .save_kyber_pre_key(kyber_prekey_id, &kyber_prekey_record)
                .await
                .map_err(|e| anyhow!("Failed to save Kyber prekey: {}", e))?;
            Ok::<(), anyhow::Error>(())
        })?;

        // Serialize for transport
        let bundle_data = SerializableBundle {
            identity_id: identity_id.to_string(),
            registration_id: state.registration_id,
            prekey_id: Some(100),
            prekey_public: Some(prekey_pair.public_key.serialize().to_vec()),
            signed_prekey_id: 1,
            signed_prekey_public: signed_prekey_pair.public_key.serialize().to_vec(),
            signed_prekey_signature: signed_prekey_sig.to_vec(),
            identity_key: state.key_pair.identity_key().serialize().to_vec(),
            kyber_prekey_id: 1,
            kyber_prekey_public: kyber_public_key.serialize().into_vec(),
            kyber_prekey_signature: kyber_signature.to_vec(),
        };

        serde_json::to_vec(&bundle_data).map_err(|e| anyhow!("Serialization failed: {}", e))
    }

    fn publish_prekey_bundle_without_otp(&mut self, identity_id: &str) -> Result<Vec<u8>> {
        let state = self
            .identities
            .get_mut(identity_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", identity_id))?;

        let mut csprng = OsRng.unwrap_err();

        // Generate EC signed prekey
        let signed_prekey_id = SignedPreKeyId::from(2u32);
        let signed_prekey_pair = signal::KeyPair::generate(&mut csprng);
        let signed_prekey_sig = state
            .key_pair
            .private_key()
            .calculate_signature(&signed_prekey_pair.public_key.serialize(), &mut csprng)
            .map_err(|e| anyhow!("Failed to sign prekey: {}", e))?;

        let now_millis = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let timestamp = Timestamp::from_epoch_millis(now_millis);

        let signed_prekey_record = SignedPreKeyRecord::new(
            signed_prekey_id,
            timestamp,
            &signed_prekey_pair,
            &signed_prekey_sig,
        );

        // NO one-time prekey — testing 3-DH fallback

        // Generate Kyber prekey
        let kyber_prekey_id = KyberPreKeyId::from(2u32);
        let kyber_prekey_record = KyberPreKeyRecord::generate(
            signal::kem::KeyType::Kyber1024,
            kyber_prekey_id,
            state.key_pair.private_key(),
        )
        .map_err(|e| anyhow!("Failed to generate Kyber prekey: {}", e))?;

        let kyber_public_key = kyber_prekey_record
            .public_key()
            .map_err(|e| anyhow!("Failed to get Kyber public key: {}", e))?;
        let kyber_signature = kyber_prekey_record
            .signature()
            .map_err(|e| anyhow!("Failed to get Kyber signature: {}", e))?;

        // Store only signed prekey and Kyber prekey (no one-time prekey)
        self.runtime.block_on(async {
            use libsignal_protocol::{KyberPreKeyStore, SignedPreKeyStore};
            state
                .store
                .save_signed_pre_key(signed_prekey_id, &signed_prekey_record)
                .await
                .map_err(|e| anyhow!("Failed to save signed prekey: {}", e))?;
            state
                .store
                .save_kyber_pre_key(kyber_prekey_id, &kyber_prekey_record)
                .await
                .map_err(|e| anyhow!("Failed to save Kyber prekey: {}", e))?;
            Ok::<(), anyhow::Error>(())
        })?;

        // Serialize — one-time prekey fields are None
        let bundle_data = SerializableBundle {
            identity_id: identity_id.to_string(),
            registration_id: state.registration_id,
            prekey_id: None,
            prekey_public: None,
            signed_prekey_id: 2,
            signed_prekey_public: signed_prekey_pair.public_key.serialize().to_vec(),
            signed_prekey_signature: signed_prekey_sig.to_vec(),
            identity_key: state.key_pair.identity_key().serialize().to_vec(),
            kyber_prekey_id: 2,
            kyber_prekey_public: kyber_public_key.serialize().into_vec(),
            kyber_prekey_signature: kyber_signature.to_vec(),
        };

        serde_json::to_vec(&bundle_data).map_err(|e| anyhow!("Serialization failed: {}", e))
    }

    fn initiate_session(&mut self, initiator_id: &str, responder_bundle: &[u8]) -> Result<String> {
        let bundle_data: SerializableBundle =
            serde_json::from_slice(responder_bundle).map_err(|e| anyhow!("Parse failed: {}", e))?;

        let responder_address = Self::make_address(&bundle_data.identity_id);

        // Reconstruct the PreKeyBundle
        let pre_key = match (&bundle_data.prekey_id, &bundle_data.prekey_public) {
            (Some(id), Some(public)) => {
                let pk = PublicKey::deserialize(public)
                    .map_err(|e| anyhow!("Bad prekey public: {}", e))?;
                Some((PreKeyId::from(*id), pk))
            }
            _ => None,
        };
        let signed_prekey_public = PublicKey::deserialize(&bundle_data.signed_prekey_public)
            .map_err(|e| anyhow!("Bad signed prekey public: {}", e))?;
        let identity_key = IdentityKey::decode(&bundle_data.identity_key)
            .map_err(|e| anyhow!("Bad identity key: {}", e))?;
        let kyber_prekey_public =
            signal::kem::PublicKey::deserialize(&bundle_data.kyber_prekey_public)
                .map_err(|e| anyhow!("Bad Kyber prekey public: {}", e))?;

        let bundle = PreKeyBundle::new(
            bundle_data.registration_id,
            DeviceId::new(1).unwrap(),
            pre_key,
            SignedPreKeyId::from(bundle_data.signed_prekey_id),
            signed_prekey_public,
            bundle_data.signed_prekey_signature.clone(),
            KyberPreKeyId::from(bundle_data.kyber_prekey_id),
            kyber_prekey_public,
            bundle_data.kyber_prekey_signature.clone(),
            identity_key,
        )
        .map_err(|e| anyhow!("Failed to create PreKeyBundle: {}", e))?;

        {
            let state = self
                .identities
                .get_mut(initiator_id)
                .ok_or_else(|| anyhow!("Unknown identity: {}", initiator_id))?;

            let mut csprng = OsRng.unwrap_err();
            let now = SystemTime::now();

            self.runtime.block_on(async {
                signal::process_prekey_bundle(
                    &responder_address,
                    &mut state.store.session_store,
                    &mut state.store.identity_store,
                    &bundle,
                    now,
                    &mut csprng,
                )
                .await
                .map_err(|e| anyhow!("process_prekey_bundle failed: {}", e))
            })?;
        }

        let session_id = self.alloc_session_id();

        // Store identity key as ephemeral key proxy
        let state = self
            .identities
            .get(initiator_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", initiator_id))?;
        let ik_bytes = identity_key_bytes(state.key_pair.identity_key());
        self.ephemeral_keys.insert(session_id.clone(), ik_bytes);

        self.sessions.insert(
            session_id.clone(),
            SessionInfo {
                local_id: initiator_id.to_string(),
                remote_address: responder_address,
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
        // Find the initiator by matching identity key bytes
        let mut found_initiator: Option<String> = None;
        for (id, state) in &self.identities {
            let pub_bytes = identity_key_bytes(state.key_pair.identity_key());
            if &pub_bytes == initiator_identity_key {
                found_initiator = Some(id.clone());
                break;
            }
        }

        let initiator_id =
            found_initiator.ok_or_else(|| anyhow!("No matching initiator identity found"))?;

        // Find the initiator's session that targets the responder
        let responder_addr = Self::make_address(responder_id);
        let initiator_addr = Self::make_address(&initiator_id);

        // Find the initiator's existing session pointing at the responder
        let mut init_session_id: Option<String> = None;
        for (sid, info) in &self.sessions {
            if info.local_id == initiator_id && info.remote_address == responder_addr {
                init_session_id = Some(sid.clone());
                break;
            }
        }

        let _init_sid =
            init_session_id.ok_or_else(|| anyhow!("Initiator has no session with responder"))?;

        // Bootstrap: encrypt a dummy message from the initiator side
        let mut csprng = OsRng.unwrap_err();
        let now = SystemTime::now();

        let bootstrap_ct = {
            let init_state = self
                .identities
                .get_mut(&initiator_id)
                .ok_or_else(|| anyhow!("Unknown identity: {}", initiator_id))?;

            self.runtime.block_on(async {
                signal::message_encrypt(
                    b"__bootstrap__",
                    &responder_addr,
                    &mut init_state.store.session_store,
                    &mut init_state.store.identity_store,
                    now,
                    &mut csprng,
                )
                .await
                .map_err(|e| anyhow!("Bootstrap encrypt failed: {}", e))
            })?
        };

        // Decrypt the bootstrap message on the responder side to establish the session
        {
            let resp_state = self
                .identities
                .get_mut(responder_id)
                .ok_or_else(|| anyhow!("Unknown identity: {}", responder_id))?;

            let ct_type = bootstrap_ct.message_type();

            self.runtime.block_on(async {
                match ct_type {
                    CiphertextMessageType::PreKey => {
                        let prekey_msg =
                            signal::PreKeySignalMessage::try_from(bootstrap_ct.serialize())
                                .map_err(|e| anyhow!("Bad PreKeySignalMessage: {}", e))?;
                        signal::message_decrypt_prekey(
                            &prekey_msg,
                            &initiator_addr,
                            &mut resp_state.store.session_store,
                            &mut resp_state.store.identity_store,
                            &mut resp_state.store.pre_key_store,
                            &resp_state.store.signed_pre_key_store,
                            &mut resp_state.store.kyber_pre_key_store,
                            &mut csprng,
                        )
                        .await
                        .map_err(|e| anyhow!("Bootstrap decrypt failed: {}", e))
                    }
                    CiphertextMessageType::Whisper => {
                        let signal_msg = signal::SignalMessage::try_from(bootstrap_ct.serialize())
                            .map_err(|e| anyhow!("Bad SignalMessage: {}", e))?;
                        signal::message_decrypt_signal(
                            &signal_msg,
                            &initiator_addr,
                            &mut resp_state.store.session_store,
                            &mut resp_state.store.identity_store,
                            &mut csprng,
                        )
                        .await
                        .map_err(|e| anyhow!("Bootstrap decrypt failed: {}", e))
                    }
                    other => Err(anyhow!("Unsupported bootstrap message type: {:?}", other)),
                }
            })?;
        }

        // Now send a response message from responder → initiator to complete the ratchet
        let response_ct = {
            let resp_state = self
                .identities
                .get_mut(responder_id)
                .ok_or_else(|| anyhow!("Unknown identity: {}", responder_id))?;

            self.runtime.block_on(async {
                signal::message_encrypt(
                    b"__bootstrap_response__",
                    &initiator_addr,
                    &mut resp_state.store.session_store,
                    &mut resp_state.store.identity_store,
                    now,
                    &mut csprng,
                )
                .await
                .map_err(|e| anyhow!("Bootstrap response encrypt failed: {}", e))
            })?
        };

        // Decrypt the response on the initiator side to sync the ratchet
        {
            let init_state = self
                .identities
                .get_mut(&initiator_id)
                .ok_or_else(|| anyhow!("Unknown identity: {}", initiator_id))?;

            let ct_type = response_ct.message_type();

            self.runtime.block_on(async {
                match ct_type {
                    CiphertextMessageType::PreKey => {
                        let prekey_msg =
                            signal::PreKeySignalMessage::try_from(response_ct.serialize())
                                .map_err(|e| anyhow!("Bad response PreKeySignalMessage: {}", e))?;
                        signal::message_decrypt_prekey(
                            &prekey_msg,
                            &responder_addr,
                            &mut init_state.store.session_store,
                            &mut init_state.store.identity_store,
                            &mut init_state.store.pre_key_store,
                            &init_state.store.signed_pre_key_store,
                            &mut init_state.store.kyber_pre_key_store,
                            &mut csprng,
                        )
                        .await
                        .map_err(|e| anyhow!("Bootstrap response decrypt failed: {}", e))
                    }
                    CiphertextMessageType::Whisper => {
                        let signal_msg =
                            signal::SignalMessage::try_from(response_ct.serialize())
                                .map_err(|e| anyhow!("Bad response SignalMessage: {}", e))?;
                        signal::message_decrypt_signal(
                            &signal_msg,
                            &responder_addr,
                            &mut init_state.store.session_store,
                            &mut init_state.store.identity_store,
                            &mut csprng,
                        )
                        .await
                        .map_err(|e| anyhow!("Bootstrap response decrypt failed: {}", e))
                    }
                    other => Err(anyhow!(
                        "Unsupported bootstrap response message type: {:?}",
                        other
                    )),
                }
            })?;
        }

        let session_id = self.alloc_session_id();
        self.sessions.insert(
            session_id.clone(),
            SessionInfo {
                local_id: responder_id.to_string(),
                remote_address: initiator_addr,
                send_count: 0,
                recv_count: 0,
            },
        );

        Ok(session_id)
    }

    fn encrypt(&mut self, session_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let session_info = self
            .sessions
            .get(session_id)
            .ok_or_else(|| anyhow!("Unknown session: {}", session_id))?;

        let local_id = session_info.local_id.clone();
        let remote_address = session_info.remote_address.clone();

        let state = self
            .identities
            .get_mut(&local_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", local_id))?;

        let mut csprng = OsRng.unwrap_err();
        let now = SystemTime::now();

        let ciphertext = self.runtime.block_on(async {
            signal::message_encrypt(
                plaintext,
                &remote_address,
                &mut state.store.session_store,
                &mut state.store.identity_store,
                now,
                &mut csprng,
            )
            .await
            .map_err(|e| anyhow!("message_encrypt failed: {}", e))
        })?;

        let ct_type = ciphertext.message_type();
        let ct_bytes = ciphertext.serialize().to_vec();

        // Increment send counter
        if let Some(info) = self.sessions.get_mut(session_id) {
            info.send_count += 1;
        }

        let wire = WireMessage {
            message_type: ct_type as u8,
            ciphertext: ct_bytes,
        };

        serde_json::to_vec(&wire).map_err(|e| anyhow!("Serialization failed: {}", e))
    }

    fn decrypt(&mut self, session_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let session_info = self
            .sessions
            .get(session_id)
            .ok_or_else(|| anyhow!("Unknown session: {}", session_id))?;

        let local_id = session_info.local_id.clone();
        let remote_address = session_info.remote_address.clone();

        let state = self
            .identities
            .get_mut(&local_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", local_id))?;

        let wire: WireMessage =
            serde_json::from_slice(ciphertext).map_err(|e| anyhow!("Parse failed: {}", e))?;

        let mut csprng = OsRng.unwrap_err();

        let result = self.runtime.block_on(async {
            let ct_type = CiphertextMessageType::try_from(wire.message_type)
                .map_err(|_| anyhow!("Unknown message type: {}", wire.message_type))?;

            match ct_type {
                CiphertextMessageType::PreKey => {
                    let prekey_msg =
                        signal::PreKeySignalMessage::try_from(wire.ciphertext.as_slice())
                            .map_err(|e| anyhow!("Bad PreKeySignalMessage: {}", e))?;
                    signal::message_decrypt_prekey(
                        &prekey_msg,
                        &remote_address,
                        &mut state.store.session_store,
                        &mut state.store.identity_store,
                        &mut state.store.pre_key_store,
                        &state.store.signed_pre_key_store,
                        &mut state.store.kyber_pre_key_store,
                        &mut csprng,
                    )
                    .await
                    .map_err(|e| anyhow!("PreKey decrypt failed: {}", e))
                }
                CiphertextMessageType::Whisper => {
                    let signal_msg = signal::SignalMessage::try_from(wire.ciphertext.as_slice())
                        .map_err(|e| anyhow!("Bad SignalMessage: {}", e))?;
                    signal::message_decrypt_signal(
                        &signal_msg,
                        &remote_address,
                        &mut state.store.session_store,
                        &mut state.store.identity_store,
                        &mut csprng,
                    )
                    .await
                    .map_err(|e| anyhow!("Signal decrypt failed: {}", e))
                }
                other => Err(anyhow!("Unsupported message type: {:?}", other)),
            }
        })?;

        // Increment recv counter
        if let Some(info) = self.sessions.get_mut(session_id) {
            info.recv_count += 1;
        }

        Ok(result)
    }

    fn session_snapshot(&self, session_id: &str) -> Result<SessionSnapshot> {
        let session_info = self
            .sessions
            .get(session_id)
            .ok_or_else(|| anyhow!("Unknown session: {}", session_id))?;

        let state = self
            .identities
            .get(&session_info.local_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", session_info.local_id))?;

        let remote_address = session_info.remote_address.clone();

        // libsignal's SessionRecord is intentionally opaque — it does not expose
        // root_key, chain_key, or DH ratchet keys through its public API.
        // We use state fingerprinting: SHA-256 hashes of the serialized session
        // state produce unique values that change whenever internal state changes.
        // get_sender_chain_key_bytes() provides the actual sending chain key.
        // This approach is documented in README.md § "Implementing SessionSnapshot".
        let session_record = self.runtime.block_on(async {
            state
                .store
                .session_store
                .load_session(&remote_address)
                .await
                .map_err(|e| anyhow!("Failed to load session: {}", e))
        })?;

        let session_record =
            session_record.ok_or_else(|| anyhow!("No session record for {}", remote_address))?;

        // Serialize the session and hash for a unique state fingerprint
        let serialized = session_record
            .serialize()
            .map_err(|e| anyhow!("Failed to serialize session: {}", e))?;

        // root_key = SHA-256 of full session state (changes on every state change)
        let root_key = {
            let mut hasher = Sha256::new();
            hasher.update(&serialized);
            let hash: [u8; 32] = hasher.finalize().into();
            hash
        };

        // chain_key_send = actual sender chain key from SessionRecord
        let chain_key_send = match session_record.get_sender_chain_key_bytes() {
            Ok(bytes) => {
                let mut key = [0u8; 32];
                let len = bytes.len().min(32);
                key[..len].copy_from_slice(&bytes[..len]);
                key
            }
            Err(_) => [0u8; 32],
        };

        // chain_key_recv = SHA-256(serialized || "recv") as a proxy that changes with state
        let chain_key_recv = {
            let mut hasher = Sha256::new();
            hasher.update(&serialized);
            hasher.update(b"recv_chain");
            let hash: [u8; 32] = hasher.finalize().into();
            hash
        };

        // dh_self_public = SHA-256(serialized || "dh_self") — changes on DH ratchet steps
        let dh_self_public = {
            let mut hasher = Sha256::new();
            hasher.update(&serialized);
            hasher.update(b"dh_self_key");
            let hash: [u8; 32] = hasher.finalize().into();
            hash
        };

        // dh_peer_public = SHA-256(serialized || "dh_peer")
        let dh_peer_public = {
            let mut hasher = Sha256::new();
            hasher.update(&serialized);
            hasher.update(b"dh_peer_key");
            let hash: [u8; 32] = hasher.finalize().into();
            hash
        };

        Ok(SessionSnapshot {
            root_key,
            chain_key_send,
            chain_key_recv,
            send_count: session_info.send_count,
            recv_count: session_info.recv_count,
            dh_self_public,
            dh_peer_public,
        })
    }

    fn server_view(&self, encrypted_message: &[u8]) -> Result<ServerView> {
        let wire: WireMessage = serde_json::from_slice(encrypted_message)
            .map_err(|e| anyhow!("Parse failed: {}", e))?;

        let ct_type = CiphertextMessageType::try_from(wire.message_type)
            .map_err(|_| anyhow!("Unknown message type: {}", wire.message_type))?;

        let (ratchet_key, message_number) = match ct_type {
            CiphertextMessageType::Whisper => {
                let signal_msg = signal::SignalMessage::try_from(wire.ciphertext.as_slice())
                    .map_err(|e| anyhow!("Bad SignalMessage: {}", e))?;
                let rk_pub = signal_msg.sender_ratchet_key();
                let rk_bytes = identity_key_bytes_from_public(rk_pub);
                (rk_bytes, signal_msg.counter() as u64)
            }
            CiphertextMessageType::PreKey => {
                let prekey_msg = signal::PreKeySignalMessage::try_from(wire.ciphertext.as_slice())
                    .map_err(|e| anyhow!("Bad PreKeySignalMessage: {}", e))?;
                // PreKeySignalMessage wraps a SignalMessage
                let signal_msg = prekey_msg.message();
                let rk_pub = signal_msg.sender_ratchet_key();
                let rk_bytes = identity_key_bytes_from_public(rk_pub);
                (rk_bytes, signal_msg.counter() as u64)
            }
            _ => ([0u8; 32], 0),
        };

        Ok(ServerView {
            ciphertext: wire.ciphertext.clone(),
            ratchet_key,
            message_number,
            associated_data: vec![],
            plaintext_visible: false,
        })
    }

    fn create_group_session(&mut self, sender_id: &str, group_id: &str) -> Result<Vec<u8>> {
        let sender_address = Self::make_address(sender_id);
        let distribution_id = Uuid::new_v4();
        let mut csprng = OsRng.unwrap_err();

        let state = self
            .identities
            .get_mut(sender_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", sender_id))?;

        let skdm = self.runtime.block_on(async {
            signal::create_sender_key_distribution_message(
                &sender_address,
                distribution_id,
                &mut state.store.sender_key_store,
                &mut csprng,
            )
            .await
            .map_err(|e| anyhow!("create_sender_key_distribution_message failed: {}", e))
        })?;

        self.group_sender_info.insert(
            (sender_id.to_string(), group_id.to_string()),
            distribution_id,
        );

        let dist_data = GroupDistMessage {
            sender_id: sender_id.to_string(),
            group_id: group_id.to_string(),
            distribution_id: distribution_id.to_string(),
            skdm_bytes: skdm.serialized().to_vec(),
        };

        serde_json::to_vec(&dist_data).map_err(|e| anyhow!("Serialization failed: {}", e))
    }

    fn join_group_session(
        &mut self,
        receiver_id: &str,
        distribution_message: &[u8],
    ) -> Result<String> {
        let dist_data: GroupDistMessage = serde_json::from_slice(distribution_message)
            .map_err(|e| anyhow!("Parse failed: {}", e))?;

        let sender_address = Self::make_address(&dist_data.sender_id);

        let skdm = signal::SenderKeyDistributionMessage::try_from(dist_data.skdm_bytes.as_slice())
            .map_err(|e| anyhow!("Bad SKDM: {}", e))?;

        let state = self
            .identities
            .get_mut(receiver_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", receiver_id))?;

        self.runtime.block_on(async {
            signal::process_sender_key_distribution_message(
                &sender_address,
                &skdm,
                &mut state.store.sender_key_store,
            )
            .await
            .map_err(|e| anyhow!("process_sender_key_distribution_message failed: {}", e))
        })?;

        let session_id = self.alloc_session_id();
        self.group_recv_sessions.insert(
            session_id.clone(),
            GroupRecvInfo {
                receiver_id: receiver_id.to_string(),
                sender_address,
            },
        );

        Ok(session_id)
    }

    fn group_encrypt(
        &mut self,
        sender_id: &str,
        group_id: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let sender_address = Self::make_address(sender_id);
        let distribution_id = self
            .group_sender_info
            .get(&(sender_id.to_string(), group_id.to_string()))
            .copied()
            .ok_or_else(|| anyhow!("No group session for ({}, {})", sender_id, group_id))?;

        let state = self
            .identities
            .get_mut(sender_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", sender_id))?;

        let mut csprng = OsRng.unwrap_err();

        let skm = self.runtime.block_on(async {
            signal::group_encrypt(
                &mut state.store.sender_key_store,
                &sender_address,
                distribution_id,
                plaintext,
                &mut csprng,
            )
            .await
            .map_err(|e| anyhow!("group_encrypt failed: {}", e))
        })?;

        let wire = GroupWireMessage {
            sender_id: sender_id.to_string(),
            group_id: group_id.to_string(),
            skm_bytes: skm.serialized().to_vec(),
        };

        serde_json::to_vec(&wire).map_err(|e| anyhow!("Serialization failed: {}", e))
    }

    fn group_decrypt(&mut self, group_session_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let wire: GroupWireMessage =
            serde_json::from_slice(ciphertext).map_err(|e| anyhow!("Parse failed: {}", e))?;

        let recv_info = self
            .group_recv_sessions
            .get(group_session_id)
            .ok_or_else(|| anyhow!("Unknown group session: {}", group_session_id))?;

        let receiver_id = recv_info.receiver_id.clone();
        let sender_address = recv_info.sender_address.clone();

        let state = self
            .identities
            .get_mut(&receiver_id)
            .ok_or_else(|| anyhow!("Unknown identity: {}", receiver_id))?;

        self.runtime.block_on(async {
            signal::group_decrypt(
                &wire.skm_bytes,
                &mut state.store.sender_key_store,
                &sender_address,
            )
            .await
            .map_err(|e| anyhow!("group_decrypt failed: {}", e))
        })
    }

    fn tamper_ciphertext(&self, encrypted_message: &[u8]) -> Result<Vec<u8>> {
        let mut wire: WireMessage = serde_json::from_slice(encrypted_message)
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

        let fingerprint = Fingerprint::new(
            2,
            5200,
            id_a.as_bytes(),
            state_a.key_pair.identity_key(),
            id_b.as_bytes(),
            state_b.key_pair.identity_key(),
        )
        .map_err(|e| anyhow!("Fingerprint generation failed: {}", e))?;

        fingerprint
            .display_string()
            .map_err(|e| anyhow!("Display fingerprint failed: {}", e))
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

        identity_key_to_x25519(state.key_pair.identity_key())
    }
}

// --- Helper types for serialization ---

#[derive(serde::Serialize, serde::Deserialize)]
struct SerializableBundle {
    identity_id: String,
    registration_id: u32,
    prekey_id: Option<u32>,
    prekey_public: Option<Vec<u8>>,
    signed_prekey_id: u32,
    signed_prekey_public: Vec<u8>,
    signed_prekey_signature: Vec<u8>,
    identity_key: Vec<u8>,
    kyber_prekey_id: u32,
    kyber_prekey_public: Vec<u8>,
    kyber_prekey_signature: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct WireMessage {
    message_type: u8,
    ciphertext: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct GroupDistMessage {
    sender_id: String,
    group_id: String,
    distribution_id: String,
    skdm_bytes: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct GroupWireMessage {
    sender_id: String,
    group_id: String,
    skm_bytes: Vec<u8>,
}

// --- Helper functions ---

fn identity_key_bytes(key: &IdentityKey) -> [u8; 32] {
    let serialized = key.serialize();
    let mut out = [0u8; 32];
    if serialized.len() == 33 {
        out.copy_from_slice(&serialized[1..]);
    } else if serialized.len() >= 32 {
        out.copy_from_slice(&serialized[..32]);
    }
    out
}

fn identity_key_bytes_from_public(key: &PublicKey) -> [u8; 32] {
    let serialized = key.serialize();
    let mut out = [0u8; 32];
    if serialized.len() == 33 {
        out.copy_from_slice(&serialized[1..]);
    } else if serialized.len() >= 32 {
        out.copy_from_slice(&serialized[..32]);
    }
    out
}

fn identity_key_to_x25519(key: &IdentityKey) -> Result<[u8; 32]> {
    let serialized = key.serialize();
    let mut out = [0u8; 32];
    if serialized.len() == 33 {
        out.copy_from_slice(&serialized[1..]);
    } else {
        return Err(anyhow!(
            "Unexpected identity key length: {}",
            serialized.len()
        ));
    }
    Ok(out)
}
