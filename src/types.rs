use serde::{Deserialize, Serialize};

/// Represents a protocol participant with public identity info.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    pub id: String,
    pub public_key: [u8; 32],
    pub x25519_public: [u8; 32],
}

/// A snapshot of a ratchet session's cryptographic state for inspection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub root_key: [u8; 32],
    pub chain_key_send: [u8; 32],
    pub chain_key_recv: [u8; 32],
    pub send_count: u64,
    pub recv_count: u64,
    pub dh_self_public: [u8; 32],
    pub dh_peer_public: [u8; 32],
}

/// What the server can see about a message (for server-trust tests).
#[derive(Debug, Clone)]
pub struct ServerView {
    pub ciphertext: Vec<u8>,
    pub ratchet_key: [u8; 32],
    pub message_number: u64,
    pub associated_data: Vec<u8>,
    pub plaintext_visible: bool,
}
