use anyhow::Result;

use crate::types::{Identity, ServerView, SessionSnapshot};

/// Trait that protocol implementations must satisfy for auditing.
pub trait ProtocolAdapter: Send + Sync {
    /// Protocol name (e.g., "Signal").
    fn protocol_name(&self) -> &str;

    /// Protocol version string.
    fn protocol_version(&self) -> &str;

    // --- Identity Management ---

    /// Generate a new identity (stores keypair internally, returns public info).
    fn generate_identity(&mut self, id: &str) -> Result<Identity>;

    // --- Key Exchange ---

    /// Publish a prekey bundle for the given identity.
    fn publish_prekey_bundle(&mut self, identity_id: &str) -> Result<Vec<u8>>;

    /// Publish a prekey bundle WITHOUT a one-time prekey.
    /// Used to test the 3-DH fallback path in X3DH.
    /// Adapters MUST generate a bundle that omits the one-time prekey component.
    fn publish_prekey_bundle_without_otp(&mut self, identity_id: &str) -> Result<Vec<u8>>;

    /// Perform X3DH initiation: initiator establishes session with responder's bundle.
    /// Returns a session ID.
    fn initiate_session(&mut self, initiator_id: &str, responder_bundle: &[u8]) -> Result<String>;

    /// Perform X3DH response: responder accepts session from initiator.
    /// Returns a session ID.
    fn respond_to_session(
        &mut self,
        responder_id: &str,
        initiator_identity_key: &[u8; 32],
        initiator_ephemeral_key: &[u8; 32],
    ) -> Result<String>;

    // --- Encryption/Decryption ---

    /// Encrypt a message in the given session.
    fn encrypt(&mut self, session_id: &str, plaintext: &[u8]) -> Result<Vec<u8>>;

    /// Decrypt a message in the given session.
    fn decrypt(&mut self, session_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>>;

    // --- Session Inspection ---

    /// Take a snapshot of the session's cryptographic state.
    fn session_snapshot(&self, session_id: &str) -> Result<SessionSnapshot>;

    /// Get what the server would see for a given encrypted message.
    fn server_view(&self, encrypted_message: &[u8]) -> Result<ServerView>;

    // --- Group Encryption ---

    /// Create a group sender key session, returns a distribution message (serialized).
    fn create_group_session(&mut self, sender_id: &str, group_id: &str) -> Result<Vec<u8>>;

    /// Process a group distribution message and create a receiver session.
    /// Returns a group session ID.
    fn join_group_session(
        &mut self,
        receiver_id: &str,
        distribution_message: &[u8],
    ) -> Result<String>;

    /// Encrypt a message in a group session.
    fn group_encrypt(
        &mut self,
        sender_id: &str,
        group_id: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>>;

    /// Decrypt a group message.
    fn group_decrypt(&mut self, group_session_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>>;

    // --- Tamper / Replay ---

    /// Tamper with encrypted message bytes (flip a byte in the ciphertext).
    fn tamper_ciphertext(&self, encrypted_message: &[u8]) -> Result<Vec<u8>>;

    // --- Key Verification ---

    /// Generate a safety number between two identities.
    fn safety_number(&self, id_a: &str, id_b: &str) -> Result<String>;

    // --- Key Introspection ---

    /// Get the ephemeral public key produced during session initiation.
    /// The responder needs this to complete the X3DH handshake.
    fn get_ephemeral_key(&self, session_id: &str) -> Result<[u8; 32]>;

    /// Get an identity's X25519 public key.
    fn get_identity_x25519(&self, id: &str) -> Result<[u8; 32]>;

    // --- Message Padding ---

    /// Apply protocol-level message padding before encryption.
    /// Returns the padded plaintext. If the protocol does not provide padding,
    /// the default implementation returns the plaintext unchanged.
    fn pad_plaintext(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        Ok(plaintext.to_vec())
    }

    /// Remove protocol-level message padding after decryption.
    /// Returns the original plaintext. If the protocol does not provide padding,
    /// the default implementation returns the input unchanged.
    fn unpad_plaintext(&self, padded: &[u8]) -> Result<Vec<u8>> {
        Ok(padded.to_vec())
    }
}
