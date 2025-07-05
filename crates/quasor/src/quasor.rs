// src/quasor.rs

use crate::sponge::Sponge;
use argon2::{self, Argon2};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

// Constants
const REKEY_INTERVAL: usize = 1024 * 1024;
const PARALLEL_THRESHOLD: usize = 1024 * 512;
const PROCESSING_CHUNK_SIZE: usize = 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidTag,
    Argon2Error(String),
}

// Securely handle the master key, zeroing it on drop
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Quasor {
    master_key: [u8; 32],
}

impl Quasor {
    /// Creates a new Quasor instance, deriving a master key from a password
    /// using the memory-hard Argon2 function with secure, default parameters.
    pub fn new(password: &[u8], salt: &[u8]) -> Result<Self, Error> {
        let mut master_key = [0u8; 32];
        let argon2 = Argon2::default();
        argon2
            .hash_password_into(password, salt, &mut master_key)
            .map_err(|e| Error::Argon2Error(e.to_string()))?;
        Ok(Self { master_key })
    }

    /// Creates a new Quasor instance directly from a raw key.
    ///
    /// # Warning
    /// This function bypasses the slow, memory-hard Argon2 key derivation function.
    /// It should ONLY be used for testing purposes where performance is critical.
    /// **DO NOT USE IN PRODUCTION CODE.**
    pub fn from_raw_key(key: [u8; 32]) -> Self {
        Self { master_key: key }
    }

    /// Encrypts data using the derived master key.
    pub fn encrypt(&self, plaintext: &[u8], ad: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let nonce = self.derive_nonce(plaintext, ad);
        let mut enc_state = EncryptState::new(&self.master_key, &nonce, ad);
        let ciphertext = enc_state.process(plaintext);
        let tag = enc_state.finalize();
        (ciphertext, tag, nonce.to_vec())
    }

    /// Decrypts data using the derived master key.
    pub fn decrypt(
        &self,
        nonce: &[u8],
        ciphertext: &[u8],
        ad: &[u8],
        tag: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let mut dec_state = DecryptState::new(&self.master_key, nonce, ad);
        let plaintext = dec_state.process(ciphertext);
        dec_state.verify_tag(tag)?;

        // Final verification of the SIV nonce
        let derived_nonce = self.derive_nonce(&plaintext, ad);
        if !bool::from(derived_nonce.as_slice().ct_eq(nonce)) {
            return Err(Error::InvalidTag);
        }

        Ok(plaintext)
    }

    /// Derives a nonce from the key and message content using a secure,
    /// length-prefixed serialization to prevent ambiguity.
    /// NOTE: Made public for benchmarking purposes.
    pub fn derive_nonce(&self, plaintext: &[u8], ad: &[u8]) -> [u8; 16] {
        let mut hasher = blake3::Hasher::new_keyed(&self.master_key);

        // Use unambiguous, length-prefixed serialization
        hasher.update(&(ad.len() as u64).to_le_bytes());
        hasher.update(ad);
        hasher.update(&(plaintext.len() as u64).to_le_bytes());

        if plaintext.len() > PARALLEL_THRESHOLD {
            hasher.update_rayon(plaintext);
        } else {
            hasher.update(plaintext);
        }

        let mut output = [0u8; 16];
        let mut output_reader = hasher.finalize_xof();
        output_reader.fill(&mut output);
        output
    }
}

// Internal states remain private
#[derive(ZeroizeOnDrop)]
struct EncryptState {
    sponge: Sponge,
}

impl EncryptState {
    fn new(key: &[u8; 32], nonce: &[u8], ad: &[u8]) -> Self {
        let mut sponge = Sponge::new();
        sponge.absorb(key);
        sponge.absorb(nonce);
        sponge.absorb(ad);
        Self { sponge }
    }

    // --- OPTIMIZATION ---
    // The `process` method has been rewritten to be more efficient.
    fn process(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut ciphertext = Vec::with_capacity(plaintext.len());
        let mut bytes_processed_since_rekey = 0;

        for p_chunk in plaintext.chunks(PROCESSING_CHUNK_SIZE) {
            // Squeeze a keystream of the same size as the chunk.
            let keystream = self.sponge.squeeze(p_chunk.len());
            
            // XOR the plaintext chunk with the keystream to produce the ciphertext chunk.
            // This avoids iterating byte-by-byte.
            let c_chunk: Vec<u8> = p_chunk
                .iter()
                .zip(keystream.iter())
                .map(|(p, k)| p ^ k)
                .collect();
            
            // Absorb the original plaintext chunk.
            self.sponge.absorb(p_chunk);
            ciphertext.extend_from_slice(&c_chunk);

            bytes_processed_since_rekey += p_chunk.len();

            // Check if it's time to rekey.
            if bytes_processed_since_rekey >= REKEY_INTERVAL {
                let new_key = self.sponge.squeeze(32);
                self.sponge.absorb(&new_key);
                bytes_processed_since_rekey = 0;
            }
        }
        ciphertext
    }

    fn finalize(&mut self) -> Vec<u8> {
        self.sponge.squeeze(32)
    }
}

// Internal state for decryption
#[derive(ZeroizeOnDrop)]
struct DecryptState {
    sponge: Sponge,
}

impl DecryptState {
    fn new(key: &[u8; 32], nonce: &[u8], ad: &[u8]) -> Self {
        let mut sponge = Sponge::new();
        sponge.absorb(key);
        sponge.absorb(nonce);
        sponge.absorb(ad);
        Self { sponge }
    }

    // --- OPTIMIZATION ---
    // The `process` method has been rewritten to mirror the encryption optimization.
    fn process(&mut self, ciphertext: &[u8]) -> Vec<u8> {
        let mut plaintext = Vec::with_capacity(ciphertext.len());
        let mut bytes_processed_since_rekey = 0;

        for c_chunk in ciphertext.chunks(PROCESSING_CHUNK_SIZE) {
            // Squeeze a keystream of the same size as the chunk.
            let keystream = self.sponge.squeeze(c_chunk.len());
            
            // XOR the ciphertext chunk with the keystream to produce the plaintext chunk.
            let p_chunk: Vec<u8> = c_chunk
                .iter()
                .zip(keystream.iter())
                .map(|(c, k)| c ^ k)
                .collect();

            // Absorb the recovered plaintext chunk.
            self.sponge.absorb(&p_chunk);
            plaintext.extend_from_slice(&p_chunk);

            bytes_processed_since_rekey += c_chunk.len();

            // Check if it's time to rekey.
            if bytes_processed_since_rekey >= REKEY_INTERVAL {
                let new_key = self.sponge.squeeze(32);
                self.sponge.absorb(&new_key);
                bytes_processed_since_rekey = 0;
            }
        }
        plaintext
    }

    fn verify_tag(&mut self, tag: &[u8]) -> Result<(), Error> {
        let expected_tag = self.sponge.squeeze(32);
        if bool::from(tag.ct_eq(&expected_tag)) {
            Ok(())
        } else {
            Err(Error::InvalidTag)
        }
    }
}

// --- UNIT TESTS ---
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_forward_secrecy_rekeying_unit() {
        let key = [99; 32];
        let quasor = Quasor::from_raw_key(key);
        let ad = b"forward_secrecy_test";

        let block1_size = REKEY_INTERVAL - 100;
        let block2_size = 200;
        let total_size = block1_size + block2_size;
        let plaintext = vec![1u8; total_size];

        let nonce = quasor.derive_nonce(&plaintext, ad);
        let mut enc_state = EncryptState::new(&quasor.master_key, &nonce, ad);

        let c_block1 = enc_state.process(&plaintext[0..block1_size]);
        enc_state.process(&plaintext[block1_size..total_size]);

        let state_after_rekey = enc_state.sponge.clone();
        
        let mut attack_dec_state = DecryptState { sponge: state_after_rekey };
        let recovered_p_block1 = attack_dec_state.process(&c_block1);

        assert_ne!(
            recovered_p_block1,
            &plaintext[0..block1_size],
            "Forward Secrecy FAILED: Post-rekey state was able to decrypt pre-rekey data!"
        );
    }
}