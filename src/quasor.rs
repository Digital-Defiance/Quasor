use crate::sponge::Sponge;
use argon2::{self, Argon2};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

// Constants for the rekeying mechanism
const REKEY_INTERVAL: usize = 1024 * 1024; // Rekey every 1MB
const PARALLEL_THRESHOLD: usize = 1024 * 512; // Use parallel processing for SIV nonce on inputs > 512KB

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
    fn derive_nonce(&self, plaintext: &[u8], ad: &[u8]) -> [u8; 16] {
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

// Internal state for encryption, securely zeroized on drop
#[derive(ZeroizeOnDrop)]
struct EncryptState {
    sponge: Sponge,
}

impl EncryptState {
    fn new(key: &[u8; 32], nonce: &[u8; 16], ad: &[u8]) -> Self {
        let mut sponge = Sponge::new();
        sponge.absorb(key);
        sponge.absorb(nonce);
        sponge.absorb(ad);
        Self { sponge }
    }

    fn process(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut ciphertext = Vec::with_capacity(plaintext.len());
        let num_chunks = (plaintext.len() + REKEY_INTERVAL - 1) / REKEY_INTERVAL;

        for (i, p_chunk) in plaintext.chunks(REKEY_INTERVAL).enumerate() {
            for sub_chunk in p_chunk.chunks(32) {
                let keystream = self.sponge.squeeze(sub_chunk.len());
                let c_sub_chunk: Vec<u8> = sub_chunk
                    .iter()
                    .zip(keystream.iter())
                    .map(|(p, k)| p ^ k)
                    .collect();
                self.sponge.absorb(sub_chunk); // Absorb plaintext
                ciphertext.extend(&c_sub_chunk);
            }
            if i < num_chunks - 1 {
                let new_key = self.sponge.squeeze(32);
                self.sponge.absorb(&new_key);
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

    fn process(&mut self, ciphertext: &[u8]) -> Vec<u8> {
        let mut plaintext = Vec::with_capacity(ciphertext.len());
        let num_chunks = (ciphertext.len() + REKEY_INTERVAL - 1) / REKEY_INTERVAL;

        for (i, c_chunk) in ciphertext.chunks(REKEY_INTERVAL).enumerate() {
            for sub_chunk in c_chunk.chunks(32) {
                let keystream = self.sponge.squeeze(sub_chunk.len());
                let p_sub_chunk: Vec<u8> = sub_chunk
                    .iter()
                    .zip(keystream.iter())
                    .map(|(c, k)| c ^ k)
                    .collect();
                self.sponge.absorb(&p_sub_chunk); // Absorb plaintext
                plaintext.extend(&p_sub_chunk);
            }
            if i < num_chunks - 1 {
                let new_key = self.sponge.squeeze(32);
                self.sponge.absorb(&new_key);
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
