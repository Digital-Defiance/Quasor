// src/quasor.rs

use crate::sponge::Sponge;
use blake3;

// Constants for the rekeying mechanism
const REKEY_INTERVAL: usize = 1024 * 1024; // Rekey every 1MB of data

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidTag,
}

/// Derives a nonce from the key and message content.
/// This provides nonce-misuse resistance.
fn derive_nonce(key: &[u8; 32], plaintext: &[u8], ad: &[u8]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(ad);
    hasher.update(plaintext);
    let mut output = [0u8; 16];
    let mut output_reader = hasher.finalize_xof();
    output_reader.fill(&mut output);
    output
}

/// Encrypts plaintext using a duplex sponge construction with rekeying.
pub fn encrypt(key: &[u8; 32], plaintext: &[u8], ad: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let nonce = derive_nonce(key, plaintext, ad);
    let mut current_key = *key;

    let mut sponge = Sponge::new();
    sponge.absorb(&current_key);
    sponge.absorb(&nonce);
    sponge.absorb(ad);

    let mut ciphertext = Vec::with_capacity(plaintext.len());
    for (i, p_chunk) in plaintext.chunks(REKEY_INTERVAL).enumerate() {
        for chunk in p_chunk.chunks(32) {
            let keystream = sponge.squeeze(chunk.len());
            let c_chunk: Vec<u8> = chunk
                .iter()
                .zip(keystream.iter())
                .map(|(p, k)| p ^ k)
                .collect();
            sponge.absorb(chunk); // Absorb plaintext
            ciphertext.extend(&c_chunk);
        }

        // Rekeying for forward secrecy
        if i < (plaintext.len() / REKEY_INTERVAL) {
            let mut new_key_bytes = [0u8; 32];
            let squeezed_key = sponge.squeeze(32);
            new_key_bytes.copy_from_slice(&squeezed_key);
            current_key = new_key_bytes;
            sponge.absorb(&current_key);
        }
    }

    let tag = sponge.squeeze(32);
    (ciphertext, tag, nonce.to_vec())
}

/// Decrypts ciphertext and verifies its integrity.
pub fn decrypt(
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext: &[u8],
    ad: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut current_key = *key;

    let mut sponge = Sponge::new();
    sponge.absorb(&current_key);
    sponge.absorb(nonce);
    sponge.absorb(ad);

    let mut plaintext = Vec::with_capacity(ciphertext.len());
    for (i, c_chunk) in ciphertext.chunks(REKEY_INTERVAL).enumerate() {
        for chunk in c_chunk.chunks(32) {
            let keystream = sponge.squeeze(chunk.len());
            let p_chunk: Vec<u8> = chunk
                .iter()
                .zip(keystream.iter())
                .map(|(c, k)| c ^ k)
                .collect();
            sponge.absorb(&p_chunk); // Absorb plaintext
            plaintext.extend(&p_chunk);
        }
        // Rekeying for forward secrecy
        if i < (ciphertext.len() / REKEY_INTERVAL) {
            let mut new_key_bytes = [0u8; 32];
            let squeezed_key = sponge.squeeze(32);
            new_key_bytes.copy_from_slice(&squeezed_key);
            current_key = new_key_bytes;
            sponge.absorb(&current_key);
        }
    }

    let expected_tag = sponge.squeeze(32);
    if tag
        .iter()
        .zip(expected_tag.iter())
        .filter(|(a, b)| a != b)
        .count()
        == 0
    {
        // Final check to ensure the derived nonce matches
        let derived_nonce = derive_nonce(key, &plaintext, ad);
        if derived_nonce
            .iter()
            .zip(nonce.iter())
            .filter(|(a, b)| a != b)
            .count()
            == 0
        {
            Ok(plaintext)
        } else {
            Err(Error::InvalidTag)
        }
    } else {
        Err(Error::InvalidTag)
    }
}
