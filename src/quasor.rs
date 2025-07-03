// src/quasor.rs

use crate::sponge::Sponge;
use hmac::{Hmac, Mac};
use sha2::Sha512;
use hkdf::Hkdf;

pub struct Quasor;

#[derive(Debug)]
pub enum Error {
    InvalidTag,
}

type HmacSha512 = Hmac<Sha512>;

// Helper function to perform key derivation
fn derive_keys(master_key: &[u8]) -> ([u8; 32], [u8; 64]) {
    let hk = Hkdf::<Sha512>::new(None, master_key);
    let mut enc_key = [0u8; 32];
    let mut auth_key = [0u8; 64]; // HMAC-SHA512 uses a 64-byte key

    hk.expand(b"quasor-encryption", &mut enc_key).expect("32-byte expansion is fine");
    hk.expand(b"quasor-authentication", &mut auth_key).expect("64-byte expansion is fine");
    
    (enc_key, auth_key)
}


/// Encrypts plaintext with key + nonce + optional associated data.
pub fn encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], ad: &[u8]) -> (Vec<u8>, Vec<u8>) {
    // 1. Derive separate keys for encryption and authentication
    let (enc_key, auth_key) = derive_keys(key);

    let mut sponge = Sponge::new();
    sponge.absorb(&enc_key); // Use the derived encryption key
    sponge.absorb(nonce);
    sponge.absorb(ad);

    let mut ciphertext = Vec::with_capacity(plaintext.len());

    for chunk in plaintext.chunks(32) {
        let keystream = sponge.squeeze(chunk.len());
        let ciphertext_chunk: Vec<u8> = chunk.iter().zip(keystream).map(|(p, k)| p ^ k).collect();
        sponge.absorb(chunk); 
        ciphertext.extend(ciphertext_chunk);
    }

    // 2. Use the derived authentication key for HMAC
    let mut mac = HmacSha512::new_from_slice(&auth_key).unwrap();
    mac.update(nonce);
    mac.update(ad);
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes()[..32].to_vec();

    (ciphertext, tag)
}

pub fn decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    ad: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, Error> {
    // 1. Derive keys in the exact same way
    let (enc_key, auth_key) = derive_keys(key);

    // 2. Use the derived authentication key to verify the tag
    let mut mac = HmacSha512::new_from_slice(&auth_key).unwrap();
    mac.update(nonce);
    mac.update(ad);
    mac.update(ciphertext);
    let expected = mac.finalize().into_bytes()[..32].to_vec();

    if expected != tag {
        return Err(Error::InvalidTag);
    }

    // 3. Use the derived encryption key for decryption
    let mut sponge = Sponge::new();
    sponge.absorb(&enc_key);
    sponge.absorb(nonce);
    sponge.absorb(ad);

    let mut plaintext = Vec::with_capacity(ciphertext.len());

    for chunk in ciphertext.chunks(32) {
        let keystream = sponge.squeeze(chunk.len());
        let decrypted_chunk: Vec<u8> = chunk.iter().zip(keystream).map(|(a, b)| a ^ b).collect();
        sponge.absorb(&decrypted_chunk);
        plaintext.extend(decrypted_chunk);
    }

    Ok(plaintext)
}