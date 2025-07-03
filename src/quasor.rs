// src/quasor.rs

use crate::sponge::Sponge;
use hmac::{Hmac, Mac};
use sha2::Sha512;

pub struct Quasor;

#[derive(Debug)]
pub enum Error {
    InvalidTag,
}

type HmacSha512 = Hmac<Sha512>;

/// Encrypts plaintext with key + nonce + optional associated data.
pub fn encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], ad: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut sponge = Sponge::new();
    sponge.absorb(key);
    sponge.absorb(nonce);
    sponge.absorb(ad);

    let mut ciphertext = Vec::with_capacity(plaintext.len());

    for chunk in plaintext.chunks(32) {
        // Corrected order of operations:
        // 1. Squeeze the keystream from the current sponge state.
        let keystream = sponge.squeeze(chunk.len());

        // 2. Create the ciphertext chunk by XORing the plaintext with the keystream.
        let ciphertext_chunk: Vec<u8> = chunk.iter().zip(keystream).map(|(p, k)| p ^ k).collect();

        // 3. Absorb the original plaintext chunk to update the sponge state for the next iteration.
        //    This now matches the order in the decrypt function.
        sponge.absorb(chunk);

        ciphertext.extend(ciphertext_chunk);
    }

    let mut mac = HmacSha512::new_from_slice(key).unwrap();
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
    let mut mac = HmacSha512::new_from_slice(key).unwrap();
    mac.update(nonce);
    mac.update(ad);
    mac.update(ciphertext);
    let expected = mac.finalize().into_bytes()[..32].to_vec();

    if expected != tag {
        return Err(Error::InvalidTag);
    }

    let mut sponge = Sponge::new();
    sponge.absorb(key);
    sponge.absorb(nonce);
    sponge.absorb(ad);

    let mut plaintext = Vec::with_capacity(ciphertext.len());

    for chunk in ciphertext.chunks(32) {
        let keystream = sponge.squeeze(chunk.len());
        let decrypted_chunk: Vec<u8> = chunk.iter().zip(keystream).map(|(a, b)| a ^ b).collect();
        sponge.absorb(&decrypted_chunk); // absorb decrypted
        plaintext.extend(decrypted_chunk);
    }

    Ok(plaintext)
}
