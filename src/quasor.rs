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

    let keystream = sponge.squeeze(plaintext.len());
    let ciphertext: Vec<u8> = plaintext.iter().zip(keystream.iter()).map(|(a, b)| a ^ b).collect();

    let mut mac = HmacSha512::new_from_slice(key).unwrap();
    mac.update(nonce);
    mac.update(ad);
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes()[..32].to_vec(); // 256-bit tag

    (ciphertext, tag)
}

pub fn decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    ad: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, Error> {
    // Recompute tag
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
    // DON'T absorb ciphertext here — we need the keystream BEFORE decrypting

    let keystream = sponge.squeeze(ciphertext.len());
    let plaintext: Vec<u8> = ciphertext
        .iter()
        .zip(keystream.iter())
        .map(|(a, b)| a ^ b)
        .collect();

    Ok(plaintext)
}

