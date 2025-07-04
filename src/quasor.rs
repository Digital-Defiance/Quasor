// src/quasor.rs

use crate::sponge::Sponge;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidTag,
}

/// Encrypts plaintext using a duplex sponge construction.
pub fn encrypt(
    key: &[u8; 32],
    nonce: &[u8; 16],
    plaintext: &[u8],
    ad: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mut sponge = Sponge::new();
    sponge.absorb(key);
    sponge.absorb(nonce);
    sponge.absorb(ad);

    let mut ciphertext = Vec::with_capacity(plaintext.len());
    for p_chunk in plaintext.chunks(32) {
        let keystream = sponge.squeeze(p_chunk.len());
        let c_chunk: Vec<u8> = p_chunk
            .iter()
            .zip(keystream.iter())
            .map(|(p, k)| p ^ k)
            .collect();
        sponge.absorb(p_chunk); // Absorb plaintext
        ciphertext.extend(&c_chunk);
    }

    let tag = sponge.squeeze(32);
    (ciphertext, tag)
}

/// Decrypts ciphertext and verifies its integrity.
pub fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; 16],
    ciphertext: &[u8],
    ad: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut sponge = Sponge::new();
    sponge.absorb(key);
    sponge.absorb(nonce);
    sponge.absorb(ad);

    let mut plaintext = Vec::with_capacity(ciphertext.len());
    for c_chunk in ciphertext.chunks(32) {
        let keystream = sponge.squeeze(c_chunk.len());
        let p_chunk: Vec<u8> = c_chunk
            .iter()
            .zip(keystream.iter())
            .map(|(c, k)| c ^ k)
            .collect();
        sponge.absorb(&p_chunk); // Absorb plaintext
        plaintext.extend(&p_chunk);
    }

    let expected_tag = sponge.squeeze(32);
    if tag
        .iter()
        .zip(expected_tag.iter())
        .filter(|(a, b)| a != b)
        .count()
        == 0
    {
        Ok(plaintext)
    } else {
        Err(Error::InvalidTag)
    }
}
