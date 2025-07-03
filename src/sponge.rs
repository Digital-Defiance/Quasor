// src/sponge.rs
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

pub struct Sponge {
    state: Shake256,
}

impl Sponge {
    pub fn new() -> Self {
        Self {
            state: Shake256::default(),
        }
    }

    pub fn absorb(&mut self, input: &[u8]) {
        self.state.update(input);
    }

    pub fn squeeze(&mut self, out_len: usize) -> Vec<u8> {
        let mut reader = self.state.clone().finalize_xof();
        let mut out = vec![0u8; out_len];
        reader.read(&mut out);
        out
    }
}

