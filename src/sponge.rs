// src/sponge.rs
use tiny_keccak::{Hasher, Shake, Xof};

pub struct Sponge {
    state: Shake,
}

impl Sponge {
    pub fn new() -> Self {
        // SHAKE256 is specified for the sponge
        Self {
            state: Shake::v256(),
        }
    }

    pub fn absorb(&mut self, input: &[u8]) {
        self.state.update(input);
    }

    pub fn squeeze(&mut self, out_len: usize) -> Vec<u8> {
        let mut out = vec![0u8; out_len];
        self.state.squeeze(&mut out);
        out
    }
}
