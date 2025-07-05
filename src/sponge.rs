// src/sponge.rs
use tiny_keccak::{Hasher, Shake, Xof};
use zeroize::Zeroize;

#[derive(Clone)]
pub struct Sponge {
    // Reverted to private, as it's no longer needed by external tests
    state: Shake,
}

impl Sponge {
    pub fn new() -> Self {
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

// Manually implement Zeroize to securely clear the sponge's state.
// This allows ZeroizeOnDrop to work on structs that contain a Sponge.
impl Zeroize for Sponge {
    fn zeroize(&mut self) {
        // Overwrite the internal state with a fresh, empty one.
        self.state = Shake::v256();
    }
}