// src/lib.rs

mod quasor;
mod sponge;

// The public API is now based on the Quasor struct.
pub use quasor::{Error, Quasor};
