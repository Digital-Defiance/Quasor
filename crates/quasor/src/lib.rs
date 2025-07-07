// src/lib.rs

mod constants;
mod quasor;
mod sponge;

// The public API is now based on the Quasor struct.
pub use quasor::{Error, Quasor};
