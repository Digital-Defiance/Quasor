// src/lib.rs

mod quasor;
mod sponge;

// FIX: Removed the unnecessary 'Quasor' struct from the public API.
pub use quasor::{decrypt, encrypt, Error};
