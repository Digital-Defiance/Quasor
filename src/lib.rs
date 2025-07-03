// src/lib.rs

mod sponge;
mod quasor;

pub use quasor::{Quasor, encrypt, decrypt, Error};

