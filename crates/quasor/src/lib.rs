// src/lib.rs
#![feature(portable_simd)]

pub mod builder;
mod constants;
mod keccak;
pub mod parallel;
mod quasor;
pub mod sponge;

// The public API is now based on the Quasor struct.
pub use builder::QuasorBuilder;
pub use quasor::{Error, Quasor};
