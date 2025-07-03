**🌌 Quasor: Post-Quantum Authenticated Encryption with a Sponge-Based Cipher**

Quasor is an experimental symmetric encryption algorithm written in Rust that combines a SHAKE256-based sponge construction with HMAC-SHA512 authentication. Designed with post-quantum resistance in mind, it offers authenticated encryption suitable for future-resilient systems. Quasor prioritizes clarity, correctness, and cryptographic hygiene.

🔐 **Features:**

- 256-bit key, 128-bit nonce
- Authenticated encryption using HMAC-SHA512
- Sponge-based keystream using SHAKE256 (XOF)
- Designed for post-quantum resilience
- Written in safe, idiomatic Rust
- Unit tested and benchmarked with Criterion

⚠️ **Warning:** Quasor is a research-grade cipher. It has not been formally peer-reviewed or vetted by cryptographers. Use it for experimentation, education, or prototyping — not in production.

