# Quasor v6.0: Benchmark Analysis

**Date:** July 5, 2025

This document provides an analysis of the performance benchmarks for the Quasor AEAD scheme. The tests were conducted to measure the throughput of its core cryptographic operations and compare its performance against industry-standard ciphers.

The results confirm that Quasor's design choices, which prioritize security and robustness, have a predictable and intentional impact on performance.

## 1. AEAD Comparison

This test compares the encryption speed of Quasor against two widely used, hardware-accelerated AEADs: `AES-256-GCM` and `ChaCha20-Poly1305`.

| **Cipher**            | **Average Time (128KB)** | **Relative Speed** |
| --------------------- | ------------------------ | ------------------ |
| **Quasor**            | ~6.54 ms                 | 1x                 |
| **AES-256-GCM**       | ~0.17 ms                 | ~38x faster        |
| **ChaCha20-Poly1305** | ~0.17 ms                 | ~38x faster        |

### Analysis

Quasor is significantly slower than standard, hardware-accelerated ciphers. This is an expected and accepted trade-off. The performance difference is a direct result of Quasor's high-security features, which are not present in the other ciphers:

- **SIV Nonce Derivation:** Hashing the entire plaintext with BLAKE3 to prevent nonce-reuse issues.
- **Duplex Sponge Construction:** The sequential absorb/squeeze nature of the SHAKE256-based cipher.
- **Automatic Rekeying:** The periodic injection of new key material into the sponge state.

These features provide enhanced security guarantees at the cost of raw throughput.

## 2. Key Derivation (Argon2id)

This benchmark measures the time required to derive a master key from a password and salt.

| **Operation**       | **Average Time** |
| ------------------- | ---------------- |
| **`Quasor::new()`** | ~34.42 ms        |

### Analysis

The **~34 ms** key derivation time is a critical security feature. Argon2id is an intentionally slow, memory-hard function designed to make offline brute-force and dictionary attacks against a stolen password hash computationally infeasible. This one-time cost at initialization is essential for password-based encryption.

## 3. Encryption & Decryption Throughput

These tests measure the sustained throughput of Quasor for encrypting and decrypting messages of various sizes.

| **Operation**  | **Size** | **Average Throughput** |
| -------------- | -------- | ---------------------- |
| **Encryption** | 1 KB     | ~17.7 MiB/s            |
|                | 128 KB   | ~19.7 MiB/s            |
|                | 1 MB     | ~17.3 MiB/s            |
|                | 4 MB     | ~22.6 MiB/s            |
| **Decryption** | 1 KB     | ~27.5 MiB/s            |
|                | 128 KB   | ~29.9 MiB/s            |
|                | 1 MB     | ~25.1 MiB/s            |
|                | 4 MB     | ~31.2 MiB/s            |

### Analysis

- **Consistent Performance:** The throughput is relatively stable across different message sizes, averaging around **~20 MiB/s for encryption** and **~28 MiB/s for decryption**.
- **Decryption is Faster:** Decryption is consistently faster than encryption. This is because the decryption process does not need to re-calculate the SIV nonce from the plaintext; it only needs to verify it.
- **Rekeying Overhead:** The performance dip at the 1 MB mark for encryption is likely due to the overhead of the automatic rekeying mechanism, which triggers at that boundary.

## 4. Underlying Primitive Performance

These benchmarks measure the raw speed of the core cryptographic primitives used within Quasor.

| **Primitive** | **Operation** | **Average Throughput** |
| ------------- | ------------- | ---------------------- |
| **SHAKE256**  | Absorb 1KB    | ~332 MiB/s             |
| **BLAKE3**    | Hash 1MB      | ~2.61 GiB/s            |

### Analysis

The underlying primitives are exceptionally fast. BLAKE3, in particular, achieves multi-gigabyte-per-second speeds. The overall throughput of Quasor is lower because of the deliberate, security-focused way these primitives are combined in the duplex sponge construction, not because the primitives themselves are slow.

## Conclusion

The benchmark results validate that Quasor performs as designed. It successfully trades raw speed for advanced security features like nonce-misuse resistance, forward secrecy via rekeying, and memory-hard key derivation. While not as fast as hardware-accelerated ciphers, its performance is consistent and the overhead is directly attributable to its enhanced security posture.
