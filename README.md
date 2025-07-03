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

- The main advantages of Quasor stem from its **conservative, defense-in-depth approach to post-quantum security**.

  ### 1. Superior Post-Quantum Security Posture

  While AES-256 is considered resistant to quantum attacks on its key (due to the 256-bit key size), the overall AEAD construction can have other weaknesses. Quasor is designed from the ground up with post-quantum threats in mind.

  - **Large Internal State:** Quasor's encryption engine, SHAKE256, has a massive 1600-bit internal state. This provides a very large security margin against future analytical attacks, including those that might be developed for quantum computers. Algorithms with smaller states can be more fragile.
  - **Hash-Based Design:** The cryptographic community generally has high confidence in the post-quantum security of hash-based constructions like sponges. They are believed to be more resilient than algorithms that rely on the algebraic structure of block ciphers or number theory.

  ### 2. Defense-in-Depth through Primitive Diversity

  This is perhaps Quasor's most compelling and unique advantage over monolithic designs like AES-GCM.

  - **AES-GCM:** Relies entirely on one primitive: the AES block cipher. If a critical vulnerability were ever discovered in AES, the entire scheme would be broken—both confidentiality and integrity would fail.
  - **Quasor:** Deliberately uses primitives from two different, standardized cryptographic families:
    - **Encryption:** **SHAKE256** (from the **SHA-3** family)
    - **Authentication:** **HMAC-SHA-512** (from the **SHA-2** family)

  This provides a powerful safety net. If a major break were to occur in the SHA-2 family, Quasor's confidentiality would remain secure. If a break were found in SHA-3, its authentication would remain secure. This separation makes the algorithm much more resilient to unforeseen advances in cryptanalysis.

  ### 3. Simplicity of Composition

  While the internal mathematics of SHAKE256 are complex, the Quasor scheme itself is a straightforward composition of three well-understood, industry-standard building blocks: **HKDF -> SHAKE -> HMAC**. This makes the high-level design easier to analyze and verify for correctness compared to a completely new algorithm with novel moving parts.

  ### What are the Trade-Offs?

  The primary trade-off is **performance**.

  - **AES-GCM** is extremely fast on most modern hardware because of dedicated CPU instructions (AES-NI).
  - **Quasor**, being a software-based composition of hash functions, will almost certainly be slower than a hardware-accelerated AES-GCM implementation.

  In summary, Quasor's advantages are not in speed, but in its **robust, forward-looking security design**. It prioritizes resilience, especially against future threats, by building a "firewall" between its encryption and authentication primitives—a feature that standard algorithms like AES-GCM lack.
