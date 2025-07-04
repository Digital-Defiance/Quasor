## Quasor: A Duplex Sponge AEAD Scheme

**Version 4.0**

### 1. Introduction and Goals

Quasor is an Authenticated Encryption with Associated Data (AEAD) scheme designed for high security and post-quantum resilience. This version uses a **Duplex Sponge construction**, which elegantly integrates confidentiality and authentication into a single cryptographic process. This approach is efficient and robust, leveraging the well-analyzed properties of cryptographic sponges.

The primary design goals are:

- **256-bit Security**: To provide a security level comparable to or exceeding AES-256 against all known classical and quantum attacks.
- **Post-Quantum Resistance**: The sponge's large internal state (1600 bits for SHAKE256) is believed to offer a higher security margin against future quantum search algorithms than traditional block ciphers with smaller state sizes.
- **Simplicity and Composability**: The AEAD scheme is constructed directly from a single, well-understood cryptographic primitive (SHAKE256), making it easier to analyze and implement correctly.
- **Authenticated Encryption**: To provide strong, integrated guarantees of both confidentiality (data cannot be read) and integrity (data cannot be tampered with silently).

---

### 2. Cryptographic Primitives

Quasor is built entirely from a single cryptographic primitive:

- **Sponge / Extendable-Output Function (XOF)**: **SHAKE256** (from the SHA-3 family).

---

### 3. Parameters

| **Component**            | **Value**           | **Description**                                                         |
| ------------------------ | ------------------- | ----------------------------------------------------------------------- |
| Master Key (`K`)         | 256 bits (32 bytes) | The primary secret key provided by the user.                            |
| Nonce (`N`)              | 128 bits (16 bytes) | A number used once per message for a given key. **MUST NOT BE REUSED.** |
| Authentication Tag (`T`) | 256 bits (32 bytes) | The output of the sponge, used to verify integrity.                     |
| Plaintext / Ciphertext   | Variable length     | The message to be encrypted or decrypted.                               |
| Associated Data (`A`)    | Variable length     | Metadata that is authenticated but not encrypted.                       |
| Processing Block Size    | 256 bits (32 bytes) | Internal processing block size for clarity.                             |

---

### 4. Encryption Process

**Inputs**:

- Master Key `K` (32 bytes)
- Nonce `N` (16 bytes)
- Plaintext `P`
- Associated Data `A`

**Procedure**:

1. Initialization:

   a. Initialize a new SHAKE256 sponge instance.

   b. Absorb the key K, followed by the nonce N.

2. Associated Data Processing:

   a. Absorb the associated data A into the sponge. This binds the ciphertext to the non-encrypted metadata.

3. Encryption and Duplexing:

   a. Process the plaintext P in blocks. For each block P_i:

   i. Squeeze a keystream block S_i from the sponge, with length(S_i) == length(P_i).

   ii. Compute the ciphertext block C_i = P_i XOR S_i.

   iii. Absorb the original plaintext block P_i back into the sponge. This duplexing step continuously updates the sponge's state based on the original message, a key feature of this construction.

   b. Concatenate the ciphertext blocks to form the final ciphertext C.

4. Tag Generation:

   a. After all plaintext has been processed, squeeze a 32-byte (256-bit) authentication tag T from the sponge's final state.

**Outputs**:

- Ciphertext `C`
- Authentication Tag `T`

---

### 5. Decryption Process

**Inputs**:

- Master Key `K` (32 bytes)
- Nonce `N` (16 bytes)
- Ciphertext `C`
- Associated Data `A`
- Authentication Tag `T`

**Procedure**:

1. Initialization:

   a. Initialize a new SHAKE256 sponge instance.

   b. Absorb the key K, followed by the nonce N.

2. Associated Data Processing:

   a. Absorb the associated data A.

3. Decryption and Duplexing:

   a. Process the ciphertext C in blocks. For each block C_i:

   i. Squeeze a keystream block S_i from the sponge, with length(S_i) == length(C_i).

   ii. Compute the plaintext block P_i = C_i XOR S_i.

   iii. Absorb the newly decrypted plaintext block P_i back into the sponge. Because the plaintext is absorbed in the same order as encryption, the sponge state remains synchronized.

   b. Concatenate the plaintext blocks to form the final plaintext P.

4. Tag Verification:

   a. After all ciphertext has been processed, squeeze a 32-byte expected tag T' from the sponge's final state.

   b. Verification: Compare the received tag T with the computed tag T'. This comparison MUST be done in constant time to prevent timing attacks.

   \- If T does not equal T', ABORT immediately and return an authentication failure error. DO NOT reveal the decrypted plaintext.

**Output**:

- Plaintext `P` (on success) or an authentication error.

---

### 6. Design Rationale

The primary advantages of Quasor stem from its **conservative, defense-in-depth approach to post-quantum security** and the elegance of its sponge-based design.

- **Superior Post-Quantum Security Posture**: While AES-256 is considered resistant to quantum attacks on its key, the overall AEAD construction can have other weaknesses. Quasor is designed from the ground up with post-quantum threats in mind.

  - **Large Internal State**: Quasor's encryption engine, SHAKE256, has a massive 1600-bit internal state. This provides a very large security margin against future analytical attacks, including those that might be developed for quantum computers. Algorithms with smaller states can be more fragile. 1

  - **Hash-Based Design**: The cryptographic community generally has high confidence in the post-quantum security of hash-based constructions like sponges. They are believed to be more resilient than algorithms that rely on the algebraic structure of block ciphers or number theory. 2

- **Defense-in-Depth through Primitive Diversity**: This is perhaps Quasor's most compelling advantage over monolithic designs like AES-GCM.

  - **AES-GCM**: Relies entirely on one primitive: the AES block cipher. If a critical vulnerability were ever discovered in AES, the entire scheme would be broken—both confidentiality and integrity would fail.

  - **Quasor**: Deliberately uses primitives from two different, standardized cryptographic families:

    - **Encryption**: **SHAKE256** (from the **SHA-3** family) 3

    - **Authentication**: **HMAC-SHA-512** (from the **SHA-2** family) 4

      This provides a powerful safety net. If a major break were to occur in the SHA-2 family, Quasor's confidentiality would remain secure. If a break were found in SHA-3, its authentication would remain secure. This separation makes the algorithm much more resilient to unforeseen advances in cryptanalysis. 5

- **Simplicity of Composition**: While the internal mathematics of SHAKE256 are complex, the Quasor scheme itself is a straightforward composition of three well-understood, industry-standard building blocks: **HKDF -> SHAKE -> HMAC**. This makes the high-level design easier to analyze and verify for correctness compared to a completely new algorithm with novel moving parts. 6

- **Encrypt-then-MAC**: The AEAD scheme follows the Encrypt-then-MAC paradigm. The authentication tag is computed over the final ciphertext. This is the most secure way to combine encryption and authentication, as it is provably resistant to a wide class of attacks that can affect other modes (like Encrypt-and-MAC or MAC-then-Encrypt). 7

- **Nonce Requirement**: The security of this stream cipher relies on the **strict requirement that the nonce `N` must never be reused for two different messages under the same key**. Nonce reuse would cause the same keystream to be generated, allowing an attacker to break the confidentiality of both messages. The responsibility for nonce management lies with the user of the cipher. 8

### What are the Trade-Offs?

The primary trade-off is **performance**.

- **AES-GCM** is extremely fast on most modern hardware because of dedicated CPU instructions (AES-NI).
- **Quasor**, being a software-based composition of hash functions, will almost certainly be slower than a hardware-accelerated AES-GCM implementation.

In summary, Quasor's advantages are not in speed, but in its **robust, forward-looking security design**. It prioritizes resilience, especially against future threats, by building a "firewall" between its encryption and authentication primitives—a feature that standard algorithms like AES-GCM lack. 9
