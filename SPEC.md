# Quasor: A Sponge-Based AEAD Scheme

**Version 1.0**

## 1. Introduction and Goals

Quasor is an Authenticated Encryption with Associated Data (AEAD) scheme designed for high security and post-quantum resilience. It combines a sponge-based stream cipher for encryption with a dedicated HMAC for authentication.

The primary design goals are:

- **256-bit Security:** To provide a security level comparable to or exceeding AES-256 against all known classical and quantum attacks.
- **Post-Quantum Resistance:** To be designed with principles that are believed to offer better resistance to future quantum computers than traditional ciphers.
- **Simplicity and Composability:** To be constructed from well-understood, standardized cryptographic primitives, making it easier to analyze and implement correctly.
- **Authenticated Encryption:** To provide strong guarantees of both confidentiality (data cannot be read) and integrity (data cannot be tampered with silently).

## 2. Cryptographic Primitives

Quasor is a composition of the following standardized cryptographic functions:

- **Key Derivation Function (KDF):** **HKDF-SHA-512** (HMAC-based Key Derivation Function using SHA-512).
- **Sponge / Extendable-Output Function (XOF):** **SHAKE256** (from the SHA-3 family).
- **Message Authentication Code (MAC):** **HMAC-SHA-512**.

## 3. Parameters

| **Component**              | **Value**           | **Description**                                   |
| -------------------------- | ------------------- | ------------------------------------------------- |
| Master Key (`K`)           | 256 bits (32 bytes) | The primary secret key provided by the user.      |
| Nonce (`N`)                | 128 bits (16 bytes) | A number used once per message for a given key.   |
| Authentication Tag (`T`)   | 256 bits (32 bytes) | The output of the MAC, used to verify integrity.  |
| Derived Encryption Key     | 256 bits (32 bytes) | `K_enc`, derived from `K` for the sponge.         |
| Derived Authentication Key | 512 bits (64 bytes) | `K_auth`, derived from `K` for HMAC-SHA-512.      |
| Plaintext / Ciphertext     | Variable length     | The message to be encrypted or decrypted.         |
| Associated Data (`A`)      | Variable length     | Metadata that is authenticated but not encrypted. |
| Processing Block Size      | 256 bits (32 bytes) | Internal processing block size for clarity.       |

## 4. Key Derivation

To prevent key reuse across different cryptographic operations, Quasor uses HKDF-SHA-512 to derive dedicated keys for encryption and authentication from the master key `K`.

1. **Input:** A 256-bit master key `K`.

2. HKDF Extraction: The extract step of HKDF is performed using SHA-512 with the master key K as the Input Keying Material (IKM) and no salt.

   PRK = HKDF-Extract(salt=None, IKM=K)

3. **HKDF Expansion:** The `expand` step is used twice with distinct "info" parameters for domain separation:

   - The 256-bit encryption key K_enc is derived:

     K_enc = HKDF-Expand(PRK, info="quasor-encryption", L=32)

   - The 512-bit authentication key K_auth is derived:

     K_auth = HKDF-Expand(PRK, info="quasor-authentication", L=64)

4. **Output:** The derived keys `K_enc` and `K_auth`.

## 5. Encryption Process

**Inputs:**

- Master Key `K`
- Nonce `N`
- Plaintext `P`
- Associated Data `A`

**Procedure:**

1. Derive `K_enc` and `K_auth` from `K` as specified in Section 4.

2. Initialize a new SHAKE256 sponge instance.

3. Absorb Phase: Absorb the following data into the sponge in this exact order:

   a. The derived encryption key, K_enc.

   b. The nonce, N.

   c. The associated data, A.

4. Encryption Phase: Process the plaintext P in blocks P_1, P_2, ... P_n. For each block P_i:

   a. Squeeze: Squeeze a keystream block S_i from the sponge, with length(S_i) = length(P_i).

   b. XOR: Compute the ciphertext block C_i = P_i XOR S_i.

   c. Absorb: Absorb the original plaintext block P_i into the sponge.

5. Concatenate the ciphertext blocks `C_1, C_2, ... C_n` to form the final ciphertext `C`.

6. Authentication Phase: Compute the authentication tag T using HMAC-SHA-512 with K_auth as the key. The message to be authenticated is the concatenation of the following data in this exact order:

   T = HMAC-SHA-512(K_auth, N || A || C)

7. Truncate `T` to its first 256 bits (32 bytes).

**Outputs:**

- Ciphertext `C`
- Authentication Tag `T`

## 6. Decryption Process

**Inputs:**

- Master Key `K`
- Nonce `N`
- Ciphertext `C`
- Associated Data `A`
- Authentication Tag `T`

**Procedure:**

1. Derive `K_enc` and `K_auth` from `K` as specified in Section 4.

2. Authentication Phase: Compute an expected tag T' exactly as in the encryption process:

   T' = HMAC-SHA-512(K_auth, N || A || C)

3. Truncate `T'` to its first 256 bits (32 bytes).

4. **Verification:** Compare the received tag `T` with the computed tag `T'`. This comparison **MUST** be done in constant time to prevent timing attacks.

   - If `T` does not equal `T'`, **ABORT** immediately and return an authentication failure error. **DO NOT** proceed to the decryption phase.

5. Decryption Phase (only if tags match):

   a. Initialize a new SHAKE256 sponge instance.

   b. Absorb Phase: Absorb K_enc, N, and A in the same order as encryption.

   c. Process the ciphertext C in blocks C_1, C_2, ... C_n. For each block C_i:

   i. Squeeze: Squeeze a keystream block S_i from the sponge, with length(S_i) = length(C_i).

   ii. XOR: Compute the plaintext block P_i = C_i XOR S_i.

   iii. Absorb: Absorb the newly decrypted plaintext block P_i into the sponge.

6. Concatenate the plaintext blocks `P_1, P_2, ... P_n` to form the final plaintext `P`.

**Output:**

- Plaintext `P` (on success) or an authentication error.

## 7. Design Rationale

- **Sponge Construction:** The core of the cipher is a sponge, a flexible and well-analyzed construction. It allows for building a secure stream cipher from a cryptographic hash function (or permutation). This design is elegant and avoids the need for separate block cipher modes of operation.
- **Choice of Primitives:**
  - **SHAKE256:** As a member of the SHA-3 family, it is a modern, public, and thoroughly vetted standard. Its large internal state (1600 bits) provides a high security margin against structural attacks and is believed to offer better resistance to quantum search algorithms than ciphers with smaller states.
  - **HKDF-SHA-512:** Using a KDF is a critical security practice. It enforces **domain separation**, ensuring that the keys used for encryption and authentication are cryptographically independent. This prevents attacks where a weakness in one algorithm could compromise the key used in the other.
  - **HMAC-SHA-512:** This is a time-tested and trusted standard for message authentication. Using a different hash family (SHA-2) for authentication than for encryption (SHA-3) is a deliberate **"defense-in-depth"** choice. A future cryptographic break in one hash family would be unlikely to affect the other, preserving at least one of the cipher's security properties (confidentiality or integrity).
- **Encrypt-then-MAC:** The AEAD scheme follows the Encrypt-then-MAC paradigm. The authentication tag is computed over the final ciphertext. This is the most secure way to combine encryption and authentication, as it is provably resistant to a wide class of attacks that can affect other modes (like Encrypt-and-MAC or MAC-then-Encrypt).
- **Nonce Requirement:** The security of this stream cipher relies on the **strict requirement that the nonce `N` must never be reused for two different messages under the same key**. Nonce reuse would cause the same keystream to be generated, allowing an attacker to break the confidentiality of both messages. The responsibility for nonce management lies with the user of the cipher.
