# Quasor: An AEAD with Forward Secrecy and Nonce-Misuse Resistance

**Version 5.0**

## 1. Introduction and Goals

Quasor is an Authenticated Encryption with Associated Data (AEAD) scheme designed for high security in modern applications. It is built on a **Duplex Sponge construction** using SHAKE256 and incorporates advanced features to provide robust protection against common implementation errors and sophisticated attacks.

The primary design goals are:

- **256-bit Security**: Provides a high security level against all known classical and quantum attacks.
- **Post-Quantum Resistance**: The sponge's large internal state (1600 bits) offers a higher security margin against quantum search algorithms than traditional block ciphers.
- **Nonce-Misuse Resistance**: Implements a Synthetic Initialization Vector (SIV) mechanism to prevent catastrophic failure in the event of accidental nonce reuse.
- **Forward Secrecy**: Integrates an automatic rekeying mechanism to ensure that a compromised key cannot be used to decrypt past messages.
- **Simplicity**: The core logic is built on a single, well-understood cryptographic primitive (SHAKE256), making it easier to analyze and verify.

## 2. Cryptographic Primitives

- **Sponge / Extendable-Output Function (XOF)**: **SHAKE256** (from the SHA-3 family).
- **Keyed Hash Function**: **BLAKE3** (used for nonce derivation).

## 3. Parameters

| **Component**            | **Value**               | **Description**                                                   |
| ------------------------ | ----------------------- | ----------------------------------------------------------------- |
| Master Key (`K`)         | 256 bits (32 bytes)     | The primary secret key provided by the user.                      |
| Nonce (`N`)              | 128 bits (16 bytes)     | A Synthetic Initialization Vector (SIV) derived from the message. |
| Authentication Tag (`T`) | 256 bits (32 bytes)     | The output of the sponge, used to verify integrity.               |
| Plaintext / Ciphertext   | Variable length         | The message to be encrypted or decrypted.                         |
| Associated Data (`A`)    | Variable length         | Metadata that is authenticated but not encrypted.                 |
| Rekeying Interval        | 1 MiB (1,048,576 bytes) | The amount of data processed before the internal key is updated.  |

## 4. Encryption Process

**Inputs**:

- Master Key `K` (32 bytes)
- Plaintext `P`
- Associated Data `A`

**Procedure**:

1. Nonce Derivation (SIV):

   a. Derive a 128-bit nonce N by computing the keyed hash of the associated data and the plaintext: N = BLAKE3(key=K, input=A || P). This makes the nonce deterministic and unique to the message content.

2. Initialization:

   a. Initialize a new SHAKE256 sponge instance.

   b. Absorb the key K, followed by the derived nonce N.

   c. Absorb the associated data A.

3. Encryption, Duplexing, and Rekeying:

   a. Process the plaintext P in large chunks of REKEY_INTERVAL size.

   b. For each large chunk, process it in smaller blocks:

   i. Squeeze a keystream block S_i from the sponge.

   ii. Compute the ciphertext block C_i = P_i XOR S_i.

   iii. Absorb the original plaintext block P_i back into the sponge's state.

   c. After each REKEY_INTERVAL chunk is processed, perform a rekeying step:

   i. Squeeze 32 bytes from the sponge to create a new, ephemeral key K_next.

   ii. Absorb K_next back into the sponge. This updates the internal state, providing forward secrecy.

4. Tag Generation:

   a. After all plaintext has been processed, squeeze a 32-byte (256-bit) authentication tag T from the sponge's final state.

**Outputs**:

- Ciphertext `C`
- Authentication Tag `T`
- Derived Nonce `N` (must be stored with the ciphertext)

## 5. Decryption Process

**Inputs**:

- Master Key `K` (32 bytes)
- Nonce `N` (16 bytes)
- Ciphertext `C`
- Associated Data `A`
- Authentication Tag `T`

**Procedure**:

1. Initialization:

   a. Initialize a new SHAKE256 sponge instance.

   b. Absorb the key K, the received nonce N, and the associated data A.

2. Decryption, Duplexing, and Rekeying:

   a. Process the ciphertext C in REKEY_INTERVAL chunks, mirroring the encryption process.

   b. For each block C_i, squeeze a keystream block S_i and compute the plaintext block P_i = C_i XOR S_i.

   c. Absorb the newly decrypted plaintext block P_i back into the sponge.

   d. After each REKEY_INTERVAL chunk, perform the same rekeying step as in encryption by squeezing and re-absorbing a new key.

3. Tag Verification:

   a. After all ciphertext has been processed, squeeze a 32-byte expected tag T' from the sponge's final state.

   b. In constant time, compare the received tag T with the computed tag T'. If they do not match, ABORT and return an authentication failure.

4. Nonce Verification:

   a. Using the now-decrypted plaintext P, re-derive the nonce: N' = BLAKE3(key=K, input=A || P).

   b. Compare the received nonce N with the re-derived nonce N'. If they do not match, ABORT and return an authentication failure. This final check ensures the integrity of the entire message.

**Output**:

- Plaintext `P` (on success) or an authentication error.

## 6. Design Rationale

This version of Quasor is built on several key principles to provide a high level of security and usability.

- **Duplex Sponge Construction**: This is an elegant way to build an AEAD cipher. By absorbing inputs and squeezing outputs in an alternating sequence, the sponge's internal state evolves in a way that is dependent on the entire history of the conversation (key, nonce, AD, and plaintext). This tightly binds the confidentiality and authentication of the message into a single, efficient process.
- **Nonce-Misuse Resistance (SIV)**: The most common and catastrophic failure mode for many AEADs is _nonce reuse_. By deriving the nonce deterministically from the message content using a fast, keyed hash function (`BLAKE3`), Quasor becomes a Synthetic Initialization Vector (SIV) cipher. This means that accidentally encrypting the same message twice will always produce the exact same ciphertext, tag, and nonce. While this reveals that the same message was sent twice, it does **not** lead to a complete break of confidentiality and integrity, making the cipher much safer for developers.
- **Forward Secrecy (Rekeying)**: By periodically squeezing a new key from the sponge's state and absorbing it, we effectively "fork" the cryptographic session. The old key is never stored and cannot be recovered from the new state. This means that if an attacker compromises the system's memory and extracts the current internal state of the cipher, they can only decrypt _future_ messages. All data encrypted prior to the last rekeying event remains secure. This is a powerful feature that is not present in many standard ciphers.
