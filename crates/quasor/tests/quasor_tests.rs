#[cfg(test)]
mod tests {
    use hex;
    use proptest::prelude::*;
    use proptest::test_runner::{Config, FileFailurePersistence};
    use quasor::Quasor;
    use rand::rngs::StdRng;
    use rand::{RngCore, SeedableRng}; // Import the hex crate

    const REKEY_INTERVAL: usize = 64 * 1024;

    // Configuration for proptest to silence warnings
    fn proptest_config() -> Config {
        Config {
            failure_persistence: Some(Box::new(FileFailurePersistence::Direct(
                "target/proptest-regressions.txt",
            ))),
            ..Config::default()
        }
    }

    fn make_vector(len: usize) -> Vec<u8> {
        let mut vec = vec![0u8; len];
        let mut i = 0;
        while i < len {
            vec[i] = (i % 256) as u8;
            i += 1;
        }
        vec
    }

    // --- Standard Correctness and Failure Tests ---

    #[test]
    fn test_encrypt_decrypt_success() {
        let quasor = Quasor::new(b"password", b"a_secure_salt").unwrap();
        let plaintext = b"Hello, post-quantum world!";
        let ad = b"extra data";

        let (ciphertext, tag, nonce) = quasor.encrypt(plaintext, ad);
        let result = quasor.decrypt(&nonce, &ciphertext, ad, &tag);

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), plaintext);
    }

    #[test]
    fn test_decrypt_fails_with_wrong_tag() {
        let quasor = Quasor::new(b"password", b"a_secure_salt").unwrap();
        let plaintext = b"Don't break me";
        let ad = b"headers";

        let (ciphertext, mut tag, nonce) = quasor.encrypt(plaintext, ad);
        tag[0] ^= 0xFF; // Corrupt the tag

        let result = quasor.decrypt(&nonce, &ciphertext, ad, &tag);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_fails_with_wrong_key() {
        let quasor1 = Quasor::new(b"password_one", b"some_salt").unwrap();
        let quasor2 = Quasor::new(b"password_two", b"some_salt").unwrap();
        let plaintext = b"secret message";
        let ad = b"metadata";

        let (ciphertext, tag, nonce) = quasor1.encrypt(plaintext, ad);
        // Attempt to decrypt with the wrong Quasor instance (and thus wrong key)
        let result = quasor2.decrypt(&nonce, &ciphertext, ad, &tag);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_fails_with_wrong_ad() {
        let quasor = Quasor::new(b"password", b"a_secure_salt").unwrap();
        let plaintext = b"some message";

        let (ciphertext, tag, nonce) = quasor.encrypt(plaintext, b"ad_one");
        // Attempt to decrypt with different associated data
        let result = quasor.decrypt(&nonce, &ciphertext, b"ad_two", &tag);
        assert!(result.is_err());
    }

    #[test]
    fn test_bit_flip_ciphertext_triggers_tag_failure() {
        let quasor = Quasor::new(b"bitflip_password", b"bitflip_salt_long").unwrap();
        let msg = b"flip test message";
        let ad = b"flip-meta";

        let (mut ct, tag, nonce) = quasor.encrypt(msg, ad);
        if !ct.is_empty() {
            ct[0] ^= 0xFF;
        }

        let result = quasor.decrypt(&nonce, &ct, ad, &tag);
        assert!(result.is_err(), "Bit-flipped ciphertext should not decrypt");
    }

    #[test]
    fn test_empty_plaintext_and_ad() {
        let quasor = Quasor::new(b"empty_password", b"empty_salt_is_long").unwrap();
        let plaintext = b"";
        let ad = b"";

        let (ct, tag, nonce) = quasor.encrypt(plaintext, ad);
        assert_eq!(ct.len(), 0, "Ciphertext should be empty");
        assert_eq!(tag.len(), 32, "Tag should be 256-bit");

        let result = quasor.decrypt(&nonce, &ct, ad, &tag);
        assert!(result.is_ok(), "Decryption of empty message failed");
        assert_eq!(result.unwrap(), plaintext);
    }

    // --- SIV Mechanism Tests ---

    #[test]
    fn test_siv_nonce_is_deterministic() {
        let quasor = Quasor::new(b"deterministic_pass", b"deterministic_salt").unwrap();
        let plaintext = b"The same input must always produce the same nonce.";
        let ad = b"Associated Data";

        let (_, _, nonce1) = quasor.encrypt(plaintext, ad);
        let (_, _, nonce2) = quasor.encrypt(plaintext, ad);

        assert_eq!(nonce1, nonce2, "SIV nonce generation is not deterministic");
    }

    #[test]
    fn test_siv_nonce_changes_with_plaintext() {
        let quasor = Quasor::new(b"siv_pt_password", b"siv_pt_salt_is_long").unwrap();
        let ad = b"Associated Data";

        let (_, _, nonce1) = quasor.encrypt(b"Plaintext 1", ad);
        let (_, _, nonce2) = quasor.encrypt(b"Plaintext 2", ad);

        assert_ne!(
            nonce1, nonce2,
            "Nonce should change with different plaintext"
        );
    }

    #[test]
    fn test_siv_nonce_changes_with_ad() {
        let quasor = Quasor::new(b"siv_ad_password", b"siv_ad_salt_is_long").unwrap();
        let plaintext = b"A constant message";

        let (_, _, nonce1) = quasor.encrypt(plaintext, b"AD 1");
        let (_, _, nonce2) = quasor.encrypt(plaintext, b"AD 2");

        assert_ne!(
            nonce1, nonce2,
            "Nonce should change with different associated data"
        );
    }

    #[test]
    fn test_siv_unambiguous_serialization() {
        let quasor = Quasor::new(b"siv_ambiguity_pass", b"siv_ambiguity_salt").unwrap();

        // (AD="A", P="B")
        let (_, _, nonce1) = quasor.encrypt(b"B", b"A");

        // (AD="AB", P="")
        let (_, _, nonce2) = quasor.encrypt(b"", b"AB");

        assert_ne!(
            nonce1, nonce2,
            "SIV serialization is ambiguous and allows collisions"
        );
    }

    // --- Rekeying and Boundary Condition Tests ---

    #[test]
    fn test_message_at_rekey_boundary() {
        let quasor = Quasor::new(b"boundary_password", b"boundary_salt_long").unwrap();
        let mut message = vec![0u8; REKEY_INTERVAL];
        let mut rng = StdRng::from_seed([101; 32]);
        rng.fill_bytes(&mut message);
        let ad = b"boundary_ad";

        let (ct, tag, nonce) = quasor.encrypt(&message, ad);
        let result = quasor.decrypt(&nonce, &ct, ad, &tag);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), message);
    }

    #[test]
    fn test_long_message_with_multiple_rekeys() {
        let quasor = Quasor::new(b"long_password", b"long_salt_1234567").unwrap();
        // Triggers rekeying twice
        let mut message = vec![0u8; REKEY_INTERVAL * 2 + 1];
        let mut rng = StdRng::from_seed([99; 32]);
        rng.fill_bytes(&mut message);
        let ad = b"long_ad";

        let (ct, tag, nonce) = quasor.encrypt(&message, ad);
        let result = quasor.decrypt(&nonce, &ct, ad, &tag);

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), message);
    }

    // --- Known Answer Test (KAT) ---

    #[test]
    fn known_answer_test() {
        // These values are generated once from a trusted version of the code.
        // They ensure that any future code changes do not alter the cryptographic output.
        // NOTE: These values were updated for the v6.1 domain separation implementation.
        let password = b"QuasorKATPassword";
        let salt = b"QuasorKATSalt123";
        let ad = b"KnownAnswerTestAD";
        let plaintext = b"This is the official test vector for the Quasor AEAD.";

        let expected_nonce_hex = "27eef70c8d9d45cb5a60ff807ad52351";
        let expected_ciphertext_hex = "cd0c3805733778e82696b1dbe362b30aef3bc3c81fa91da23a665305378d88c2ce1b1d0a98c6fe11bff46552e0109db25929345085";
        let expected_tag_hex = "bba0157962302785ebcd457b5bdb11b7c2586027da222ae089261501583a4008";

        let quasor = Quasor::new(password, salt).unwrap();
        let (ciphertext, tag, nonce) = quasor.encrypt(plaintext, ad);

        assert_eq!(
            hex::encode(&nonce),
            expected_nonce_hex,
            "Nonce does not match KAT"
        );
        assert_eq!(
            hex::encode(&ciphertext),
            expected_ciphertext_hex,
            "Ciphertext does not match KAT"
        );
        assert_eq!(
            hex::encode(&tag),
            expected_tag_hex,
            "Tag does not match KAT"
        );

        // Also verify decryption
        let result = quasor.decrypt(&nonce, &ciphertext, ad, &tag);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), plaintext);
    }

    #[test]
    fn long_message_test_vector() {
        // Test vector for long messages spanning at least 2 rekey intervals
        // This creates a known test vector that will help detect any future changes
        // to the algorithm's behavior with long messages and rekeying
        let password = b"LongMessageTestPassword";
        let salt = b"LongMessageTestSalt123";
        let ad = b"LongMessageTestAD";

        // Create a message that spans at least 2 rekey intervals
        let message_length = REKEY_INTERVAL * 2 + 512; // 2,097,664 bytes
        let plaintext = make_vector(message_length);

        let quasor = Quasor::new(password, salt).unwrap();
        let (ciphertext, tag, nonce) = quasor.encrypt(&plaintext, ad);

        // Expected values - these will be generated the first time this test runs
        // and then verified in subsequent runs to ensure algorithm stability
        let expected_nonce_hex = "d02c5d280d85185670fec5441e0be924";
        let expected_tag_hex = "1056f992cca6dd23d0d29b10dda422739af8422070ac98efd87bd4c8121174cf";
        let expected_ciphertext_first_64_hex = "e9f6dc1a4fd9cd98990048983ff908e568f3b462590ed18cd20ad9709b758046470c4f07585d89425f6ae0c6cb9a0c1b786e3960e1d492949657eee58ce3cfd1";
        let expected_ciphertext_last_64_hex = "ee69e0b6d9a257d5e4c39e69ed4327c17f70cbc39cfa998ab777f6c83506ea7be35de4e0b8ddf9fee025abdb5e135bc40d7a027a40027048fc194fb36536c367";

        // Verify the test vector values match expected results
        assert_eq!(
            hex::encode(&nonce),
            expected_nonce_hex,
            "Long message nonce does not match test vector"
        );
        assert_eq!(
            hex::encode(&tag),
            expected_tag_hex,
            "Long message tag does not match test vector"
        );
        assert_eq!(
            hex::encode(&ciphertext[..64]),
            expected_ciphertext_first_64_hex,
            "Long message ciphertext first 64 bytes do not match test vector"
        );
        assert_eq!(
            hex::encode(&ciphertext[ciphertext.len().saturating_sub(64)..]),
            expected_ciphertext_last_64_hex,
            "Long message ciphertext last 64 bytes do not match test vector"
        );

        // Verify decryption works correctly
        let result = quasor.decrypt(&nonce, &ciphertext, ad, &tag);
        assert!(result.is_ok(), "Long message decryption failed");
        assert_eq!(result.unwrap(), plaintext, "Long message roundtrip failed");
    }

    // --- Property-Based Tests ---

    proptest! {
        #![proptest_config(proptest_config())]
        #[test]
        fn prop_encrypt_decrypt_roundtrip(
            key: [u8; 32],
            plaintext in prop::collection::vec(any::<u8>(), 0..1024),
            ad in prop::collection::vec(any::<u8>(), 0..512)
        ) {
            let quasor = Quasor::from_raw_key(key);
            let (ct, tag, nonce) = quasor.encrypt(&plaintext, &ad);
            let result = quasor.decrypt(&nonce, &ct, &ad, &tag);
            prop_assert!(result.is_ok(), "Proptest roundtrip failed on valid data");
            prop_assert_eq!(result.unwrap(), plaintext);
        }
    }

    proptest! {
        #![proptest_config(proptest_config())]
        #[test]
        fn prop_ciphertext_tampering_fails(
            key: [u8; 32],
            plaintext in prop::collection::vec(any::<u8>(), 1..1024),
            ad in prop::collection::vec(any::<u8>(), 0..512),
            flip_byte in 0usize..1024
        ) {
            let quasor = Quasor::from_raw_key(key);
            let (mut ct, tag, nonce) = quasor.encrypt(&plaintext, &ad);

            let idx = flip_byte % ct.len();
            ct[idx] ^= 0xFF;
            let result = quasor.decrypt(&nonce, &ct, &ad, &tag);
            prop_assert!(result.is_err(), "Decryption should fail on tampered ciphertext");
        }
    }

    // --- Streaming API Tests ---

    #[test]
    fn test_streaming_encrypt_decrypt_roundtrip() {
        let quasor = Quasor::new(b"streaming_password", b"streaming_salt").unwrap();
        let plaintext = b"This is a streaming test message.";
        let ad = b"streaming_ad";
        let chunk1 = &plaintext[0..10];
        let chunk2 = &plaintext[10..];

        // --- Encrypt ---
        let mut encrypt_stream = quasor.create_encrypt_stream(plaintext, ad);
        encrypt_stream.init();
        let nonce = encrypt_stream.get_nonce().unwrap().to_vec();

        let c_chunk1 = encrypt_stream.process(chunk1).unwrap();
        let c_chunk2 = encrypt_stream.process(chunk2).unwrap();
        let tag = encrypt_stream.finalize().unwrap().to_vec();

        // --- Decrypt ---
        let mut decrypt_stream =
            quasor.create_decrypt_stream(&nonce, ad, &tag, plaintext.len() as u64);
        let p_chunk1 = decrypt_stream.process(&c_chunk1);
        let p_chunk2 = decrypt_stream.process(&c_chunk2);
        let result = decrypt_stream.finalize();

        assert!(result.is_ok());

        let decrypted_plaintext = [p_chunk1.as_slice(), p_chunk2.as_slice()].concat();

        assert_eq!(decrypted_plaintext, plaintext);
    }

    #[test]
    fn test_streaming_long_message_with_rekeys() {
        let password = b"LongStreamTestPassword";
        let salt = b"LongStreamTestSalt123";
        let ad = b"LongStreamTestAD";

        let message_length = REKEY_INTERVAL * 2 + 512;
        let plaintext = make_vector(message_length);

        let quasor = Quasor::new(password, salt).unwrap();

        // Encrypt using the original method to get expected values
        let (expected_ciphertext, expected_tag, expected_nonce) = quasor.encrypt(&plaintext, ad);

        // --- Encrypt Stream ---
        let mut encrypt_stream = quasor.create_encrypt_stream(&plaintext, ad);
        encrypt_stream.init();
        let nonce = encrypt_stream.get_nonce().unwrap().to_vec();

        let chunk_size = 100 * 1024; // 100 KiB chunks
        let mut ciphertext_chunks = Vec::new();
        for chunk in plaintext.chunks(chunk_size) {
            ciphertext_chunks.push(encrypt_stream.process(chunk).unwrap());
        }
        let tag = encrypt_stream.finalize().unwrap().to_vec();

        let ciphertext = ciphertext_chunks.concat();

        assert_eq!(nonce, expected_nonce);
        assert_eq!(tag, expected_tag);
        assert_eq!(ciphertext, expected_ciphertext);

        // --- Decrypt Stream ---
        let mut decrypt_stream =
            quasor.create_decrypt_stream(&nonce, ad, &tag, plaintext.len() as u64);
        let mut plaintext_chunks = Vec::new();
        for chunk in ciphertext.chunks(chunk_size) {
            plaintext_chunks.push(decrypt_stream.process(chunk));
        }
        let result = decrypt_stream.finalize();
        assert!(result.is_ok());

        let decrypted_plaintext = plaintext_chunks.concat();

        assert_eq!(decrypted_plaintext, plaintext);
    }

    #[test]
    fn test_streaming_fail_process_before_init() {
        let quasor = Quasor::from_raw_key([1; 32]);
        let mut encrypt_stream = quasor.create_encrypt_stream(&[0; 10], b"");
        let result = encrypt_stream.process(&[0; 5]);
        assert!(matches!(result, Err(quasor::Error::InvalidState)));
    }

    #[test]
    fn test_streaming_fail_finalize_before_init() {
        let quasor = Quasor::from_raw_key([1; 32]);
        let mut encrypt_stream = quasor.create_encrypt_stream(&[0; 10], b"");
        let result = encrypt_stream.finalize();
        assert!(matches!(result, Err(quasor::Error::InvalidState)));
    }

    #[test]
    fn test_streaming_fail_get_nonce_before_init() {
        let quasor = Quasor::from_raw_key([1; 32]);
        let encrypt_stream = quasor.create_encrypt_stream(&[0; 10], b"");
        let result = encrypt_stream.get_nonce();
        assert!(matches!(result, Err(quasor::Error::InvalidState)));
    }

    #[test]
    fn test_streaming_fail_wrong_tag() {
        let quasor = Quasor::new(b"streaming_password", b"streaming_salt").unwrap();
        let plaintext = b"This is a streaming test message.";
        let ad = b"streaming_ad";

        let mut encrypt_stream = quasor.create_encrypt_stream(plaintext, ad);
        encrypt_stream.init();
        let nonce = encrypt_stream.get_nonce().unwrap().to_vec();
        let ciphertext = encrypt_stream.process(plaintext).unwrap();
        let mut tag = encrypt_stream.finalize().unwrap();

        // Corrupt the tag
        tag[0] ^= 0xff;

        let mut decrypt_stream =
            quasor.create_decrypt_stream(&nonce, ad, &tag, plaintext.len() as u64);
        decrypt_stream.process(&ciphertext);
        let result = decrypt_stream.finalize();
        assert!(matches!(result, Err(quasor::Error::InvalidTag)));
    }

    #[test]
    fn test_streaming_fail_bit_flipped_ciphertext() {
        let quasor = Quasor::new(b"bitflip_password", b"bitflip_salt_long").unwrap();
        let msg = b"flip test message";
        let ad = b"flip-meta";

        let mut encrypt_stream = quasor.create_encrypt_stream(msg, ad);
        encrypt_stream.init();
        let nonce = encrypt_stream.get_nonce().unwrap().to_vec();
        let mut ciphertext = encrypt_stream.process(msg).unwrap();
        let tag = encrypt_stream.finalize().unwrap();

        // Flip a bit in the ciphertext
        if !ciphertext.is_empty() {
            ciphertext[0] ^= 0x01;
        }

        let mut decrypt_stream = quasor.create_decrypt_stream(&nonce, ad, &tag, msg.len() as u64);
        decrypt_stream.process(&ciphertext);
        let result = decrypt_stream.finalize();
        assert!(matches!(result, Err(quasor::Error::InvalidTag)));
    }
}
