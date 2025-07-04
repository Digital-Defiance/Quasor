#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, FileFailurePersistence};
    use quasor::{decrypt, encrypt};
    use rand::rngs::StdRng;
    use rand::{RngCore, SeedableRng};

    const REKEY_INTERVAL: usize = 1024 * 1024; // Same as in the implementation

    // Configuration for proptest to silence warnings
    fn proptest_config() -> Config {
        Config {
            failure_persistence: Some(Box::new(FileFailurePersistence::Direct(
                "target/proptest-regressions.txt",
            ))),
            ..Config::default()
        }
    }

    #[test]
    fn test_encrypt_decrypt_success() {
        let key = [0xAB; 32];
        let plaintext = b"Hello, post-quantum world!";
        let ad = b"extra data";

        let (ciphertext, tag, nonce) = encrypt(&key, plaintext, ad);
        let result = decrypt(&key, &nonce, &ciphertext, ad, &tag);

        assert!(result.is_ok(), "Decryption should succeed");
        assert_eq!(result.unwrap(), plaintext);
    }

    #[test]
    fn test_decrypt_fails_with_wrong_tag() {
        let key = [0x00; 32];
        let plaintext = b"Don't break me";
        let ad = b"headers";

        let (ciphertext, mut tag, nonce) = encrypt(&key, plaintext, ad);
        tag[0] ^= 0xFF; // Corrupt the tag

        let result = decrypt(&key, &nonce, &ciphertext, ad, &tag);
        assert!(result.is_err(), "Decryption should fail with a wrong tag");
    }

    #[test]
    fn test_changing_key_changes_ciphertext() {
        let msg = b"critical message";
        let ad = b"AD";

        let key1 = [0u8; 32];
        let mut key2 = [0u8; 32];
        key2[0] = 1;

        let (ct1, tag1, _) = encrypt(&key1, msg, ad);
        let (ct2, tag2, _) = encrypt(&key2, msg, ad);

        assert_ne!(ct1, ct2, "Changing key should change ciphertext");
        assert_ne!(tag1, tag2, "Changing key should change tag");
    }

    #[test]
    fn test_long_message_roundtrip_with_rekeying() {
        let mut key = [0u8; 32];
        let mut message = vec![0u8; REKEY_INTERVAL + 1]; // Ensure rekeying is triggered
        let ad = b"long-ad";

        let mut rng = StdRng::from_seed([0; 32]);
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut message);

        let (ct, tag, nonce) = encrypt(&key, &message, ad);
        let result = decrypt(&key, &nonce, &ct, ad, &tag);
        assert!(
            result.is_ok(),
            "Long message decryption with rekeying failed"
        );
        assert_eq!(result.unwrap(), message);
    }

    #[test]
    fn test_bit_flip_ciphertext_triggers_tag_failure() {
        let key = [0xAB; 32];
        let msg = b"flip test message";
        let ad = b"flip-meta";

        let (mut ct, tag, nonce) = encrypt(&key, msg, ad);
        if !ct.is_empty() {
            ct[0] ^= 0xFF;
        }

        let result = decrypt(&key, &nonce, &ct, ad, &tag);
        assert!(result.is_err(), "Bit-flipped ciphertext should not decrypt");
    }

    #[test]
    fn test_empty_plaintext_and_ad() {
        let key = [0x33; 32];
        let plaintext = b"";
        let ad = b"";

        let (ct, tag, nonce) = encrypt(&key, plaintext, ad);
        assert_eq!(ct.len(), 0, "Ciphertext should be empty");
        assert_eq!(tag.len(), 32, "Tag should be 256-bit");

        let result = decrypt(&key, &nonce, &ct, ad, &tag);
        assert!(result.is_ok(), "Decryption of empty message failed");
        assert_eq!(result.unwrap(), plaintext);
    }

    #[test]
    fn test_siv_nonce_is_deterministic() {
        let key = [0x88; 32];
        let plaintext = b"The same input must always produce the same nonce.";
        let ad = b"Associated Data";

        let (_, _, nonce1) = encrypt(&key, plaintext, ad);
        let (_, _, nonce2) = encrypt(&key, plaintext, ad);

        assert_eq!(nonce1, nonce2, "SIV nonce generation is not deterministic");
    }

    #[test]
    fn test_siv_nonce_changes_with_plaintext() {
        let key = [0x88; 32];
        let ad = b"Associated Data";

        let (_, _, nonce1) = encrypt(&key, b"Plaintext 1", ad);
        let (_, _, nonce2) = encrypt(&key, b"Plaintext 2", ad);

        assert_ne!(
            nonce1, nonce2,
            "Nonce should change with different plaintext"
        );
    }

    #[test]
    fn test_siv_nonce_changes_with_ad() {
        let key = [0x88; 32];
        let plaintext = b"A constant message";

        let (_, _, nonce1) = encrypt(&key, plaintext, b"AD 1");
        let (_, _, nonce2) = encrypt(&key, plaintext, b"AD 2");

        assert_ne!(
            nonce1, nonce2,
            "Nonce should change with different associated data"
        );
    }

    #[test]
    fn avalanche_effect_test() {
        let mut key = [0u8; 32];
        let mut message = vec![0u8; 512];
        let ad = b"avalanche";

        let mut rng = StdRng::from_seed([42; 32]);
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut message);

        // Encrypt the original message
        let (ct1, _, _) = encrypt(&key, &message, ad);

        // Flip one bit in the message and re-encrypt
        let mut message2 = message.clone();
        message2[0] ^= 0x01;
        let (ct2, _, _) = encrypt(&key, &message2, ad);

        let differing_bits = ct1
            .iter()
            .zip(ct2.iter())
            .map(|(a, b)| (a ^ b).count_ones())
            .sum::<u32>();
        let total_bits = ct1.len() as u32 * 8;
        let percent_diff = differing_bits as f64 / total_bits as f64 * 100.0;

        println!("Avalanche: {:.2}% bits differ", percent_diff);
        assert!(percent_diff > 45.0, "Avalanche effect is too low!");
    }

    proptest! {
        #![proptest_config(proptest_config())]
        #[test]
        fn prop_encrypt_decrypt_roundtrip(
            key: [u8; 32],
            plaintext in prop::collection::vec(any::<u8>(), 0..4096),
            ad in prop::collection::vec(any::<u8>(), 0..1024)
        ) {
            let (ct, tag, nonce) = encrypt(&key, &plaintext, &ad);
            let result = decrypt(&key, &nonce, &ct, &ad, &tag);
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
            ad in prop::collection::vec(any::<u8>(), 0..256),
            flip_byte in 0usize..1024
        ) {
            let (mut ct, tag, nonce) = encrypt(&key, &plaintext, &ad);

            let idx = flip_byte % ct.len();
            ct[idx] ^= 0xFF;
            let result = decrypt(&key, &nonce, &ct, &ad, &tag);
            prop_assert!(result.is_err(), "Decryption should fail on tampered ciphertext");
        }
    }
}
