#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, FileFailurePersistence};
    use quasor::Quasor;
    use rand::rngs::StdRng;
    use rand::{RngCore, SeedableRng};

    const REKEY_INTERVAL: usize = 1024 * 1024;
    const PARALLEL_CHUNK_SIZE: usize = 1024 * 256;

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
    fn test_argon2_key_derivation() {
        // Different passwords should result in different ciphertexts
        let quasor1 = Quasor::new(b"password123", b"a_secure_salt").unwrap();
        let quasor2 = Quasor::new(b"password456", b"a_secure_salt").unwrap();

        let plaintext = b"some data";
        let ad = b"some ad";

        let (ct1, _, _) = quasor1.encrypt(plaintext, ad);
        let (ct2, _, _) = quasor2.encrypt(plaintext, ad);

        assert_ne!(
            ct1, ct2,
            "Different passwords should produce different ciphertexts"
        );
    }

    #[test]
    fn test_long_message_with_rekeying_and_parallelism() {
        let quasor = Quasor::new(b"long_password", b"long_salt_1234567").unwrap();
        // Large enough to trigger both parallelism and rekeying
        let mut message = vec![0u8; REKEY_INTERVAL + PARALLEL_CHUNK_SIZE];
        let mut rng = StdRng::from_seed([99; 32]);
        rng.fill_bytes(&mut message);
        let ad = b"long_ad";

        let (ct, tag, nonce) = quasor.encrypt(&message, ad);
        let result = quasor.decrypt(&nonce, &ct, ad, &tag);

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), message);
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

        // (AD="A", M="B")
        let (_, _, nonce1) = quasor.encrypt(b"B", b"A");

        // (AD="AB", M="")
        let (_, _, nonce2) = quasor.encrypt(b"", b"AB");

        assert_ne!(
            nonce1, nonce2,
            "SIV serialization is ambiguous and allows collisions"
        );
    }

    #[test]
    fn avalanche_effect_test() {
        let quasor = Quasor::new(b"avalanche_key_pass", b"avalanche_salt_long").unwrap();
        let mut message = vec![0u8; 512];
        let ad = b"avalanche";

        let mut rng = StdRng::from_seed([42; 32]);
        rng.fill_bytes(&mut message);

        // Encrypt the original message
        let (ct1, _, _) = quasor.encrypt(&message, ad);

        // Flip one bit in the message and re-encrypt
        let mut message2 = message.clone();
        message2[0] ^= 0x01;
        let (ct2, _, _) = quasor.encrypt(&message2, ad);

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

    // --- Proptests using the FAST test-only key derivation ---

    proptest! {
        #![proptest_config(proptest_config())]
        #[test]
        fn prop_encrypt_decrypt_roundtrip(
            key: [u8; 32],
            plaintext in prop::collection::vec(any::<u8>(), 0..1024),
            ad in prop::collection::vec(any::<u8>(), 0..512)
        ) {
            // Use the new, instant from_raw_key() function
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
            // Use the new, instant from_raw_key() function
            let quasor = Quasor::from_raw_key(key);
            let (mut ct, tag, nonce) = quasor.encrypt(&plaintext, &ad);

            let idx = flip_byte % ct.len();
            ct[idx] ^= 0xFF;
            let result = quasor.decrypt(&nonce, &ct, &ad, &tag);
            prop_assert!(result.is_err(), "Decryption should fail on tampered ciphertext");
        }
    }
}
