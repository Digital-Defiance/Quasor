#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, FileFailurePersistence};
    use quasor::{decrypt, encrypt};
    use rand::rngs::StdRng; // A deterministic RNG for tests
    use rand::{RngCore, SeedableRng}; // Import RngCore for fill_bytes
    use std::collections::HashSet;

    fn proptest_config() -> Config {
        Config {
            // FIX: Use the 'Direct' variant to specify a single file for all regressions.
            // This avoids the path separator issue completely.
            failure_persistence: Some(Box::new(FileFailurePersistence::Direct(
                "target/proptest-regressions.txt",
            ))),
            ..Config::default()
        }
    }

    #[test]
    fn test_encrypt_decrypt_success() {
        let key = [0xAB; 32];
        let nonce = [0xCD; 16];
        let plaintext = b"Hello, post-quantum world!";
        let ad = b"extra data";

        let (ciphertext, tag) = encrypt(&key, &nonce, plaintext, ad);
        let result = decrypt(&key, &nonce, &ciphertext, ad, &tag);

        assert!(result.is_ok(), "Decryption should succeed");
        assert_eq!(result.unwrap(), plaintext);
    }

    #[test]
    fn test_decrypt_fails_with_wrong_tag() {
        let key = [0x00; 32];
        let nonce = [0x11; 16];
        let plaintext = b"Don't break me";
        let ad = b"headers";

        let (ciphertext, mut tag) = encrypt(&key, &nonce, plaintext, ad);
        tag[0] ^= 0xFF; // Corrupt the tag

        let result = decrypt(&key, &nonce, &ciphertext, ad, &tag);
        assert!(result.is_err(), "Decryption should fail with a wrong tag");
    }

    #[test]
    fn test_key_nonce_reuse_same_output() {
        let key = [0x42u8; 32];
        let nonce = [0x99u8; 16];
        let message = b"Same input should yield same ciphertext";
        let ad = b"meta";

        let (ct1, tag1) = encrypt(&key, &nonce, message, ad);
        let (ct2, tag2) = encrypt(&key, &nonce, message, ad);

        assert_eq!(ct1, ct2, "Ciphertext should match on key+nonce reuse");
        assert_eq!(tag1, tag2, "Tag should match on key+nonce reuse");
    }

    #[test]
    fn test_changing_key_or_nonce_changes_ciphertext() {
        let msg = b"critical message";
        let ad = b"AD";

        let key1 = [0u8; 32];
        let mut key2 = [0u8; 32];
        key2[0] = 1; // Slightly different

        let nonce1 = [0xAA; 16];
        let nonce2 = [0xBB; 16];

        let (ct1, tag1) = encrypt(&key1, &nonce1, msg, ad);
        let (ct2, tag2) = encrypt(&key2, &nonce1, msg, ad);
        let (ct3, tag3) = encrypt(&key1, &nonce2, msg, ad);

        assert_ne!(ct1, ct2, "Changing key should change ciphertext");
        assert_ne!(ct1, ct3, "Changing nonce should change ciphertext");
        assert_ne!(tag1, tag2, "Changing key should change tag");
        assert_ne!(tag1, tag3, "Changing nonce should change tag");
    }

    #[test]
    fn test_bit_flip_ciphertext_triggers_tag_failure() {
        let key = [0xAB; 32];
        let nonce = [0xCD; 16];
        let msg = b"flip test message";
        let ad = b"flip-meta";

        let (mut ct, tag) = encrypt(&key, &nonce, msg, ad);
        if !ct.is_empty() {
            ct[0] ^= 0xFF; // Flip a bit
        }

        let result = decrypt(&key, &nonce, &ct, ad, &tag);
        assert!(result.is_err(), "Bit-flipped ciphertext should not decrypt");
    }

    #[test]
    fn test_bit_flip_tag_fails_authentication() {
        let key = [0xAB; 32];
        let nonce = [0xCD; 16];
        let msg = b"flip tag message";
        let ad = b"tag-meta";

        let (ct, mut tag) = encrypt(&key, &nonce, msg, ad);
        tag[0] ^= 0xFF;

        let result = decrypt(&key, &nonce, &ct, ad, &tag);
        assert!(
            result.is_err(),
            "Flipped tag should cause decryption to fail"
        );
    }

    #[test]
    fn test_unique_ciphertext_with_different_nonces() {
        let key = [0xFF; 32];
        let message = b"same message";
        let ad = b"fixed ad";

        let mut ciphertexts = HashSet::new();
        for i in 0..100u8 {
            let mut nonce = [0u8; 16];
            nonce[0] = i;
            let (ct, _) = encrypt(&key, &nonce, message, ad);
            assert!(
                ciphertexts.insert(ct),
                "Ciphertext was duplicated for nonce {}",
                i
            );
        }
    }

    #[test]
    fn test_empty_plaintext_and_ad() {
        let key = [0x33; 32];
        let nonce = [0x44; 16];
        let plaintext = b"";
        let ad = b"";

        let (ct, tag) = encrypt(&key, &nonce, plaintext, ad);
        assert_eq!(ct.len(), 0, "Ciphertext should be empty");
        assert_eq!(tag.len(), 32, "Tag should be 256-bit");
        let result = decrypt(&key, &nonce, &ct, ad, &tag);
        assert!(result.is_ok(), "Decryption of empty message failed");
        assert_eq!(result.unwrap(), plaintext);
    }

    #[test]
    fn test_long_message_roundtrip() {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 16];
        let mut message = vec![0u8; 10_000];
        let ad = b"long-ad";

        let mut rng = StdRng::from_seed([0; 32]);
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut nonce);
        rng.fill_bytes(&mut message);

        let (ct, tag) = encrypt(&key, &nonce, &message, ad);
        let result = decrypt(&key, &nonce, &ct, ad, &tag);
        assert!(result.is_ok(), "Long message decryption failed");
        assert_eq!(result.unwrap(), message);
    }

    #[test]
    fn avalanche_effect_test() {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 16];
        let ad = b"";

        let mut rng = StdRng::from_seed([1; 32]);
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut nonce);

        let mut pt1 = vec![0x55; 512];
        rng.fill_bytes(&mut pt1);

        let mut pt2 = pt1.clone();
        pt2[0] ^= 0x01; // Flip 1 bit

        let (ct1, _) = encrypt(&key, &nonce, &pt1, ad);
        // Re-encrypting with the modified plaintext requires re-initializing the sponge state
        // To do this properly, we must call encrypt again.
        let (ct2, _) = encrypt(&key, &nonce, &pt2, ad);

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
            nonce: [u8; 16],
            plaintext in prop::collection::vec(any::<u8>(), 0..2048),
            ad in prop::collection::vec(any::<u8>(), 0..256)
        ) {
            let (ct, tag) = encrypt(&key, &nonce, &plaintext, &ad);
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
            nonce: [u8; 16],
            plaintext in prop::collection::vec(any::<u8>(), 1..1024), // Ensure plaintext is not empty
            ad in prop::collection::vec(any::<u8>(), 0..256),
            flip_byte in 0usize..1024
        ) {
            let (mut ct, tag) = encrypt(&key, &nonce, &plaintext, &ad);

            let idx = flip_byte % ct.len();
            ct[idx] ^= 0xFF;
            let result = decrypt(&key, &nonce, &ct, &ad, &tag);
            prop_assert!(result.is_err(), "Decryption should fail on tampered ciphertext");
        }
    }
}
