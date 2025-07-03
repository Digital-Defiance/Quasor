#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use quasor::{decrypt, encrypt};
    use std::collections::HashSet;

    #[test]
    fn test_encrypt_decrypt_success() {
        let key = [0xAB; 32];
        let nonce = [0xCD; 16];
        let plaintext = b"Hello, post-quantum world!";
        let ad = b"extra data";

        let (ciphertext, tag) = encrypt(&key, &nonce, plaintext, ad);
        let decrypted =
            decrypt(&key, &nonce, &ciphertext, ad, &tag).expect("decryption should succeed");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_decrypt_fails_with_wrong_tag() {
        let key = [0x00; 32];
        let nonce = [0x11; 16];
        let plaintext = b"Don't break me";
        let ad = b"headers";

        let (ciphertext, mut tag) = encrypt(&key, &nonce, plaintext, ad);
        tag[0] ^= 0xFF; // corrupt the tag

        let result = decrypt(&key, &nonce, &ciphertext, ad, &tag);
        assert!(result.is_err(), "decryption should fail with wrong tag");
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

        let mut key1 = [0u8; 32];
        let mut key2 = [0u8; 32];
        key2[0] = 1; // slightly different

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
        ct[3] ^= 0xFF; // flip a bit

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
        let decrypted = decrypt(&key, &nonce, &ct, ad, &tag).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_long_message_roundtrip() {
        use rand::{rngs::OsRng, RngCore};
        let key = [0x20; 32];
        let nonce = [0x99; 16];
        let mut message = vec![0u8; 10_000];
        OsRng.fill_bytes(&mut message);
        let ad = b"long-ad";

        let (ct, tag) = encrypt(&key, &nonce, &message, ad);
        let decrypted = decrypt(&key, &nonce, &ct, ad, &tag).unwrap();
        assert_eq!(decrypted, message);
    }

    #[test]
    fn avalanche_effect_test() {
        let key = [0x42; 32];
        let nonce = [0x24; 16];
        let ad = b"";
        let mut pt1 = vec![0x55; 512];
        let mut pt2 = pt1.clone();
        pt2[0] ^= 0x01; // Flip 1 bit

        let (ct1, _) = encrypt(&key, &nonce, &pt1, ad);
        let (ct2, _) = encrypt(&key, &nonce, &pt2, ad);

        let differing_bits = ct1
            .iter()
            .zip(ct2.iter())
            .map(|(a, b)| (a ^ b).count_ones())
            .sum::<u32>();
        let total_bits = ct1.len() as u32 * 8;

        let percent_diff = differing_bits as f64 / total_bits as f64 * 100.0;
        println!("Avalanche: {:.2}% bits differ", percent_diff);
        assert!(percent_diff > 45.0); // should be ~50%
    }

    #[test]
    fn test_same_input_different_nonce_gives_different_ct() {
        let key = [0xAB; 32];
        let msg = b"same";
        let ad = b"";

        let (ct1, _) = encrypt(&key, &[1u8; 16], msg, ad);
        let (ct2, _) = encrypt(&key, &[2u8; 16], msg, ad);

        assert_ne!(ct1, ct2, "Ciphertexts should differ with different nonces");
    }

    proptest! {
        #[test]
        fn prop_encrypt_decrypt_roundtrip(
            key in prop::collection::vec(any::<u8>(), 32),
            nonce in prop::collection::vec(any::<u8>(), 16),
            plaintext in prop::collection::vec(any::<u8>(), 0..2048),
            ad in prop::collection::vec(any::<u8>(), 0..256)
        ) {
            let (ct, tag) = encrypt(&key, &nonce, &plaintext, &ad);
            let decrypted = decrypt(&key, &nonce, &ct, &ad, &tag)
                .expect("decryption should succeed");
            prop_assert_eq!(decrypted, plaintext);
        }
    }

    proptest! {
        #[test]
        fn prop_ciphertext_tampering_fails(
            key in prop::collection::vec(any::<u8>(), 32),
            nonce in prop::collection::vec(any::<u8>(), 16),
            plaintext in prop::collection::vec(any::<u8>(), 1..1024),
            ad in prop::collection::vec(any::<u8>(), 0..256),
            flip_byte in 0usize..1024
        ) {
            let (mut ct, mut tag) = encrypt(&key, &nonce, &plaintext, &ad);

            if !ct.is_empty() {
                let idx = flip_byte % ct.len();
                ct[idx] ^= 0xFF;
                let result = decrypt(&key, &nonce, &ct, &ad, &tag);
                prop_assert!(result.is_err(), "decryption should fail on tampered ciphertext");
            }

            // Also test tampered tag
            if !tag.is_empty() {
                tag[0] ^= 0xFF;
                let result = decrypt(&key, &nonce, &ct, &ad, &tag);
                prop_assert!(result.is_err(), "decryption should fail on tampered tag");
            }
        }
    }

    proptest! {
        #[test]
        fn encrypt_decrypt_roundtrip(msg in any::<Vec<u8>>(), ad in any::<Vec<u8>>()) {
            let key = [0u8; 32];
            let nonce = [1u8; 16];
            let (ciphertext, tag) = encrypt(&key, &nonce, &msg, &ad);
            let decrypted = decrypt(&key, &nonce, &ciphertext, &ad, &tag).unwrap();
            prop_assert_eq!(decrypted, msg);
        }
    }
}
