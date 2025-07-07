#[cfg(test)]
mod tests {
    use hex;
    use proptest::prelude::*;
    use proptest::test_runner::{Config, FileFailurePersistence};
    use quasor::Quasor;
    use rand::rngs::StdRng;
    use rand::{RngCore, SeedableRng}; // Import the hex crate

    const REKEY_INTERVAL: usize = 1024 * 1024;

    // Configuration for proptest to silence warnings
    fn proptest_config() -> Config {
        Config {
            failure_persistence: Some(Box::new(FileFailurePersistence::Direct(
                "target/proptest-regressions.txt",
            ))),
            ..Config::default()
        }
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
        let expected_ciphertext_hex = "54b913b157585bf03e8167c7247b8d52ae47932165b3d0ea0cb46016fa8ded9606ec36694bdf001353feb1bc0de70b5e1864b900b8";
        let expected_tag_hex = "417cacc7a98933794dd8923f8b96cbf35982aa3e19af07ec7b858a7ed637a3dc";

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
}
