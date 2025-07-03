#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use quasor::{encrypt, decrypt};

    #[test]
    fn test_encrypt_decrypt_success() {
        let key = [0xAB; 32];
        let nonce = [0xCD; 16];
        let plaintext = b"Hello, post-quantum world!";
        let ad = b"extra data";

        let (ciphertext, tag) = encrypt(&key, &nonce, plaintext, ad);
        let decrypted = decrypt(&key, &nonce, &ciphertext, ad, &tag)
            .expect("decryption should succeed");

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
