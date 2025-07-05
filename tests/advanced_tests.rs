// tests/advanced_tests.rs

#[cfg(test)]
mod tests {
    use quasor::{Quasor, Error};
    use statrs::distribution::{ChiSquared, ContinuousCDF};

    // A helper function to calculate the bit difference between two byte slices.
    fn bit_difference(a: &[u8], b: &[u8]) -> usize {
        a.iter()
            .zip(b.iter())
            .map(|(byte1, byte2)| (byte1 ^ byte2).count_ones() as usize)
            .sum()
    }

    #[test]
    fn test_ciphertext_randomness() {
        use std::collections::HashMap;

        let quasor = Quasor::new(b"randomness_test", b"a_very_long_salt").unwrap();
        let plaintext = vec![0u8; 1024 * 10]; // 10KB of zeros
        let ad = b"statistical_test";
        let (ciphertext, _, _) = quasor.encrypt(&plaintext, ad);

        let mut frequencies = HashMap::new();
        for byte in ciphertext {
            *frequencies.entry(byte).or_insert(0) += 1;
        }

        // A simple check for distribution. A more rigorous test would use a chi-squared test.
        let expected_min = (plaintext.len() / 256) / 2;
        let expected_max = (plaintext.len() / 256) * 2;

        for i in 0..=255 {
            let count = frequencies.get(&(i as u8)).cloned().unwrap_or(0);
            assert!(
                count > expected_min && count < expected_max,
                "Byte {} has an unusual frequency: {}",
                i,
                count
            );
        }
    }

    #[test]
    fn test_ciphertext_chi_squared() {
        let quasor = Quasor::new(b"chi_squared_test", b"a_long_salt_for_chi").unwrap();
        let plaintext = vec![0u8; 1024 * 10]; // 10KB of zeros
        let ad = b"chi_squared_ad";
        let (ciphertext, _, _) = quasor.encrypt(&plaintext, ad);

        let mut counts = vec![0i64; 256];
        for byte in &ciphertext {
            counts[*byte as usize] += 1;
        }

        let expected = (ciphertext.len() as f64) / 256.0;
        let chi_squared_stat: f64 = counts
            .iter()
            .map(|&count| {
                let diff = (count as f64) - expected;
                diff * diff / expected
            })
            .sum();

        let chi_squared_dist = ChiSquared::new(255.0).unwrap();
        // p-value should not be too small (e.g., < 0.01) or too large (e.g., > 0.99)
        let p_value = 1.0 - chi_squared_dist.cdf(chi_squared_stat);

        assert!(
            p_value > 0.01 && p_value < 0.99,
            "Chi-Squared p-value is out of range: {}",
            p_value
        );
    }

    #[test]
    fn test_rekeying_produces_different_keystream() {
        let quasor = Quasor::new(b"rekeying_test", b"a_very_long_rekey_salt").unwrap();
        let ad = b"rekeying_ad";

        // Two plaintexts that cross the re-keying boundary
        let plaintext1 = vec![0u8; 1024 * 1024 + 1];
        let plaintext2 = vec![1u8; 1024 * 1024 + 1];

        let (ciphertext1, _, _) = quasor.encrypt(&plaintext1, ad);
        let (ciphertext2, _, _) = quasor.encrypt(&plaintext2, ad);

        // The first byte after the re-keying boundary should be different
        // due to the different plaintexts leading to different states.
        assert_ne!(
            ciphertext1[1024 * 1024], ciphertext2[1024 * 1024],
            "Keystream after re-keying is the same for different plaintexts"
        );
    }

    #[test]
    fn test_password_sensitivity() {
        let salt = b"password_sensitivity_salt";
        let ad = b"sensitivity_ad";
        let plaintext = b"a simple message";

        // Create two Quasor instances with slightly different passwords
        let quasor1 = Quasor::new(b"password123", salt).unwrap();
        let quasor2 = Quasor::new(b"password124", salt).unwrap(); // Single bit flip in the last character

        let (ciphertext1, _, _) = quasor1.encrypt(plaintext, ad);
        let (ciphertext2, _, _) = quasor2.encrypt(plaintext, ad);

        // The ciphertexts should be completely different
        assert_ne!(
            ciphertext1, ciphertext2,
            "Ciphertexts from slightly different passwords are the same"
        );
    }

    // --- NEW CRYPTOGRAPHIC INTEGRITY TESTS ---

    #[test]
    fn test_differential_avalanche() {
        let quasor = Quasor::from_raw_key([42; 32]);
        let ad = b"differential_analysis";
        let size = 1500;

        // Fix for unused_mut warning
        let p1 = vec![0u8; size];
        let mut p2 = p1.clone();
        p2[size / 2] ^= 0x01;

        let (c1, _, _) = quasor.encrypt(&p1, ad);
        let (c2, _, _) = quasor.encrypt(&p2, ad);

        assert_ne!(c1, c2, "Ciphertexts should not be identical.");

        let diff_bits = bit_difference(&c1, &c2);
        let diff_ratio = diff_bits as f64 / (size * 8) as f64;

        assert!(
            (0.45..=0.55).contains(&diff_ratio),
            "Avalanche effect is weak. Bit difference ratio is: {:.4}",
            diff_ratio
        );
    }

    #[test]
    fn test_nonce_misuse_resistance() {
        let quasor = Quasor::from_raw_key([7; 32]);
        let ad = b"nonce_misuse_test";
        let p1 = b"The first secret message.";
        let p2 = b"A second, different secret message.";

        let (c1, tag1, nonce1) = quasor.encrypt(p1, ad);
        let (c2, tag2, _) = quasor.encrypt(p2, ad);

        assert_eq!(quasor.decrypt(&nonce1, &c1, ad, &tag1).unwrap(), p1);

        let result = quasor.decrypt(&nonce1, &c2, ad, &tag2);

        match result {
            Err(Error::InvalidTag) => {} // Correctly detected
            Ok(_) => panic!("Nonce misuse was not detected! A plaintext was recovered."),
            Err(e) => panic!("Unexpected error during nonce misuse test: {:?}", e),
        }
    }

    // The forward secrecy test has been moved to a unit test in src/quasor.rs
    // to allow it to access private internal state.
}