#[cfg(test)]
mod tests {
    use quasor::Quasor;

    // Dependency for Chi-Squared test
    use statrs::distribution::{ChiSquared, ContinuousCDF};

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
}