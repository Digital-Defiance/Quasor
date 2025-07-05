#[cfg(test)]
mod tests {
    use quasor::Quasor;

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
}
