use quasor::{Error, Quasor};
// FIX: Add the 'use hex;' statement to bring the crate into scope.
use hex;

fn main() {
    println!("Quasor REPL: A simple demonstration.");

    // In a real application, the password would come from user input
    // and the salt would be a unique, randomly generated value stored with the password hash.
    let password = b"a_very_strong_and_secret_password";
    let salt = b"a_unique_salt_for_each_user";

    println!("Deriving key from password using Argon2 (this is intentionally slow)...");

    // 1. Create a Quasor instance. This derives the master key using Argon2.
    let quasor = match Quasor::new(password, salt) {
        Ok(q) => q,
        Err(e) => {
            println!("Fatal error during key derivation: {:?}", e);
            return;
        }
    };

    println!("Key derivation complete.");

    let plaintext =
        b"This is a top-secret message that demonstrates all of Quasor's advanced features.";
    let associated_data = b"metadata-timestamp-2025-07-04";

    println!(
        "\nOriginal Plaintext: {}",
        String::from_utf8_lossy(plaintext)
    );
    println!(
        "Associated Data: {}",
        String::from_utf8_lossy(associated_data)
    );

    // 2. Encrypt the data using the instance.
    // The nonce is now derived internally and returned to us.
    let (ciphertext, tag, nonce) = quasor.encrypt(plaintext, associated_data);

    println!("\n--- Encryption Output ---");
    println!("Ciphertext (hex): {}", hex::encode(&ciphertext));
    println!("Nonce (hex):      {}", hex::encode(&nonce));
    println!("Tag (hex):        {}", hex::encode(&tag));

    // 3. Decrypt the data using the instance and the returned values.
    println!("\n--- Decryption Attempt ---");
    let result = quasor.decrypt(&nonce, &ciphertext, associated_data, &tag);

    match result {
        Ok(decrypted) => {
            println!(
                "Success! Decrypted Plaintext: {}",
                String::from_utf8_lossy(&decrypted)
            );
            assert_eq!(decrypted, plaintext);
        }
        Err(e) => println!("Decryption failed with error: {:?}", e),
    }

    // --- Tampering Demonstration ---
    println!("\n--- Tampering Demonstration ---");
    let mut tampered_ciphertext = ciphertext.clone();
    if !tampered_ciphertext.is_empty() {
        tampered_ciphertext[0] ^= 0xFF; // Flip a bit
    }

    println!("Attempting to decrypt tampered ciphertext...");
    let tampered_result = quasor.decrypt(&nonce, &tampered_ciphertext, associated_data, &tag);

    match tampered_result {
        Ok(_) => println!("Error: Tampered data was decrypted successfully!"),
        Err(Error::InvalidTag) => println!("Success: Tampering correctly detected (InvalidTag)."),
        Err(e) => println!("An unexpected error occurred: {:?}", e),
    }
}
