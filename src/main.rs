fn main() {
    let key = [0u8; 32];
    let nonce = [1u8; 16];
    let plaintext = b"Post-quantum secure message";
    let associated_data = b"header";

    // Corrected: Removed .unwrap() as encrypt now returns a tuple directly.
    let (ciphertext, tag) = quasor::encrypt(&key, &nonce, plaintext, associated_data);
    let result = quasor::decrypt(&key, &nonce, &ciphertext, associated_data, &tag);

    match result {
        Ok(decrypted) => println!("Decrypted: {:?}", String::from_utf8(decrypted)),
        Err(_) => println!("Decryption failed!"),
    }
}
