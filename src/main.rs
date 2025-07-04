fn main() {
    let key = [0u8; 32];
    // The nonce is no longer created manually.
    // let nonce = [1u8; 16];
    let plaintext = b"Post-quantum secure message";
    let associated_data = b"header";

    // FIX: The encrypt function no longer takes a nonce.
    // It now returns the ciphertext, tag, AND the derived nonce.
    let (ciphertext, tag, nonce) = quasor::encrypt(&key, plaintext, associated_data);

    // The decrypt function still needs the nonce to verify the message.
    let result = quasor::decrypt(&key, &nonce, &ciphertext, associated_data, &tag);

    match result {
        Ok(decrypted) => {
            // For printing, we'll try to convert to a string, but fall back to bytes if it's not valid UTF-8
            let output =
                String::from_utf8(decrypted).unwrap_or_else(|e| format!("<invalid utf8: {}>", e));
            println!("Decrypted: {}", output);
        }
        Err(_) => println!("Decryption failed!"),
    }
}
