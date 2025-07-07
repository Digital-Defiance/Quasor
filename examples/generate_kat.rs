use quasor::Quasor;

fn main() {
    let password = b"QuasorKATPassword";
    let salt = b"QuasorKATSalt123";
    let ad = b"KnownAnswerTestAD";
    let plaintext = b"This is the official test vector for the Quasor AEAD.";

    let quasor = Quasor::new(password, salt).unwrap();
    let (ciphertext, tag, nonce) = quasor.encrypt(plaintext, ad);

    println!("New KAT values for v6.1 with domain separation:");
    println!("Nonce: {}", hex::encode(&nonce));
    println!("Ciphertext: {}", hex::encode(&ciphertext));
    println!("Tag: {}", hex::encode(&tag));

    // Verify decryption works
    let result = quasor.decrypt(&nonce, &ciphertext, ad, &tag);
    println!("Decryption successful: {}", result.is_ok());
    if result.is_ok() {
        println!("Decrypted text matches: {}", result.unwrap() == plaintext);
    }
}
