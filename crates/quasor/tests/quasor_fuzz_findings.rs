use arbitrary::{Arbitrary, Unstructured};
use base64::{engine::general_purpose, Engine as _}; // Correctly import the Engine trait
use quasor::Quasor;

#[test]
fn test_fuzz_slow_unit_3cc475f3() {
    let base64_input = "SUlJ/////0lJSUlJSUlJSUnkSUlJSQAA0QAAAAAAAAAAAAAAAAAAAAAA5/qrDAMLAAAAAAAAAAAAAAAAAAAAAAAAAAAASUlJ//9JSUlJSUlJSUkAAADRAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAASUlJ//////9JSUlJSf3//0lJSUn///9JSUn///9JSf9JSUlJSUlJSUlJ////////////////////AYmJiYoAAAIAAAAAAAAAAAAAAAAAdgAAAHYAdoA=";

    // Use the modern, non-deprecated base64 API
    let raw_data = general_purpose::STANDARD
        .decode(base64_input)
        .expect("Failed to decode Base64");

    #[derive(Debug, Arbitrary)]
    struct FuzzInput<'a> {
        key: [u8; 32],
        ad: &'a [u8],
        plaintext: &'a [u8],
    }

    let mut unstructured = Unstructured::new(&raw_data);
    let data =
        FuzzInput::arbitrary(&mut unstructured).expect("Failed to create FuzzInput from raw data");

    let quasor = Quasor::from_raw_key(data.key);
    let (ct, tag, nonce) = quasor.encrypt(data.plaintext, data.ad);
    let result = quasor.decrypt(&nonce, &ct, data.ad, &tag);

    assert_eq!(result.unwrap(), data.plaintext);
}
