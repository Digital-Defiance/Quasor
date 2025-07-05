#![no_main]
use arbitrary::Arbitrary; // Correct import for the derive macro
use libfuzzer_sys::fuzz_target;
use quasor::Quasor;

// Define the structure the fuzzer should generate
#[derive(Debug, Arbitrary)]
struct FuzzInput<'a> {
    key: [u8; 32],
    ad: &'a [u8],
    plaintext: &'a [u8],
}

// Fuzz using the structured input
fuzz_target!(|data: FuzzInput| {
    let quasor = Quasor::from_raw_key(data.key);

    let (ct, tag, nonce) = quasor.encrypt(data.plaintext, data.ad);
    let result = quasor.decrypt(&nonce, &ct, data.ad, &tag);

    // The core assertion remains the same
    assert_eq!(result.unwrap(), data.plaintext);
});