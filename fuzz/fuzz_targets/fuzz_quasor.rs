#![no_main]
use libfuzzer_sys::fuzz_target;
use quasor::Quasor;

fuzz_target!(|data: &[u8]| {
    if data.len() < 34 {
        return;
    }

    let key: [u8; 32] = data[..32].try_into().unwrap();
    let ad_len = (data[32] as usize) % (data.len() - 33);
    let ad = &data[33..33 + ad_len];
    let plaintext = &data[33 + ad_len..];

    let quasor = Quasor::from_raw_key(key);
    let (ct, tag, nonce) = quasor.encrypt(plaintext, ad);
    let result = quasor.decrypt(&nonce, &ct, ad, &tag);

    assert_eq!(result.unwrap(), plaintext);
});
