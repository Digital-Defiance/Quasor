use criterion::{criterion_group, criterion_main, Criterion};
use quasor::{encrypt, decrypt};
use rand::{RngCore, rngs::OsRng};

fn quasor_benchmark(c: &mut Criterion) {
    let mut plaintext = vec![0u8; 1024];
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 16];
    let ad = b"metadata";

    OsRng.fill_bytes(&mut plaintext);
    OsRng.fill_bytes(&mut key);
    OsRng.fill_bytes(&mut nonce);

    c.bench_function("quasor encrypt+decrypt 1KB", |b| {
        b.iter(|| {
            let (ciphertext, tag) = encrypt(&key, &nonce, &plaintext, ad);
            let decrypted = decrypt(&key, &nonce, &ciphertext, ad, &tag).unwrap();
            assert_eq!(decrypted, plaintext);
        });
    });
}

criterion_group!(benches, quasor_benchmark);
criterion_main!(benches);

