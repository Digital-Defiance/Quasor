use aes_gcm::aead::{generic_array::GenericArray, Aead, KeyInit};
use aes_gcm::Aes256Gcm;
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use quasor::Quasor;
use rand::{RngCore, rng};
use std::hint::black_box;
use tiny_keccak::{Hasher, Shake};

fn benchmark_aead_comparison(c: &mut Criterion) {
    let mut group = c.benchmark_group("AEAD Comparison");
    let mut buffer = vec![0u8; 1024 * 128]; // 128KB
    rng().fill_bytes(&mut buffer);

    let ad = b"comparative_benchmark";

    // Quasor
    let quasor = Quasor::from_raw_key([42; 32]);
    group.bench_function("Quasor Encrypt", |b| {
        b.iter(|| quasor.encrypt(black_box(&buffer), black_box(ad)))
    });

    // AES-GCM
    let key = GenericArray::from([42u8; 32]);
    let aes_gcm = Aes256Gcm::new(&key);
    let nonce_aes = GenericArray::from([0u8; 12]);
    group.bench_function("AES-256-GCM Encrypt", |b| {
        b.iter(|| aes_gcm.encrypt(&nonce_aes, buffer.as_ref()))
    });

    // ChaCha20-Poly1305
    let key_chacha = Key::from([42u8; 32]);
    let chacha = ChaCha20Poly1305::new(&key_chacha);
    let nonce_chacha = Nonce::from([0u8; 12]);
    group.bench_function("ChaCha20-Poly1305 Encrypt", |b| {
        b.iter(|| chacha.encrypt(&nonce_chacha, buffer.as_ref()))
    });
}

/// Benchmarks the intentionally slow, memory-hard Argon2id key derivation.
fn benchmark_argon2_key_derivation(c: &mut Criterion) {
    let password = b"a_very_strong_and_secret_password";
    let salt = b"a_unique_and_secure_salt";

    c.bench_function("Key Derivation (Argon2id)", |b| {
        b.iter(|| Quasor::new(black_box(password), black_box(salt)))
    });
}

/// Benchmarks the fast, parallelized BLAKE3-based SIV nonce derivation.
fn benchmark_siv_nonce_derivation(c: &mut Criterion) {
    let quasor = Quasor::from_raw_key([0; 32]);
    let ad = b"associated_data_for_benchmarking";

    let mut group = c.benchmark_group("SIV Nonce Derivation (BLAKE3)");

    for &size in &[1024, 128 * 1024, 2 * 1024 * 1024] {
        let mut buffer = vec![0u8; size];
        rng().fill_bytes(&mut buffer);

        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(
            format!("Derive Nonce for {} bytes", size),
            &buffer,
            |b, buf| {
                // For simplicity here, we benchmark the full encrypt but know the cost is dominated by SIV.
                b.iter(|| {
                    let (_ct, _tag, _nonce) = quasor.encrypt(black_box(buf), black_box(ad));
                })
            },
        );
    }
    group.finish();
}

fn benchmark_encryption(c: &mut Criterion) {
    let quasor = Quasor::from_raw_key([0; 32]); // Use fast keying for encryption benchmarks
    let ad = b"associated_data_for_benchmarking";

    let mut group = c.benchmark_group("Quasor Encryption Throughput");

    // Test a wider range of sizes to see performance scaling and rekeying impact
    for &size in &[1024, 128 * 1024, 1024 * 1024, 4 * 1024 * 1024] {
        let mut buffer = vec![0u8; size];
        rng().fill_bytes(&mut buffer);

        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(format!("Encrypt {} bytes", size), &buffer, |b, buf| {
            b.iter(|| quasor.encrypt(black_box(buf), black_box(ad)))
        });
    }
    group.finish();
}

fn benchmark_decryption(c: &mut Criterion) {
    let quasor = Quasor::from_raw_key([0; 32]);
    let ad = b"associated_data_for_benchmarking";

    let mut group = c.benchmark_group("Quasor Decryption Throughput");

    for &size in &[1024, 128 * 1024, 1024 * 1024, 4 * 1024 * 1024] {
        let mut buffer = vec![0u8; size];
        rng().fill_bytes(&mut buffer);

        // Pre-encrypt the data so we are only benchmarking decryption
        let (ciphertext, tag, nonce) = quasor.encrypt(&buffer, ad);

        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(
            format!("Decrypt {} bytes", size),
            &(ciphertext, tag, nonce),
            |b, (ct, t, n)| {
                b.iter(|| quasor.decrypt(black_box(n), black_box(ct), black_box(ad), black_box(t)))
            },
        );
    }
    group.finish();
}

fn benchmark_shake256(c: &mut Criterion) {
    let mut group = c.benchmark_group("SHAKE256 Sponge");
    let mut input = [0u8; 1024];
    rng().fill_bytes(&mut input);

    group.throughput(Throughput::Bytes(input.len() as u64));
    group.bench_function("Absorb 1KB", |b| {
        b.iter(|| {
            let mut sponge = Shake::v256();
            sponge.update(black_box(&input));
        })
    });
}

fn benchmark_blake3(c: &mut Criterion) {
    let mut group = c.benchmark_group("BLAKE3 Hash");
    let mut input = [0u8; 1024 * 1024]; // 1MB
    rng().fill_bytes(&mut input);

    group.throughput(Throughput::Bytes(input.len() as u64));
    group.bench_function("Hash 1MB", |b| {
        b.iter(|| {
            blake3::hash(black_box(&input));
        })
    });
}

criterion_group!(
    benches,
    benchmark_aead_comparison,
    benchmark_argon2_key_derivation,
    benchmark_siv_nonce_derivation,
    benchmark_encryption,
    benchmark_decryption,
    benchmark_shake256,
    benchmark_blake3
);
criterion_main!(benches);
