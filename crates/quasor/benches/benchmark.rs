use criterion::{criterion_group, BenchmarkId, Criterion, Throughput};
use quasor::{Quasor, QuasorBuilder};
use std::hint::black_box;

use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use chacha20poly1305::ChaCha20Poly1305;

fn benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("AEAD Comparison");
    let key = [0u8; 32];
    let nonce = [0u8; 12];
    let ad = [0u8; 16];
    let plaintext = vec![0u8; 1024 * 1024]; // 1MB

    // Quasor
    let quasor = Quasor::from_raw_key(key);
    group.bench_function("Quasor Encrypt", |b| {
        b.iter(|| {
            let (ct, _, _) = quasor.encrypt(black_box(&plaintext), black_box(&ad));
            black_box(ct);
        })
    });

    // AES-256-GCM
    let aes_key = Aes256Gcm::generate_key(OsRng);
    let cipher = Aes256Gcm::new(&aes_key);
    let nonce = Nonce::from_slice(&nonce);
    group.bench_function("AES-256-GCM Encrypt", |b| {
        b.iter(|| {
            let ct = cipher.encrypt(nonce, plaintext.as_slice()).unwrap();
            black_box(ct);
        })
    });

    // ChaCha20-Poly1305
    let chacha_key = ChaCha20Poly1305::generate_key(OsRng);
    let cipher = ChaCha20Poly1305::new(&chacha_key);
    group.bench_function("ChaCha20-Poly1305 Encrypt", |b| {
        b.iter(|| {
            let ct = cipher.encrypt(nonce, plaintext.as_slice()).unwrap();
            black_box(ct);
        })
    });
    group.finish();

    let mut group = c.benchmark_group("Key Derivation (Argon2id)");
    let password = b"password";
    let salt = b"somesalt";
    group.bench_function("Derive Key", |b| {
        b.iter(|| {
            let quasor = QuasorBuilder::new(password, salt).build().unwrap();
            black_box(quasor);
        })
    });
    group.finish();

    let mut group = c.benchmark_group("SIV Nonce Derivation (BLAKE3)");
    for size in [1024, 131072, 2097152].iter() {
        let plaintext = vec![0u8; *size];
        let ad = [0u8; 16];
        let quasor = Quasor::from_raw_key(key);
        group.throughput(Throughput::Bytes(*size as u64));
        group.bench_with_input(BenchmarkId::new("Derive Nonce for", *size), size, |b, _| {
            b.iter(|| {
                let nonce = quasor.derive_nonce(black_box(&plaintext), black_box(&ad));
                black_box(nonce);
            });
        });
    }
    group.finish();

    let mut group = c.benchmark_group("Quasor Throughput (Small Messages)");
    for size in [64, 256, 1500].iter() {
        let plaintext = vec![0u8; *size];
        let ad = [0u8; 16];
        let quasor = Quasor::from_raw_key(key);
        group.throughput(Throughput::Bytes(*size as u64));
        group.bench_with_input(BenchmarkId::new("Encrypt", *size), size, |b, _| {
            b.iter(|| {
                let (ct, _, _) = quasor.encrypt(black_box(&plaintext), black_box(&ad));
                black_box(ct);
            });
        });
        let (ct, tag, nonce) = quasor.encrypt(&plaintext, &ad);
        group.bench_with_input(BenchmarkId::new("Decrypt", *size), size, |b, _| {
            b.iter(|| {
                let pt = quasor.decrypt(
                    black_box(&nonce),
                    black_box(&ct),
                    black_box(&ad),
                    black_box(&tag),
                );
                let _ = black_box(pt);
            });
        });
    }
    group.finish();

    let mut group = c.benchmark_group("Quasor Encryption Throughput (Large Messages)");
    for size in [1024, 131072, 1048576, 4194304].iter() {
        let plaintext = vec![0u8; *size];
        let ad = [0u8; 16];
        let quasor = Quasor::from_raw_key(key);
        group.throughput(Throughput::Bytes(*size as u64));
        group.bench_with_input(BenchmarkId::new("Encrypt", *size), size, |b, _| {
            b.iter(|| {
                let (ct, _, _) = quasor.encrypt(black_box(&plaintext), black_box(&ad));
                black_box(ct);
            });
        });
    }
    group.finish();

    let mut group = c.benchmark_group("Quasor Decryption Throughput (Large Messages)");
    for size in [1024, 131072, 1048576, 4194304].iter() {
        let plaintext = vec![0u8; *size];
        let ad = [0u8; 16];
        let quasor = Quasor::from_raw_key(key);
        let (ct, tag, nonce) = quasor.encrypt(&plaintext, &ad);
        group.throughput(Throughput::Bytes(*size as u64));
        group.bench_with_input(BenchmarkId::new("Decrypt", *size), size, |b, _| {
            b.iter(|| {
                let pt = quasor.decrypt(
                    black_box(&nonce),
                    black_box(&ct),
                    black_box(&ad),
                    black_box(&tag),
                );
                let _ = black_box(pt);
            });
        });
    }
    group.finish();

    let mut group = c.benchmark_group("Quasor Parallel Decryption Throughput (Large Messages)");
    for size in [1024, 131072, 1048576, 4194304].iter() {
        let plaintext = vec![0u8; *size];
        let ad = [0u8; 16];
        let quasor = Quasor::from_raw_key(key);
        let (ct, tags, nonces) = quasor.encrypt_parallel(&plaintext, &ad);
        group.throughput(Throughput::Bytes(*size as u64));
        group.bench_with_input(BenchmarkId::new("Decrypt Parallel", *size), size, |b, _| {
            b.iter(|| {
                let pt = quasor.decrypt_parallel(
                    black_box(&ct),
                    black_box(&ad),
                    black_box(&tags),
                    black_box(&nonces),
                );
                let _ = black_box(pt);
            });
        });
    }
    group.finish();

    let mut group = c.benchmark_group("Keccak Sponge");
    let data = vec![0u8; 1024];
    group.throughput(Throughput::Bytes(1024));
    group.bench_function("Absorb 1KB", |b| {
        b.iter(|| {
            let mut sponge = quasor::sponge::Sponge::new();
            sponge.absorb(black_box(&data));
            black_box(sponge);
        })
    });
    group.finish();

    let mut group = c.benchmark_group("BLAKE3 Hash");
    let data = vec![0u8; 1024 * 1024];
    group.throughput(Throughput::Bytes(1024 * 1024));
    group.bench_function("Hash 1MB", |b| {
        b.iter(|| {
            let hash = blake3::hash(black_box(&data));
            black_box(hash);
        })
    });
    group.finish();
}

criterion_group!(benches, benchmark);

fn main() {
    // 8MB stack.
    const STACK_SIZE: usize = 8 * 1024 * 1024;

    let child = std::thread::Builder::new()
        .stack_size(STACK_SIZE)
        .spawn(move || {
            // The `criterion_group!` macro defines a function named `benches`.
            // We call this function to run the benchmarks.
            benches();
        })
        .unwrap();

    child.join().unwrap();
}
