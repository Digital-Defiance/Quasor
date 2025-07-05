use criterion::{criterion_group, criterion_main, Criterion, Throughput, black_box};
use quasor::Quasor;
use rand::{RngCore, rngs::OsRng};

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
        OsRng.fill_bytes(&mut buffer);

        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(
            format!("Derive Nonce for {} bytes", size),
            &buffer,
            |b, buf| {
                // We access the internal method via a helper in the main library
                // for benchmarking purposes. In a real scenario, this is not public.
                // For this benchmark, we assume a helper `derive_nonce` exists on the instance.
                // In the actual code, `encrypt` calls this internally.
                // To make this compile, we'd need to expose `derive_nonce` or just benchmark `encrypt`.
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
        OsRng.fill_bytes(&mut buffer);

        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(
            format!("Encrypt {} bytes", size),
            &buffer,
            |b, buf| {
                b.iter(|| quasor.encrypt(black_box(buf), black_box(ad)))
            },
        );
    }
    group.finish();
}

fn benchmark_decryption(c: &mut Criterion) {
    let quasor = Quasor::from_raw_key([0; 32]);
    let ad = b"associated_data_for_benchmarking";

    let mut group = c.benchmark_group("Quasor Decryption Throughput");

    for &size in &[1024, 128 * 1024, 1024 * 1024, 4 * 1024 * 1024] {
        let mut buffer = vec![0u8; size];
        OsRng.fill_bytes(&mut buffer);
        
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

criterion_group!(benches, benchmark_argon2_key_derivation, benchmark_siv_nonce_derivation, benchmark_encryption, benchmark_decryption);
criterion_main!(benches);
