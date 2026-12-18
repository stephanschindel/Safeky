// SPDX-License-Identifier: GPL-3.0-or-later
//! Microbenchmark for the draft Safeky v1 crypto building blocks.
//!
//! Run with: `cargo run --release -p safeky-crypto --example benchmark`
//!
//! These are single-machine sanity numbers, not a performance guarantee.
//! They exist to spot obvious problems before M1/M3 (especially Argon2id
//! calibration and ML-DSA signature size/latency).

use std::hint::black_box;
use std::time::{Duration, Instant};

use safeky_crypto::SymmetricKey;
use safeky_crypto::aead::{open, seal};
use safeky_crypto::hybrid_kem::HybridKemSecretKey;
use safeky_crypto::hybrid_sig::HybridSigningKey;
use safeky_crypto::kdf::{Argon2Params, derive_key_from_passphrase};

fn time_it(iterations: u32, mut f: impl FnMut()) -> Duration {
    // Warm up once so allocations and caches do not dominate the first run.
    f();
    let start = Instant::now();
    for _ in 0..iterations {
        f();
    }
    start.elapsed() / iterations
}

fn print_per_op(label: &str, iterations: u32, per_op: Duration) {
    let micros = per_op.as_secs_f64() * 1_000_000.0;
    let ops_per_sec = 1_000_000.0 / micros;
    println!("{label}: {micros:.1} us/op ({ops_per_sec:.0} ops/s, n={iterations})");
}

fn main() {
    println!("Safeky crypto draft microbenchmark");
    println!(
        "target={} profile={}",
        std::env::consts::ARCH,
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );

    // Argon2id baseline (64 MiB, t=3, p=1).
    let params = Argon2Params::default();
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).expect("os rng");
    let argon_start = Instant::now();
    let master = derive_key_from_passphrase(b"correct horse battery staple", &salt, &params)
        .expect("argon2");
    black_box(master.as_bytes());
    println!(
        "argon2id(default m={} KiB, t={}, p={}): {:.1} ms",
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        argon_start.elapsed().as_secs_f64() * 1000.0
    );

    // AEAD.
    let key = SymmetricKey::generate().expect("key");
    let small = vec![0x42u8; 1024];
    let large = vec![0x24u8; 1024 * 1024];

    let small_seal = time_it(200, || {
        let sealed = seal(&key, &small, b"benchmark-aad").expect("seal");
        black_box(sealed);
    });
    print_per_op("xchacha20poly1305 seal 1 KiB", 200, small_seal);

    let small_sealed = seal(&key, &small, b"benchmark-aad").expect("seal");
    let small_open = time_it(200, || {
        let opened = open(&key, &small_sealed, b"benchmark-aad").expect("open");
        black_box(&opened);
    });
    print_per_op("xchacha20poly1305 open 1 KiB", 200, small_open);

    let large_seal = time_it(20, || {
        let sealed = seal(&key, &large, b"benchmark-aad").expect("seal");
        black_box(sealed);
    });
    print_per_op("xchacha20poly1305 seal 1 MiB", 20, large_seal);

    // Hybrid KEM.
    let public = HybridKemSecretKey::generate()
        .expect("kem keygen")
        .public_key();
    let kem_keygen = time_it(200, || {
        let secret = HybridKemSecretKey::generate().expect("kem keygen");
        black_box(secret.public_key());
    });
    print_per_op("hybrid-kem keygen (X25519+ML-KEM-768)", 200, kem_keygen);

    let kem_encaps = time_it(200, || {
        let (ct, shared) = public.encapsulate(b"benchmark-context").expect("encaps");
        black_box((ct, shared));
    });
    print_per_op("hybrid-kem encaps", 200, kem_encaps);

    let recipient = HybridKemSecretKey::generate().expect("kem keygen");
    let recipient_public = recipient.public_key();
    let (sample_ct, _) = recipient_public
        .encapsulate(b"benchmark-context")
        .expect("encaps");
    let kem_decaps = time_it(200, || {
        let shared = recipient
            .decapsulate(&sample_ct, b"benchmark-context")
            .expect("decaps");
        black_box(shared);
    });
    print_per_op("hybrid-kem decaps", 200, kem_decaps);

    // Hybrid signature.
    let signing_key = HybridSigningKey::generate().expect("sig keygen");
    let verifying_key = signing_key.verifying_key();
    let message = vec![0x7au8; 1024];

    let sig_keygen = time_it(100, || {
        let key = HybridSigningKey::generate().expect("sig keygen");
        black_box(key.verifying_key());
    });
    print_per_op("hybrid-sig keygen (Ed25519+ML-DSA-65)", 100, sig_keygen);

    let sig_sign = time_it(100, || {
        let signature = signing_key.sign(b"benchmark-context", &message);
        black_box(signature);
    });
    print_per_op("hybrid-sig sign 1 KiB", 100, sig_sign);

    let sample_sig = signing_key.sign(b"benchmark-context", &message);
    let sig_verify = time_it(100, || {
        verifying_key
            .verify(b"benchmark-context", &message, &sample_sig)
            .expect("verify");
    });
    print_per_op("hybrid-sig verify 1 KiB", 100, sig_verify);

    println!(
        "sizes: kem_pk={} B, kem_sk={} B, kem_ct={} B, sig_pk={} B, sig_sk={} B, sig={} B",
        safeky_crypto::hybrid_kem::KEM_PUBLIC_KEY_LEN,
        safeky_crypto::hybrid_kem::KEM_SECRET_KEY_LEN,
        safeky_crypto::hybrid_kem::KEM_CIPHERTEXT_LEN,
        safeky_crypto::hybrid_sig::SIG_PUBLIC_KEY_LEN,
        safeky_crypto::hybrid_sig::SIG_SECRET_KEY_LEN,
        safeky_crypto::hybrid_sig::SIG_SIGNATURE_LEN,
    );
}
