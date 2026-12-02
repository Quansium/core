//! Median duration of the main operations of each candidate on the native target.
//!
//! Usage: `speed [output.json]`

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;

use quansium_evaluation::{classic, mldsa, mlkem, slhdsa};

fn median(runs: usize, mut operation: impl FnMut()) -> u64 {
    for _ in 0..runs / 10 + 1 {
        operation();
    }
    let mut times: Vec<u64> = (0..runs)
        .map(|_| {
            let start = Instant::now();
            operation();
            start.elapsed().as_nanos() as u64
        })
        .collect();
    times.sort_unstable();
    times[times.len() / 2]
}

fn main() {
    let mut results: BTreeMap<String, BTreeMap<&str, u64>> = BTreeMap::new();
    let message = [0x5au8; 256];
    let context = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";

    for candidate in mldsa::candidates() {
        let (pk, sk) = candidate.keygen(&[1u8; 32]);
        let signature = candidate.sign(&sk, &message, context, &[2u8; 32]).expect("signs");
        let mut row = BTreeMap::new();
        row.insert(
            "keygen",
            median(500, || _ = black_box(candidate.keygen(&[1u8; 32]))),
        );
        // The number of attempts of the signing loop depends on the message, so the median is
        // taken over different messages. Every candidate signs the same messages.
        let mut counter = 0u8;
        row.insert(
            "sign",
            median(1024, || {
                counter = counter.wrapping_add(1);
                let mut varied = message;
                varied[0] = counter;
                _ = black_box(candidate.sign(&sk, &varied, context, &[2u8; 32]))
            }),
        );
        row.insert(
            "verify",
            median(500, || {
                _ = black_box(candidate.verify(&pk, &message, context, &signature))
            }),
        );
        results.insert(format!("ML-DSA-65 {}", candidate.name()), row);
    }

    for candidate in mlkem::candidates() {
        let (ek, dk) = candidate.keygen(&[1u8; 32], &[2u8; 32]);
        let (c, _) = candidate.encaps(&ek, &[3u8; 32]).expect("encapsulates");
        let mut row = BTreeMap::new();
        row.insert(
            "keygen",
            median(2000, || _ = black_box(candidate.keygen(&[1u8; 32], &[2u8; 32]))),
        );
        row.insert(
            "encaps",
            median(2000, || _ = black_box(candidate.encaps(&ek, &[3u8; 32]))),
        );
        row.insert(
            "decaps",
            median(2000, || _ = black_box(candidate.decaps(&dk, &c))),
        );
        results.insert(format!("ML-KEM-768 {}", candidate.name()), row);
    }

    for candidate in slhdsa::candidates() {
        let (pk, sk) = candidate.keygen(&[1u8; 24], &[2u8; 24], &[3u8; 24]);
        let signature = candidate.sign(&sk, &message, &[], None).expect("signs");
        let mut row = BTreeMap::new();
        row.insert(
            "keygen",
            median(5, || {
                _ = black_box(candidate.keygen(&[1u8; 24], &[2u8; 24], &[3u8; 24]))
            }),
        );
        row.insert(
            "sign",
            median(5, || _ = black_box(candidate.sign(&sk, &message, &[], None))),
        );
        row.insert(
            "verify",
            median(50, || {
                _ = black_box(candidate.verify(&pk, &message, &[], &signature))
            }),
        );
        results.insert(format!("SLH-DSA-SHA2-192s {}", candidate.name()), row);
    }

    let mut row = BTreeMap::new();
    row.insert(
        "argon2id_64mib_3_passes_4_lanes",
        median(5, || {
            _ = black_box(classic::argon2id(&classic::Argon2Input {
                password: b"correct horse battery staple",
                salt: &[7u8; 16],
                secret: &[],
                data: &[],
                memory_kib: 65536,
                passes: 3,
                lanes: 4,
                length: 32,
            }))
        }),
    );
    row.insert(
        "ecdsa_p256_sign",
        median(500, || {
            _ = black_box(classic::ecdsa_p256_sign(&[9u8; 32], &message))
        }),
    );
    results.insert("classic".to_owned(), row);

    for (name, row) in &results {
        println!("{name:<32} {row:?}");
    }
    if let Some(path) = std::env::args().nth(1) {
        let json = serde_json::to_string_pretty(&results).expect("results serialize");
        std::fs::write(&path, json + "\n").expect("results written");
    }
}
