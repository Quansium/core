//! Statistical timing tests of operations on secret data.
//!
//! Usage: `timing [samples] [output.json] [filter]`. The filter selects tests whose name
//! contains it.

use std::cell::RefCell;
use std::collections::BTreeMap;

use quansium_evaluation::timing::{TimingResult, measure};
use quansium_evaluation::{array, classic, mlkem};
use sha2::{Digest, Sha512};

const POOL: usize = 256;

fn data(label: &str, index: usize, length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut counter = 0u64;
    while out.len() < length {
        let block = Sha512::new()
            .chain_update(label.as_bytes())
            .chain_update((index as u64).to_be_bytes())
            .chain_update(counter.to_be_bytes())
            .finalize();
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(length);
    out
}

/// Fixed buffer that receives the input of each measurement.
struct Slot(RefCell<Vec<u8>>);

impl Slot {
    fn new(length: usize) -> Self {
        Self(RefCell::new(vec![0; length]))
    }

    fn load(&self, data: &[u8]) {
        self.0.borrow_mut().copy_from_slice(data);
    }
}

fn main() {
    let samples: usize = std::env::args()
        .nth(1)
        .map_or(200_000, |s| s.parse().expect("number of samples"));
    let filter = std::env::args().nth(3);
    let selected = |name: &str| filter.as_deref().is_none_or(|f| name.contains(f));
    let mut results: BTreeMap<String, TimingResult> = BTreeMap::new();
    let mut record = |name: String, result: TimingResult| {
        println!(
            "{name:<72} t {:>7.2}  medians {:>8} {:>8} ns{}",
            result.max_t,
            result.median_ns[0],
            result.median_ns[1],
            if result.leak_suspected {
                "  LEAK SUSPECTED"
            } else {
                ""
            }
        );
        results.insert(name, result);
    };

    for candidate in mlkem::candidates() {
        let name = candidate.name();
        let keys: Vec<(Vec<u8>, Vec<u8>)> = (0..POOL)
            .map(|i| {
                let seed = data("ML-KEM key", i, 64);
                candidate.keygen(&array(&seed[..32]).unwrap(), &array(&seed[32..]).unwrap())
            })
            .collect();
        let (ek, dk) = &keys[0];
        let encapsulate = |label: &str| -> Vec<Vec<u8>> {
            (0..POOL)
                .map(|i| {
                    candidate
                        .encaps(ek, &array(&data(label, i, 32)).unwrap())
                        .unwrap()
                        .0
                })
                .collect()
        };
        let pools = [
            encapsulate("m"),
            encapsulate("m2"),
            (0..POOL).map(|i| data("c", i, mlkem::CIPHERTEXT_BYTES)).collect(),
        ];
        let (valid, other_valid, random) = (&pools[0], &pools[1], &pools[2]);

        let key = Slot::new(mlkem::DECAPSULATION_KEY_BYTES);
        let ciphertext = Slot::new(mlkem::CIPHERTEXT_BYTES);
        let decapsulate = || candidate.decaps(&key.0.borrow(), &ciphertext.0.borrow());
        key.load(dk);

        // Controls. With the same pool for both classes, t follows the null distribution of the
        // setup. With two pools of valid ciphertexts, t also shows how much the time depends on
        // the ciphertext, which is public.
        let title = format!("ML-KEM-768 decapsulation, control with one pool, {name}");
        if selected(&title) {
            let result = measure(
                "ML-KEM control, same pool",
                samples,
                |_, i| ciphertext.load(&valid[i % POOL]),
                decapsulate,
            );
            record(title, result);
        }

        let title = format!("ML-KEM-768 decapsulation, control with two valid pools, {name}");
        if selected(&title) {
            let result = measure(
                "ML-KEM control",
                samples,
                |class, i| {
                    ciphertext.load(if class == 0 {
                        &valid[i % POOL]
                    } else {
                        &other_valid[i % POOL]
                    })
                },
                decapsulate,
            );
            record(title, result);
        }

        let title = format!("ML-KEM-768 decapsulation, valid or random ciphertext, {name}");
        if selected(&title) {
            let result = measure(
                "ML-KEM valid or random ciphertext",
                samples,
                |class, i| {
                    ciphertext.load(if class == 0 {
                        &valid[i % POOL]
                    } else {
                        &random[i % POOL]
                    })
                },
                decapsulate,
            );
            record(title, result);
        }

        // Only the secret vector s differs between the classes. The encapsulation key, its hash
        // and z stay the same, so public data cannot explain a difference.
        const SECRET: usize = 1152;
        let varied: Vec<Vec<u8>> = keys
            .iter()
            .map(|(_, other)| {
                let mut varied = dk.clone();
                varied[..SECRET].copy_from_slice(&other[..SECRET]);
                varied
            })
            .collect();
        let title = format!("ML-KEM-768 decapsulation, fixed or random secret vector, {name}");
        if selected(&title) {
            let result = measure(
                "ML-KEM fixed or random secret",
                samples,
                |class, i| {
                    key.load(if class == 0 { dk } else { &varied[i % POOL] });
                    ciphertext.load(&random[i % POOL]);
                },
                decapsulate,
            );
            record(title, result);
        }

        // Two different secret vectors, each repeated. Unlike the test above, both classes are
        // equally predictable, so a difference here depends on the values of the secret.
        let title = format!("ML-KEM-768 decapsulation, two fixed secret vectors, {name}");
        if selected(&title) {
            let result = measure(
                "ML-KEM two fixed secrets",
                samples,
                |class, i| {
                    key.load(if class == 0 { dk } else { &varied[1] });
                    ciphertext.load(&random[i % POOL]);
                },
                decapsulate,
            );
            record(title, result);
        }
    }

    // Scalars below the group order, with the leading bit cleared.
    let scalar = |i| {
        let mut s: [u8; 32] = array(&data("P-256 key", i, 32)).unwrap();
        s[0] &= 0x7f;
        s
    };
    let scalars: Vec<[u8; 32]> = (0..POOL).map(scalar).collect();
    let slot = RefCell::new([0u8; 32]);
    let title = "ECDSA P-256 signing, fixed or random private key, p256".to_owned();
    if selected(&title) {
        let result = measure(
            "ECDSA fixed or random key",
            samples / 4,
            |class, i| *slot.borrow_mut() = scalars[if class == 0 { 0 } else { i % POOL }],
            || classic::ecdsa_p256_sign(&slot.borrow(), b"message"),
        );
        record(title, result);
    }

    // Both classes carry an invalid tag. A comparison that stops at the first differing byte
    // would be faster for class 0.
    let aes_key = [7u8; 32];
    let nonce = [9u8; 12];
    let message = data("AES message", 0, 1024);
    let sealed = classic::aes256_gcm_encrypt(&aes_key, &nonce, b"", &message);
    let forged: Vec<Vec<u8>> = [sealed.len() - 16, sealed.len() - 1]
        .iter()
        .map(|&position| {
            let mut out = sealed.clone();
            out[position] ^= 1;
            out
        })
        .collect();
    let input = Slot::new(sealed.len());
    let title = "AES-256-GCM decryption of 1 kB, first or last tag byte wrong, aes-gcm".to_owned();
    if selected(&title) {
        let result = measure(
            "AES-GCM first or last tag byte wrong",
            samples,
            |class, _| input.load(&forged[class as usize]),
            || classic::aes256_gcm_decrypt(&aes_key, &nonce, b"", &input.0.borrow()),
        );
        record(title, result);
    }
    let title =
        "AES-256-GCM decryption of 1 kB, control with the first tag byte wrong in both, aes-gcm".to_owned();
    if selected(&title) {
        let result = measure(
            "AES-GCM control",
            samples,
            |_, _| input.load(&forged[0]),
            || classic::aes256_gcm_decrypt(&aes_key, &nonce, b"", &input.0.borrow()),
        );
        record(title, result);
    }

    if let Some(path) = std::env::args().nth(2) {
        let json = serde_json::to_string_pretty(&results).expect("results serialize");
        std::fs::write(&path, json + "\n").expect("results written");
    }
}
