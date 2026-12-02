//! Differential tests: the same random and malformed inputs go to every candidate of an
//! algorithm, and the results must be identical. A panic counts as a disagreement.
//!
//! Usage: `differential [output.json]`

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use quansium_evaluation::{array, mldsa, mlkem, slhdsa};
use serde::Serialize;
use sha2::{Digest, Sha512};

const ML_DSA_KEYS: usize = 300;
const ML_KEM_KEYS: usize = 500;
const SLH_DSA_KEYS: usize = 6;

/// Disagreements that are explained in the evaluation report. Any other disagreement or panic
/// fails the run.
const KNOWN: &[(&str, &str)] = &[
    // A flipped bit can give a coefficient of at least q in the expanded private key. fips203
    // rejects such a key. FIPS 203 decodes it modulo q and only requires the hash check, which
    // ml-kem and libcrux-ml-kem implement. Quansium stores seeds, not expanded keys.
    (
        "ML-KEM-768 decapsulation, one bit of the private key flipped",
        "ml-kem libcrux-ml-kem | fips203",
    ),
];

/// Deterministic stream of test data, SHA-512 in counter mode over a label.
struct Stream {
    label: Vec<u8>,
    counter: u64,
    buffer: Vec<u8>,
}

impl Stream {
    fn new(label: &str) -> Self {
        Self {
            label: label.as_bytes().to_vec(),
            counter: 0,
            buffer: Vec::new(),
        }
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        while self.buffer.len() < length {
            let block = Sha512::new()
                .chain_update(&self.label)
                .chain_update(self.counter.to_be_bytes())
                .finalize();
            self.buffer.extend_from_slice(&block);
            self.counter += 1;
        }
        self.buffer.drain(..length).collect()
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        array(&self.bytes(N)).expect("length matches")
    }

    fn below(&mut self, bound: usize) -> usize {
        let value = u64::from_be_bytes(self.array());
        (value % bound as u64) as usize
    }

    /// Flips one random bit.
    fn flip(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = data.to_vec();
        let position = self.below(out.len() * 8);
        out[position / 8] ^= 1 << (position % 8);
        out
    }
}

#[derive(Debug, Default, Serialize)]
struct Tally {
    comparisons: usize,
    disagreements: usize,
    panics: BTreeMap<String, usize>,
    /// Number of disagreements for each grouping of candidates with equal results.
    patterns: BTreeMap<String, usize>,
}

#[derive(Debug, Default, Serialize)]
struct Report {
    cases: BTreeMap<String, Tally>,
}

impl Report {
    /// Calls every candidate and compares the results. Panics are recorded per candidate.
    fn compare<C: ?Sized, T: PartialEq>(
        &mut self,
        case: &str,
        candidates: &[Box<C>],
        names: &[&'static str],
        call: impl Fn(&C) -> T,
    ) -> Option<T> {
        let tally = self.cases.entry(case.to_owned()).or_default();
        tally.comparisons += 1;
        let mut results = Vec::new();
        for (candidate, name) in candidates.iter().zip(names) {
            match catch_unwind(AssertUnwindSafe(|| call(candidate))) {
                Ok(result) => results.push(Some(result)),
                Err(_) => {
                    *tally.panics.entry((*name).to_owned()).or_default() += 1;
                    results.push(None);
                }
            }
        }
        if results
            .windows(2)
            .all(|pair| pair[0].is_some() && pair[0] == pair[1])
            && results[0].is_some()
        {
            return results.into_iter().next().flatten();
        }
        tally.disagreements += 1;
        // Groups of candidates with equal results, for example "ml-kem | fips203 libcrux-ml-kem".
        let mut groups: Vec<(usize, Vec<&str>)> = Vec::new();
        for (index, name) in names.iter().enumerate() {
            match groups
                .iter_mut()
                .find(|(first, _)| results[*first] == results[index])
            {
                Some((_, members)) => members.push(name),
                None => groups.push((index, vec![name])),
            }
        }
        let pattern = groups
            .iter()
            .map(|(_, m)| m.join(" "))
            .collect::<Vec<_>>()
            .join(" | ");
        *tally.patterns.entry(pattern).or_default() += 1;
        None
    }

    fn print(&self) {
        for (case, tally) in &self.cases {
            println!(
                "{case:<64} comparisons {:>5}  disagreements {:>3}  panics {:?}  {:?}",
                tally.comparisons, tally.disagreements, tally.panics, tally.patterns
            );
        }
    }

    fn clean(&self) -> bool {
        self.cases.iter().all(|(case, tally)| {
            tally.panics.is_empty()
                && tally
                    .patterns
                    .keys()
                    .all(|pattern| KNOWN.contains(&(case.as_str(), pattern.as_str())))
        })
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let mut report = Report::default();
    ml_dsa(&mut report);
    ml_kem(&mut report);
    slh_dsa(&mut report);
    report.print();
    if let Some(path) = std::env::args().nth(1) {
        let json = serde_json::to_string_pretty(&report).expect("report serializes");
        std::fs::write(&path, json + "\n").expect("report written");
    }
    std::process::exit(if report.clean() { 0 } else { 1 });
}

fn ml_dsa(report: &mut Report) {
    let candidates = mldsa::candidates();
    let names: Vec<&'static str> = candidates.iter().map(|c| c.name()).collect();
    let mut stream = Stream::new("ML-DSA-65");
    for _ in 0..ML_DSA_KEYS {
        let seed = stream.array::<32>();
        let Some((pk, sk)) = report.compare("ML-DSA-65 key generation", &candidates, &names, |c| {
            c.keygen(&seed)
        }) else {
            continue;
        };
        let length = stream.below(2048);
        let msg = stream.bytes(length);
        let length = stream.below(256);
        let ctx = stream.bytes(length);
        let rnd = if stream.below(2) == 0 {
            [0u8; 32]
        } else {
            stream.array::<32>()
        };
        let Some(Some(sig)) = report.compare("ML-DSA-65 signing", &candidates, &names, |c| {
            c.sign(&sk, &msg, &ctx, &rnd)
        }) else {
            continue;
        };
        let valid = report.compare(
            "ML-DSA-65 verification of valid signatures",
            &candidates,
            &names,
            |c| c.verify(&pk, &msg, &ctx, &sig),
        );
        assert!(
            valid != Some(false),
            "a valid signature was rejected by every candidate"
        );

        let altered = stream.flip(&sig);
        report.compare(
            "ML-DSA-65 verification, one bit of the signature flipped",
            &candidates,
            &names,
            |c| c.verify(&pk, &msg, &ctx, &altered),
        );
        let mut hints = sig.clone();
        let start = mldsa::SIGNATURE_BYTES - 61;
        let random = stream.bytes(61);
        hints[start..].copy_from_slice(&random);
        report.compare(
            "ML-DSA-65 verification, random hint section",
            &candidates,
            &names,
            |c| c.verify(&pk, &msg, &ctx, &hints),
        );
        let random = stream.bytes(mldsa::SIGNATURE_BYTES);
        report.compare(
            "ML-DSA-65 verification, random signature",
            &candidates,
            &names,
            |c| c.verify(&pk, &msg, &ctx, &random),
        );
        let other_key = stream.bytes(mldsa::PUBLIC_KEY_BYTES);
        report.compare(
            "ML-DSA-65 verification, random public key",
            &candidates,
            &names,
            |c| c.verify(&other_key, &msg, &ctx, &sig),
        );
        let altered_msg = if msg.is_empty() {
            vec![0]
        } else {
            stream.flip(&msg)
        };
        report.compare(
            "ML-DSA-65 verification, altered message",
            &candidates,
            &names,
            |c| c.verify(&pk, &altered_msg, &ctx, &sig),
        );
        let mut long_ctx = ctx.clone();
        long_ctx.resize(256, 0);
        report.compare(
            "ML-DSA-65 signing, context of 256 bytes",
            &candidates,
            &names,
            |c| c.sign(&sk, &msg, &long_ctx, &rnd).is_some(),
        );
    }
}

fn ml_kem(report: &mut Report) {
    let candidates = mlkem::candidates();
    let names: Vec<&'static str> = candidates.iter().map(|c| c.name()).collect();
    let mut stream = Stream::new("ML-KEM-768");
    for _ in 0..ML_KEM_KEYS {
        let (d, z) = (stream.array::<32>(), stream.array::<32>());
        let Some((ek, dk)) = report.compare("ML-KEM-768 key generation", &candidates, &names, |c| {
            c.keygen(&d, &z)
        }) else {
            continue;
        };
        let m = stream.array::<32>();
        let Some(Some((c, k))) = report.compare("ML-KEM-768 encapsulation", &candidates, &names, |x| {
            x.encaps(&ek, &m)
        }) else {
            continue;
        };
        let shared = report.compare("ML-KEM-768 decapsulation", &candidates, &names, |x| {
            x.decaps(&dk, &c)
        });
        assert!(
            shared.as_ref() != Some(&None),
            "a valid ciphertext was rejected by every candidate"
        );
        assert!(
            shared.is_none() || shared == Some(Some(k.clone())),
            "shared keys differ"
        );

        let altered = stream.flip(&c);
        report.compare(
            "ML-KEM-768 decapsulation, one bit of the ciphertext flipped",
            &candidates,
            &names,
            |x| x.decaps(&dk, &altered),
        );
        let random = stream.bytes(mlkem::CIPHERTEXT_BYTES);
        report.compare(
            "ML-KEM-768 decapsulation, random ciphertext",
            &candidates,
            &names,
            |x| x.decaps(&dk, &random),
        );
        let random_ek = stream.bytes(mlkem::ENCAPSULATION_KEY_BYTES);
        report.compare("ML-KEM-768 encapsulation, random key", &candidates, &names, |x| {
            x.encaps(&random_ek, &m)
        });
        let altered_ek = stream.flip(&ek);
        report.compare(
            "ML-KEM-768 encapsulation, one bit of the key flipped",
            &candidates,
            &names,
            |x| x.encaps(&altered_ek, &m),
        );
        let altered_dk = stream.flip(&dk);
        report.compare(
            "ML-KEM-768 decapsulation, one bit of the private key flipped",
            &candidates,
            &names,
            |x| x.decaps(&altered_dk, &c),
        );
    }
}

fn slh_dsa(report: &mut Report) {
    let candidates = slhdsa::candidates();
    let names: Vec<&'static str> = candidates.iter().map(|c| c.name()).collect();
    let mut stream = Stream::new("SLH-DSA-SHA2-192s");
    for index in 0..SLH_DSA_KEYS {
        let seeds = (stream.array::<24>(), stream.array::<24>(), stream.array::<24>());
        let Some((pk, sk)) = report.compare("SLH-DSA-SHA2-192s key generation", &candidates, &names, |c| {
            c.keygen(&seeds.0, &seeds.1, &seeds.2)
        }) else {
            continue;
        };
        let length = stream.below(512);
        let msg = stream.bytes(length);
        let length = stream.below(256);
        let ctx = stream.bytes(length);
        let addrnd = (index % 2 == 1).then(|| stream.array::<24>());
        let Some(Some(sig)) = report.compare("SLH-DSA-SHA2-192s signing", &candidates, &names, |c| {
            c.sign(&sk, &msg, &ctx, addrnd.as_ref())
        }) else {
            continue;
        };
        let valid = report.compare(
            "SLH-DSA-SHA2-192s verification of valid signatures",
            &candidates,
            &names,
            |c| c.verify(&pk, &msg, &ctx, &sig),
        );
        assert!(
            valid != Some(false),
            "a valid signature was rejected by every candidate"
        );
        for _ in 0..20 {
            let altered = stream.flip(&sig);
            report.compare(
                "SLH-DSA-SHA2-192s verification, one bit of the signature flipped",
                &candidates,
                &names,
                |c| c.verify(&pk, &msg, &ctx, &altered),
            );
        }
        let random = stream.bytes(slhdsa::SIGNATURE_BYTES);
        report.compare(
            "SLH-DSA-SHA2-192s verification, random signature",
            &candidates,
            &names,
            |c| c.verify(&pk, &msg, &ctx, &random),
        );
        let other_key = stream.bytes(slhdsa::PUBLIC_KEY_BYTES);
        report.compare(
            "SLH-DSA-SHA2-192s verification, random public key",
            &candidates,
            &names,
            |c| c.verify(&other_key, &msg, &ctx, &sig),
        );
    }
}
