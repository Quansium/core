//! Statistical timing tests of the secret operations of Core, as required by CORE-306.
//!
//! The tests follow dudect (Reparaz, Balasch, Verbauwhede, 2017) with the method of the library
//! evaluation: two classes of inputs are measured in a pseudorandom interleaved order, and Welch's
//! t-test compares the classes on the full sample and on samples cropped at five percentiles. A largest
//! absolute t above 4.5 marks a suspected dependence on the class. Before each measurement the input is
//! copied into the same place, outside of the measured region, so that the classes never differ in where
//! their inputs are in memory.
//!
//! Each test measures one step of Core directly, not the public API: the public functions combine the
//! steps with ML-DSA signing, whose number of attempts depends on the key and the message by design, and
//! with Argon2id, which takes much longer than the step that handles the secret. Each test also runs as
//! a control, in which both classes take the inputs of the second class, so a control above the
//! threshold marks noise of the machine rather than a dependence.
//!
//! [`timing`] runs every test with one million samples, or a share of them for slow steps, so that a
//! run of every test natively takes about half an hour on the timing computer. It is ignored by
//! default and runs on the timing computer of decision 0076, natively and in WebAssembly in Node.js,
//! through `timing/run.sh`. [`every_timing_test_runs`] runs each test with a few samples in every test
//! run, so the tests keep working.
//!
//! With `QUANSIUM_TIMING_DIAGNOSTICS=1`, [`timing`] also runs the [`DIAGNOSTICS`]. They separate a
//! dependence of the code on its input from effects of the measurement and of the processor: the same
//! measurement without the code under test, a short chain of multiplications that has no branches and
//! no memory accesses that depend on the data, and steps of Core with two fixed inputs, with a zero
//! input and without the reduction. The tests named "zero or random input" take each step of the
//! reduction of the P-256 private key apart, and compare it with two other ways to compute the remainder.
//! The tests named "P-256 public key" with a step take the public key apart in the same way, with the
//! same private keys as the test of the public key, for the values that it showed in WebAssembly. The
//! same test with another fixed private key tells a dependence on that key from an effect of the whole
//! function.
//! The tests of HKDF-SHA-512 with two fixed or a zero master secret and of SHA-512 alone take apart the
//! HKDF of the account key derivation, whose test alone repeated values natively at commit `1bac8d9`.
//! The tests named "64 times" measure 64 derivations of the same master secret at once: a time that
//! depends on the master secret adds up, while an error of the clock, which moves in steps of about 10 ns
//! on the timing computer, counts once.
//!
//! Steps that are not tested here:
//!
//! * ML-DSA-65 key generation and signing: the rejection sampling of key generation and the attempts of
//!   signing take a number of rounds that depends on the seed and the message by design.
//! * Argon2id: its second half reads memory at addresses that depend on the password by design.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::hint::black_box;
use std::time::Instant;

use crypto_bigint::{U256, U384};
use p256::elliptic_curve::group::Group;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{NonZeroScalar, ProjectivePoint, SecretKey};
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

use crate::backend::{
    Aead, Aes256GcmAead, EcdsaP256, EcdsaP256Signer, GCM_NONCE_LEN, GCM_TAG_LEN, SLHDSA_SEED_LEN, SlhDsa,
    SlhDsaKeyGen,
};
use crate::derivation;
use crate::derivation::{ALGORITHM_ECDSA_P256, ORDER_MINUS_ONE, P256_INPUT_LEN, p256_private_key};
use crate::random::{self, Rng};
use crate::{AccountKeyId, Error, MasterSecret, wordlist};

/// Threshold of dudect for the largest absolute t value.
const THRESHOLD: f64 = 4.5;

/// Samples of a test with a share of 1.
const SAMPLES: usize = 1_000_000;

/// Samples of a test with a share of 1 in [`every_timing_test_runs`].
const SMOKE_SAMPLES: usize = 24;

/// Fewest samples of a test.
const MIN_SAMPLES: usize = 16;

/// A test: its name, its share of the samples and the function that runs it with a number of samples,
/// as a control or not.
struct Test {
    name: &'static str,
    share: f64,
    run: fn(&'static str, usize, bool) -> Outcome,
}

/// Result of a test.
struct Outcome {
    samples: usize,
    /// The t value with the largest absolute value, positive when the first class is slower.
    t: f64,
    /// Mean of the first class minus mean of the second class, at the cropping of `t`.
    mean_difference_ns: f64,
    median_ns: [u64; 2],
}

impl Outcome {
    fn max_t(&self) -> f64 {
        self.t.abs()
    }

    fn json(&self, name: &str, control: bool) -> String {
        format!(
            "{{\"name\":\"{name}\",\"control\":{control},\"samples\":{},\"max_t\":{:.2},\"t\":{:.2},\"mean_difference_ns\":{:.3},\"median_ns\":[{},{}],\"over_threshold\":{}}}",
            self.samples,
            self.max_t(),
            self.t,
            self.mean_difference_ns,
            self.median_ns[0],
            self.median_ns[1],
            self.max_t() > THRESHOLD
        )
    }
}

const TESTS: &[Test] = &[
    Test {
        name: "account key derivation",
        share: 1.0,
        run: derivation,
    },
    Test {
        name: "P-256 private key reduction",
        share: 1.0,
        run: reduction,
    },
    Test {
        name: "P-256 public key",
        share: 0.25,
        run: p256_public_key,
    },
    Test {
        name: "ECDSA P-256 signing",
        share: 0.5,
        run: ecdsa_signing,
    },
    Test {
        name: "SLH-DSA key generation",
        share: 0.005,
        run: slh_dsa_key_generation,
    },
    Test {
        name: "AES-256-GCM tag check",
        share: 1.0,
        run: aes_gcm_tag,
    },
    Test {
        name: "word lookup",
        share: 1.0,
        run: word_lookup,
    },
    Test {
        name: "word output",
        share: 1.0,
        run: word_output,
    },
    Test {
        name: "phrase checksum",
        share: 0.2,
        run: phrase_checksum,
    },
];

/// Fills `out` with bytes of SHA-512 in counter mode over the label of the test and `index`.
fn stream(label: &str, index: u64, out: &mut [u8]) {
    for (counter, chunk) in (0u32..).zip(out.chunks_mut(64)) {
        let block = Sha512::new()
            .chain_update(b"QUANSIUM-TIMING")
            .chain_update(label.as_bytes())
            .chain_update(index.to_be_bytes())
            .chain_update(counter.to_be_bytes())
            .finalize();
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
}

/// All ones for the first class and zero for the second class. In a control it is zero for both classes.
///
/// A branch on the class would run different code for each class directly before the measurement and
/// leave the processor in a different state, which a control does not show. Every test therefore prepares
/// the inputs of both classes before each measurement and selects one of them with this mask.
fn class_mask(class: u8, control: bool) -> u8 {
    0u8.wrapping_sub(black_box(class ^ 1) & black_box(u8::from(!control)))
}

/// `first` for a mask of ones and `second` for a mask of zero, without a branch.
fn select<const N: usize>(mask: u8, first: &[u8; N], second: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    for ((o, a), b) in out.iter_mut().zip(first).zip(second) {
        *o = (a & mask) | (b & !mask);
    }
    out
}

/// Writes `first` or `second`, two ASCII texts of the same length, into `out` as [`select`] does.
fn select_text(mask: u8, first: &str, second: &str, out: &mut String) {
    debug_assert_eq!(first.len(), second.len());
    out.clear();
    for (a, b) in first.bytes().zip(second.bytes()) {
        out.push(char::from((a & mask) | (b & !mask)));
    }
}

/// `N` pseudorandom bytes from the label of the test and `index`.
fn random_input<const N: usize>(label: &str, index: u64) -> [u8; N] {
    let mut out = [0u8; N];
    stream(label, index, &mut out);
    out
}

/// The input of a measurement: the fixed input for the first class, and a new pseudorandom input for
/// the second class. In a control both classes take the input of the second class. Both inputs are
/// computed for both classes.
fn input<const N: usize>(label: &str, class: u8, index: u64, control: bool) -> [u8; N] {
    let fixed = random_input(label, u64::MAX);
    let random = random_input(label, index);
    select(class_mask(class, control), &fixed, &random)
}

/// Measures `operation` for `samples` inputs. Before each measurement, outside of the measured region,
/// `load(state, class, index)` writes the input of the class into `state`, which `operation` reads.
fn measure<S, O>(
    label: &str,
    samples: usize,
    state: &mut S,
    mut load: impl FnMut(&mut S, u8, u64),
    mut operation: impl FnMut(&mut S) -> O,
) -> Outcome {
    let mut order = alloc::vec![0u8; samples.div_ceil(8)];
    stream(&format!("{label}/order"), 0, &mut order);
    let class = |i: usize| (order[i / 8] >> (i % 8)) & 1;
    // Warm up caches and branch predictors.
    for i in 0..(samples / 20).max(1) {
        load(state, class(i), i as u64);
        black_box(operation(state));
    }
    let mut times = [Vec::with_capacity(samples), Vec::with_capacity(samples)];
    for i in 0..samples {
        let c = class(i);
        load(state, c, i as u64);
        let start = Instant::now();
        black_box(operation(state));
        let elapsed = start.elapsed().as_nanos();
        times[usize::from(c)].push(u64::try_from(elapsed).unwrap_or(u64::MAX));
    }
    analyse(samples, times)
}

fn analyse(samples: usize, mut times: [Vec<u64>; 2]) -> Outcome {
    for t in &mut times {
        t.sort_unstable();
    }
    let median = |t: &Vec<u64>| t.get(t.len() / 2).copied().unwrap_or(0);
    // Both classes are cropped at the same limits, taken from the pooled distribution.
    let mut pooled: Vec<u64> = times[0].iter().chain(&times[1]).copied().collect();
    pooled.sort_unstable();
    let mut largest = (0.0f64, 0.0f64);
    for percentile in [100.0, 99.0, 95.0, 90.0, 75.0, 50.0] {
        let index = ((pooled.len() as f64 * percentile / 100.0) as usize).min(pooled.len() - 1);
        let limit = pooled[index];
        let crop =
            |t: &Vec<u64>| -> Vec<f64> { t.iter().filter(|&&x| x <= limit).map(|&x| x as f64).collect() };
        if let Some((t, difference)) = welch(&crop(&times[0]), &crop(&times[1]))
            && t.abs() > largest.0.abs()
        {
            largest = (t, difference);
        }
    }
    Outcome {
        samples,
        t: largest.0,
        mean_difference_ns: largest.1,
        median_ns: [median(&times[0]), median(&times[1])],
    }
}

/// Welch's t of `a` against `b`, and the difference of their means.
fn welch(a: &[f64], b: &[f64]) -> Option<(f64, f64)> {
    if a.len() < 2 || b.len() < 2 {
        return None;
    }
    let mean = |x: &[f64]| x.iter().sum::<f64>() / x.len() as f64;
    let variance = |x: &[f64], m: f64| x.iter().map(|v| (v - m).powi(2)).sum::<f64>() / (x.len() - 1) as f64;
    let (ma, mb) = (mean(a), mean(b));
    let denominator = (variance(a, ma) / a.len() as f64 + variance(b, mb) / b.len() as f64).sqrt();
    (denominator > 0.0).then(|| ((ma - mb) / denominator, ma - mb))
}

/// HKDF-SHA-512 and the reduction of the P-256 private key, for a fixed or a random master secret.
fn derivation(name: &'static str, samples: usize, control: bool) -> Outcome {
    let id = AccountKeyId {
        chain_id: 1,
        account_index: 0,
        key_index: 0,
    };
    let mut secret = MasterSecret::from_bytes([0; 32]);
    measure(
        name,
        samples,
        &mut secret,
        |s, class, index| *s = MasterSecret::from_bytes(input(name, class, index, control)),
        |s| s.p256_private_key(&id),
    )
}

/// `d = (x mod (n - 1)) + 1` for a fixed or a random `x`.
fn reduction(name: &'static str, samples: usize, control: bool) -> Outcome {
    let mut x = [0u8; P256_INPUT_LEN];
    measure(
        name,
        samples,
        &mut x,
        |x, class, index| *x = input(name, class, index, control),
        |x| p256_private_key(x),
    )
}

/// A valid P-256 private key from 48 input bytes, as key derivation makes it.
fn private_key(name: &str, class: u8, index: u64, control: bool) -> [u8; 32] {
    *p256_private_key(&input(name, class, index, control))
}

/// The public key of a fixed or a random P-256 private key, as key derivation computes it with a new
/// random mask. The private keys depend on the name of the test.
fn p256_public_key(name: &'static str, samples: usize, control: bool) -> Outcome {
    let mut d = [0u8; 32];
    measure(
        name,
        samples,
        &mut d,
        |d, class, index| *d = private_key(name, class, index, control),
        |d| derivation::p256_public_key(d, random::fill),
    )
}

/// ECDSA P-256 signing of a fixed digest with a fixed or a random private key. The random source gives
/// the same additional data in every call, so the nonce depends only on the key and the digest, and a new
/// random mask, as outside the tests.
fn ecdsa_signing(name: &'static str, samples: usize, control: bool) -> Outcome {
    let digest = [0x5a; 32];
    let mut d = [0u8; 32];
    measure(
        name,
        samples,
        &mut d,
        |d, class, index| *d = private_key(name, class, index, control),
        |d| {
            let mut rng = Rng::new(|b: &mut [u8]| -> Result<(), Error> {
                if b.len() == P256_INPUT_LEN {
                    return random::fill(b);
                }
                b.fill(0x17);
                Ok(())
            });
            EcdsaP256::sign_prehash(d, &digest, &mut rng)
        },
    )
}

/// The SLH-DSA-SHA2-192s public key of fixed or random seeds, as the recovery key is derived.
fn slh_dsa_key_generation(name: &'static str, samples: usize, control: bool) -> Outcome {
    let mut seeds = [[0u8; SLHDSA_SEED_LEN]; 3];
    measure(
        name,
        samples,
        &mut seeds,
        |s, class, index| {
            let bytes: [u8; 3 * SLHDSA_SEED_LEN] = input(name, class, index, control);
            let (chunks, _) = bytes.as_chunks::<SLHDSA_SEED_LEN>();
            for (seed, chunk) in s.iter_mut().zip(chunks) {
                *seed = *chunk;
            }
        },
        |s| SlhDsa::public_key(&s[0], &s[1], &s[2]),
    )
}

/// Decryption of a vault ciphertext with a wrong first or a wrong last byte of the tag. In a control
/// both classes have a wrong last byte.
fn aes_gcm_tag(name: &'static str, samples: usize, control: bool) -> Outcome {
    let key: [u8; 32] = input(name, 0, 0, false);
    let nonce = [0x24; GCM_NONCE_LEN];
    let aad = [0x42; 61];
    let plaintext: [u8; 32] = input(name, 1, 0, false);
    let mut ciphertext = plaintext;
    let Ok(tag) = Aead::encrypt(&key, &nonce, &aad, &mut ciphertext) else {
        return Outcome {
            samples: 0,
            t: f64::NAN,
            mean_difference_ns: f64::NAN,
            median_ns: [0, 0],
        };
    };
    let (mut first, mut last) = (tag, tag);
    first[0] ^= 1;
    last[GCM_TAG_LEN - 1] ^= 1;
    let mut state = (ciphertext, tag);
    measure(
        name,
        samples,
        &mut state,
        |(data, t), class, _| {
            *data = ciphertext;
            *t = select(class_mask(class, control), &first, &last);
        },
        |(data, t)| Aead::decrypt(&key, &nonce, &aad, data, t),
    )
}

/// The words of the list, grouped by their length in letters.
fn words_by_length() -> Vec<Vec<(u16, String)>> {
    let mut groups: Vec<Vec<(u16, String)>> = (0..=wordlist::MAX_LEN).map(|_| Vec::new()).collect();
    for n in 0..wordlist::COUNT as u16 {
        let mut word = String::new();
        wordlist::push_word(n, &mut word);
        groups[word.len()].push((n, word));
    }
    groups
}

/// Picks a word of `group` with a pseudorandom number from the label and the index.
fn pick<'a>(group: &'a [(u16, String)], label: &str, index: u64) -> &'a (u16, String) {
    let mut bytes = [0u8; 8];
    stream(label, index, &mut bytes);
    &group[(u64::from_be_bytes(bytes) % group.len() as u64) as usize]
}

/// Lookup of a fixed or a random word of five letters. Words of other lengths take a different number
/// of steps before the lookup, and the length of a phrase is shown to its owner.
fn word_lookup(name: &'static str, samples: usize, control: bool) -> Outcome {
    let groups = words_by_length();
    let five = &groups[5];
    let mut word = String::with_capacity(wordlist::MAX_LEN);
    measure(
        name,
        samples,
        &mut word,
        |w, class, index| {
            let (fixed, random) = (pick(five, name, u64::MAX), pick(five, name, index));
            select_text(class_mask(class, control), &fixed.1, &random.1, w);
        },
        |w| wordlist::index(w),
    )
}

/// Output of a fixed or a random word of five letters, as a phrase is written.
fn word_output(name: &'static str, samples: usize, control: bool) -> Outcome {
    let groups = words_by_length();
    let five = &groups[5];
    let mut state = (0u16, String::with_capacity(wordlist::MAX_LEN));
    measure(
        name,
        samples,
        &mut state,
        |(n, text), class, index| {
            let (fixed, random) = (pick(five, name, u64::MAX), pick(five, name, index));
            let mask = class_mask(class, control);
            *n = u16::from_ne_bytes(select(mask, &fixed.0.to_ne_bytes(), &random.0.to_ne_bytes()));
            text.clear();
        },
        |(n, text)| wordlist::push_word(*n, text),
    )
}

/// Label of the phrases of [`phrase_checksum`] and [`phrase_two_fixed`], so that both use the same fixed
/// phrase.
const PHRASES: &str = "phrase checksum";

/// A fixed backup phrase with a wrong checksum, and random phrases with a wrong checksum whose words
/// after the first are random words of the same lengths as the words of the fixed phrase. The first
/// word holds the version and is the same in all of them.
struct Phrases {
    groups: Vec<Vec<(u16, String)>>,
    fixed: Vec<(u16, String)>,
}

impl Phrases {
    fn new() -> Self {
        let mut fixed: Vec<(u16, String)> = Vec::new();
        for i in 0..25u64 {
            let mut bytes = [0u8; 8];
            stream(PHRASES, u64::MAX - i, &mut bytes);
            // The first word carries version 1 in its first three bits.
            let n = if i == 0 {
                (1 << 8) | u16::from(bytes[0])
            } else {
                (u64::from_be_bytes(bytes) % wordlist::COUNT as u64) as u16
            };
            let mut word = String::new();
            wordlist::push_word(n, &mut word);
            fixed.push((n, word));
        }
        let phrases = Self {
            groups: words_by_length(),
            fixed,
        };
        assert!(
            Self::mistyped(&phrases.fixed()),
            "the fixed phrase must have a wrong checksum"
        );
        phrases
    }

    fn mistyped(phrase: &str) -> bool {
        matches!(
            MasterSecret::from_backup_phrase(phrase),
            Err(Error::MistypedPhrase)
        )
    }

    fn fixed(&self) -> String {
        self.fixed
            .iter()
            .map(|(_, w)| w.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The random phrase of `index`. A random phrase that happens to be valid is drawn again.
    fn random(&self, index: u64) -> String {
        let mut draw = index;
        loop {
            let mut words: Vec<&str> = Vec::with_capacity(25);
            words.push(&self.fixed[0].1);
            for (i, (_, w)) in (1u64..).zip(&self.fixed[1..]) {
                words.push(&pick(&self.groups[w.len()], PHRASES, (draw << 5) | i).1);
            }
            let phrase = words.join(" ");
            if Self::mistyped(&phrase) {
                return phrase;
            }
            draw = draw.wrapping_add(1 << 40);
        }
    }
}

/// Reading a backup phrase with a wrong checksum: the fixed phrase of [`Phrases`] or a random one. Both
/// classes are read up to the comparison of the checksums and give [`Error::MistypedPhrase`]. Both
/// classes draw a random phrase before each measurement, so that the work before the measurement is
/// the same.
fn phrase_checksum(name: &'static str, samples: usize, control: bool) -> Outcome {
    let phrases = Phrases::new();
    let fixed = phrases.fixed();
    let mut phrase = String::with_capacity(25 * wordlist::MAX_LEN + 24);
    measure(
        name,
        samples,
        &mut phrase,
        |p, class, index| {
            let random = phrases.random(index);
            select_text(class_mask(class, control), &fixed, &random, p);
        },
        |p| MasterSecret::from_backup_phrase(p),
    )
}

/// Diagnostic tests, run by [`timing`] with `QUANSIUM_TIMING_DIAGNOSTICS=1`. Each of them, like the
/// tests, also runs as a control in which both classes take the input of the second class.
const DIAGNOSTICS: &[Test] = &[
    Test {
        name: "measurement only",
        share: 1.0,
        run: measurement_only,
    },
    Test {
        name: "multiplication chain",
        share: 1.0,
        run: multiplication_chain,
    },
    Test {
        name: "HKDF-SHA-512 of an account key",
        share: 1.0,
        run: hkdf_only,
    },
    Test {
        name: "HKDF-SHA-512 of an account key, two fixed inputs",
        share: 1.0,
        run: hkdf_two_fixed,
    },
    Test {
        name: "HKDF-SHA-512 of an account key, zero or random input",
        share: 1.0,
        run: hkdf_zero,
    },
    Test {
        name: "account key derivation, 64 times, fixed or random input",
        share: 0.1,
        run: derivation_repeated,
    },
    Test {
        name: "HKDF-SHA-512 of an account key, 64 times, fixed or random input",
        share: 0.1,
        run: hkdf_only_repeated,
    },
    Test {
        name: "HKDF-SHA-512 of an account key, 64 times, two fixed inputs",
        share: 0.1,
        run: hkdf_two_fixed_repeated,
    },
    Test {
        name: "HKDF-SHA-512 of an account key, 64 times, zero or random input",
        share: 0.1,
        run: hkdf_zero_repeated,
    },
    Test {
        name: "SHA-512 of one block, fixed or random input",
        share: 1.0,
        run: sha512_block,
    },
    Test {
        name: "P-256 private key reduction, two fixed inputs",
        share: 1.0,
        run: reduction_two_fixed,
    },
    Test {
        name: "P-256 private key reduction, zero or random input",
        share: 1.0,
        run: reduction_zero,
    },
    Test {
        name: "phrase checksum, two fixed phrases",
        share: 0.2,
        run: phrase_two_fixed,
    },
    Test {
        name: "multiplication chain, zero or random input",
        share: 1.0,
        run: chain_zero,
    },
    Test {
        name: "reduction step bytes to integer, zero or random input",
        share: 1.0,
        run: step_bytes,
    },
    Test {
        name: "reduction step remainder, zero or random input",
        share: 1.0,
        run: step_remainder,
    },
    Test {
        name: "reduction step add one and encode, zero or random input",
        share: 1.0,
        run: step_encode,
    },
    Test {
        name: "reduction step erase, zero or random input",
        share: 1.0,
        run: step_erase,
    },
    Test {
        name: "remainder variable in the divisor only, zero or random input",
        share: 1.0,
        run: remainder_vartime,
    },
    Test {
        name: "bitwise remainder, zero or random input",
        share: 0.2,
        run: remainder_bitwise,
    },
    Test {
        name: "P-256 public key, another fixed input",
        share: 0.25,
        run: p256_public_key,
    },
    Test {
        name: "P-256 public key, two fixed inputs",
        share: 0.25,
        run: public_key_two_fixed,
    },
    Test {
        name: "P-256 public key step parsing, fixed or random input",
        share: 1.0,
        run: public_key_parsing,
    },
    Test {
        name: "P-256 public key step scalar multiplication, fixed or random input",
        share: 0.25,
        run: public_key_multiplication,
    },
    Test {
        name: "P-256 public key step affine coordinates and encoding, fixed or random input",
        share: 0.25,
        run: public_key_encoding,
    },
];

/// The measurement of [`reduction`] with an operation that only returns its input.
fn measurement_only(name: &'static str, samples: usize, control: bool) -> Outcome {
    let mut x = [0u8; P256_INPUT_LEN];
    measure(
        name,
        samples,
        &mut x,
        |x, class, index| *x = input(name, class, index, control),
        |x| *x,
    )
}

/// 384 dependent 64-bit multiplications of a fixed or a random input, without branches and without
/// memory accesses that depend on the input, taking about as long as [`reduction`].
fn multiplication_chain(name: &'static str, samples: usize, control: bool) -> Outcome {
    let mut x = [0u8; P256_INPUT_LEN];
    measure(
        name,
        samples,
        &mut x,
        |x, class, index| *x = input(name, class, index, control),
        |x| chain(x),
    )
}

/// The operation of [`multiplication_chain`].
fn chain(x: &[u8; P256_INPUT_LEN]) -> (u64, u64) {
    let (chunks, _) = x.as_chunks::<8>();
    let (mut low, mut high) = (0u64, 0u64);
    for _ in 0..64 {
        for chunk in chunks {
            let v = u64::from_le_bytes(*chunk);
            let product = u128::from(low ^ v) * u128::from(v | 1);
            low = product as u64;
            high = high.wrapping_add((product >> 64) as u64);
        }
    }
    (low, high)
}

/// HKDF-SHA-512 of the input of the P-256 private key, without the reduction, for a fixed or a random
/// master secret.
fn hkdf_only(name: &'static str, samples: usize, control: bool) -> Outcome {
    let id = AccountKeyId {
        chain_id: 1,
        account_index: 0,
        key_index: 0,
    };
    let mut secret = MasterSecret::from_bytes([0; 32]);
    measure(
        name,
        samples,
        &mut secret,
        |s, class, index| *s = MasterSecret::from_bytes(input(name, class, index, control)),
        |s| {
            let mut x = [0u8; P256_INPUT_LEN];
            s.expand(&id, ALGORITHM_ECDSA_P256, &mut x).map(|()| x)
        },
    )
}

/// The account key of the tests of HKDF-SHA-512.
const HKDF_ID: AccountKeyId = AccountKeyId {
    chain_id: 1,
    account_index: 0,
    key_index: 0,
};

/// Measures [`hkdf_only`] for a master secret that `load` writes before each measurement.
fn hkdf_with(
    name: &'static str,
    samples: usize,
    mut load: impl FnMut(&mut MasterSecret, u8, u64),
) -> Outcome {
    let mut secret = MasterSecret::from_bytes([0; 32]);
    measure(name, samples, &mut secret, &mut load, |s| {
        let mut x = [0u8; P256_INPUT_LEN];
        s.expand(&HKDF_ID, ALGORITHM_ECDSA_P256, &mut x).map(|()| x)
    })
}

/// [`hkdf_only`] of two different fixed master secrets. Both classes compute a random input before each
/// measurement, so that the work before the measurement is the same. A value here and not in
/// [`hkdf_only`] depends on the two values, and a value only in [`hkdf_only`] on whether the input
/// repeats.
fn hkdf_two_fixed(name: &'static str, samples: usize, control: bool) -> Outcome {
    let first: [u8; 32] = input(name, 0, 0, false);
    let second: [u8; 32] = input(name, 1, 0, false);
    hkdf_with(name, samples, |s, class, index| {
        black_box(input::<32>(name, 1, index, false));
        *s = MasterSecret::from_bytes(select(class_mask(class, control), &first, &second));
    })
}

/// [`hkdf_only`] of a master secret of zero bytes or a random master secret.
fn hkdf_zero(name: &'static str, samples: usize, control: bool) -> Outcome {
    hkdf_with(name, samples, |s, class, index| {
        let random = input(name, 1, index, false);
        *s = MasterSecret::from_bytes(select(class_mask(class, control), &[0; 32], &random));
    })
}

/// Derivations in one measurement of the tests named "64 times".
const REPEATS: usize = 64;

/// The test `single` with [`REPEATS`] derivations of the same master secret in one measurement, with the
/// master secrets of `single`. A time of the derivation that depends on the master secret adds up over
/// the derivations, while an error of the clock or of the start of the measurement counts once. The mean
/// difference is that of the whole measurement.
fn hkdf_repeated(
    name: &'static str,
    single: &'static str,
    samples: usize,
    mut load: impl FnMut(&'static str, &mut MasterSecret, u8, u64),
) -> Outcome {
    let mut secret = MasterSecret::from_bytes([0; 32]);
    measure(
        name,
        samples,
        &mut secret,
        |s, class, index| load(single, s, class, index),
        |s| {
            let mut x = [0u8; P256_INPUT_LEN];
            for _ in 0..REPEATS {
                let result = black_box(&*s).expand(&HKDF_ID, ALGORITHM_ECDSA_P256, black_box(&mut x));
                debug_assert!(result.is_ok());
            }
            x
        },
    )
}

/// [`derivation`], [`REPEATS`] times in one measurement, with the master secrets of [`derivation`].
fn derivation_repeated(name: &'static str, samples: usize, control: bool) -> Outcome {
    let mut secret = MasterSecret::from_bytes([0; 32]);
    measure(
        name,
        samples,
        &mut secret,
        |s, class, index| {
            *s = MasterSecret::from_bytes(input("account key derivation", class, index, control));
        },
        |s| {
            for _ in 0..REPEATS {
                let key = black_box(&*s).p256_private_key(&HKDF_ID);
                debug_assert!(key.is_ok());
                black_box(&key);
            }
        },
    )
}

/// [`hkdf_only`], [`REPEATS`] times in one measurement.
fn hkdf_only_repeated(name: &'static str, samples: usize, control: bool) -> Outcome {
    hkdf_repeated(
        name,
        "HKDF-SHA-512 of an account key",
        samples,
        |label, s, class, index| {
            *s = MasterSecret::from_bytes(input(label, class, index, control));
        },
    )
}

/// [`hkdf_two_fixed`], [`REPEATS`] times in one measurement.
fn hkdf_two_fixed_repeated(name: &'static str, samples: usize, control: bool) -> Outcome {
    let single = "HKDF-SHA-512 of an account key, two fixed inputs";
    let first: [u8; 32] = input(single, 0, 0, false);
    let second: [u8; 32] = input(single, 1, 0, false);
    hkdf_repeated(name, single, samples, |label, s, class, index| {
        black_box(input::<32>(label, 1, index, false));
        *s = MasterSecret::from_bytes(select(class_mask(class, control), &first, &second));
    })
}

/// [`hkdf_zero`], [`REPEATS`] times in one measurement.
fn hkdf_zero_repeated(name: &'static str, samples: usize, control: bool) -> Outcome {
    let single = "HKDF-SHA-512 of an account key, zero or random input";
    hkdf_repeated(name, single, samples, |label, s, class, index| {
        let random = input(label, 1, index, false);
        *s = MasterSecret::from_bytes(select(class_mask(class, control), &[0; 32], &random));
    })
}

/// SHA-512 of a fixed or a random input of 64 bytes, which is one compression of a block with its
/// padding. HKDF-SHA-512 of an account key consists of such compressions.
fn sha512_block(name: &'static str, samples: usize, control: bool) -> Outcome {
    let mut x = [0u8; 64];
    measure(
        name,
        samples,
        &mut x,
        |x, class, index| *x = input(name, class, index, control),
        |x| Sha512::digest(*x),
    )
}

/// [`reduction`] of two different fixed inputs. Both classes compute a random input before each
/// measurement, so that the work before the measurement is the same.
fn reduction_two_fixed(name: &'static str, samples: usize, control: bool) -> Outcome {
    let first: [u8; P256_INPUT_LEN] = input(name, 0, 0, false);
    let second: [u8; P256_INPUT_LEN] = input(name, 1, 0, false);
    let mut x = [0u8; P256_INPUT_LEN];
    measure(
        name,
        samples,
        &mut x,
        |x, class, index| {
            black_box(input::<P256_INPUT_LEN>(name, 1, index, false));
            *x = select(class_mask(class, control), &first, &second);
        },
        |x| p256_private_key(x),
    )
}

/// [`reduction`] of an input of zero bytes or a random input.
fn reduction_zero(name: &'static str, samples: usize, control: bool) -> Outcome {
    let mut x = [0u8; P256_INPUT_LEN];
    measure(
        name,
        samples,
        &mut x,
        |x, class, index| {
            let random = input(name, 1, index, false);
            *x = select(class_mask(class, control), &[0; P256_INPUT_LEN], &random);
        },
        |x| p256_private_key(x),
    )
}

/// Measures `operation` on a state made by `make` from 48 zero bytes in the first class and from 48 random
/// bytes in the second. Both classes compute the random bytes before each measurement, and `make` runs
/// outside of the measured region.
fn zero_or_random<S, O>(
    name: &'static str,
    samples: usize,
    control: bool,
    mut state: S,
    make: impl Fn(&[u8; P256_INPUT_LEN]) -> S,
    operation: impl FnMut(&mut S) -> O,
) -> Outcome {
    measure(
        name,
        samples,
        &mut state,
        |s, class, index| {
            let random = input(name, 1, index, false);
            *s = make(&select(class_mask(class, control), &[0; P256_INPUT_LEN], &random));
        },
        operation,
    )
}

/// Name of the test of [`p256_public_key`]. The diagnostic tests of the public key take their fixed and
/// random private keys from this name, so that they measure the same keys as that test.
const PUBLIC_KEY: &str = "P-256 public key";

/// [`p256_public_key`] of the fixed private key of [`PUBLIC_KEY`] and of another fixed private key.
/// Both classes compute a random private key before each measurement, so that the work before the
/// measurement is the same.
fn public_key_two_fixed(name: &'static str, samples: usize, control: bool) -> Outcome {
    let first = private_key(PUBLIC_KEY, 0, 0, false);
    let second = private_key(name, 1, 0, false);
    let mut d = [0u8; 32];
    measure(
        name,
        samples,
        &mut d,
        |d, class, index| {
            black_box(private_key(PUBLIC_KEY, 1, index, false));
            *d = select(class_mask(class, control), &first, &second);
        },
        |d| derivation::p256_public_key(d, random::fill),
    )
}

/// The scalar of a fixed or a random P-256 private key, as [`p256_public_key`] reads it.
fn public_key_scalar(name: &str, class: u8, index: u64, control: bool) -> NonZeroScalar {
    let d = private_key(name, class, index, control);
    // The reduction gives every private key in the range from 1 to n - 1.
    SecretKey::from_slice(&d)
        .expect("a reduced private key")
        .to_nonzero_scalar()
}

/// The first step of [`p256_public_key`] alone: reading the private key and checking its range.
fn public_key_parsing(name: &'static str, samples: usize, control: bool) -> Outcome {
    let mut d = [0u8; 32];
    measure(
        name,
        samples,
        &mut d,
        |d, class, index| *d = private_key(PUBLIC_KEY, class, index, control),
        |d| SecretKey::from_slice(d).is_ok(),
    )
}

/// The second step of [`p256_public_key`] alone: the multiplication of the base point by the scalar,
/// in projective coordinates.
fn public_key_multiplication(name: &'static str, samples: usize, control: bool) -> Outcome {
    let mut k = public_key_scalar(PUBLIC_KEY, 1, 0, false);
    measure(
        name,
        samples,
        &mut k,
        |k, class, index| *k = public_key_scalar(PUBLIC_KEY, class, index, control),
        |k| ProjectivePoint::mul_by_generator(k),
    )
}

/// The last steps of [`p256_public_key`] alone: the conversion of the point to affine coordinates,
/// which inverts a field element, and its uncompressed encoding.
fn public_key_encoding(name: &'static str, samples: usize, control: bool) -> Outcome {
    let mut point = ProjectivePoint::GENERATOR;
    measure(
        name,
        samples,
        &mut point,
        |point, class, index| {
            *point = ProjectivePoint::mul_by_generator(&public_key_scalar(PUBLIC_KEY, class, index, control));
        },
        |point| {
            let encoded = point.to_affine().to_sec1_point(false);
            <[u8; 65]>::try_from(encoded.as_bytes()).ok()
        },
    )
}

/// [`multiplication_chain`] of zero bytes or random bytes: whether the processor alone takes longer for
/// zero operands.
fn chain_zero(name: &'static str, samples: usize, control: bool) -> Outcome {
    zero_or_random(name, samples, control, [0; P256_INPUT_LEN], |x| *x, |x| chain(x))
}

/// The first step of [`p256_private_key`]: the 48 bytes as an integer.
fn step_bytes(name: &'static str, samples: usize, control: bool) -> Outcome {
    zero_or_random(
        name,
        samples,
        control,
        [0; P256_INPUT_LEN],
        |x| *x,
        |x| U384::from_be_slice(x),
    )
}

/// The second step of [`p256_private_key`]: the constant time remainder of `crypto-bigint`.
fn step_remainder(name: &'static str, samples: usize, control: bool) -> Outcome {
    zero_or_random(
        name,
        samples,
        control,
        U384::ZERO,
        |x| U384::from_be_slice(x),
        |w| w.rem(&ORDER_MINUS_ONE),
    )
}

/// The last steps of [`p256_private_key`]: adding one and encoding as 32 bytes, for the first 32 bytes of
/// the input as the remainder.
fn step_encode(name: &'static str, samples: usize, control: bool) -> Outcome {
    zero_or_random(
        name,
        samples,
        control,
        U256::ZERO,
        |x| U256::from_be_slice(x.first_chunk::<32>().map_or(&[0; 32][..], |c| &c[..])),
        |d| {
            let encoded = d.wrapping_add(&U256::ONE).to_be_bytes();
            let mut out = [0u8; 32];
            for (o, b) in out.iter_mut().zip(encoded.as_ref()) {
                *o = *b;
            }
            out
        },
    )
}

/// The erasure at the end of [`p256_private_key`], of an integer, a remainder and an encoding that hold
/// the input.
fn step_erase(name: &'static str, samples: usize, control: bool) -> Outcome {
    zero_or_random(
        name,
        samples,
        control,
        (U384::ZERO, U256::ZERO, [0u8; 32]),
        |x| {
            let head = x.first_chunk::<32>().copied().unwrap_or([0; 32]);
            (U384::from_be_slice(x), U256::from_be_slice(&head), head)
        },
        |s| {
            let mut copy = *s;
            copy.0.zeroize();
            copy.1.zeroize();
            copy.2.zeroize();
            black_box(copy)
        },
    )
}

/// The remainder of `crypto-bigint` that takes variable time only in the divisor, which is fixed here.
fn remainder_vartime(name: &'static str, samples: usize, control: bool) -> Outcome {
    zero_or_random(
        name,
        samples,
        control,
        U384::ZERO,
        |x| U384::from_be_slice(x),
        |w| w.rem_vartime(&ORDER_MINUS_ONE),
    )
}

/// A remainder by `n - 1` computed bit by bit with masks, as a reference without the division of
/// `crypto-bigint`.
fn remainder_bitwise(name: &'static str, samples: usize, control: bool) -> Outcome {
    zero_or_random(
        name,
        samples,
        control,
        [0; P256_INPUT_LEN],
        |x| *x,
        |x| bitwise_remainder(x),
    )
}

/// `x mod (n - 1)` as five little-endian 64-bit words: for each bit of `x`, the remainder is shifted in
/// the bit and `n - 1` is subtracted under a mask.
fn bitwise_remainder(x: &[u8; P256_INPUT_LEN]) -> [u64; 5] {
    let bytes = ORDER_MINUS_ONE.as_ref().to_be_bytes();
    let mut m = [0u64; 5];
    for (word, chunk) in m.iter_mut().zip(bytes.as_ref().rchunks(8)) {
        *word = chunk.iter().fold(0, |a, b| (a << 8) | u64::from(*b));
    }
    let mut r = [0u64; 5];
    for byte in x {
        for i in (0..8).rev() {
            let mut carry = u64::from((byte >> i) & 1);
            for word in &mut r {
                let next = (*word << 1) | carry;
                carry = *word >> 63;
                *word = next;
            }
            let mut t = [0u64; 5];
            let mut borrow = 0u64;
            for ((t, r), m) in t.iter_mut().zip(&r).zip(&m) {
                let (d, b1) = r.overflowing_sub(*m);
                let (d, b2) = d.overflowing_sub(borrow);
                *t = d;
                borrow = u64::from(b1 | b2);
            }
            // Keep r when the subtraction borrowed, that is when r < n - 1. The mask goes through
            // black_box, because without it the compiler turns the selection into a branch.
            let keep = black_box(borrow.wrapping_neg());
            for (r, t) in r.iter_mut().zip(&t) {
                *r = (*r & keep) | (*t & !keep);
            }
        }
    }
    r
}

/// [`phrase_checksum`] of two different fixed phrases: the fixed phrase of [`Phrases`] and one random
/// phrase drawn once.
fn phrase_two_fixed(name: &'static str, samples: usize, control: bool) -> Outcome {
    let phrases = Phrases::new();
    let first = phrases.fixed();
    let second = phrases.random(1 << 30);
    let mut phrase = String::with_capacity(25 * wordlist::MAX_LEN + 24);
    measure(
        name,
        samples,
        &mut phrase,
        |p, class, index| {
            black_box(phrases.random(index));
            select_text(class_mask(class, control), &first, &second, p);
        },
        |p| MasterSecret::from_backup_phrase(p),
    )
}

fn samples_of(test: &Test, base: usize) -> usize {
    ((base as f64 * test.share) as usize).max(MIN_SAMPLES)
}

#[test]
#[ignore = "takes hours, run by timing/run.sh on the timing computer of decision 0076"]
#[expect(clippy::print_stdout, reason = "the results are read from the output")]
fn timing() {
    let base = std::env::var("QUANSIUM_TIMING_SAMPLES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(SAMPLES);
    // Texts separated by | select the tests whose name contains any of them.
    let filter = std::env::var("QUANSIUM_TIMING_FILTER").unwrap_or_default();
    let filters: Vec<&str> = filter.split('|').collect();
    let diagnostics = std::env::var("QUANSIUM_TIMING_DIAGNOSTICS").is_ok_and(|v| v == "1");
    let tests = TESTS.iter().chain(if diagnostics { DIAGNOSTICS } else { &[] });
    for test in tests.filter(|t| filters.iter().any(|f| t.name.contains(f))) {
        for control in [false, true] {
            let outcome = (test.run)(test.name, samples_of(test, base), control);
            std::println!("TIMING {}", outcome.json(test.name, control));
        }
    }
}

#[test]
fn every_timing_test_runs() {
    for test in TESTS.iter().chain(DIAGNOSTICS) {
        for control in [false, true] {
            let outcome = (test.run)(test.name, samples_of(test, SMOKE_SAMPLES), control);
            assert!(outcome.samples >= MIN_SAMPLES, "{}", test.name);
            assert!(outcome.t.is_finite(), "{}", test.name);
            assert!(outcome.mean_difference_ns.is_finite(), "{}", test.name);
            assert!(outcome.json(test.name, control).starts_with("{\"name\":"));
        }
    }
}

#[test]
fn classes_take_their_inputs() {
    let fixed: [u8; 48] = random_input("label", u64::MAX);
    let random: [u8; 48] = random_input("label", 7);
    assert_ne!(fixed, random);
    assert_eq!(input("label", 0, 7, false), fixed);
    for (class, control) in [(1, false), (0, true), (1, true)] {
        assert_eq!(input("label", class, 7, control), random);
    }
    let mut text = String::from("old");
    select_text(class_mask(0, false), "abc", "xyz", &mut text);
    assert_eq!(text, "abc");
    select_text(class_mask(1, false), "abc", "xyz", &mut text);
    assert_eq!(text, "xyz");
}

#[test]
fn bitwise_remainder_matches_crypto_bigint() {
    for index in 0..64 {
        let x: [u8; P256_INPUT_LEN] = match index {
            0 => [0; P256_INPUT_LEN],
            1 => [0xff; P256_INPUT_LEN],
            _ => input("bitwise remainder", 1, index, false),
        };
        let expected = U384::from_be_slice(&x).rem(&ORDER_MINUS_ONE).to_be_bytes();
        let mut got = [0u8; 32];
        for (chunk, word) in got.rchunks_mut(8).zip(bitwise_remainder(&x)) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        assert_eq!(&got[..], expected.as_ref(), "{index}");
        assert_eq!(
            U384::from_be_slice(&x).rem_vartime(&ORDER_MINUS_ONE),
            U384::from_be_slice(&x).rem(&ORDER_MINUS_ONE)
        );
    }
}

#[test]
fn welch_detects_a_difference_and_crops_both_classes() {
    let a: Vec<u64> = (0..100).map(|i| 100 + i % 7).collect();
    let b: Vec<u64> = (0..100).map(|i| 200 + i % 7).collect();
    let different = analyse(200, [a.clone(), b]);
    assert!(different.t < -THRESHOLD);
    assert!((-103.0..-97.0).contains(&different.mean_difference_ns));
    assert_eq!(different.median_ns, [103, 203]);
    let same = analyse(200, [a.clone(), a]);
    assert!(same.max_t() < THRESHOLD);
    assert!(welch(&[1.0], &[2.0, 3.0]).is_none());
    assert!(welch(&[1.0, 1.0], &[1.0, 1.0]).is_none());
}
