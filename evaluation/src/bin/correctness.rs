//! Runs the pinned test vectors against every candidate and writes a report.
//!
//! Usage: `correctness [output.json]`

use quansium_evaluation::vectors::{Report, groups, hex, load, tests};
use quansium_evaluation::{array, classic, mldsa, mlkem, slhdsa};
use serde_json::Value;

/// Results that differ from the vectors and are documented in the evaluation report. The run
/// fails if a result is missing from this list or if a listed result no longer occurs.
const KNOWN: &[(&str, &str, &str)] = &[
    // Expanded private keys with coefficients out of range. Quansium stores seeds instead.
    (
        "ML-DSA-65 Wycheproof sign from private key",
        "libcrux-ml-dsa",
        "tcId 56",
    ),
    (
        "ML-DSA-65 Wycheproof sign from private key",
        "libcrux-ml-dsa",
        "tcId 57",
    ),
    (
        "ML-DSA-65 Wycheproof sign from private key",
        "ml-dsa",
        "tcId 56 (panic)",
    ),
    (
        "ML-DSA-65 Wycheproof sign from private key",
        "ml-dsa",
        "tcId 57 (panic)",
    ),
];

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let mut report = Report::default();
    ml_dsa(&mut report);
    slh_dsa(&mut report);
    ml_kem(&mut report);
    ecdsa(&mut report);
    symmetric(&mut report);
    composite(&mut report);
    report.print();
    if let Some(path) = std::env::args().nth(1) {
        let json = serde_json::to_string_pretty(&report).expect("report serializes");
        std::fs::write(&path, json + "\n").expect("report written");
    }
    let mut found = Vec::new();
    for (suite, candidates) in &report.suites {
        for (candidate, outcome) in candidates {
            assert!(
                outcome.failures.len() == outcome.failed + outcome.panicked,
                "{suite} {candidate}: too many failures to list"
            );
            found.extend(
                outcome
                    .failures
                    .iter()
                    .map(|id| (suite.as_str(), candidate.as_str(), id.as_str())),
            );
        }
    }
    let unexpected: Vec<_> = found.iter().filter(|f| !KNOWN.contains(f)).collect();
    let resolved: Vec<_> = KNOWN.iter().filter(|k| !found.contains(k)).collect();
    for item in &unexpected {
        println!("unexpected: {item:?}");
    }
    for item in &resolved {
        println!("no longer occurs: {item:?}");
    }
    std::process::exit(if unexpected.is_empty() && resolved.is_empty() {
        0
    } else {
        1
    });
}

fn id(test: &Value) -> String {
    format!("tcId {}", test["tcId"])
}

fn flag(value: &Value, key: &str) -> bool {
    value[key].as_bool().unwrap_or(false)
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or("")
}

fn wycheproof_valid(test: &Value) -> bool {
    text(test, "result") == "valid"
}

fn ml_dsa(report: &mut Report) {
    let keygen = load("acvp-ML-DSA-keyGen-FIPS204");
    let siggen = load("acvp-ML-DSA-sigGen-FIPS204");
    let sigver = load("acvp-ML-DSA-sigVer-FIPS204");
    let wp_verify = load("wycheproof-mldsa_65_verify_test");
    let wp_seed = load("wycheproof-mldsa_65_sign_seed_test");
    let wp_noseed = load("wycheproof-mldsa_65_sign_noseed_test");

    for candidate in mldsa::candidates() {
        let name = candidate.name();
        for group in groups(&keygen).filter(|g| text(g, "parameterSet") == "ML-DSA-65") {
            for test in tests(group) {
                report.outcome("ML-DSA-65 ACVP keyGen", name).check(id(test), || {
                    let seed = array(&hex(test, "seed")).expect("32 byte seed");
                    candidate.keygen(&seed) == (hex(test, "pk"), hex(test, "sk"))
                });
            }
        }
        for group in groups(&siggen).filter(|g| text(g, "parameterSet") == "ML-DSA-65") {
            let external = text(group, "signatureInterface") == "external";
            let suite = match (external, text(group, "preHash"), flag(group, "externalMu")) {
                (true, "pure", _) => "ML-DSA-65 ACVP sigGen external pure",
                (false, _, false) => "ML-DSA-65 ACVP sigGen internal",
                _ => continue,
            };
            let deterministic = flag(group, "deterministic");
            for test in tests(group) {
                report.outcome(suite, name).check(id(test), || {
                    let rnd = if deterministic {
                        [0u8; 32]
                    } else {
                        array(&hex(test, "rnd")).expect("rnd")
                    };
                    let sk = hex(test, "sk");
                    let msg = hex(test, "message");
                    let signature = if external {
                        candidate.sign(&sk, &msg, &hex(test, "context"), &rnd)
                    } else {
                        candidate.sign_internal(&sk, &msg, &rnd)
                    };
                    signature == Some(hex(test, "signature"))
                });
            }
        }
        for group in groups(&sigver).filter(|g| text(g, "parameterSet") == "ML-DSA-65") {
            let external = text(group, "signatureInterface") == "external";
            let suite = match (external, text(group, "preHash"), flag(group, "externalMu")) {
                (true, "pure", _) => "ML-DSA-65 ACVP sigVer external pure",
                (false, _, false) => "ML-DSA-65 ACVP sigVer internal",
                _ => continue,
            };
            for test in tests(group) {
                report.outcome(suite, name).check(id(test), || {
                    let (pk, msg, sig) = (hex(test, "pk"), hex(test, "message"), hex(test, "signature"));
                    let accepted = if external {
                        candidate.verify(&pk, &msg, &hex(test, "context"), &sig)
                    } else {
                        candidate.verify_internal(&pk, &msg, &sig)
                    };
                    accepted == flag(test, "testPassed")
                });
            }
        }
        for group in groups(&wp_verify) {
            let pk = hex(group, "publicKey");
            for test in tests(group) {
                report
                    .outcome("ML-DSA-65 Wycheproof verify", name)
                    .check(id(test), || {
                        let accepted =
                            candidate.verify(&pk, &hex(test, "msg"), &hex(test, "ctx"), &hex(test, "sig"));
                        accepted == wycheproof_valid(test)
                    });
            }
        }
        for (file, suite, seeded) in [
            (&wp_seed, "ML-DSA-65 Wycheproof sign from seed", true),
            (&wp_noseed, "ML-DSA-65 Wycheproof sign from private key", false),
        ] {
            for group in groups(file) {
                for test in tests(group) {
                    let outcome = report.outcome(suite, name);
                    if test.get("msg").is_none() {
                        // Cases for a precomputed mu, which Quansium does not use.
                        outcome.skip();
                        continue;
                    }
                    outcome.check(id(test), || {
                        let sk = if seeded {
                            array(&hex(group, "privateSeed")).map(|seed| candidate.keygen(&seed).1)
                        } else {
                            Some(hex(group, "privateKey"))
                        };
                        let rnd = array(&hex(test, "rnd")).unwrap_or([0u8; 32]);
                        let signature =
                            sk.and_then(|sk| candidate.sign(&sk, &hex(test, "msg"), &hex(test, "ctx"), &rnd));
                        if wycheproof_valid(test) {
                            signature == Some(hex(test, "sig"))
                        } else {
                            signature.is_none()
                        }
                    });
                }
            }
        }
    }
}

fn slh_dsa(report: &mut Report) {
    const SET: &str = "SLH-DSA-SHA2-192s";
    let keygen = load("acvp-SLH-DSA-keyGen-FIPS205");
    let siggen = load("acvp-SLH-DSA-sigGen-FIPS205");
    let sigver = load("acvp-SLH-DSA-sigVer-FIPS205");

    for candidate in slhdsa::candidates() {
        let name = candidate.name();
        for group in groups(&keygen).filter(|g| text(g, "parameterSet") == SET) {
            for test in tests(group) {
                report
                    .outcome("SLH-DSA-SHA2-192s ACVP keyGen", name)
                    .check(id(test), || {
                        let seed = |key| array(&hex(test, key)).expect("seed of n bytes");
                        candidate.keygen(&seed("skSeed"), &seed("skPrf"), &seed("pkSeed"))
                            == (hex(test, "pk"), hex(test, "sk"))
                    });
            }
        }
        for group in groups(&siggen).filter(|g| text(g, "parameterSet") == SET) {
            let external = text(group, "signatureInterface") == "external";
            let suite = match (external, text(group, "preHash")) {
                (true, "pure") => "SLH-DSA-SHA2-192s ACVP sigGen external pure",
                (false, _) => "SLH-DSA-SHA2-192s ACVP sigGen internal",
                _ => continue,
            };
            let deterministic = flag(group, "deterministic");
            for test in tests(group) {
                report.outcome(suite, name).check(id(test), || {
                    let addrnd: Option<[u8; slhdsa::N]> = if deterministic {
                        None
                    } else {
                        array(&hex(test, "additionalRandomness"))
                    };
                    let (sk, msg) = (hex(test, "sk"), hex(test, "message"));
                    let signature = if external {
                        candidate.sign(&sk, &msg, &hex(test, "context"), addrnd.as_ref())
                    } else {
                        candidate.sign_internal(&sk, &msg, addrnd.as_ref())
                    };
                    signature == Some(hex(test, "signature"))
                });
            }
        }
        for group in groups(&sigver).filter(|g| text(g, "parameterSet") == SET) {
            let external = text(group, "signatureInterface") == "external";
            let suite = match (external, text(group, "preHash")) {
                (true, "pure") => "SLH-DSA-SHA2-192s ACVP sigVer external pure",
                (false, _) => "SLH-DSA-SHA2-192s ACVP sigVer internal",
                _ => continue,
            };
            for test in tests(group) {
                report.outcome(suite, name).check(id(test), || {
                    let (pk, msg, sig) = (hex(test, "pk"), hex(test, "message"), hex(test, "signature"));
                    let accepted = if external {
                        candidate.verify(&pk, &msg, &hex(test, "context"), &sig)
                    } else {
                        candidate.verify_internal(&pk, &msg, &sig)
                    };
                    accepted == flag(test, "testPassed")
                });
            }
        }
    }
}

fn ml_kem(report: &mut Report) {
    const SET: &str = "ML-KEM-768";
    let keygen = load("acvp-ML-KEM-keyGen-FIPS203");
    let encdec = load("acvp-ML-KEM-encapDecap-FIPS203");
    let wp_kem = load("wycheproof-mlkem_768_test");
    let wp_keygen = load("wycheproof-mlkem_768_keygen_seed_test");
    let wp_encaps = load("wycheproof-mlkem_768_encaps_test");
    let wp_decaps = load("wycheproof-mlkem_768_semi_expanded_decaps_test");
    let zero_ciphertext = vec![0u8; mlkem::CIPHERTEXT_BYTES];

    for candidate in mlkem::candidates() {
        let name = candidate.name();
        for group in groups(&keygen).filter(|g| text(g, "parameterSet") == SET) {
            for test in tests(group) {
                report
                    .outcome("ML-KEM-768 ACVP keyGen", name)
                    .check(id(test), || {
                        let (d, z) = (
                            array(&hex(test, "d")).expect("d"),
                            array(&hex(test, "z")).expect("z"),
                        );
                        candidate.keygen(&d, &z) == (hex(test, "ek"), hex(test, "dk"))
                    });
            }
        }
        for group in groups(&encdec).filter(|g| text(g, "parameterSet") == SET) {
            let function = text(group, "function").to_owned();
            for test in tests(group) {
                let suite = format!("ML-KEM-768 ACVP {function}");
                report
                    .outcome(&suite, name)
                    .check(id(test), || match function.as_str() {
                        "encapsulation" => {
                            let m = array(&hex(test, "m")).expect("m");
                            candidate.encaps(&hex(test, "ek"), &m) == Some((hex(test, "c"), hex(test, "k")))
                        }
                        "decapsulation" => {
                            candidate.decaps(&hex(test, "dk"), &hex(test, "c")) == Some(hex(test, "k"))
                        }
                        "encapsulationKeyCheck" => {
                            candidate.encaps(&hex(test, "ek"), &[0u8; 32]).is_some()
                                == flag(test, "testPassed")
                        }
                        "decapsulationKeyCheck" => {
                            candidate.decaps(&hex(test, "dk"), &zero_ciphertext).is_some()
                                == flag(test, "testPassed")
                        }
                        other => panic!("unknown function {other}"),
                    });
            }
        }
        for group in groups(&wp_kem) {
            for test in tests(group) {
                report
                    .outcome("ML-KEM-768 Wycheproof decapsulation", name)
                    .check(id(test), || {
                        let seed = hex(test, "seed");
                        if seed.len() != 64 {
                            return !wycheproof_valid(test);
                        }
                        let (d, z) = (array(&seed[..32]).expect("d"), array(&seed[32..]).expect("z"));
                        let (ek, dk) = candidate.keygen(&d, &z);
                        let key = candidate.decaps(&dk, &hex(test, "c"));
                        if wycheproof_valid(test) {
                            ek == hex(test, "ek") && key == Some(hex(test, "K"))
                        } else {
                            key.is_none()
                        }
                    });
            }
        }
        for group in groups(&wp_keygen) {
            for test in tests(group) {
                report
                    .outcome("ML-KEM-768 Wycheproof keyGen", name)
                    .check(id(test), || {
                        let seed = hex(test, "seed");
                        let (d, z) = (array(&seed[..32]).expect("d"), array(&seed[32..]).expect("z"));
                        candidate.keygen(&d, &z) == (hex(test, "ek"), hex(test, "dk"))
                    });
            }
        }
        for group in groups(&wp_encaps) {
            for test in tests(group) {
                report
                    .outcome("ML-KEM-768 Wycheproof encapsulation", name)
                    .check(id(test), || {
                        let m = array(&hex(test, "m")).expect("m");
                        let result = candidate.encaps(&hex(test, "ek"), &m);
                        if wycheproof_valid(test) {
                            result == Some((hex(test, "c"), hex(test, "K")))
                        } else {
                            result.is_none()
                        }
                    });
            }
        }
        for group in groups(&wp_decaps) {
            for test in tests(group) {
                report
                    .outcome("ML-KEM-768 Wycheproof expanded key decapsulation", name)
                    .check(id(test), || {
                        let key = candidate.decaps(&hex(test, "dk"), &hex(test, "c"));
                        if wycheproof_valid(test) {
                            key == Some(hex(test, "K"))
                        } else {
                            key.is_none()
                        }
                    });
            }
        }
    }
}

fn ecdsa(report: &mut Report) {
    let file = load("wycheproof-ecdsa_secp256r1_sha256_test");
    for group in groups(&file) {
        let key = hex(&group["publicKey"], "uncompressed");
        for test in tests(group) {
            report
                .outcome("ECDSA P-256 SHA-256 Wycheproof verify", "p256")
                .check(id(test), || {
                    let accepted = classic::ecdsa_p256_verify(&key, &hex(test, "msg"), &hex(test, "sig"));
                    match text(test, "result") {
                        "valid" => accepted,
                        "invalid" => !accepted,
                        _ => true,
                    }
                });
        }
    }
}

fn symmetric(report: &mut Report) {
    let hkdf = load("wycheproof-hkdf_sha512_test");
    for group in groups(&hkdf) {
        for test in tests(group) {
            report
                .outcome("HKDF-SHA-512 Wycheproof", "hkdf")
                .check(id(test), || {
                    let size = test["size"].as_u64().expect("size") as usize;
                    let okm =
                        classic::hkdf_sha512(&hex(test, "ikm"), &hex(test, "salt"), &hex(test, "info"), size);
                    if wycheproof_valid(test) {
                        okm == Some(hex(test, "okm"))
                    } else {
                        okm.is_none()
                    }
                });
        }
    }

    let gcm = load("wycheproof-aes_gcm_test");
    for group in groups(&gcm) {
        let sizes = (
            group["keySize"].as_u64(),
            group["ivSize"].as_u64(),
            group["tagSize"].as_u64(),
        );
        for test in tests(group) {
            let outcome = report.outcome("AES-256-GCM Wycheproof, 96 bit nonce", "aes-gcm");
            if sizes != (Some(256), Some(96), Some(128)) {
                outcome.skip();
                continue;
            }
            outcome.check(id(test), || {
                let key = array(&hex(test, "key")).expect("key");
                let nonce = array(&hex(test, "iv")).expect("nonce");
                let (aad, msg) = (hex(test, "aad"), hex(test, "msg"));
                let mut sealed = hex(test, "ct");
                sealed.extend(hex(test, "tag"));
                let opened = classic::aes256_gcm_decrypt(&key, &nonce, &aad, &sealed);
                if wycheproof_valid(test) {
                    opened == Some(msg.clone())
                        && classic::aes256_gcm_encrypt(&key, &nonce, &aad, &msg) == sealed
                } else {
                    opened.is_none()
                }
            });
        }
    }

    // RFC 9106, Section 5.3.
    report
        .outcome("Argon2id RFC 9106 vector", "argon2")
        .check("Section 5.3", || {
            let tag = classic::argon2id(&classic::Argon2Input {
                password: &[1u8; 32],
                salt: &[2u8; 16],
                secret: &[3u8; 8],
                data: &[4u8; 12],
                memory_kib: 32,
                passes: 3,
                lanes: 4,
                length: 32,
            });
            tag == hex::decode("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659").ok()
        });
}

/// Composite ML-DSA-65 with ECDSA P-256 and SHA-512 (RFC 10073), with each ML-DSA candidate.
fn composite(report: &mut Report) {
    use base64::Engine;
    use sha2::Digest;

    const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
    const LABEL: &[u8] = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";

    let file = load("rfc10073-testvectors");
    let decode = |value: &Value| {
        base64::engine::general_purpose::STANDARD
            .decode(value.as_str().expect("base64 string"))
            .expect("valid base64")
    };
    let test = file["tests"]
        .as_array()
        .expect("tests")
        .iter()
        .find(|t| t["tcId"] == "id-MLDSA65-ECDSA-P256-SHA512")
        .expect("composite vector");
    let (message, context) = (decode(&file["m"]), decode(&file["ctx"]));
    let public_key = decode(&test["pk"]);
    let private_key = decode(&test["sk"]);
    let (mldsa_pk, p256_pk) = public_key.split_at(mldsa::PUBLIC_KEY_BYTES);
    let seed: [u8; 32] = array(&private_key[..32]).expect("ML-DSA seed");
    let scalar = p256_scalar(&private_key[32..]).expect("P-256 private key");

    let representative = |ctx: &[u8], msg: &[u8]| {
        let mut out = PREFIX.to_vec();
        out.extend_from_slice(LABEL);
        out.push(ctx.len() as u8);
        out.extend_from_slice(ctx);
        out.extend_from_slice(&sha2::Sha512::digest(msg));
        out
    };

    for candidate in mldsa::candidates() {
        let name = candidate.name();
        let outcome = report.outcome("Composite RFC 10073 vectors", name);
        for (label, signature, ctx) in [
            ("signature, empty context", decode(&test["s"]), &[][..]),
            (
                "signature with context",
                decode(&test["sWithContext"]),
                &context[..],
            ),
        ] {
            outcome.check(label, || {
                let m = representative(ctx, &message);
                let (mldsa_sig, ecdsa_sig) = signature.split_at(mldsa::SIGNATURE_BYTES);
                candidate.verify(mldsa_pk, &m, LABEL, mldsa_sig)
                    && classic::ecdsa_p256_verify(p256_pk, &m, ecdsa_sig)
            });
        }
        outcome.check("public key from the private key", || {
            let (pk, _) = candidate.keygen(&seed);
            let ecdsa_pk = classic::ecdsa_p256_sign(&scalar, b"").map(|(_, public)| public);
            pk == mldsa_pk && ecdsa_pk.as_deref() == Some(p256_pk)
        });
        outcome.check("new signature verified by all candidates", || {
            let m = representative(&context, &message);
            let (_, sk) = candidate.keygen(&seed);
            let Some(mldsa_sig) = candidate.sign(&sk, &m, LABEL, &[7u8; 32]) else {
                return false;
            };
            let Some((ecdsa_sig, _)) = classic::ecdsa_p256_sign(&scalar, &m) else {
                return false;
            };
            classic::ecdsa_p256_verify(p256_pk, &m, &ecdsa_sig)
                && mldsa::candidates()
                    .iter()
                    .all(|other| other.verify(mldsa_pk, &m, LABEL, &mldsa_sig))
        });
    }
}

/// Extracts the private scalar from a DER encoded ECPrivateKey (RFC 5915) with a short length.
fn p256_scalar(der: &[u8]) -> Option<[u8; 32]> {
    if der.first() != Some(&0x30) || der.get(2..7) != Some(&[0x02, 0x01, 0x01, 0x04, 0x20][..]) {
        return None;
    }
    array(der.get(7..39)?)
}
