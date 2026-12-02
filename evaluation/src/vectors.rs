//! Loading of pinned test vectors and recording of results.

use std::collections::BTreeMap;
use std::fmt::Display;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use serde::Serialize;
use serde_json::Value;

/// Directory with the downloaded vectors, see `vectors/fetch.py`.
pub fn cache_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("vectors")
        .join("cache")
}

/// Loads a vector file by the name used in `vectors/fetch.py`.
pub fn load(name: &str) -> Value {
    let path = cache_dir().join(format!("{name}.json"));
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("{}: {e}. Run vectors/fetch.py first.", path.display()));
    serde_json::from_slice(&bytes).expect("vector file is valid JSON")
}

/// Decodes a hexadecimal field. A missing field decodes to an empty string.
pub fn hex(value: &Value, key: &str) -> Vec<u8> {
    match value.get(key).and_then(Value::as_str) {
        Some(text) => hex::decode(text).expect("valid hexadecimal"),
        None => Vec::new(),
    }
}

/// Returns the test groups of an ACVP or Wycheproof file.
pub fn groups(file: &Value) -> impl Iterator<Item = &Value> {
    file["testGroups"].as_array().expect("testGroups").iter()
}

/// Returns the tests of a group.
pub fn tests(group: &Value) -> impl Iterator<Item = &Value> {
    group["tests"].as_array().expect("tests").iter()
}

/// Result of one suite for one candidate.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Outcome {
    pub passed: usize,
    pub failed: usize,
    pub panicked: usize,
    pub skipped: usize,
    pub failures: Vec<String>,
}

impl Outcome {
    const MAX_LISTED: usize = 25;

    /// Runs one check. A panic counts as a failure.
    pub fn check(&mut self, id: impl Display, test: impl FnOnce() -> bool) {
        match catch_unwind(AssertUnwindSafe(test)) {
            Ok(true) => self.passed += 1,
            Ok(false) => {
                self.failed += 1;
                self.note(format!("{id}"));
            }
            Err(_) => {
                self.panicked += 1;
                self.note(format!("{id} (panic)"));
            }
        }
    }

    pub fn skip(&mut self) {
        self.skipped += 1;
    }

    fn note(&mut self, text: String) {
        if self.failures.len() < Self::MAX_LISTED {
            self.failures.push(text);
        }
    }

    pub fn clean(&self) -> bool {
        self.failed == 0 && self.panicked == 0
    }
}

/// Results by suite and candidate.
#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub suites: BTreeMap<String, BTreeMap<String, Outcome>>,
}

impl Report {
    pub fn outcome(&mut self, suite: &str, candidate: &str) -> &mut Outcome {
        self.suites
            .entry(suite.to_owned())
            .or_default()
            .entry(candidate.to_owned())
            .or_default()
    }

    pub fn print(&self) {
        for (suite, candidates) in &self.suites {
            for (candidate, outcome) in candidates {
                println!(
                    "{suite:<52} {candidate:<16} passed {:>4}  failed {:>3}  panicked {:>3}  skipped {:>3}",
                    outcome.passed, outcome.failed, outcome.panicked, outcome.skipped
                );
                for failure in &outcome.failures {
                    println!("    {failure}");
                }
            }
        }
    }
}
