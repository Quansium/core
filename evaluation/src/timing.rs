//! Statistical timing tests in the style of dudect (Reparaz, Balasch, Verbauwhede, 2017).
//!
//! Two classes of inputs are measured in a random interleaved order. Welch's t-test compares
//! the classes on the full sample and on samples cropped at several percentiles. A largest
//! absolute t value above 4.5 indicates that the time depends on the class.

use std::hint::black_box;
use std::time::Instant;

use serde::Serialize;
use sha2::{Digest, Sha512};

/// Threshold used by dudect.
pub const THRESHOLD: f64 = 4.5;

#[derive(Clone, Debug, Serialize)]
pub struct TimingResult {
    pub samples: usize,
    pub max_t: f64,
    pub median_ns: [u64; 2],
    pub leak_suspected: bool,
}

/// Deterministic choice of the class for each measurement.
fn classes(count: usize, label: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(count);
    let mut counter = 0u64;
    while out.len() < count {
        let block = Sha512::new()
            .chain_update(label.as_bytes())
            .chain_update(counter.to_be_bytes())
            .finalize();
        out.extend(block.iter().flat_map(|b| (0..8).map(move |i| (b >> i) & 1)));
        counter += 1;
    }
    out.truncate(count);
    out
}

/// Measures `operation` for `samples` inputs. Before each measurement, outside of the measured
/// region, `load(class, index)` copies the input of the given class into buffers that
/// `operation` reads. Every measurement therefore reads from the same addresses, so that the
/// placement of inputs in memory cannot differ between the classes.
pub fn measure<O>(
    label: &str,
    samples: usize,
    mut load: impl FnMut(u8, usize),
    mut operation: impl FnMut() -> O,
) -> TimingResult {
    let order = classes(samples, label);
    // Warm up caches and branch predictors.
    for (index, &class) in order.iter().enumerate().take(samples / 20) {
        load(class, index);
        black_box(operation());
    }
    let mut times = [Vec::with_capacity(samples), Vec::with_capacity(samples)];
    for (index, &class) in order.iter().enumerate() {
        load(class, index);
        let start = Instant::now();
        black_box(operation());
        times[class as usize].push(start.elapsed().as_nanos() as u64);
    }
    analyse(samples, times)
}

fn analyse(samples: usize, mut times: [Vec<u64>; 2]) -> TimingResult {
    for t in &mut times {
        t.sort_unstable();
    }
    let median = |t: &Vec<u64>| t[t.len() / 2];
    // Crop both classes at the same thresholds, taken from the pooled distribution.
    let mut pooled: Vec<u64> = times[0].iter().chain(&times[1]).copied().collect();
    pooled.sort_unstable();
    let mut max_t: f64 = 0.0;
    for percentile in [100.0, 99.0, 95.0, 90.0, 75.0, 50.0] {
        let index = ((pooled.len() as f64 * percentile / 100.0) as usize).min(pooled.len() - 1);
        let limit = pooled[index];
        let a: Vec<f64> = times[0]
            .iter()
            .filter(|&&x| x <= limit)
            .map(|&x| x as f64)
            .collect();
        let b: Vec<f64> = times[1]
            .iter()
            .filter(|&&x| x <= limit)
            .map(|&x| x as f64)
            .collect();
        if let Some(t) = welch(&a, &b) {
            max_t = max_t.max(t.abs());
        }
    }
    TimingResult {
        samples,
        max_t: (max_t * 100.0).round() / 100.0,
        median_ns: [median(&times[0]), median(&times[1])],
        leak_suspected: max_t > THRESHOLD,
    }
}

fn welch(a: &[f64], b: &[f64]) -> Option<f64> {
    if a.len() < 2 || b.len() < 2 {
        return None;
    }
    let mean = |x: &[f64]| x.iter().sum::<f64>() / x.len() as f64;
    let variance = |x: &[f64], m: f64| x.iter().map(|v| (v - m).powi(2)).sum::<f64>() / (x.len() - 1) as f64;
    let (ma, mb) = (mean(a), mean(b));
    let denominator = (variance(a, ma) / a.len() as f64 + variance(b, mb) / b.len() as f64).sqrt();
    (denominator > 0.0).then(|| (ma - mb) / denominator)
}
