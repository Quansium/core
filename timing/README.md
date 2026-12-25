# Timing tests

Tools for the statistical timing tests of Core and the repeat of the timing tests of the library evaluation. They run on a desktop computer booted into Ubuntu Server from its own partition, as set in [decision 0076](https://github.com/Quansium/docs/blob/main/decisions/0076-timing-on-desktop.md). The machine has an AMD Ryzen 5 5500.

| File | Description |
| --- | --- |
| [`setup.sh`](setup.sh) | One-time preparation of the machine |
| [`run.sh`](run.sh) | One run of every timing test, with the results on a USB drive |
| [`wasi.mjs`](wasi.mjs) | Runner of test programs built for `wasm32-wasip1` in Node.js |
| [`summary.py`](summary.py) | Summary of the tests of Core in one or more result directories |

## Tests

The tests of Core are in [`crates/quansium-core/src/timing.rs`](../crates/quansium-core/src/timing.rs). They follow the method of the [evaluation](../evaluation/README.md#timing-tests): two classes of inputs in a pseudorandom interleaved order, Welch's t-test on the full sample and on cropped samples, and a threshold of 4.5. Each test measures one internal step of Core and also runs as a control, in which both classes take the same kind of input. Before each measurement the test prepares the inputs of both classes and selects one of them with a mask, without a branch on the class. Until December 2026 most tests branched on the class there, so that each class ran different code directly before the measurement. The controls did not show it, because both of their classes took the same branch. On one machine, the reduction of a zero or a random input gave values from 107 to 119 in four repetitions with the branch and below 2.4 without it, and the multiplication chain with the same inputs gave 31 to 36 and below 2.7.

| Test | Classes |
| --- | --- |
| Account key derivation | A fixed or a random master secret |
| P-256 private key reduction | A fixed or a random 48-byte input |
| P-256 public key | A fixed or a random private key |
| ECDSA P-256 signing | A fixed or a random private key, with the same digest |
| SLH-DSA key generation | Fixed or random seeds of the recovery key |
| AES-256-GCM tag check | A wrong first or a wrong last byte of the tag |
| Word lookup | A fixed or a random word of five letters |
| Word output | A fixed or a random word of five letters |
| Phrase checksum | A fixed phrase or random words of the same lengths, both with a wrong checksum |

ML-DSA-65 key generation and signing and Argon2id are not tested this way, because their running time depends on their input by design.

### Diagnostic tests

The diagnostic tests measure parts of an operation, or inputs chosen to make a difference larger. They look for the cause of a value above the threshold and separate a dependence of the code on its input from effects of the measurement and of the processor:

| Diagnostic test | Classes |
| --- | --- |
| Measurement only | The input of the reduction, with an operation that only returns it |
| Multiplication chain | A fixed or a random input of 384 dependent multiplications without branches |
| HKDF-SHA-512 of an account key | A fixed or a random master secret, without the reduction |
| Account key derivation and HKDF-SHA-512, 64 times | 64 derivations of the same master secret in one measurement, with the classes of the tests of one derivation. A dependence on the master secret adds up, an error of the clock counts once |
| P-256 private key reduction, two fixed inputs | Two different fixed inputs |
| P-256 private key reduction, zero or random input | An input of zero bytes or a random input |
| Phrase checksum, two fixed phrases | Two different fixed phrases with a wrong checksum |
| Multiplication chain, zero or random input | 48 zero bytes or random bytes |
| Reduction step bytes to integer, zero or random input | The first step of the reduction alone |
| Reduction step remainder, zero or random input | The remainder of `crypto-bigint` alone |
| Reduction step add one and encode, zero or random input | Adding one and encoding as 32 bytes |
| Reduction step erase, zero or random input | Erasing the values of the reduction |
| Remainder variable in the divisor only, zero or random input | The other remainder of `crypto-bigint`, variable in time only in the divisor, which is fixed |
| Bitwise remainder, zero or random input | A remainder computed bit by bit with masks, without the division of `crypto-bigint` |
| P-256 public key, another fixed input | The public key with another fixed private key than the test of the public key |
| P-256 public key, two fixed inputs | The fixed private key of the test of the public key and another fixed private key |
| P-256 public key step parsing, fixed or random input | Reading the private key and checking its range alone |
| P-256 public key step scalar multiplication, fixed or random input | The multiplication of the base point alone, in projective coordinates |
| P-256 public key step affine coordinates and encoding, fixed or random input | The conversion to affine coordinates, which inverts a field element, and the encoding alone |

The tests named "zero or random input" take the reduction apart to find the step that causes a difference, and the tests named "P-256 public key" do the same for the public key. The steps of the public key and the test with two fixed inputs use the private keys of the test of the public key, so that their values can be compared.

The results and their analysis are in [`results`](results/README.md). They led to two changes of the code. In WebAssembly in V8 the time of the multiplication of the P-256 base point depended on its scalar. Key derivation therefore computes the public key as the sum of `m * G` and `r * G`, where `m` is a new random mask and `r` is the private key minus `m`. ECDSA signing multiplies only the nonce with the base point, with a mask in the same way. The time of each multiplication then depends on a random value, whatever the engine does with the code. The tests of the public key and of signing measure the masked code, and the step "scalar multiplication" still measures a single multiplication without a mask.

The test of ECDSA signing keeps the additional data of the nonce fixed, so that the nonce depends only on the private key and the digest, and takes a new mask for each call. Both classes of the phrase checksum draw a random phrase before each measurement, so that the work before the measurement is the same in both. Each diagnostic test also runs as a control.

The same test code runs natively and in WebAssembly. The WebAssembly build targets `wasm32-wasip1` and runs in Node.js through `wasi.mjs`, which Cargo starts as the runner of that target.

## Preparation

Once, with network access through USB tethering of a phone:

```sh
git clone https://github.com/Quansium/core.git
cd core
sudo timing/setup.sh
sudo reboot
```

`setup.sh` downloads:

* the packages `build-essential`, `ca-certificates`, `curl`, `git`, `python3`, `rustup` and `xz-utils` from Ubuntu;
* the Rust toolchain of [`rust-toolchain.toml`](../rust-toolchain.toml) with the targets `wasm32-unknown-unknown` and `wasm32-wasip1`, through rustup;
* Node.js 24.16.0 from nodejs.org, checked against a pinned SHA-256;
* the crates of the three workspaces and the test vectors of the evaluation.

It also makes the network of the phone start at boot, keeps the hardware clock in local time as Windows does, reserves the last processor core and its other hardware thread with `isolcpus`, `nohz_full` and `rcu_nocbs`, and masks services that run in the background, such as automatic updates and snapd.

## A run

Format the USB drive as exFAT and mount it:

```sh
sudo mkdir -p /mnt/results
sudo mount -o uid=$(id -u),gid=$(id -g) /dev/sdX1 /mnt/results
sudo timing/run.sh --check /mnt/results
sudo timing/run.sh /mnt/results
sudo umount /mnt/results
```

`lsblk` shows the name of the drive in place of `sdX1`. `--check` runs every step with few samples in a few minutes. A full run takes several hours.

`sudo timing/run.sh --diagnostics /mnt/results` runs only the tests of Core natively, together with the diagnostic tests, in three repetitions by default. It takes about two hours. `sudo timing/run.sh --wasm /mnt/results` runs only the tests of Core in WebAssembly in Node.js, in three repetitions by default, and `--wasm --diagnostics` adds their diagnostic tests. `--wasm --v8-tiers` runs the tests in WebAssembly three times in each repetition: with the default compilers of V8, with only its baseline compiler Liftoff (`--liftoff-only`) and with only its optimising compiler TurboFan (`--no-liftoff`), into `core-wasm-<repetition>.json`, `core-wasm-liftoff-<repetition>.json` and `core-wasm-turbofan-<repetition>.json`. `--v8-flags` and a text gives further flags of V8 to Node.js in every run in WebAssembly, for example `--v8-flags "--no-wasm-inlining"`, and the metadata records them. With `--diagnostics` or `--wasm`, `--only` and a text, for example `--only "zero or random"`, runs only the tests whose name contains the text. With `--diagnostics`, `--align` and a number n from 4 to 7 builds the native tests with every function aligned to 2^n bytes, with `-C llvm-args=-align-all-functions=n`, into `target/align-n`, and the metadata records the alignment. It tells effects of where the code lies from effects of the code. Several texts separated by `|` select the tests whose name contains any of them.

During the measurements `run.sh`:

* takes the network down and stops cron, irqbalance and time synchronization;
* turns frequency boost off, sets the `performance` governor and fixes the frequency of the reserved core;
* takes the other hardware thread of the reserved core offline and moves interrupts to the other cores;
* runs each test on the reserved core with the highest priority.

The previous state comes back at the end, also after an error or Ctrl+C.

Each run writes a new directory on the drive:

| File | Content |
| --- | --- |
| `metadata.json` | Commit, changed files, processor, kernel parameters, frequency settings, Rust and Node.js versions |
| `core-native-N.json` | Tests of Core, native, repetition N |
| `core-wasm-N.json` | Tests of Core in WebAssembly in Node.js |
| `evaluation-native-N.json` | Tests of the evaluation, native |
| `evaluation-native-portable-N.json` | The same with the portable libcrux implementation |
| `evaluation-wasm-N.json` | `evaluation/wasm/bench.mjs` in Node.js |
| `summary.md` | Summary of the tests of Core in this run, written by `summary.py` at the end |
| `*.log`, `log.txt` | Output of each step and the times of the steps |

Each result of Core has the name of the test, whether it is a control, the number of samples, the largest absolute t, the same t with its sign, the difference of the means of both classes in nanoseconds at the cropping of that t, the medians of both classes in nanoseconds and whether t is above 4.5. A positive t and difference mean that the first class, the fixed input in most tests, is slower.

`python3 timing/summary.py` and one or more result directories prints the tests of Core of all repetitions as Markdown tables, grouped natively and in WebAssembly. For each operation it shows the value of t in each repetition. A value above the threshold once does not repeat. A repeated value blocks the release, unless the conditions of [decision 0084](https://github.com/Quansium/docs/blob/main/decisions/0084-limits-for-timing-differences.md) hold, and the summary checks its limits: at most 10 clock cycles and at most 0.1 percent of the time of the operation for one execution. A test that repeats an operation in one measurement, such as 64 account key derivations, counts as a test of the operation. Controls and other diagnostic tests appear when a value is above the threshold. `run.sh` writes this summary into `summary.md` of each run and into the log. The summary does not replace the analysis in [`results`](results/README.md), because decision 0084 also needs a check of the code. CI runs it on every directory in `results`.

## Single tests

The tests of Core also run on any machine with Rust. They are the ignored test `timing::timing` of `quansium-core`, which `run.sh` starts with `cargo test --release` and the options `--ignored`, `--exact` and `--nocapture` of the test harness. In WebAssembly it adds `--target wasm32-wasip1` and sets `CARGO_TARGET_WASM32_WASIP1_RUNNER` to `node` with the absolute path of `wasi.mjs`, because Cargo starts the runner in the directory of the crate. Two variables change a run:

| Variable | Effect |
| --- | --- |
| `QUANSIUM_TIMING_SAMPLES` | Samples of a test with a share of 1, one million by default |
| `QUANSIUM_TIMING_FILTER` | Runs only the tests whose name contains this text, or one of several texts separated by `\|`, for example `word` |
| `QUANSIUM_TIMING_DIAGNOSTICS` | With the value `1`, also runs the diagnostic tests |

Results from a machine that runs other work are not meaningful.
