# Timing tests

Tools for the statistical timing tests of Core and the repeat of the timing tests of the library evaluation. They run on a desktop computer booted into Ubuntu Server from its own partition, as set in [decision 0076](https://github.com/Quansium/docs/blob/main/decisions/0076-timing-on-desktop.md). The machine has an AMD Ryzen 5 5500.

| File | Description |
| --- | --- |
| [`setup.sh`](setup.sh) | One-time preparation of the machine |
| [`run.sh`](run.sh) | One run of every timing test, with the results on a USB drive |
| [`wasi.mjs`](wasi.mjs) | Runner of test programs built for `wasm32-wasip1` in Node.js |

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

The first full run gave values above 4.5 in both repetitions for the P-256 private key reduction, the phrase checksum and the account key derivation, which contains the reduction, with their controls below 2.3. The machine code of the reduction has no branches and no memory accesses that depend on the input. The diagnostic tests separate a dependence of the code on its input from effects of the measurement and of the processor:

| Diagnostic test | Classes |
| --- | --- |
| Measurement only | The input of the reduction, with an operation that only returns it |
| Multiplication chain | A fixed or a random input of 384 dependent multiplications without branches |
| HKDF-SHA-512 of an account key | A fixed or a random master secret, without the reduction |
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

The second run gave a value near 100 for the reduction with a zero input against a random input, while two different fixed inputs stayed below 1.2. The tests named "zero or random input" take the reduction apart to find the step that causes it. In WebAssembly in Node.js, the P-256 public key gave values from 5.3 to 15.7 in five repetitions, with a fixed private key faster in four of them, while it stays below the threshold natively. The tests named "P-256 public key" take it apart in the same way. A run of them in WebAssembly showed no step above 4.4 while the whole public key repeated, but each test took its fixed private key from its own name. Since then the steps and the test with two fixed inputs use the private keys of the test of the public key, and the test with another fixed input repeats the whole public key with another fixed private key. With the same keys, the scalar multiplication alone and the two fixed inputs stayed above the threshold in WebAssembly with the same sign in each repetition, and another fixed key was slower instead of faster, while the native code stays below it. The time of the scalar multiplication in WebAssembly depends on the key. Runs with `--v8-tiers` tell whether one of the two compilers of V8 causes it. With only Liftoff or only TurboFan both tests stayed below 3.3, and TurboFan alone gave differences below 12 ns, while the default tiering of V8, which compiles with Liftoff first and then with TurboFan using what Liftoff recorded, repeated values up to 14.4. A run with `--v8-flags "--no-wasm-inlining"` tells whether the inlining that TurboFan bases on those records causes it. Without that inlining the two fixed inputs still gave 6.0, 3.3 and 8.5 with the same sign. Since then key derivation computes the public key as the sum of `m * G` and `r * G`, where `m` is a new random mask and `r` is the private key minus `m`, so that the time of each multiplication depends on a random value instead of the private key, whatever the engine does with the code. The tests "P-256 public key" and "P-256 public key, two fixed inputs" measure it that way, and the steps still measure a single multiplication. With the mask the public key stayed below 2.4 in three repetitions, while the single multiplication still gave 5.5, 6.3 and 4.9. ECDSA signing gave 4.2, 3.0 and 6.0 in the same run, because the library multiplied the private key with the base point again for every signature and the nonce without a mask. Since then signing multiplies only the nonce, with a new random mask. Its test keeps the additional data of the nonce fixed, so that the nonce still depends only on the private key and the digest. Each diagnostic test also runs as a control. Since the first run, both classes of the phrase checksum draw a random phrase before each measurement, so that the work before the measurement is the same in both.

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

`sudo timing/run.sh --diagnostics /mnt/results` runs only the tests of Core natively, together with the diagnostic tests, in three repetitions by default. It takes about two hours. `sudo timing/run.sh --wasm /mnt/results` runs only the tests of Core in WebAssembly in Node.js, in three repetitions by default, and `--wasm --diagnostics` adds their diagnostic tests. `--wasm --v8-tiers` runs the tests in WebAssembly three times in each repetition: with the default compilers of V8, with only its baseline compiler Liftoff (`--liftoff-only`) and with only its optimising compiler TurboFan (`--no-liftoff`), into `core-wasm-<repetition>.json`, `core-wasm-liftoff-<repetition>.json` and `core-wasm-turbofan-<repetition>.json`. `--v8-flags` and a text gives further flags of V8 to Node.js in every run in WebAssembly, for example `--v8-flags "--no-wasm-inlining"`, and the metadata records them. With `--diagnostics` or `--wasm`, `--only` and a text, for example `--only "zero or random"`, runs only the tests whose name contains the text. Several texts separated by `|` select the tests whose name contains any of them.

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
| `*.log`, `log.txt` | Output of each step and the times of the steps |

Each result of Core has the name of the test, whether it is a control, the number of samples, the largest absolute t, the same t with its sign, the difference of the means of both classes in nanoseconds at the cropping of that t, the medians of both classes in nanoseconds and whether t is above 4.5. A positive t and difference mean that the first class, the fixed input in most tests, is slower.

## Single tests

The tests of Core also run on any machine with Rust. They are the ignored test `timing::timing` of `quansium-core`, which `run.sh` starts with `cargo test --release` and the options `--ignored`, `--exact` and `--nocapture` of the test harness. In WebAssembly it adds `--target wasm32-wasip1` and sets `CARGO_TARGET_WASM32_WASIP1_RUNNER` to `node` with the absolute path of `wasi.mjs`, because Cargo starts the runner in the directory of the crate. Two variables change a run:

| Variable | Effect |
| --- | --- |
| `QUANSIUM_TIMING_SAMPLES` | Samples of a test with a share of 1, one million by default |
| `QUANSIUM_TIMING_FILTER` | Runs only the tests whose name contains this text, or one of several texts separated by `\|`, for example `word` |
| `QUANSIUM_TIMING_DIAGNOSTICS` | With the value `1`, also runs the diagnostic tests |

Results from a machine that runs other work are not meaningful.
