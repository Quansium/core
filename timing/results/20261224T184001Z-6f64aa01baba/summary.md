# Summary of the timing tests

* `quansium-timing-20261224T184001Z-6f64aa01baba`: commit `6f64aa0`
* One clock cycle is 0.278 ns.

## WebAssembly in Node.js, 2 repetitions

| Operation | Values of t | Result |
| --- | --- | --- |
| account key derivation | -2.0, -1.4 | Below the threshold |
| P-256 private key reduction | +3.3, +3.5 | Below the threshold |
| P-256 public key | +0.3, -2.2 | Below the threshold |
| ECDSA P-256 signing | -3.2, -1.3 | Below the threshold |
| SLH-DSA key generation | -1.0, +1.1 | Below the threshold |
| AES-256-GCM tag check | +1.1, +1.1 | Below the threshold |
| word lookup | -1.6, -1.4 | Below the threshold |
| word output | +1.6, +1.9 | Below the threshold |
| phrase checksum | +1.2, -1.2 | Below the threshold |

* All controls stayed below the threshold, at most 3.2.

| Diagnostic test above the threshold | Values of t |
| --- | --- |
| multiplication chain | +2.6, +8.6 |
| P-256 private key reduction, two fixed inputs | -45.5, +4.2 |
| multiplication chain, zero or random input | +16.0, +1.9 |
| P-256 public key step scalar multiplication, fixed or random input | -12.6, +3.3 |
