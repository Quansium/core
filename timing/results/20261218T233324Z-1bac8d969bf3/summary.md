# Summary of the timing tests

* `quansium-timing-20261218T233324Z-1bac8d969bf3`: commit `1bac8d9`
* One clock cycle is 0.278 ns.

## WebAssembly in Node.js, 2 repetitions

| Operation | Values of t | Result |
| --- | --- | --- |
| account key derivation | +2.3, -3.8 | Below the threshold |
| P-256 private key reduction | -1.1, +3.6 | Below the threshold |
| P-256 public key | +1.6, -1.2 | Below the threshold |
| ECDSA P-256 signing | +1.3, +1.9 | Below the threshold |
| SLH-DSA key generation | +1.6, -1.8 | Below the threshold |
| AES-256-GCM tag check | -1.4, -2.6 | Below the threshold |
| word lookup | -1.7, -2.4 | Below the threshold |
| word output | -1.4, +0.8 | Below the threshold |
| phrase checksum | -0.7, -1.1 | Below the threshold |

* **Control above the threshold, the run is not valid:** bitwise remainder, zero or random input, -5.3

| Diagnostic test above the threshold | Values of t |
| --- | --- |
| multiplication chain | +2.5, +8.3 |
| P-256 private key reduction, two fixed inputs | -2.9, -4.8 |
| multiplication chain, zero or random input | -10.6, -5.2 |
