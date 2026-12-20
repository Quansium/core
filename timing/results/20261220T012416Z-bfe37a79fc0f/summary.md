# Summary of the timing tests

* `quansium-timing-20261220T012416Z-bfe37a79fc0f`: commit `bfe37a7`
* One clock cycle is 0.278 ns.

## WebAssembly in Node.js, 2 repetitions

| Operation | Values of t | Result |
| --- | --- | --- |
| account key derivation | -2.1, -1.6 | Below the threshold |
| P-256 private key reduction | -5.1, +2.4 | Above once, does not repeat |
| P-256 public key | +0.6, -0.9 | Below the threshold |
| ECDSA P-256 signing | +1.5, +2.1 | Below the threshold |
| SLH-DSA key generation | -2.6, +2.0 | Below the threshold |
| AES-256-GCM tag check | +1.7, +1.9 | Below the threshold |
| word lookup | -2.8, -1.2 | Below the threshold |
| word output | +0.9, -2.5 | Below the threshold |
| phrase checksum | +1.1, -1.1 | Below the threshold |

* All controls stayed below the threshold, at most 3.9.

| Diagnostic test above the threshold | Values of t |
| --- | --- |
| multiplication chain | -8.7, +9.2 |
| multiplication chain, zero or random input | -15.8, +20.9 |
