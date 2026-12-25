# Summary of the timing tests

* `quansium-timing-20261224T155933Z-6f64aa01baba`: commit `6f64aa0`
* One clock cycle is 0.278 ns.

## Native, 3 repetitions

| Operation | Values of t | Result |
| --- | --- | --- |
| account key derivation | -2.8, +10.2, +10.9 | **Repeats, check the conditions of decision 0077**, largest difference 0.14 ns, 0.49 clock cycles |
| P-256 private key reduction | +1.5, +1.5, +0.7 | Below the threshold |
| P-256 public key | +0.9, -1.2, -0.9 | Below the threshold |
| ECDSA P-256 signing | -1.0, +1.7, +0.9 | Below the threshold |
| SLH-DSA key generation | +0.3, +2.1, -1.4 | Below the threshold |
| AES-256-GCM tag check | +1.0, -0.9, -1.8 | Below the threshold |
| word lookup | -1.9, +1.4, -0.9 | Below the threshold |
| word output | +1.0, +1.7, -0.4 | Below the threshold |
| phrase checksum | -2.1, +1.7, -2.0 | Below the threshold |

* All controls stayed below the threshold, at most 2.7.

| Diagnostic test above the threshold | Values of t |
| --- | --- |
| HKDF-SHA-512 of an account key | -10.0, -2.7, -4.7 |
| HKDF-SHA-512 of an account key, two fixed inputs | -8.4, -6.1, +18.9 |
| HKDF-SHA-512 of an account key, zero or random input | -21.4, +18.1, -14.5 |
| P-256 public key step affine coordinates and encoding, fixed or random input | +14.1, -3.5, -5.6 |
