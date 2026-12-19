# Summary of the timing tests

* `quansium-timing-20261218T191850Z-1bac8d969bf3`: commit `1bac8d9`
* One clock cycle is 0.278 ns.

## Native, 3 repetitions

| Operation | Values of t | Result |
| --- | --- | --- |
| account key derivation | -15.6, -8.7, -4.2 | **Repeats, check the conditions of decision 0077**, largest difference 0.15 ns, 0.55 clock cycles |
| P-256 private key reduction | -0.7, -0.5, +1.7 | Below the threshold |
| P-256 public key | -1.7, +0.9, +1.1 | Below the threshold |
| ECDSA P-256 signing | +1.5, -1.0, -1.4 | Below the threshold |
| SLH-DSA key generation | -0.9, -1.0, +1.1 | Below the threshold |
| AES-256-GCM tag check | -1.0, -1.7, -0.7 | Below the threshold |
| word lookup | +1.1, +0.9, +0.5 | Below the threshold |
| word output | +1.9, -1.3, +1.9 | Below the threshold |
| phrase checksum | +1.7, +0.7, -1.3 | Below the threshold |

* All controls stayed below the threshold, at most 2.8.

| Diagnostic test above the threshold | Values of t |
| --- | --- |
| HKDF-SHA-512 of an account key | +17.4, +24.5, +28.0 |
| P-256 public key step affine coordinates and encoding, fixed or random input | +1.6, -6.1, -3.1 |
