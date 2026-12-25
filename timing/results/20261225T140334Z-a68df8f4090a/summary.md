# Summary of the timing tests

* `quansium-timing-20261225T140334Z-a68df8f4090a`: commit `a68df8f`
* One clock cycle is 0.278 ns.

## Native, 3 repetitions

| Operation | Values of t | Result |
| --- | --- | --- |
| account key derivation | -22.6, -17.9, +11.2 | **Repeats, check the conditions of decision 0077**, largest difference 0.23 ns, 0.82 clock cycles |

* All controls stayed below the threshold, at most 2.2.

| Diagnostic test above the threshold | Values of t |
| --- | --- |
| HKDF-SHA-512 of an account key | -9.0, -11.1, +7.5 |
| HKDF-SHA-512 of an account key, two fixed inputs | -53.7, +30.3, -52.8 |
| HKDF-SHA-512 of an account key, zero or random input | -50.3, -30.3, -286.3 |
| account key derivation, 64 times, fixed or random input | -50.6, -120.4, -30.0 |
| HKDF-SHA-512 of an account key, 64 times, fixed or random input | +19.3, -8.5, +34.3 |
| HKDF-SHA-512 of an account key, 64 times, two fixed inputs | -52.7, +79.0, +51.7 |
| HKDF-SHA-512 of an account key, 64 times, zero or random input | +71.9, +83.3, -112.5 |
