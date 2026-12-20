# Summary of the timing tests

* `quansium-timing-20261220T012239Z-bfe37a79fc0f`: commit `bfe37a7`
* One clock cycle is 0.278 ns.

## Native, 3 repetitions

| Operation | Values of t | Result |
| --- | --- | --- |
| account key derivation | -5.2, -14.8, -9.9 | **Repeats, check the conditions of decision 0077**, largest difference 0.14 ns, 0.51 clock cycles |

* All controls stayed below the threshold, at most 3.0.

| Diagnostic test above the threshold | Values of t |
| --- | --- |
| HKDF-SHA-512 of an account key | -8.5, -13.4, -15.0 |
| HKDF-SHA-512 of an account key, two fixed inputs | +10.8, -1.6, -2.3 |
| HKDF-SHA-512 of an account key, zero or random input | +10.6, -3.7, +8.8 |
