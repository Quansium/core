# Summary of the timing tests

* `quansium-timing-20261220T011937Z-bfe37a79fc0f`: commit `bfe37a7`
* One clock cycle is 0.278 ns.

## Native, 3 repetitions

| Operation | Values of t | Result |
| --- | --- | --- |
| account key derivation | +17.0, -16.9, -9.3 | **Repeats, check the conditions of decision 0077**, largest difference 0.18 ns, 0.65 clock cycles |

* All controls stayed below the threshold, at most 2.8.

| Diagnostic test above the threshold | Values of t |
| --- | --- |
| HKDF-SHA-512 of an account key | +9.3, -2.5, +3.4 |
| HKDF-SHA-512 of an account key, two fixed inputs | -84.6, -76.1, -41.4 |
| HKDF-SHA-512 of an account key, zero or random input | -25.4, -9.2, +14.2 |
