# Summary of the timing tests

* `quansium-timing-20261225T141030Z-a68df8f4090a`: commit `a68df8f`
* One clock cycle is 0.278 ns.

## Native, 3 repetitions

| Operation | Values of t | Result |
| --- | --- | --- |
| account key derivation | -18.0, -14.5, -16.3 | **Repeats, check the conditions of decision 0077**, largest difference 0.17 ns, 0.62 clock cycles |

* All controls stayed below the threshold, at most 2.5.

| Diagnostic test above the threshold | Values of t |
| --- | --- |
| HKDF-SHA-512 of an account key | -19.4, -12.5, -19.7 |
| HKDF-SHA-512 of an account key, two fixed inputs | +23.4, +13.7, +45.0 |
| HKDF-SHA-512 of an account key, zero or random input | -59.8, -36.7, -45.0 |
| account key derivation, 64 times, fixed or random input | -42.8, -16.6, -46.4 |
| HKDF-SHA-512 of an account key, 64 times, fixed or random input | +27.0, -36.5, +15.9 |
| HKDF-SHA-512 of an account key, 64 times, two fixed inputs | +111.7, +219.5, -31.3 |
| HKDF-SHA-512 of an account key, 64 times, zero or random input | +67.6, +90.4, +90.0 |
