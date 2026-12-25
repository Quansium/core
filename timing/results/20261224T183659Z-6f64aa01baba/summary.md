# Summary of the timing tests

* `quansium-timing-20261224T183659Z-6f64aa01baba`: commit `6f64aa0`
* One clock cycle is 0.278 ns.

## Native, 3 repetitions

| Operation | Values of t | Result |
| --- | --- | --- |
| account key derivation | +1.0, -38.1, -5.0 | **Repeats, check the conditions of decision 0077**, largest difference 0.77 ns, 2.78 clock cycles |

* All controls stayed below the threshold, at most 3.0.

| Diagnostic test above the threshold | Values of t |
| --- | --- |
| HKDF-SHA-512 of an account key | -6.1, -9.8, -12.8 |
| HKDF-SHA-512 of an account key, two fixed inputs | -30.1, -60.8, -7.0 |
| HKDF-SHA-512 of an account key, zero or random input | -26.8, -14.0, -30.9 |
