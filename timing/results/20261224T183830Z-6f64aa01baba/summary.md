# Summary of the timing tests

* `quansium-timing-20261224T183830Z-6f64aa01baba`: commit `6f64aa0`
* One clock cycle is 0.278 ns.

## Native, 3 repetitions

| Operation | Values of t | Result |
| --- | --- | --- |
| account key derivation | -16.5, -20.0, -17.1 | **Repeats, check the conditions of decision 0077**, largest difference 0.20 ns, 0.70 clock cycles |

* All controls stayed below the threshold, at most 1.9.

| Diagnostic test above the threshold | Values of t |
| --- | --- |
| HKDF-SHA-512 of an account key | +0.7, +1.2, +11.2 |
| HKDF-SHA-512 of an account key, two fixed inputs | +6.4, -14.4, -7.7 |
| HKDF-SHA-512 of an account key, zero or random input | -8.5, -32.3, -32.0 |
