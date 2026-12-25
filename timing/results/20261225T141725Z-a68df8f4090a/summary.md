# Summary of the timing tests

* `quansium-timing-20261225T141725Z-a68df8f4090a`: commit `a68df8f`
* One clock cycle is 0.278 ns.

## Native, 3 repetitions

| Operation | Values of t | Result |
| --- | --- | --- |
| account key derivation | -15.3, -4.4, -3.9 | Above once, does not repeat |

* All controls stayed below the threshold, at most 2.6.

| Diagnostic test above the threshold | Values of t |
| --- | --- |
| HKDF-SHA-512 of an account key | -36.7, -15.3, -19.0 |
| HKDF-SHA-512 of an account key, two fixed inputs | +11.6, -27.9, -35.4 |
| HKDF-SHA-512 of an account key, zero or random input | +88.6, +33.5, +23.9 |
| account key derivation, 64 times, fixed or random input | -10.0, +5.5, +63.6 |
| HKDF-SHA-512 of an account key, 64 times, fixed or random input | +26.0, -36.3, -40.6 |
| HKDF-SHA-512 of an account key, 64 times, two fixed inputs | -107.2, +63.8, +64.8 |
| HKDF-SHA-512 of an account key, 64 times, zero or random input | -20.2, +31.0, -215.5 |
