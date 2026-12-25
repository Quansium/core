# Summary of the timing tests

* `quansium-timing-20261225T145444Z-6e65675f5a6d`: commit `6e65675`
* One clock cycle is 0.278 ns.

## WebAssembly in Node.js, 3 repetitions

| Operation | Values of t | Result |
| --- | --- | --- |
| account key derivation | -2.0, +1.6, -6.0 | Above once, does not repeat |

* All controls stayed below the threshold, at most 2.6.

| Diagnostic test above the threshold | Values of t |
| --- | --- |
| account key derivation, 64 times, fixed or random input | +6.2, -34.5, -11.5 |
| HKDF-SHA-512 of an account key, 64 times, fixed or random input | +2.5, -8.3, -9.5 |
| HKDF-SHA-512 of an account key, 64 times, two fixed inputs | -0.9, -0.8, +4.5 |
