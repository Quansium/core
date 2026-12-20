# Summary of the timing tests

* `quansium-timing-20261220T012108Z-bfe37a79fc0f`: commit `bfe37a7`
* One clock cycle is 0.278 ns.

## Native, 3 repetitions

| Operation | Values of t | Result |
| --- | --- | --- |
| account key derivation | -4.5, -3.1, +1.4 | Above once, does not repeat |

* All controls stayed below the threshold, at most 2.3.

| Diagnostic test above the threshold | Values of t |
| --- | --- |
| HKDF-SHA-512 of an account key, two fixed inputs | -22.9, -35.8, -17.8 |
| HKDF-SHA-512 of an account key, zero or random input | -5.9, +4.6, +2.0 |
