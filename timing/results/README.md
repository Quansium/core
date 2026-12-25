# Results of the timing tests

Results of the tests described in [`timing/README.md`](../README.md), from December 2026. All runs took place on an AMD Ryzen 5 5500 booted into Linux, with one isolated core at a fixed 3.6 GHz. One clock cycle is about 0.28 ns. Each directory has the start of the run in UTC and the commit in its name, and contains the files that `run.sh` wrote, since `1bac8d9` with the summary `summary.md` of `timing/summary.py`. The logs are left out, because they contain only the output of the build and the paths of the machine.

A value is Welch's t of a test at the cropping where it is largest. The threshold is 4.5. A positive value means that the first class, the fixed input in most tests, is slower. The first run did not record signs and differences.

## Code for the first release

The runs at commit `6f64aa0` measure Core with `fips204` 0.5.2: natively with the [default alignment](20261224T155933Z-6f64aa01baba) of functions and every test, natively with every function aligned to [32 bytes](20261224T183659Z-6f64aa01baba) and to [64 bytes](20261224T183830Z-6f64aa01baba) and the tests of the account key derivation, and [in WebAssembly](20261224T184001Z-6f64aa01baba) with every test. Together with the runs of 25 December below, they did not allow the first release under decision 0077 and the rule for the tests of 64 derivations. They allow it under [decision 0084](https://github.com/Quansium/docs/blob/main/decisions/0084-limits-for-timing-differences.md), as shown [below](#decision-0084).

| Operation | Native, 3 repetitions | WebAssembly in Node.js, 2 repetitions |
| --- | --- | --- |
| Account key derivation | -2.8, +10.2, +10.9 | -2.0, -1.4 |
| P-256 private key reduction | +1.5, +1.5, +0.7 | +3.3, +3.5 |
| P-256 public key | +0.9, -1.2, -0.9 | +0.3, -2.2 |
| ECDSA P-256 signing | -1.0, +1.7, +0.9 | -3.2, -1.3 |
| SLH-DSA key generation | +0.3, +2.1, -1.4 | -1.0, +1.1 |
| AES-256-GCM tag check | +1.0, -0.9, -1.8 | +1.1, +1.1 |
| Word lookup | -1.9, +1.4, -0.9 | -1.6, -1.4 |
| Word output | +1.0, +1.7, -0.4 | +1.6, +1.9 |
| Phrase checksum | -2.1, +1.7, -2.0 | +1.2, -1.2 |

* In WebAssembly every operation and every control stayed below the threshold. Diagnostic values above it were those of the multiplication chain, of the reduction with two fixed inputs and of the scalar multiplication without a mask, as in the runs before.
* Natively every control stayed below 3.1, and every operation except the account key derivation stayed below the threshold.

| Native test | Default | 32 bytes | 64 bytes |
| --- | --- | --- | --- |
| Account key derivation | -2.8, +10.2, +10.9 | +1.0, -38.1, -5.0 | -16.5, -20.0, -17.1 |
| HKDF-SHA-512 of an account key | -10.0, -2.7, -4.7 | -6.1, -9.8, -12.8 | +0.7, +1.2, +11.2 |
| HKDF-SHA-512, two fixed master secrets | -8.4, -6.1, +18.9 | -30.1, -60.8, -7.0 | +6.4, -14.4, -7.7 |
| HKDF-SHA-512, zero or random master secret | -21.4, +18.1, -14.5 | -26.8, -14.0, -30.9 | -8.5, -32.3, -32.0 |
| SHA-512 of one block, fixed or random input | +1.6, -1.0, +1.3 | +2.0, -0.3, -0.5 | +1.7, +0.3, +0.6 |
| Largest difference of the account key derivation | 0.14 ns | 0.77 ns | 0.20 ns |

### Decisions 0077 and 0082

* Condition 2 does not hold. HKDF alone repeats in the default build, and the derivation repeats in every build, so [decision 0082](https://github.com/Quansium/docs/blob/main/decisions/0082-native-timing-value-follows-code-placement.md) does not apply.
* The difference was 0.77 ns, about 2.8 clock cycles, once in the build with 32 bytes. In the default build it was at most 0.14 ns, about half a clock cycle.
* The runs at `bfe37a7` showed no repeated value with 32 bytes. These runs do, so the explanation that the value follows the placement of the code is not confirmed.

### The clock

Every median of these tests lies on steps of about 10 ns, such as 1,944, 1,954, 1,964 and 1,974 ns: the clock of the processor moves in steps of 36 clock cycles. A mean difference below 1 ns is therefore a small change of how often a measurement ends one step later. A difference of one or two cycles in the operation can cause it, but so can a different moment at which the measurement starts within a step. The boost is off and the frequency is fixed, so the clock and the processor can keep a constant phase, which would make such an effect repeat within one process and change its sign in the next one. This is a hypothesis and is not shown by these runs.

The new diagnostic tests named "64 times" decide between the two. They measure 64 derivations of the same master secret at once, with the inputs of the tests above. The rule was set before their first run on the timing computer:

* If the time depends on the master secret, the difference of a whole measurement grows with the number of derivations: 0.1 ns for one derivation gives about 6 ns.
* If the difference comes from the clock or the start of the measurement, it counts once and stays at about 1 ns or less for the whole measurement, 0.02 ns for each derivation.

### Runs of 64 derivations

The runs at commit `a68df8f` contain the tests named "64 times", with the [default alignment](20261225T140334Z-a68df8f4090a) of functions and with every function aligned to [32 bytes](20261225T141030Z-a68df8f4090a) and to [64 bytes](20261225T141725Z-a68df8f4090a). By the rule above, the time of the derivation depends on the master secret, and the clock does not explain the values.

The table gives the difference of the means for one derivation in ns, which is the difference of the whole measurement divided by 64. Every value in it was above the threshold.

| Native test, 64 times | Default | 32 bytes | 64 bytes |
| --- | --- | --- | --- |
| Account key derivation, fixed or random master secret | -0.54, -1.28, -0.95 | -0.53, -0.20, -0.49 | -0.12, +0.06, +0.66 |
| HKDF-SHA-512, fixed or random master secret | +0.25, -0.08, +0.12 | +0.10, -0.19, +0.04 | +0.23, -0.23, -0.40 |
| HKDF-SHA-512, two fixed master secrets | -0.33, +0.67, +0.24 | +0.75, +0.31, -0.11 | -0.92, +0.53, +0.59 |
| HKDF-SHA-512, zero or random master secret | +0.29, +0.97, -2.78 | +0.35, +0.53, +0.42 | -0.26, +0.32, -2.04 |

* The differences of the whole measurements were 3 to 178 ns. An error of the clock would have stayed at about 1 ns.
* All controls stayed below 2.7, and their differences below 0.08 ns for one derivation.
* The largest difference of the account key derivation was 1.28 ns, about 4.6 clock cycles, or 0.06 percent of its time. In the tests of one derivation in the same runs it was at most 0.27 ns.
* The two fixed master secrets are the same in every repetition, and the sign of their difference still changes from one start of the same program to the next. The difference therefore depends on the master secret together with something that is new in each start, such as the addresses of the memory.
* SHA-512 of one block stayed below the threshold again. This does not show that the compression is free of the effect: the difference of HKDF, divided by its compressions, is close to the smallest difference which that test can show.

The number of instructions does not depend on the master secret. The hardware counters of the same processor were read around 64 derivations in a copy of the test code, in a virtual machine and outside of these runs, 20,000 times each for a fixed master secret, for random ones, for zero bytes and for bytes of ones. Every kind had the same smallest and most frequent count, 2,165,083 instructions and 33,364 branches. The other counts were higher by the same small number of both, as interrupts cause. Together with the check of the machine code this points to the processor and not to a branch in the code. Which part of the processor makes the difference is not known.

What follows for the release:

* Condition 3 of decision 0077 does not hold for the native account key derivation, because the difference is above one clock cycle. The native crate `quansium-core` stays blocked. The crate `quansium-verify` handles only public data.
* The tests named "64 times" have not run in WebAssembly on the timing computer. The clean result there comes from tests of one derivation, which are less sensitive. They run there before the release.
* The rule for that run, set before it: the test of 64 account key derivations measures the operation itself, so a value above the threshold that repeats in it blocks the release of the module, like a value of the operation in decision 0077.

### Runs of 64 derivations in WebAssembly

The run [in WebAssembly](20261225T145444Z-6e65675f5a6d) at commit `6e65675` contains the same tests in three repetitions. The code of Core is that of the runs before.

| Test in WebAssembly in Node.js | Values of t | Difference for one derivation in ns |
| --- | --- | --- |
| Account key derivation | -2.0, +1.6, -6.0 | -0.07, +4.69, -0.20 |
| Account key derivation, 64 times | +6.2, -34.5, -11.5 | +0.26, -1.73, -0.61 |
| HKDF-SHA-512, 64 times, fixed or random master secret | +2.5, -8.3, -9.5 | +0.04, -0.15, -0.17 |
| HKDF-SHA-512, 64 times, two fixed master secrets | -0.9, -0.8, +4.5 | -0.05, -0.07, +0.06 |
| HKDF-SHA-512, 64 times, zero or random master secret | +0.9, -2.4, +2.0 | +0.05, -0.02, +0.05 |

* The test of 64 account key derivations repeats a value above the threshold. By the rule set before this run, it blocks the release of the module.
* The largest difference is 1.73 ns for one derivation, about 6.2 clock cycles, or 0.04 percent of about 4,150 ns.
* The test of one derivation was above the threshold once and does not repeat. All controls stayed below 2.7. The difference of 4.69 ns belongs to a value of +1.6 and comes from rare long measurements.
* HKDF alone shows about a tenth of the difference of the whole derivation. The other part, the reduction of the P-256 private key, was not measured 64 times in WebAssembly, so its share is not known.

Natively the parts were also compared with the counter of clock cycles of the same processor, in the copy of the test code described above, with 60,000 measurements in each of two processes. The values are those at the cropping of 50 percent.

| Native part, counted in clock cycles | Fixed or random | Two fixed | Zero or random | Largest control |
| --- | --- | --- | --- | --- |
| HKDF-SHA-512 | +3.7, +3.3 | -5.0, -6.2 | -5.8, -3.9 | 2.0 |
| Reduction of the P-256 private key | +0.1, +0.2 | -0.4, +0.3 | -1.0, -1.4 | 1.4 |

Natively the dependence therefore lies in HKDF-SHA-512, with 0.2 to 0.4 clock cycles for one derivation in this comparison, and none was found in the reduction.

### Decision 0084

[Decision 0084](https://github.com/Quansium/docs/blob/main/decisions/0084-limits-for-timing-differences.md) was made when these results were known. It relaxes the rules, because no change of the code is known that removes the native dependence, and sets limits instead. Its conditions for the account key derivation:

* The machine code has no branches and no memory accesses that depend on the master secret, and the number of instructions and branches is the same for every kind of master secret. In WebAssembly the machine code of the engine was not checked.
* The largest difference of one derivation in a repetition above the threshold was 1.28 ns natively, 4.6 clock cycles or 0.06 percent, and 1.73 ns in WebAssembly, 6.2 clock cycles or 0.04 percent. The limits are 10 clock cycles and 0.1 percent.
* The changelog names the difference as a known limitation.

No other operation repeated a value in the runs of the code for the first release. The files `summary.md` of the runs until 25 December still name the rules of decision 0077.

## Alignment of the code

The runs at commit `bfe37a7` measure the same code of Core as those at `1bac8d9`. Only the tests changed. Three native runs measured the account key derivation, HKDF-SHA-512 and SHA-512 with the [default alignment](20261220T011937Z-bfe37a79fc0f) of functions and with every function aligned to [32 bytes](20261220T012108Z-bfe37a79fc0f) and to [64 bytes](20261220T012239Z-bfe37a79fc0f). The alignment only changes where each function starts. A [run in WebAssembly](20261220T012416Z-bfe37a79fc0f) repeated every test of Core.

| Native test | Default | 32 bytes | 64 bytes |
| --- | --- | --- | --- |
| Account key derivation | +17.0, -16.9, -9.3 | -4.5, -3.1, +1.4 | -5.2, -14.8, -9.9 |
| HKDF-SHA-512 of an account key | +9.3, -2.5, +3.4 | +1.7, -4.0, -0.7 | -8.5, -13.4, -15.0 |
| HKDF-SHA-512, two fixed master secrets | -84.6, -76.1, -41.4 | -22.9, -35.8, -17.8 | +10.8, -1.6, -2.3 |
| HKDF-SHA-512, zero or random master secret | -25.4, -9.2, +14.2 | -5.9, +4.6, +2.0 | +10.6, -3.7, +8.8 |
| SHA-512 of one block, fixed or random input | -1.3, -2.7, +2.3 | -1.4, -0.7, -2.4 | +1.8, +0.6, +3.0 |
| Largest difference of the account key derivation | 0.18 ns | 0.11 ns | 0.14 ns |
| Largest difference of HKDF with two fixed master secrets | 0.86 ns | 0.55 ns | 0.14 ns |

* In WebAssembly every operation of Core stayed below the threshold, except the reduction of the P-256 private key with -5.1 once, and every control stayed below 3.9. This run replaces the run in WebAssembly at `1bac8d9`, in which a control was above the threshold. The diagnostic values above the threshold were those of the multiplication chain, as in the runs before.
* SHA-512 of one block stayed below the threshold in all nine native repetitions.
* With the same instructions the values changed with the placement of the code. At 32 bytes neither the account key derivation nor HKDF alone repeated a value above the threshold. At 64 bytes both repeated with a negative sign, while HKDF alone was positive in the runs at `1bac8d9`. In the default build the account key derivation changed its sign between two repetitions of the same binary, from +17.0 to -16.9.
* HKDF with two fixed master secrets shows that its time depends on the two values in some placements of the code: by up to 0.86 ns, about three clock cycles, in the default build. The machine code has no branches and no memory accesses that depend on the master secret, see condition 1 below, and both classes run the same instructions at the same addresses. This points to the processor, which makes a difference between the two values whose size depends on where the code lies. Which part of the processor makes it is not known.

### Decision 0077 for the default build

| Condition | Check |
| --- | --- |
| No branches and memory accesses that depend on secrets | Holds. The check at `f36c7ec` covers HKDF and SHA-512, whose instructions were the same at `b0b4554` and `1bac8d9`. Commit `bfe37a7` changed only the tests. |
| Each part alone below the threshold | Does not hold. HKDF alone gave +9.3 once in the default build and repeated at 64 bytes. The reduction, the other part, was not measured in these runs. At `1bac8d9` it gave -0.7, -0.5 and +1.7. |
| Difference below one clock cycle | Holds. At most 0.18 ns, about two thirds of a clock cycle, in every repetition of every build. |

These runs suggested that the value follows the placement of the code rather than its instructions. The [later runs](#code-for-the-first-release) did not confirm it. [Decision 0082](https://github.com/Quansium/docs/blob/main/decisions/0082-native-timing-value-follows-code-placement.md) amends condition 2 for native builds: it also holds when a build with functions aligned to another size, with the same instructions, shows no repeated value of the operation and of its parts that were above the threshold. With these runs alone the value did not block the first release.

### Machine code with aligned functions

The release builds of the tests at `1af277e`, with the same code of Core as `bfe37a7`, were built with the default alignment and with functions aligned to 32 bytes and disassembled with `objdump`. Relative addresses, padding and jump targets were replaced by placeholders before the comparison.

* HKDF-SHA-512 of Core (`Hkdf::derive`), the tests of HKDF, the reduction of the P-256 private key with its steps in `p256` and `crypto-bigint`, and both AVX2 compression functions of SHA-512 have the same instructions in both builds.
* Only the generic compression of SHA-512 in `sha2` was compiled differently. The processor of the timing computer has AVX2, so of this function it runs only the first instructions, which choose the AVX2 compression. There one register and one stack slot differ.

## After the security review

The security review changed ECDSA signing and added the erasure of the stack, and `fips204` moved to 0.5.1. The runs at commit `1bac8d9` measure that code, [natively](20261218T191850Z-1bac8d969bf3) and [in WebAssembly](20261218T233324Z-1bac8d969bf3). They do not yet allow the first release of Core.

| Operation | Native, 3 repetitions | WebAssembly in Node.js, 2 repetitions |
| --- | --- | --- |
| Account key derivation | -15.6, -8.7, -4.2 | +2.3, -3.8 |
| P-256 private key reduction | -0.7, -0.5, +1.7 | -1.1, +3.6 |
| P-256 public key | -1.7, +0.9, +1.1 | +1.6, -1.2 |
| ECDSA P-256 signing | +1.5, -1.0, -1.4 | +1.3, +1.9 |
| SLH-DSA key generation | -0.9, -1.0, +1.1 | +1.6, -1.8 |
| AES-256-GCM tag check | -1.0, -1.7, -0.7 | -1.4, -2.6 |
| Word lookup | +1.1, +0.9, +0.5 | -1.7, -2.4 |
| Word output | +1.9, -1.3, +1.9 | -1.4, +0.8 |
| Phrase checksum | +1.7, +0.7, -1.3 | -0.7, -1.1 |

* In WebAssembly every operation stayed below the threshold. One control gave -5.3 in the first repetition: the control of the diagnostic test "bitwise remainder, zero or random input". Both classes of a control take random inputs, so the run in WebAssembly is repeated before it counts.
* Natively the account key derivation repeated as before, with differences of the means of 0.15, 0.09 and 0.04 ns, at most about half a clock cycle.
* The diagnostic test of HKDF-SHA-512 alone gave +17.4, +24.5 and +28.0, with differences of 0.07, 0.26 and 0.28 ns, up to about one clock cycle. At `b0b4554` it gave +1.0, -3.4 and +1.7. HKDF is a part of the account key derivation, so condition 2 of [decision 0077](https://github.com/Quansium/docs/blob/main/decisions/0077-timing-values-without-a-cause-in-the-code.md) does not hold. The value of the derivation natively blocks the release until the code changes or a diagnostic test explains it.
* The other diagnostic values above the threshold were the conversion to affine coordinates natively (-6.1 once) and, in WebAssembly, the multiplication chain (+8.3), the multiplication chain with a zero or random input (-10.6, -5.2) and the reduction with two fixed inputs (-4.8 once), as in the runs before.

### Machine code of HKDF

The release builds of the tests at `b0b4554` and at `1bac8d9` for x86-64 were disassembled with `objdump`, and addresses were replaced by a placeholder before the comparison. The test of HKDF, the HKDF-SHA-512 of Core (`Hkdf::derive`) and the compression functions of SHA-512 in `sha2` have the same instructions in both builds. Only their addresses changed, because the changes of ECDSA signing moved the code that follows them. Within 64 bytes, `Hkdf::derive` moved from offset 16 to 32, the generic compression from 48 to 32, and both AVX2 compression functions from 32 to 16.

The same instructions at other addresses gave other values. This points to an effect of where the code lies rather than of the code itself, but does not explain the value, because the two classes still differ only in their data.

### Diagnostic tests added after these runs

* HKDF-SHA-512 with two fixed master secrets: a value here depends on the two values, a value only in the test with a fixed or a random master secret on whether the input repeats.
* HKDF-SHA-512 with a zero or a random master secret.
* SHA-512 of one block alone, the compression of which HKDF consists.
* `run.sh --diagnostics --align <n>` builds the native tests with every function aligned to 2^n bytes. If the values of HKDF change with the alignment while the instructions stay the same, they come from where the code lies.

## Result

The three runs at commit `b0b4554`, before the security review, were the first with the corrected tests, see [below](#error-in-the-tests-before-b0b4554).

| Operation | Native, 3 repetitions | WebAssembly in Node.js, 2 or 7 repetitions |
| --- | --- | --- |
| Account key derivation | -8.9, -5.1, +3.3 | -2.1, -2.2, -2.5, +4.1, -3.5, +1.4, -2.5 |
| P-256 private key reduction | +1.0, +0.5, +0.9 | +2.5, +2.4, +1.4, +3.2, -4.1, +1.0, -2.5 |
| P-256 public key | +1.9, +0.9, -1.3 | +1.5, +0.7 |
| ECDSA P-256 signing | -1.9, +0.9, -1.1 | +1.9, -0.9 |
| SLH-DSA key generation | +0.9, -0.3, -2.2 | -1.4, +1.2 |
| AES-256-GCM tag check | -2.8, +0.9, +1.2 | +0.8, -1.3, -1.7, +1.8, -0.9, +4.0, +1.8 |
| Word lookup | -2.1, -1.5, +1.1 | -2.4, -0.9 |
| Word output | +1.4, +0.5, -0.8 | +2.2, +0.7 |
| Phrase checksum | -2.0, +1.8, +2.3 | -1.7, -1.3 |

* In WebAssembly no operation was above the threshold.
* Natively the account key derivation was above it in two of three repetitions. [Decision 0077](https://github.com/Quansium/docs/blob/main/decisions/0077-timing-values-without-a-cause-in-the-code.md) covers this value, as shown in the next section.
* The controls of these runs stayed below 3.7.

## Account key derivation, native

The differences of the means were 0.09, 0.07 and 0.03 ns of 2,264 ns, at most a third of a clock cycle. Every repetition uses the same inputs in the same order, but the sign changed. The conditions of decision 0077:

| Condition | Check |
| --- | --- |
| No branches and memory accesses that depend on secrets | Checked on the disassembly of the release build of the tests at `f36c7ec` for x86-64, with symbols kept. The code of Core is the same at `b0b4554`. In the remainder of `crypto-bigint`, in HKDF and in SHA-512 every conditional jump and every index of a memory access depends on loop counters, lengths, the fixed divisor or the features of the processor. |
| Each part alone below the threshold | HKDF alone gave +1.0, -3.4, +1.7 and the reduction +1.0, +0.5, +0.9 in the same run. |
| Difference below one clock cycle | At most 0.09 ns, with a fixed or a random input. The medians of both classes were equal. |

The cause is not known. A chain of multiplications without branches stayed below the threshold natively in this run, so the runs do not show that the processor alone makes such a difference.

## Diagnostic tests above the threshold

Diagnostic tests measure parts of an operation or inputs chosen to make a difference larger. These were above 4.5 at least once in the last three runs:

| Test | Native | WebAssembly | Largest difference, native and WebAssembly |
| --- | --- | --- | --- |
| P-256 private key reduction, two fixed inputs | -0.8, +2.3, +3.2 | -3.4, -4.1, +4.0, -3.0, -5.5, -6.2, -3.6 | 0.03 and 0.31 ns |
| P-256 public key step affine coordinates and encoding, fixed or random input | -8.1, -6.7, -1.7 | +2.3, +4.9 | 0.42 and 0.85 ns |
| P-256 public key step scalar multiplication, fixed or random input | -2.4, -2.9, -4.3 | -5.4, -2.4, -9.0, -9.6, -8.7, -9.8, +1.4 | 6.15 and 206.39 ns |
| Multiplication chain | -0.9, +0.9, +1.3 | +10.2, +22.9, +18.9, +17.3, +5.6, +18.4, +6.0 | 0.01 and 0.60 ns |
| Multiplication chain, zero or random input | +0.3, +1.6, -1.1 | +24.0, -7.0, +3.0, -2.2, +19.5, -7.8, +10.5 | 0.01 and 15.33 ns |

* The scalar multiplication is a single multiplication without a mask, as Core used it before. It is the reason for the masks described in the next section.
* The reduction with two fixed inputs repeated in WebAssembly with a difference of about one clock cycle at most. The reduction with a fixed or a random input, which is the test of the operation, stayed below the threshold in all repetitions. In the WebAssembly module, every conditional branch and every selection in the remainder of `crypto-bigint` depends on loop counters, lengths or the fixed divisor. The machine code comes from the engine and was not checked.
* The conversion to affine coordinates gives the public key. In Core its input is the sum of two masked multiplications, and the public key as a whole stayed below the threshold.
* The multiplication chain has no branches and no memory accesses that depend on its input, and is not part of Core. In WebAssembly in V8 it repeated values above the threshold too, so in V8 such values also appear for code without a dependence on data. The cause is not known.

## P-256 in WebAssembly

The time of the multiplication of the base point depends on its scalar, so the code was changed, as set in [decision 0078](https://github.com/Quansium/docs/blob/main/decisions/0078-mask-p256-multiplications.md). All values in this table except those at `b0b4554` come from the tests before their correction.

| Test | Commit | Values of t in each repetition |
| --- | --- | --- |
| Public key, fixed or random private key | `17338ed` | 5.1, 8.3, without signs |
| | `e86b7e7` | -15.7, -8.2, -15.1, +5.3, -6.3 |
| | `a6c717c` | -5.7, -12.6, -27.8 |
| | `37f5724` | -8.2, +8.8, -2.2 |
| Public key, two fixed private keys | `37f5724` | -20.0, -4.2, -6.7 |
| Two fixed private keys, default compilers of V8 | `3af11d1` | +14.4, -12.7, -1.4 |
| Two fixed private keys, only Liftoff | `3af11d1` | +0.6, +1.1, -0.8 |
| Two fixed private keys, only TurboFan | `3af11d1` | +1.4, -0.9, +2.8 |
| Two fixed private keys, without inlining | `1735fd2` | -6.0, -3.3, -8.5 |
| Scalar multiplication alone | `37f5724` | -3.3, -5.2, -8.8 |
| | `cbe2798` | -5.5, +6.3, -4.9 |
| | `f36c7ec` | -4.0, +3.0, +6.0, then -10.3, -7.3 |
| | `b0b4554` | -5.4, -2.4, -9.0, -9.6, -8.7, -9.8, +1.4 |

* With the corrected tests the differences of the means of the scalar multiplication were up to 0.21 microseconds of about 0.58 milliseconds, far more than one clock cycle. The correction of the tests does not remove this value.
* Each of the two compilers of V8 alone gave no value above 3.3. The values appeared when V8 compiled with Liftoff first and replaced the code with that of TurboFan while it ran. Inlining is not the cause. The cause inside V8 is not known.
* Natively the scalar multiplication alone stayed below the threshold in both last native runs, with -1.5, +2.3, +1.0 and -2.4, -2.9, -4.3.

Since `cbe2798` the public key is the sum of two multiplications, one with a new random mask and one with the private key minus the mask. Since `f36c7ec` ECDSA signing multiplies only the nonce with the base point, and masks it in the same way. The time of each multiplication still depends on its scalar, but that scalar is random.

| Test | Before | With the mask, `f36c7ec` | With the mask, `b0b4554` |
| --- | --- | --- | --- |
| Public key, fixed or random private key | Up to 27.8 | +1.7, +1.3, +0.8, then +1.4, -0.7 | +1.5, +0.7 |
| Public key, another fixed private key | +1.7, +10.9, +5.0 | +1.0, +1.5, +0.9, then +1.1, +1.5 | -1.8, -1.2 |
| Public key, two fixed private keys | Up to 20.0 | +2.0, -1.4, -0.9, then +2.0, +1.3 | -0.5, +2.7 |
| ECDSA signing | 2.8, 6.0, and at `cbe2798` +4.2, +3.0, -6.0 | +1.2, +0.9, +1.6, then -0.6, -1.0 | +1.9, -0.9 |

## Error in the tests before `b0b4554`

Until commit `b0b4554` most tests chose the input of a measurement with a branch on the class, directly before the clock started. Each class then ran different code before the measurement. The controls did not show it, because both of their classes took the same branch. Since then every test prepares the inputs of both classes and selects one of them with a mask.

| Test | Before, `f36c7ec` | After, `b0b4554` |
| --- | --- | --- |
| Measurement only, native | +8.5, +7.8, +7.4 | -2.0, -0.3, -1.5 |
| P-256 private key reduction, native | +15.3, +9.4, +5.4 | +1.0, +0.5, +0.9 |
| HKDF-SHA-512 of an account key, native | -23.9, -26.2, -32.2 | +1.0, -3.4, +1.7 |
| P-256 private key reduction, zero or random input, native | +60.3, +108.7, +49.5 | +1.6, -0.8, +1.0 |
| AES-256-GCM tag check, WebAssembly | +19.9, -17.3, +3.5, +7.5, +7.9, -2.4, +16.1 | +0.8, -1.3, -1.7, +1.8, -0.9, +4.0, +1.8 |
| P-256 private key reduction, zero or random input, WebAssembly | -43.1, -61.5 | -2.2, +0.3, +3.5, -1.0, +2.2, -1.9, -2.4 |

* Values of the earlier runs for the reduction, for HKDF, for the account key derivation and for the AES-256-GCM tag check cannot be attributed to the code of Core. They are kept here as raw results only.
* The phrase checksum gave 73.0 and 91.7 in the first run for a related reason: the random class did more work before each measurement than the fixed class. This was corrected before the second run.

## Evaluation

The timing tests of the [evaluation](../../evaluation/README.md#timing-tests) ran twice in the first run, each time natively, natively with the portable libcrux implementation and in WebAssembly. They do not record signs and differences, and they still choose the input by its class directly before the measurement. Their values therefore do not tell whether a library depends on secrets:

* `ml-kem` gave 7.1 and 0.6 natively for a fixed or a random secret vector, 4.6 and 0.9 in the portable build, which uses the same code of `ml-kem`, and 4.1 and 4.0 in WebAssembly. For two fixed secret vectors it gave 2.0, 0.8, 1.4 and 11.3 in the four native repetitions.
* `fips203`, the backend chosen for ML-KEM-768 until the selection in phase 5, gave 10.7 and 21.8, and `libcrux-ml-kem` gave 7.8 and 21.0 natively for a fixed or a random secret vector. For two fixed secret vectors both were above 4.5 in all four native repetitions, up to 47.6.
* The decryption with `aes-gcm` and a wrong first or last byte of the tag gave 29.0 and 0.5, and 12.9 and 2.7 in the portable build.
* Two valid pools of ciphertexts, a control, gave values up to 5.1.

ML-KEM is not part of the first release of Core. Its backend is selected again at the start of phase 5. Before that, these tests have to be corrected in the same way and repeated.

## Runs

The runs up to `f36c7ec` used the tests before their correction.

| Run | Tests | Repetitions |
| --- | --- | --- |
| [`20261208T153445Z`](20261208T153445Z-17338ed616e7) | Every test of Core and of the evaluation, native and in WebAssembly | 2 |
| [`20261209T170733Z`](20261209T170733Z-33ffc9e7481c) | Core, native, with the diagnostic tests | 3 |
| [`20261209T200553Z`](20261209T200553Z-6c9213da70b8) | Steps of the reduction, native | 5 |
| [`20261209T205044Z`](20261209T205044Z-e86b7e708392) | P-256 public key, WebAssembly | 5 |
| [`20261210T141326Z`](20261210T141326Z-a6c717cb6018) | Steps of the P-256 public key, WebAssembly | 3 |
| [`20261210T162327Z`](20261210T162327Z-37f572473f4e) | The same steps with the same private keys in every test, WebAssembly | 3 |
| [`20261210T195120Z`](20261210T195120Z-3af11d11f8fa) | Compilers of V8 | 3 |
| [`20261211T111154Z`](20261211T111154Z-1735fd25c844) | V8 without inlining | 3 |
| [`20261211T124819Z`](20261211T124819Z-cbe279829745) | Masked P-256 public key, WebAssembly | 3 |
| [`20261211T223935Z`](20261211T223935Z-f36c7ec1f2df) | Masked P-256 public key and ECDSA signing, WebAssembly | 3 |
| [`20261213T005413Z`](20261213T005413Z-f36c7ec1f2df) | Core, native, with the diagnostic tests | 3 |
| [`20261213T033031Z`](20261213T033031Z-f36c7ec1f2df) | Core, WebAssembly, with the diagnostic tests | 2 |
| [`20261213T085837Z`](20261213T085837Z-f36c7ec1f2df) | Selected tests of Core, WebAssembly | 5 |
| [`20261213T224902Z`](20261213T224902Z-b0b455476802) | Core, native, with the diagnostic tests, corrected tests | 3 |
| [`20261214T012555Z`](20261214T012555Z-b0b455476802) | Core, WebAssembly, with the diagnostic tests, corrected tests | 2 |
| [`20261214T065635Z`](20261214T065635Z-b0b455476802) | Selected tests of Core, WebAssembly, corrected tests | 5 |
| [`20261218T191850Z`](20261218T191850Z-1bac8d969bf3) | Core, native, with the diagnostic tests, after the security review | 3 |
| [`20261218T233324Z`](20261218T233324Z-1bac8d969bf3) | Core, WebAssembly, with the diagnostic tests, after the security review | 2 |
| [`20261220T011937Z`](20261220T011937Z-bfe37a79fc0f) | Account key derivation, HKDF and SHA-512, native, default alignment | 3 |
| [`20261220T012108Z`](20261220T012108Z-bfe37a79fc0f) | The same, functions aligned to 32 bytes | 3 |
| [`20261220T012239Z`](20261220T012239Z-bfe37a79fc0f) | The same, functions aligned to 64 bytes | 3 |
| [`20261220T012416Z`](20261220T012416Z-bfe37a79fc0f) | Core, WebAssembly, with the diagnostic tests | 2 |
| [`20261224T155933Z`](20261224T155933Z-6f64aa01baba) | Core, native, with the diagnostic tests, `fips204` 0.5.2 | 3 |
| [`20261224T183659Z`](20261224T183659Z-6f64aa01baba) | Account key derivation, HKDF and SHA-512, native, functions aligned to 32 bytes | 3 |
| [`20261224T183830Z`](20261224T183830Z-6f64aa01baba) | The same, functions aligned to 64 bytes | 3 |
| [`20261224T184001Z`](20261224T184001Z-6f64aa01baba) | Core, WebAssembly, with the diagnostic tests, `fips204` 0.5.2 | 2 |

## Success criteria

[`criteria-windows.json`](criteria-windows.json) holds the measurement of the [success criteria](https://github.com/Quansium/docs/blob/main/requirements/core.md) of Core in browsers with `typescript/bench/criteria.mjs`, at commit `2febda8`, with `fips204` 0.5.2, on the same computer under Windows, with 1,000 samples. The earlier measurements at commits `f36c7ec` and `ba1d3f1` gave 95th percentiles of signing between 6.3 and 10.0 ms. Programs that run at the same time change these values more than the versions do. In six alternating runs with 500 samples, two of them disturbed by other load, the medians of signing with `fips204` 0.5.1 and 0.5.2 differed by less than 0.2 ms in the undisturbed runs.

| Criterion | Limit | Chromium | Firefox | WebKit |
| --- | --- | --- | --- | --- |
| Hybrid signing of a user operation, 95th percentile | 25 ms | 5.9 ms | 8.5 ms | 7.2 ms |
| Hybrid verification of a user operation, 95th percentile | 5 ms | 1.3 ms | 1.3 ms | 1.5 ms |
| Size of the module with gzip | 250 kB | 170 kB | 170 kB | 170 kB |

The line coverage of project code was 98.8 percent in continuous integration at commit `9edf78f`, the update to `fips204` 0.5.2, against the target of 95 percent.
