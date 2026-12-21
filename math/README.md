# Reciprocal square root

[Source](src/lib.rt) · [AnTT specification](specs/Lib.antt) · [Executable checks](tests/src/main.rt) · [Linux build](https://github.com/rattle-stack/core/actions/runs/50699622462)

Use `stack_math` to convert a positive squared length to a scale factor for normalization. For example, the squared length of (3, 4) is 25. The reference reciprocal square root is approximately 0.2. Multiplying the components by that factor gives approximately (0.6, 0.8). If both components are zero, the caller needs a separate policy to avoid multiplying zero by infinity.

## Import just this library

Declare the Core dependency using [the repository setup](../README.md#pin-core-from-github). Add `@rattlestack_core//math:stack_math` to your Bazel target's `deps`. This crate does not depend on the byte-order or span libraries.

```rust
use stack_math::{rsqrt_f32, rsqrt_f64, rsqrt_approx_f32};

#[total]
pub fn inverse_length(squared: f32) -> f32 {
    rsqrt_f32(squared)
}
```

| Function | Precision and rounding | Typical use |
| --- | --- | --- |
| `rsqrt_f32(x: f32) -> f32` | Square root in binary32, then reciprocal in binary32 | Default single-precision operation |
| `rsqrt_f64(x: f64) -> f64` | Square root in binary64, then reciprocal in binary64 | Double-precision inputs |
| `rsqrt_approx_f32(x: f32) -> f32` | Bit estimate followed by two binary32 Newton updates for positive normal inputs | Workloads that tolerate approximation |

The first two functions round twice. A single correctly rounded evaluation of the exact real expression can produce a different last bit. We make no speed claim for the approximation. Evaluate it on the target CPU with the actual workload before choosing it for performance.

## Edge cases

| Input | Reference and approximation behavior |
| --- | --- |
| Positive normal | Reference uses the two operations above. The approximation uses two refinements. |
| Positive subnormal | The approximation delegates to the reference calculation. |
| +0 or −0 | +∞ or −∞, respectively |
| +∞ | +0 |
| Negative nonzero or −∞ | NaN |
| NaN | NaN, with no guarantee about payload or sign |

The public API accepts ordinary floats. Internally, `MaybeNan` represents the IEEE operations including exceptional results. The proofs compare values after canonicalizing NaNs. The [Rattle guide](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/GUIDE.md) explains the default floating-point obligations.

## What the checker proves

The reference contracts specify the rounded operation sequence for all inputs. On the approximation path the compiler checks the positive-normal seed range and the relation between the returned value and [the independently stated IEEE expression](specs/Lib.antt). For other input bit patterns it checks the reference behavior. The negative control deliberately omits the reciprocal and must leave the named `returns-clause-ieee` goal open.

The initial estimate interprets `0x5f3759df - floor(bits / 2)` as a binary32 value. Each update evaluates `y * (1.5 - 0.5 * ((x * y) * y))` with separate roundings. Multiplying by x first avoids squaring a tiny estimate as the first step. Do not reassociate or fuse the operations unless you also update the specification and revalidate the error.

## What the numerical tests establish

Run from the root of this checkout.

```sh
python3 math/tests/reference.py
bash math/tests/sweep.sh
```

- The [Python checker](tests/reference.py) regenerates the expected bits for the committed 28 binary32 and 17 binary64 inputs. It also checks 100,770 distinct positive finite binary32 examples, including boundary cases. The largest observed relative error in that sample was approximately 4.733 parts per million, at input bits `0x406ec720`.
- The [C checker](tests/sweep.c) independently implements the specified binary32 update. It checks all 2,130,706,432 positive normal inputs. For each input x and output y, it checks y is positive and normal and that the relative error is strictly below 5 parts per million (0.0005%). This exhaustive check is conditional on the host's strict binary32 arithmetic. It does not execute the Rattle binary for every value.
- The bound comparison itself uses exact integers. With D = 200,000, the condition is `(D−1)² < D² x y² < (D+1)²`. Float significands and exponents let us compare both sides in 128-bit integers without rounding a reference square root. The C checker requires a compiler with unsigned 128-bit integer support, such as GCC or Clang on the tested machines.

For full Rattle verification and execution use the [supported Linux toolchain](../README.md#build-and-check).

```sh
bash verify.sh
bash math/tests/negative.sh
```

The first command compiles the independent libraries and runs the Rattle example. The executable tests 73 function results across the 45 inputs. A nonzero program status gives the 1-based failing input number. The numerical bound comes from the exhaustive host model. There is no AnTT theorem bounding the error against real arithmetic.
