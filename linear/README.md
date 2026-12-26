# Binary32 vectors

[Source](src/lib.rt) · [AnTT contracts](specs/Lib.antt) · [Executable checks](tests/src/main.rt) · [Numerical audit](tests/reference.py)

Add `@rattlestack_core//linear:stack_linear` to your target’s `deps` using the [local Core setup](../README.md#use-just-one-library). Within Core the label is `//linear:stack_linear`. Its only Core dependency is `//math:stack_math`.

```rust
use stack_linear::{dot2_f32, normalize2_f32};

#[total]
pub fn along(velocity: (f32, f32), axis: (f32, f32)) -> f32 {
    dot2_f32(velocity, normalize2_f32(axis))
}
```

For velocity (5, 0) and axis (3, 4), this gives 3. An axis of (0, 0) yields a zero direction.

## Operations

Pass ordinary `(f32, f32)` or `(f32, f32, f32)` tuples by value. All nine operations accept every input bit pattern.

| Two dimensions | Three dimensions | Result |
| --- | --- | --- |
| `dot2_f32(a, b)` | `dot3_f32(a, b)` | Scalar dot product |
| `norm_squared2_f32(a)` | `norm_squared3_f32(a)` | Scalar dot product of a with itself |
| `norm2_f32(a)` | - | Euclidean length |
| `cross2_f32(a, b)` | `cross3_f32(a, b)` | Signed determinant in 2D or right-handed vector in 3D |
| `normalize2_f32(a)` | `normalize3_f32(a)` | Approximate unit direction, or positive zeros when the direction is undefined |

The determinant is `a.x * b.y - a.y * b.x`. In 3D the components use the same formula on the ordered coordinate pairs (y, z), (z, x) and (x, y). Crossing (1, 0, 0) with (0, 1, 0) gives (0, 0, 1).

Each input widens to binary64 before multiplication. Each product, sum and difference rounds separately. Dot products accumulate x and y first, then z. Each output scalar or component narrows to binary32 once. This order can lose a small addend before cancellation. A final result outside the binary32 range can round to infinity or signed zero. Nonfinite operands follow IEEE arithmetic, including NaN for zero times infinity. NaN signs and payloads are unspecified.

## Length

Use `norm2_f32((3.0, 4.0))` to get 5. The square root rounds to binary64 before the length narrows to binary32. This keeps both the largest finite binary32 value and the smallest positive subnormal when the other coordinate is zero. Taking the square root of `norm_squared2_f32` would give infinity and zero respectively.

Any pair of signed zeros gives +0. A NaN in either coordinate gives NaN, even with an infinite coordinate. Otherwise an infinite coordinate gives positive infinity. If both coordinates are the largest finite binary32 value, the length itself overflows to positive infinity.

## Normalization

- A zero vector, including any mix of signed zeros, returns all +0. Any NaN or infinity in any coordinate gives the same result.
- For finite nonzero vectors, normalization keeps the **wide** squared length, calls [`stack_math::rsqrt_f64`](../math/) and multiplies each widened component by that factor before narrowing. A zero component keeps its sign. A sufficiently small component can round to signed zero.
- Every nonzero finite binary32 magnitude lies in [2⁻¹⁴⁹, 2¹²⁸). A nonzero square is at least 2⁻²⁹⁸ and the sum of up to three such squares is below 2²⁵⁸. The binary64 calculation has ample exponent range. Even (2⁻¹⁴⁹, 0) normalizes to (1, 0), while its public binary32 squared norm rounds to 0. Likewise, the direction of a vector containing the largest finite binary32 value survives a squared norm that would round to infinity.

Use `normalize*_f32` directly for a direction. Taking the reciprocal square root of the public squared norm would round too early. If a caller first produces a vector with a binary32 cross product, any range loss at that earlier step has already occurred.

## Verification and numerical evidence

The total Rattle functions specify IEEE operation order, the orientation of each determinant, and the invalid-input branch of normalization. The contracts compare NaNs after canonicalization. They do not give a real-arithmetic error theorem or guarantee correct rounding of an exact real dot product, length or direction.

From the Core root, run the numerical check with Python 3. The other commands require the [Linux Rattle toolchain](../README.md#build-and-check).

```sh
python3 linear/tests/reference.py
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //linear/tests:linear_vectors
bash linear/tests/negative.sh
```

The executable checks all nine functions over [20 planar, 22 spatial and 11 length cases](tests/src/cases.rt), including cancellation, rounding ties, signed zeros, subnormals, extreme finite values, infinities and NaNs. It runs each length case in both coordinate orders and compares 298 scalar results in total by bit pattern or NaN classification. A nonzero exit code identifies the first failing case, starting at 1. The [negative control](tests/wrong/src/lib.rt) swaps the determinant’s operands and must leave exactly `returns-clause-orientation` open.

The order matters even for ordinary magnitudes. For input bits `(0x3f800072, 0x39b50544)`, the exact length lies just above the midpoint between `0x3f800072` and `0x3f800073`. The binary64 square root lands on the midpoint, so the final tie rounds down to `0x3f800072`. Rounding the exact length directly would give `0x3f800073`.

The Python checker regenerates the fixture in memory and samples 102,452 distinct finite nonzero vectors in the host model. The observed Euclidean error relative to the exact unit direction was below 2⁻²⁴ for each sample. For all 50,623 planar samples in the survey, the modeled length rounded to the nearest binary32 value, with ties to even. The checker compares the exact squared length with squared midpoints between adjacent values using integers. This survey exercises the model separately from the Rattle executable.

The error test uses only integers. Write the input and computed output as A/D and Y/D with D = 2¹⁴⁹, and let E = D × 2⁻²⁴. Expanding the squared distance between Y and D A/‖A‖ gives the following equivalent test for a direction error below 2⁻²⁴. First check A·Y > 0, then check

```text
(Y·Y + D² − E²)² (A·A) < (2 D (A·Y))²
```

This comparison avoids rounding a reference square root. The measured bound applies to the sampled vectors.
