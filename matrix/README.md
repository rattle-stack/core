# Transform 2D vectors with 2×2 matrices

Use `//matrix:stack_matrix` in Core, or
`@rattlestack_core//matrix:stack_matrix` from a [separate project](../README.md#use-just-one-library).
This library uses [stack_linear](../linear/) for dot products and signed
areas. That library depends on [stack_math](../math/).

A matrix is a tuple of four `f32` values in **row order**. For
`(a, b, c, d)`, the first row is `(a, b)` and the second is `(c, d)`.
A vector is a column `(x, y)`. Applying the matrix gives
`(a*x + b*y, c*x + d*y)`.

## Scale a point, then turn it

Scale the horizontal coordinate by two and the vertical coordinate by
three. Then turn the result 90 degrees counterclockwise in a coordinate
system where positive y points up.

```rust
use stack_matrix::{apply2_f32, determinant2_f32, mul2_f32};

let scale: (f32, f32, f32, f32) = (2.0, 0.0, 0.0, 3.0);
let turn: (f32, f32, f32, f32) = (0.0, -1.0, 1.0, 0.0);
let combined = mul2_f32(turn, scale);
let (x, y) = apply2_f32(combined, (3.0, 4.0));
let area_scale = determinant2_f32(combined);
```

The right matrix acts first. The point `(3, 4)` scales to `(6, 12)` and
turns to **`(-12, 6)`**. Reversing the operands gives `(-8, 9)`.
Both transforms have determinant 6, so the area scale alone cannot
detect this mistake.

## Operations and rounding

| Operation | Result |
| --- | --- |
| `apply2_f32(m, v)` | Two row-by-vector dot products |
| `mul2_f32(left, right)` | Four row-by-column dot products in row order |
| `transpose2_f32(m)` | `(a, c, b, d)`, with no arithmetic |
| `determinant2_f32(m)` | Signed area scale `a*d - b*c` |

The [contracts](src/lib.rt) reuse the
[IEEE operation definitions](../linear/specs/Lib.antt). Products and their
sum or difference use binary64. Each result entry narrows once to
binary32. Applying a composed matrix and applying the two matrices
separately can round at different points and give different answers.

All four operations accept every input bit pattern. Arithmetic can
produce signed zero, infinity or NaN. Arithmetic tests compare NaNs by
class and other results by bits. Transpose only exchanges entries. The
[consumer](tests/src/main.rt) checks the returned bits and asks Rattle
to prove that transposing twice restores the original matrix.

## Run the checks

From the Core root, compare the [20 numerical fixtures](tests/src/cases.rt)
against an independent Python model. The [reference script](tests/reference.py)
also checks composition and determinants for all 6,561 matrix pairs with
entries in `{-1, 0, 1}`. Those particular calculations fit exactly. The
survey establishes no general floating-point error bound.

```sh
python3 -B matrix/tests/reference.py
```

With the [Linux toolchain](../README.md#build-and-check) ready, run the
cross-crate executable and negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //matrix/tests:matrix_vectors
bash matrix/tests/negative.sh
```

The executable checks three results from the example above and 20 cases
including cancellation, rounding ties, singular matrices, subnormals,
signed zeros and nonfinite values. It returns zero on success or the
first failing case number. The [wrong-order caller](tests/wrong/src/lib.rt)
returns the top-right entry of `right * left`. For the example above,
that gives −2 in place of −3. The control requires only the
`returns-clause-top_right` obligation to remain open.
