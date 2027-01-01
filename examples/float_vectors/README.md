# Vectors in f32, with a contract for every rounding

A program that says which way to turn and how far to go. Its contracts say where each step rounds, and
it prints every float as its bits, so one changed rounding shows.

`math/` and `linear/` are [Core's libraries](../../linear) as in release 0.10.0, copied so that this
folder needs nothing else. They take their names from the release's `cargo-rattle` package. The code is
under Apache 2.0.

## Run it

With [Preview 4](https://github.com/rattle-foundation/rattle/releases/tag/v0.1.0-preview.4) of the Rattle
Foundation's compiler, on x86-64 Linux:

```sh
cargo-rattle run      # prints expected.txt
cargo-rattle test     # 4 tests
cargo-rattle prove    # all three crates
```

## Wrong versions

Each is one small change. The first three pass all four tests, and `prove` refuses them.

| Change | Tests | `prove` refuses | Lines of output that change |
|---|---|---|---|
| `math/src/lib.rt`: `(x * y) * y` becomes `x * (y * y)` | pass | `refine` | 1 |
| `linear/src/lib.rt`, `dot3_wide`: `widen(a.0) * widen(b.0) + dot2_wide((a.1, a.2), (b.1, b.2))` | pass | `dot3_wide` | 1 |
| `linear/src/lib.rt`, `norm2_f32`: round the sum to f32 before the root | pass | `norm2_f32` | 2 |
| `src/main.rt`, `bearing`: `cross2_f32(way, heading)` | fail | `bearing` | 6 |

For the third, the body is:

```rust
let s: MaybeNan<f32> = dot2_wide(a, a).cast();
f32::from_bits(s.sqrt().to_bits())
```

## What is not proved

The contracts say which operations run, in which order, and where each one rounds. They give no bound on
the distance to the real number. That the approximate root comes within 100 floats of the exact one is a
test of four values. What the program prints is not covered by a contract.
