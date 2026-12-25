# Modular inverses

Add `//inverse:stack_inverse` to a Rattle target. From another Bazel module use
`@rattlestack_core//inverse:stack_inverse`. The library depends on
`//numbers:stack_numbers` for its lemmas on gcd. It allocates nothing and
cannot panic.

## The inverse of a 32-bit number

`mod_inverse_u32(a, m)` returns `(i, true)` where `i` is the number below
`m` with `a * i % m == 1`. It returns `(0, false)` when there is no such
number.

```rust
use stack_inverse::mod_inverse_u32;

let (five, found) = mod_inverse_u32(3, 7);
let (zero, missing) = mod_inverse_u32(4, 10);
```

The first call returns `(5, true)`, since 3 * 5 = 15 = 2 * 7 + 1. The
second returns `(0, false)`, since 4 and 10 share the factor 2. Always
check the flag.

| Call | Result | Why |
| --- | --- | --- |
| `mod_inverse_u32(3, 7)` | `(5, true)` | 15 leaves 1 |
| `mod_inverse_u32(10, 7)` | `(5, true)` | `a` may be `m` or more |
| `mod_inverse_u32(1, 2)` | `(1, true)` | 2 is the smallest modulus with an inverse |
| `mod_inverse_u32(4, 10)` | `(0, false)` | a shared factor |
| `mod_inverse_u32(0, 7)` | `(0, false)` | 0 has no inverse |
| `mod_inverse_u32(5, 1)` | `(0, false)` | every number leaves 0 |
| `mod_inverse_u32(5, 0)` | `(0, false)` | no modulus |

## The inverse of a 64-bit number

`mod_inverse_u64(a, m)` does the same for `u64`. It takes its products
in a `u128`.

```rust
use stack_inverse::mod_inverse_u64;

let (d, found) = mod_inverse_u64(17, 3120);
```

This returns `(2753, true)`, since 17 * 2753 = 46801 = 15 * 3120 + 1.

## What the contracts promise

Both functions have the same six clauses. `gcd` is `native.Gcd.gcd`, and
the arithmetic in a clause is on natural numbers, so `a * result.0`
cannot overflow there.

| Clause | Statement | In words |
| --- | --- | --- |
| `ok` | `result.1 ≡ true → (result.0 < m) × (a * result.0 % m ≡ 1)` | A returned inverse is below `m` and is an inverse. |
| `coprime` | `result.1 ≡ true → (1 < m) × (gcd a m ≡ 1)` | Success means that `a` and `m` have no common factor. |
| `none` | `result.1 ≡ false → (m ≤ 1) ⊎ (gcd a m ≢ 1)` | Failure is returned only when no inverse exists. |
| `complete` | `1 < m → gcd a m ≡ 1 → result.1 ≡ true` | The same, from the caller's side. |
| `unique` | `(j : ℕ) → result.1 ≡ true → j < m → a * j % m ≡ 1 → j ≡ result.0` | No other number below `m` is an inverse. |
| `zero` | `result.1 ≡ false → result.0 ≡ 0` | The number is 0 on failure. |

Both functions are `#[total]`: they end and they do not panic.

## What they do not promise

- Running time. The loop is proved to end, but no clause bounds the
  number of steps.
- Constant time. The number of steps depends on `a` and `m`, so do not
  use these functions on secret numbers.
- Anything about a modulus of 0 or 1 beyond the answer `(0, false)`.

## How it is proved

The loop runs Euclid's algorithm on `(m, a % m)` and keeps a coefficient
for each of the two numbers. The invariant, `Euclid` in
[lemmas/Euclid.antt](lemmas/Euclid.antt), says that the pair has the gcd
of `a` and `m`, and that `a` times each coefficient leaves the same
remainder modulo `m` as that coefficient's number. When the second
number reaches 0 the first is the gcd. If it is 1, its coefficient is the
inverse.

The step that keeps the coefficients right is `step` in
[lemmas/Step.antt](lemmas/Step.antt). It is a statement about natural
numbers alone. Uniqueness comes from `inverse_unique` in
`//numbers:stack_numbers`.

Other crates may import these as
`from Rattle.stack_inverse.specs.Lemmas.Step use step` and
`from Rattle.stack_inverse.specs.Lemmas.Euclid use Euclid, start, next, found, coprime, only_one, shared`.

## Check the examples

From the Core root, run `python3 -B inverse/tests/reference.py`. It
checks that [the generated cases](tests/src/cases.rt) are current. The
expected values come from Python's `pow(a, -1, m)`. It also compares a
Python copy of the algorithm with `pow` on 40,400 small pairs and 40,000
random pairs, and checks that no product leaves a `u64` or a `u128`.
Use `--emit` to print the cases. This step needs no Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the consumer
and the negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //inverse/tests:inverse_vectors
bash inverse/tests/negative.sh
```

[The consumer](tests/src/main.rt) multiplies a number by its returned
inverse with machine arithmetic and compares the remainder with 1.
Rattle proves from the contract that this comparison is true for every
`a` and `m`. The executable then runs 8 cases written by hand and 81
generated ones. Zero means that all 89 passed. Another number is the
first case that failed.

[The deliberately wrong copy](tests/wrong/src/lib.rt) leaves out the
test that the gcd is 1 and returns the coefficient anyway. The negative
check requires that the `ok` clause alone stays open.
