# Gcd, lcm and the number theory above them

Add `//numbers:stack_numbers` to a Rattle target. From another Bazel
module use `@rattlestack_core//numbers:stack_numbers` in a release that
includes this target. The library needs no other Core crate and
allocates nothing.

It has two parts.

* Three [functions](src/lib.rt) compute the greatest common divisor and
  the least common multiple of machine words. Their contracts tie the
  results to the mathematical `gcd` and `lcm`.
* The [lemmas](lemmas/) are facts about `gcd`, `lcm`, coprime numbers,
  Bezout's identity and modular inverses. Another crate imports them
  into its own proofs.

Rattle's `native.Gcd` (`antt/lib/native/src/Gcd.antt` in Rattle's
repository) defines `gcd` and `Coprime`. It proves that the gcd divides
both numbers and that every common divisor divides the gcd. It has no
lemma for symmetry, for a step of Euclid's algorithm, for Bezout's
identity, for modular inverses or for the lcm. Proofs about modular
arithmetic need those facts: that a number with gcd 1 to the modulus has
an inverse, that the inverse is the only one, that a coprime factor can
be cancelled. This library is that layer.

## Compute a gcd or an lcm

```rust
use stack_numbers::{gcd_u32, gcd_u64, lcm_u64};

let g = gcd_u64(48, 180);                                   // 12
let h = gcd_u32(0, 7);                                      // 7
let (m, fits) = lcm_u64(6000000000000000000, 4000000000000000000);
let (zero, wide) = lcm_u64(u64::MAX, 2);
```

The third call returns `(12000000000000000000, true)`. The product of
its two arguments does not fit 64 bits, but the function divides by the
gcd before it multiplies. The fourth call returns `(0, false)` because
the lcm is 2^65 - 2. Check the flag before using the number: a zero with
`true` is a real result, for example `lcm_u64(0, 5)`.

These are the contracts, as [`src/lib.rt`](src/lib.rt) states them.

```rattle
pub fn gcd_u64(a: u64, b: u64) -> u64
    ensures { result ≡ gcd a b }

pub fn gcd_u32(a: u32, b: u32) -> u32
    ensures { result ≡ gcd a b }

pub fn lcm_u64(a: u64, b: u64) -> (u64, bool)
    ensures fits { result.1 ≡ true → result.0 ≡ specs.lcm a b }
    ensures overflow { result.1 ≡ false → 2 ^ 64 ≤ specs.lcm a b }
    ensures zero_on_overflow { result.1 ≡ false → result.0 ≡ 0 }
```

`gcd` is the one of `native.Gcd`, and `specs.lcm` is the definition
below. All three functions are `#[total]`: they do not panic and they
terminate. Both gcd functions use Euclid's algorithm with one `%` per
step. `gcd_u64(0, 0)` and `gcd_u32(0, 0)` are 0.

## Definitions

[`specs/Defs.antt`](specs/Defs.antt) has two definitions.

```antt
abbrev pub Bezout : ℕ → ℕ → Type 0
Bezout a b = (x : ℕ) × (y : ℕ) × (a * x ≡ b * y + gcd a b)

abbrev pub lcm : ℕ → ℕ → ℕ
lcm a b = a * b / gcd a b
```

`Bezout a b` says that some multiple of `a` is a multiple of `b` plus
their gcd. It is Bezout's identity without negative numbers. `lcm 0 0`
is 0, because AnTT's `n / 0` is 0.

How to read the statements below:

| Notation | Meaning |
| --- | --- |
| `ℕ` | A natural number of any size. It is not a machine word. |
| `a ≡ b` | `a` equals `b`. |
| `(x : ℕ) × P x` | There is an `x` for which `P x` holds. |
| `k ∣ a` | `k` divides `a`: some `x` has `a ≡ k * x`. |
| `a % b`, `a / b` | Remainder and quotient. `a % 0` is `a` and `a / 0` is 0. |
| `Coprime m n` | `(k : ℕ) → k ∣ m → k ∣ n → k ≡ 1`, from `native.Gcd`: 1 is the only common divisor. |

## The lemmas

Each module is `Rattle.stack_numbers.specs.Lemmas.NAME`, and its file
is `lemmas/NAME.antt`. The statements are copied from those files, with
line breaks removed.

### Gcd

[`lemmas/Gcd.antt`](lemmas/Gcd.antt)

| Lemma | Statement | Meaning |
| --- | --- | --- |
| `gcd_comm` | `(a b : ℕ) → gcd a b ≡ gcd b a` | The order of the two numbers does not matter. |
| `gcd-zero_right` | `(a : ℕ) → gcd a zero ≡ a` | The gcd of `a` and 0 is `a`. |
| `gcd-zero_left` | `(b : ℕ) → gcd zero b ≡ b` | The gcd of 0 and `b` is `b`. |
| `gcd-mod` | `(a b : ℕ) → gcd a b ≡ gcd b (a % b)` | One step of Euclid's algorithm keeps the gcd. It also holds for `b` = 0, where `a % 0` is `a`. |

### GcdBasics

[`lemmas/GcdBasics.antt`](lemmas/GcdBasics.antt)

| Lemma | Statement | Meaning |
| --- | --- | --- |
| `gcd_self` | `(a : ℕ) → gcd a a ≡ a` | The gcd of a number with itself is that number. |
| `gcd-one_left` | `(b : ℕ) → gcd 1 b ≡ 1` | The gcd of 1 and any number is 1. |
| `gcd-one_right` | `(a : ℕ) → gcd a 1 ≡ 1` | The same with 1 on the right. |
| `gcd-pos` | `(a b : ℕ) → zero < a → zero < gcd a b` | The gcd is positive when the first number is. |
| `gcd-pos_right` | `(a b : ℕ) → zero < b → zero < gcd a b` | The gcd is positive when the second number is. |
| `gcd-le_left` | `(a b : ℕ) → zero < a → gcd a b ≤ a` | The gcd is at most the first number, when that is positive. |
| `gcd-le_right` | `(a b : ℕ) → zero < b → gcd a b ≤ b` | The gcd is at most the second number, when that is positive. |

### GcdUnique

[`lemmas/GcdUnique.antt`](lemmas/GcdUnique.antt)

| Lemma | Statement | Meaning |
| --- | --- | --- |
| `gcd_unique` | `(a b g : ℕ) → g ∣ a → g ∣ b → ((c : ℕ) → c ∣ a → c ∣ b → c ∣ g) → g ≡ gcd a b` | A common divisor of `a` and `b` that every common divisor divides is their gcd. |
| `gcd_assoc` | `(a b c : ℕ) → gcd (gcd a b) c ≡ gcd a (gcd b c)` | The gcd of three numbers does not depend on how they are grouped. |

### GcdMul

[`lemmas/GcdMul.antt`](lemmas/GcdMul.antt)

| Lemma | Statement | Meaning |
| --- | --- | --- |
| `gcd-mul_left` | `(k a b : ℕ) → gcd (k * a) (k * b) ≡ k * gcd a b` | A common factor on the left comes out of the gcd. With `k` = 0 both sides are 0. |
| `gcd-mul_right` | `(a b k : ℕ) → gcd (a * k) (b * k) ≡ gcd a b * k` | The same with the common factor on the right. |

### Bezout and BezoutRight

[`lemmas/Bezout.antt`](lemmas/Bezout.antt),
[`lemmas/BezoutRight.antt`](lemmas/BezoutRight.antt)

| Lemma | Statement | Meaning |
| --- | --- | --- |
| `bezout` | `(a b : ℕ) → zero < a → Bezout a b` | For a positive `a` there are natural numbers `x` and `y` with `a * x ≡ b * y + gcd a b`. |
| `bezout_right` | `(a b : ℕ) → zero < b → (x : ℕ) × (y : ℕ) × (b * y ≡ a * x + gcd a b)` | For a positive `b` there are natural numbers `x` and `y` with `b * y ≡ a * x + gcd a b`. |

### Coprime

[`lemmas/Coprime.antt`](lemmas/Coprime.antt)

| Lemma | Statement | Meaning |
| --- | --- | --- |
| `Coprime_comm` | `(a b : ℕ) → Coprime a b → Coprime b a` | Being coprime does not depend on the order of the two numbers. |
| `Coprime-mul` | `(a b c : ℕ) → Coprime a c → Coprime b c → Coprime (a * b) c` | If `a` and `b` are each coprime to `c`, so is `a * b`. |

### Inverse

[`lemmas/Inverse.antt`](lemmas/Inverse.antt)

| Lemma | Statement | Meaning |
| --- | --- | --- |
| `inverse_exists` | `(a m : ℕ) → 1 < m → Coprime a m → (i : ℕ) × (i < m) × (a * i % m ≡ 1)` | For a modulus above 1, a number coprime to the modulus has an inverse below the modulus. |
| `cancel_coprime` | `(a m i j : ℕ) → Coprime a m → i < m → j < m → a * i % m ≡ a * j % m → i ≡ j` | A factor that is coprime to the modulus can be cancelled between two numbers below the modulus. |
| `inverse_unique` | `(a m i j : ℕ) → Coprime a m → i < m → j < m → a * i % m ≡ 1 → a * j % m ≡ 1 → i ≡ j` | Two inverses of `a` below the modulus are the same number. |

### Lcm

[`lemmas/Lcm.antt`](lemmas/Lcm.antt)

| Lemma | Statement | Meaning |
| --- | --- | --- |
| `gcd-mul-lcm` | `(a b : ℕ) → gcd a b * lcm a b ≡ a * b` | The gcd times the lcm is the product of the two numbers. |
| `lcm-eq_left` | `(a b : ℕ) → lcm a b ≡ a * (b / gcd a b)` | The lcm is `a` times the quotient of `b` by the gcd. |
| `lcm-eq_right` | `(a b : ℕ) → lcm a b ≡ b * (a / gcd a b)` | The lcm is `b` times the quotient of `a` by the gcd. `lcm_u64` multiplies these two numbers. |
| `dvd-lcm_left` | `(a b : ℕ) → a ∣ lcm a b` | The first number divides the lcm. |
| `dvd-lcm_right` | `(a b : ℕ) → b ∣ lcm a b` | The second number divides the lcm. |

### LcmLeast

[`lemmas/LcmLeast.antt`](lemmas/LcmLeast.antt)

| Lemma | Statement | Meaning |
| --- | --- | --- |
| `lcm_comm` | `(a b : ℕ) → lcm a b ≡ lcm b a` | The lcm does not depend on the order of the two numbers. |
| `lcm-zero_left` | `(b : ℕ) → lcm zero b ≡ zero` | The lcm of 0 and `b` is 0. |
| `lcm-zero_right` | `(a : ℕ) → lcm a zero ≡ zero` | The lcm of `a` and 0 is 0. |
| `lcm-one_left` | `(b : ℕ) → lcm 1 b ≡ b` | The lcm of 1 and `b` is `b`. |
| `lcm-one_right` | `(a : ℕ) → lcm a 1 ≡ a` | The lcm of `a` and 1 is `a`. |
| `lcm-dvd` | `(a b c : ℕ) → a ∣ c → b ∣ c → lcm a b ∣ c` | The lcm divides every common multiple of the two numbers. |

## Use a lemma in another crate

The [test crate](tests/) depends on `//numbers:stack_numbers` and
nothing else. Its [`proofs/Lib.antt`](tests/proofs/Lib.antt) imports
`inverse_exists` and turns the gcd test into the hypothesis that the
lemma asks for.

```antt
from Prim.Native.Nat use ℕ, ◌%◌, ◌*◌, ◌<◌
from Rattle.stack_numbers.specs.Lemmas.Inverse use inverse_exists
from native.Gcd use Coprime-iff_gcd-eq-one, gcd
from std.Path use ◌≡◌

pub inverse_of_gcd_one : (a m : ℕ) → 1 < m → gcd a m ≡ 1 → (i : ℕ) × (i < m) × (a * i % m ≡ 1)
inverse_of_gcd_one a m large one = inverse_exists a m large ((Coprime-iff_gcd-eq-one a m).1 one)
```

With that lemma in the rule set, this function of
[`tests/src/main.rt`](tests/src/main.rt) needs no proof by hand.

```rattle
fn has_inverse(a: u64, m: u64) -> bool
    requires { 1 < m }
    ensures invertible { result ≡ true → (i : ℕ) × (i < m) × (a * i % m ≡ 1) }
{
    gcd_u64(a, m) == 1
}
```

When it returns `true`, an inverse of `a` below `m` exists. It does not
compute that inverse. For the executable inverse use `mod_inverse_u32`
or `mod_inverse_u64` of [`//inverse:stack_inverse`](../inverse/), a
separate crate that depends on this one. The same file proves three more facts about every
input from `gcd-zero_right`, `gcd-zero_left` and `gcd_comm`, and one
about `lcm_u64` in the other order of its arguments. To name `lcm` in a
contract of another crate, write
`ghost { from Rattle.stack_numbers.specs.Defs use lcm };` above it.

## Check the examples

From the Core root, run `python3 -B numbers/tests/reference.py`. The
[reference](tests/reference.py) computes the expected value of the
[143 generated cases](tests/src/cases.rt) with Python's `math.gcd` and
`math.lcm`. It runs a line-by-line copy of the gcd loop and of
`lcm_u64` on those cases and on all 65,536 pairs below 256. It also
tries the statements of the lemmas above, except `gcd_unique`, on small
numbers: 2,304 pairs, 4,096 triples and 2,683 modular inverses. That
shows that a statement says what this page says. It proves nothing,
since the proofs are AnTT's work. Use `--emit` to print the cases and
`--readme` to compare the tables and contracts on this page with
`lemmas/` and `src/lib.rt`. This step needs no Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the consumer
and the negative controls.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //numbers/tests:numbers_vectors
bash numbers/tests/negative.sh
```

The [consumer](tests/src/main.rt) runs 152 cases: 9 written by hand and
the 143 generated ones. They cover zeros, equal numbers, coprime pairs,
values next to 2^64 and 2^32, results of `lcm_u64` on both sides of
2^64, and neighbouring Fibonacci numbers, which make Euclid's algorithm
take the most steps. Zero means that every case passed. A nonzero
result is the number of the first case that failed.

* The [incorrect gcd](tests/wrong/src/lib.rt) is a copy of `gcd_u64`
  whose loop never moves `y` into `x`. It keeps the contract and the
  invariant of the original. With 6 and 4 it would return 6. It fails
  `loop-y-preserved`: the loop does not keep the invariant.
* The [incorrect lemma](tests/wrong_lemma/specs/Lib.antt) states
  `cancel_coprime` without `Coprime a m`. That claim is false:
  `2 * 0 % 4` equals `2 * 2 % 4`. The checker refuses it with "expected
  type `Coprime a m`, but this has type `i < m`".

The negative check requires exactly that goal to stay open in the first
crate and exactly that error in the second.

## What this does not cover

* **No function here computes an inverse or Bezout's numbers.** `bezout`,
  `bezout_right` and `inverse_exists` are lemmas: they say that the
  numbers exist. The only code is `gcd_u64`, `gcd_u32` and `lcm_u64`.
  The executable inverse is in [`//inverse:stack_inverse`](../inverse/).
  This crate has no function that returns Bezout's numbers and no
  modular power.
* **The lemmas are about natural numbers of any size.** They say nothing
  about overflow. A caller that computes `a * i % m` on machine words
  must prove that its own product fits.
* **Bezout's identity is stated without negative numbers.** There is no
  form with signed coefficients, `a * x + b * y ≡ gcd a b` over `ℤ`.
* **Inverses need a modulus above 1 and numbers below the modulus.**
  `cancel_coprime` and `inverse_unique` compare only `i` and `j` below
  `m`. No lemma covers congruent numbers above the modulus.
* **No timing claim.** The number of loop steps depends on the inputs.
  The contracts say nothing about time, so do not treat these functions
  as constant-time on secret values. `#[total]` proves that the loop
  ends. No bound on the number of steps is proved.
* **No primes.** There is no primality, no factorization, no Fermat or
  Euler theorem and no Chinese remainder theorem.
* **No other widths.** There is no gcd for `u8`, `u16`, `u128`, `usize`
  or signed integers, and `lcm_u64` is the only lcm function.
* **A failed `lcm_u64` does not return the low bits.** It returns
  `(0, false)`, and the contract then only says that the lcm is 2^64 or
  more.
