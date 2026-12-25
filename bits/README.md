# Bit helpers on `u32`

Use `//bits:stack_bits` in Core. The [library](src/lib.rt) needs no
other Core crate and no `std`. Its nine functions have no loops,
allocate nothing and never panic. Each has a contract in plain
arithmetic on natural numbers, and the compiler proves the code
against it.

A function that can fail returns a pair. The `bool` says whether the
call succeeded. Check it before using the number.

## Alignment

```rust
use stack_bits::{align_down, align_up};

let (page, ok) = align_down(0x1234, 0x1000);   // (0x1000, true)
let (end, fits) = align_up(0x1234, 0x1000);    // (0x2000, true)
let (same, no) = align_up(0xffff_f001, 0x1000); // (0xffff_f001, false): 2^32 does not fit
let (kept, bad) = align_down(100, 12);         // (100, false): 12 is no power of two
```

| Call | Success | Failure |
| --- | --- | --- |
| `align_down(x, alignment)` | `(x - x % alignment, true)` | `(x, false)` when `alignment` is no power of two |
| `align_up(x, alignment)` | `(x + (alignment - x % alignment) % alignment, true)` | `(x, false)` when `alignment` is no power of two, or the multiple is `2 ^ 32` or more |

The contracts say exactly when each call succeeds, and give the result
three ways: the formula above, `result % alignment ≡ 0`, and the
distance to `x` (less than `alignment`, below for `align_down` and
above for `align_up`). An alignment of zero is no power of two.

"Power of two" is the standard library's `IsPowerOfTwo`, a pair of an
exponent `k` and a proof of `alignment ≡ 2 ^ k`. The formula of
`align_up` is the standard library's `next_multiple_of`. A caller that
holds a fact from `u32::is_power_of_two` or
`u32::checked_next_multiple_of` can use it here unchanged.

For a constant alignment the caller owes the exponent. With 8, the
default tactic finds it unasked: `pinned` in the test program calls
`align_down(13, 8)` and proves that the result is `(8, true)`.

For an alignment that is not a power of two, use the standard
library's `checked_next_multiple_of`, which divides. These two use a
mask and reject other alignments.

## One bit

Bit 0 is the lowest. `specs.bit x k` is `x / 2 ^ k % 2`, which is 0 or 1.

```rust
use stack_bits::{clear_bit, get_bit, set_bit, toggle_bit};

let on = get_bit(5, 2);               // true: 5 is 0b101
let (a, ok) = set_bit(5, 1);          // (7, true)
let (b, _) = clear_bit(5, 2);         // (1, true)
let (c, _) = toggle_bit(5, 0);        // (4, true)
let (d, no) = set_bit(5, 32);         // (5, false): a u32 has no bit 32
```

| Call | Success, for `k < 32` | Otherwise |
| --- | --- | --- |
| `get_bit(x, k)` | `true` exactly when `bit x k` is 1 | `false`, which is also what the arithmetic says |
| `set_bit(x, k)` | `(x + (1 - bit x k) * 2 ^ k, true)` | `(x, false)` |
| `clear_bit(x, k)` | `(x - bit x k * 2 ^ k, true)` | `(x, false)` |
| `toggle_bit(x, k)` | `(y, true)` with `y + 2 * bit x k * 2 ^ k ≡ x + 2 ^ k` | `(x, false)` |

The three writers also state the laws that connect them to `get_bit`,
as clauses of their own contracts:

- bit `k` of the result is 1 after `set_bit`, 0 after `clear_bit`, and
  `1 - bit x k` after `toggle_bit`;
- for every `j` other than `k`, bit `j` of the result is bit `j` of `x`.

So a caller can prove that `get_bit(set_bit(x, k).0, k)` is `true`
without looking inside either function. The test program does.

## Fields of bits

```rust
use stack_bits::{extract_bits, insert_bits, low_mask};

let (mask, ok) = low_mask(8);                      // (0xff, true)
let (field, _) = extract_bits(0xabcd, 4, 8);       // (0xbc, true)
let (word, _) = insert_bits(0xabcd, 4, 8, 0x12);   // (0xa12d, true)
let (kept, no) = insert_bits(0xabcd, 4, 8, 0x100); // (0xabcd, false): the value needs 9 bits
```

| Call | Success | Failure |
| --- | --- | --- |
| `low_mask(count)` | `(2 ^ count - 1, true)` for `count ≤ 32` | `(0, false)` |
| `extract_bits(x, start, count)` | `(x / 2 ^ start % 2 ^ count, true)` for `start + count ≤ 32` | `(0, false)` |
| `insert_bits(x, start, count, value)` | see below, for `start + count ≤ 32` and `value < 2 ^ count` | `(x, false)` |

A field may be empty, and `start` may be 32 when `count` is 0.
`low_mask(32)` is `0xffff_ffff`.

`insert_bits` promises three things about its result `y`, which
together fix every bit of it:

- `y / 2 ^ start % 2 ^ count ≡ value`: the field reads back;
- `y % 2 ^ start ≡ x % 2 ^ start`: the bits below the field stay;
- `y / 2 ^ (start + count) ≡ x / 2 ^ (start + count)`: the bits above it stay.

The first clause is the read-back law: `extract_bits` on the result of
a successful `insert_bits`, at the same place, returns `value`.

`low_mask` and `extract_bits` also state their results bit by bit.

## What the contracts do not cover

- Only `u32`. There are no versions for other widths.
- Time. Nothing is proved about how long a call takes. The functions
  branch on their arguments, so they are not constant-time in the
  sense that cryptography needs.
- A failed call says that it failed, and the contract says exactly
  which inputs fail. It does not say which of two reasons applied
  (for `align_up`: a bad alignment, or overflow).
- `insert_bits` has no single formula for its result. The three
  clauses above determine it.

## Left to the standard library

Rattle's standard library already proves four functions that a crate
like this would otherwise hold. This crate does not repeat them.

| Wanted | Use | Its contract |
| --- | --- | --- |
| Is `x` a power of two? | `x.is_power_of_two()` | `true` exactly when some `k` has `x ≡ 2 ^ k` |
| Floor of the logarithm to base 2 | `x.checked_ilog2()` | `Some(k)` with `2 ^ k ≤ x < 2 ^ k * 2` for `x > 0`, and `None` for 0 |
| Next power of two | `x.checked_next_power_of_two()` | `Some(p)` with `p` the least power of two from `x` up, and `None` when `x > 2 ^ 31` |
| Number of set bits | `x.count_ones()` | the sum of the 32 binary digits, by a recursive definition, and at most 32 |

`count_ones` there is a compiler intrinsic, so a loop over 32 positions
here would be slower and promise nothing more. The [test program](tests/src/main.rt) calls all
four through small wrappers and proves the clauses in this table from
the standard library's contracts, so the table is checked and not
copied.

## Check it

From the Core root, `python3 -B bits/tests/reference.py` needs no
Rattle compiler. Its [model](tests/reference.py) works on lists of
binary digits and a table of powers of two, with no mask and no shift.
It regenerates the [76 generated cases](tests/src/cases.rt) and
compares, then checks its own results against the contract clauses,
written as arithmetic, on about 73,000 inputs.

On a [Linux proof host](../README.md#build-and-check), run the
consumer and the negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //bits/tests:bits_vectors
bash bits/tests/negative.sh
```

The [consumer](tests/src/main.rt) has three parts. First, laws that the
compiler proves for every input from the contracts alone: a bit reads
as it was written, a field reads back, and an aligned value is left
alone. Second, `pinned`, with one concrete case for each of the nine
functions and the contract `result ≡ 0`: the compiler proves that each
case gives the expected value, with no run. Third, checks made when
the program runs: five calls of the laws, the call of `pinned`, and the
76 generated cases. Zero means that all passed, and another exit code
is the number of the first check that failed.

The [wrong copy](tests/wrong/src/lib.rt) of `align_up` leaves out the
test for a value that is already aligned, so it moves 16 to 24 for an
alignment of 8. Its result is still a multiple. The negative check
requires the clause `near` alone to stay open.

## The proofs

[proofs/Lib.antt](proofs/Lib.antt) holds the lemmas, by hand, and the
default tactic that uses them. They rest on `native.Bits` from AnTT's
library: its laws for one digit (`test_bit`), and the sums
`bit_or a b + bit_and a b ≡ a + b` and
`bit_xor a b + 2 * bit_and a b ≡ a + b`. There is no loop, so there
are no invariants.
