# stack_p256ct

Multiplication of a point of the curve P-256 by a secret number, in one place, for the libraries that need it: key
agreement ([`stack_p256dh`](../p256dh)) and signing. It is a building block. To agree on a key or to sign, use those
libraries.

**Read this before use.**

- **The proofs cover the output, not timing or other side channels.** Nobody has audited the library. Do not protect
  real secrets with it.
- **Some functions have a `requires`.** Verified callers must prove it. A caller without proofs that breaks
  one gets no error: `read_number` then reads memory behind the slice, and `add_mod` and `reduce_once` give numbers that
  are not reduced.
- **`mul_point` does not check that the point is on the curve.** Check a key from outside first, for example with
  `decode_uncompressed` of [`stack_p256`](../p256). Points of other curves can give a secret away.
- **Three functions branch on what they are given.** `power` branches on the bits of its exponent, which must be
  public. `coordinates` branches on whether the point is at infinity. `in_range` gives a `bool`, on which callers
  branch.

## Functions

`Num` is a number below 2^256 in four words, and contracts see the number. `Fe` is a number modulo p, and contracts
see it below p. `Jacobian` is a point, and contracts see O or its two coordinates.

| Function | Contract |
|---|---|
| `mul_point(k: &Num, x: &Fe, y: &Fe) -> Jacobian` | `result ≡ specs.point_mul 256 k.now (specs.affine x.now y.now)` |
| `base_mul(k: &Num) -> Jacobian` | `result ≡ specs.point_mul 256 k.now specs.G` |
| `coordinates(p: &Jacobian) -> Option<(Fe, Fe)>` | `None` only for O, and otherwise the two coordinates |
| `in_range(t: &Num) -> bool` | `result ≡ specs.in_range t.now`, that is 1 <= t <= n - 1 |
| `from_num(x: &Num) -> Fe`, `to_num(x: &Fe) -> Num` | the same number. `from_num` requires x < p |
| `read_number(bytes: &[u8], at: usize) -> Num` | the 32 bytes from `at` on, the highest first. Requires that they exist |
| `write_number(x: &Num) -> [u8; 32]` | `result ≡ specs.octets 32 x.now` |
| `join(r: &[u8; 32], s: &[u8; 32]) -> [u8; 64]` | `result ≡ r.now ++ s.now` |
| `mont`, `power`, `add_mod`, `reduce_once`, `is_zero`, `order` | arithmetic for the numbers modulo n in a signature. `mont` and `power` need an odd m, and all have conditions on their numbers. See the source |

`point_mul`, `in_range` and the curve are the definitions of `stack_p256`. So a contract that uses them says the
same as before the code was shared.

## How the secret is handled

- **Always 256 turns**, each with one doubling and one addition. All cases of the addition are computed, also those
  for equal points, opposite points and O, and masks choose the result. The bit of the factor is a mask too. There
  is no table.
- **Division by Z at the end** is the power p - 2, whose exponent is public and always the same.
- **Arithmetic** is Montgomery's method on four 64-bit words. The last subtraction is always computed, and a mask
  chooses.

That is how the source is written. It is not proved. It also relies on a multiplication of 64-bit words that takes
the same time for all values, which some small processors do not have. Copies of the factor and of values made from
it stay on the stack after a call. Nothing erases them. The README of `stack_p256dh` says what a timing trace of the
compiled code found.

## Lemmas

Other crates may import these from `Rattle.stack_p256ct.specs.Lemmas`. There is no axiom and no open condition.

| Lemma | Statement |
|---|---|
| `Associative.associative` | (P + Q) + R is P + (Q + R), for points of the curve |
| `Multiples.sum-is` | `point_mul 256 k P` is the k-fold sum of P, for P on the curve and k below 2^256 |
| `Multiples.commute` | [j]([k]P) is [k]([j]P), for P on the curve and j and k below 2^256 |
| `Multiples.never-nothing`, `Multiples.never-nothing-twice` | [k]G and [j]([k]G) are not O, for j and k from 1 to n - 1 |
| `Group.order-of-G` | [n]G is O, computed by the checker |
| `Curve.add-valid`, `Curve.multiple-valid` | sums and multiples of points of the curve are on the curve |
| `Quick.quick-mul-is` | a form of `point_mul` that the checker can compute |
| `Every.encode-point`, `Every.encode-infinity` | the bytes of a point are x and then y, and O has none |
| `Octets.number-octets` | the bytes of a number below 2^256 give the number back |

The proof of the group law compares two functions on the curve, each made from two lines, and divides by hand, so
that only equations between numbers are left. `Poly` checks such equations modulo p from multiples of known ones. Its
`test` alone would accept 0 = 1 for the modulus 0, so `follows` asks for a modulus above 0.
`tests/identities.py` finds the multiples and writes `lemmas/Identities.antt`. Nothing trusts that script: the
checker refuses a wrong multiple.

Related formal proofs are by Théry (an elementary proof in Coq), by Hales and Raya (Edwards curves), and by
Angdinata and Xu (ideal classes). No text of theirs was used.

## What the contracts do not say

- Anything about timing, speed or security.
- That the curve has n points. So nothing here says that [k]Q is not O for a point Q that is not a multiple of G.

## Tests

`python3 -B p256ct/tests/reference.py` needs no compiler. It checks a model of its own against the key pair of RFC
6979 appendix A.2.5, and then checks that `tests/src/cases.rt` is current. `--emit` prints that file.

`tests/` builds `p256ct_vectors`, which returns 0 or the number of the first failing case. It has 27 multiples of G.
The factors n and n + 2 are among them, for which the last addition meets opposite and equal points. The libraries
that use this one refuse those factors, so only this program reaches them. Other points than G are tested by
`stack_p256dh`.

`tests/wrong/` is a negative control. Its last subtraction forgets a carry, and its trial must fail at the
postcondition. `tests/negative.sh` checks that.

No independent review.
