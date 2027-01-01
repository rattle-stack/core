# stack_ed25519

Ed25519 signatures from RFC 8032: the public key of a secret seed, the signature of a message, and the
check of a signature. Each public function is proved equal to a definition written from section 5.1 of
the RFC, for every input. One more function finds public keys of small order. Nothing allocates and nothing can panic. SHA-512 comes from
[`stack_sha512`](../sha512).

**Read this before use.**

- **The proofs cover the output, not timing or other side channels.** The library is not audited.
  Do not protect real secrets with it.
- **There is no theorem that `verify` accepts what `sign` makes.** That needs the group law of the
  curve and the order of the base point, and nothing here states or uses either. Test vectors cover it.
  If you need that theorem, look at [ed25519-dalek-rattle](https://github.com/jiayaoqijia/ed25519-dalek-rattle).
  Its source states and proves it, along with the group law. It has the Rust crate's interface and
  the GPL-3.0 license.
- **No theorem here is about security or about the curve.** The contracts say that the code computes
  the RFC's procedure. They do not say that the procedure adds points, or that signatures are hard to
  forge.
- **The seed must be 32 random bytes.** This library does not make any.

## Functions

```rattle
use stack_ed25519::{public_key, sign, verify};

let public = public_key(&seed);                  // publish this
let signature = sign(&seed, message);            // 64 bytes
if !verify(&public, message, &signature) { return false; }
```

| Function | Contract |
|---|---|
| `public_key(seed: &[u8; 32]) -> [u8; 32]` | `result ≡ specs.public_key seed.now` |
| `sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64]` | `result ≡ specs.sign seed.now message.now` |
| `verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool` | `result ≡ specs.verify public_key.now message.now signature.now` |
| `has_small_order(public_key: &[u8; 32]) -> bool` | `result ≡ specs.has_small_order public_key.now` |

There is no `requires`. The message may have any length that a slice can have. This is plain Ed25519:
there is no context and no prehashing, so Ed25519ctx and Ed25519ph are not covered.

`sign` computes the public key again each time. It costs one more multiplication, and a wrong public
key cannot be passed in.

## What `verify` accepts

The equation is the first one of section 5.1.7, with the factor 8: `[8][S]B = [8]R + [8][k]A'`.
The RFC also allows `[S]B = R + [k]A'`. For what an honest signer makes, both give the same answer.
For odd inputs:

- S must be below L. A signature with S + L in place of S is refused.
- The y-coordinate of R and of the public key must be below 2^255 - 19. A larger one is refused, also
  where the number less 2^255 - 19 would be a point.
- If no x fits y, or if x is 0 and its sign bit is 1, the signature is refused.
- A point of small order may be the public key or R, or part of either. `verify` does not look for it.
  A public key of small order has signatures that anyone can make. The RFC does not refuse
  such keys. If keys come from people you do not trust, ask `has_small_order` first.
- With a point of small order in R or in the public key, this function can accept a signature that a
  library with the equation without the 8 refuses. If every party has to reach the same answer, they
  all need the same equation.
- k is used as the 512-bit number that section 5.1.7 names, not reduced modulo L.

`has_small_order` is true if the 32 bytes are a point and 8 times the point is the neutral one. Eight encodings are
like that. It is false for bytes that are no point, and `verify` is false for those with every message and
signature: that is the lemma `Points.no-point`. So a caller who refuses keys of small order and then calls `verify`
refuses the same public keys as libsodium's `crypto_sign_verify_detached`. libsodium refuses more: an R of small
order, and in its releases up to 1.0.22 what only the equation with the 8 accepts. A key that is the sum of an
ordinary point and one of small order is not refused by either.

## The definition

`specs/Defs.antt` is written to be read next to the RFC, with its section numbers and names:

- `p`, `d`, `L`, `B`: table 1.
- `fadd`, `fsub`, `fmul`, `power`, `inverse`: arithmetic modulo p. `inverse x` is x^(p - 2), as section
  5.1.1 recommends.
- `encodePoint`, `decodePoint`: sections 5.1.2 and 5.1.3. `candidate`, `square_root` and `choose_root`
  are steps 2, 3 and 4 of decoding.
- `point_add`, `point_double`: the two lists of formulas in section 5.1.4.
- `point_mul`: the loop of `point_mul` in section 6. It takes the bits from the lowest up, adds P if the
  bit is 1, and doubles P. Two things differ from the RFC's Python. It doubles with the doubling formulas
  of section 5.1.4, where the Python adds P to itself. It takes a fixed number of turns, 256 or 512,
  where the Python stops at `s = 0`. The lemma `fixed-is-while` proves that the second difference
  changes nothing. For the first, the RFC says that both ways are valid, and this library does not
  prove that they give the same point.
- `verify`, `public_key`, `sign`: sections 5.1.7, 5.1.5 and 5.1.6. `sign` reduces r modulo L before it
  multiplies, as step 3 of section 5.1.6 says.
- `small_point`, `has_small_order`: 8 times the point is the neutral point. They are not in the RFC.
- `limbs` and `IsReduced` describe how the code holds a number. They are not in the RFC.

The definitions take lists of any length. They mean the RFC's functions for a seed and a public key of
32 bytes and a signature of 64, which the types of the Rattle functions guarantee.

## Lemmas

Other crates may import these from `Rattle.stack_ed25519.specs.Lemmas`.

| Lemma | Statement |
|---|---|
| `Vectors.public_key-1` | the public key of TEST 1 in section 7.1 |
| `Vectors.sign-1` | the signature of TEST 1 |
| `Vectors.verify-1` | `verify` is true for that key, message and signature |
| `Points.fixed-is-while` | the loop with a fixed number of turns is the loop with the test `s > 0` |
| `Points.more-turns` | for s below 2^n, more than n turns give the same point |
| `Points.no-point` | bytes that are no point have no small order, and `verify` is false for them |
| `SmallOrder.small-0` to `small-7` | `has_small_order` is true for the eight encodings |
| `SmallOrder.nothing-0` to `nothing-5` | six more encodings, which some programs read as such points, are no point |
| `SmallOrder.key-1-is-not-small` | the public key of TEST 1 has no small order |

The checker computes the vectors from the definitions, SHA-512 included. It cannot write out
`z^(p - 2)`, so `Powers` first proves that repeated squaring gives the same number.

## How the code computes

A number modulo 2^255 - 19 is five 64-bit limbs of 51 bits, as in [`stack_x25519`](../x25519). A point
is four such numbers. Every turn of the multiplication adds and doubles, and the bit of the scalar
selects which sum is kept. There is no table.

A number modulo L is two 128-bit words that split at bit 126. Products modulo L are made by doubling
and adding, one bit at a time, so there is no division and no product wider than 128 bits.

## What the contracts do not say

- Nothing about security, and nothing about the curve or its group. In particular, no contract says
  that Z is not 0 in any point.
- Nothing about timing. In `public_key` and `sign`, no branch, index, shift amount or division depends
  on the seed, the message or anything made from them. A secret bit is used only to make a mask of all
  ones or all zeros, or as a factor of 0 or 1. That is how the source is written. It is not proved.
  A separate [timing test](../timing) runs both functions with six seeds and compares every
  instruction and memory address. `verify` has public inputs only, and it does branch on them.
- Copies of the seed and of values made from it stay on the stack after a call. Nothing erases them.
- Nothing about faults. `sign` does not check its own signature.
- Nothing about speed. The code is simple, and a library with tables is several times faster.

## Tests

`python3 -B ed25519/tests/reference.py` needs no compiler. It holds a model on Python's big integers
that keeps points as plain x and y and adds them with the addition law of the curve. It checks the
model against all five vectors of section 7.1 (TEST 1, 2, 3, 1024 and SHA(abc)), copied from the RFC's
text, and then checks that `tests/src/cases.rt` and `lemmas/SmallOrder.antt` are current. `--emit` and
`--emit-lemmas` print those files. For small order the model multiplies by 8, and compares that with the test on x and
y that libsodium has.

`tests/` builds `ed25519_vectors`, which returns 0 or the number of the first failing case. It has the
five vectors, 8 more signatures from the model, and 22 cases for `verify` alone: a changed bit in R, S,
the public key and the message, S + L, a y of 2^255 - 18, an x of 0 with the sign bit, a y without an x,
and points of small order. The cases for `has_small_order` are the eight points, other bytes for the same points,
bytes that are no point, ordinary keys, and an ordinary key with each small point added. Five functions in
`tests/src/main.rt` have contracts that name the RFC's
results, proved from the lemmas above.

`tests/wrong/` is a negative control. It checks only that the highest three bits of S are 0, which lets
S + L through, and its trial must fail at the postcondition. `tests/negative.sh` checks that.
