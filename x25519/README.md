# stack_x25519

The X25519 function of RFC 7748: 32 bytes from a 32-byte secret scalar and a 32-byte u-coordinate.
Two sides who exchange public keys use it to agree on a shared secret (Diffie-Hellman). Each public
function is proved equal to a definition written from section 5 of the RFC, for every scalar and
every u-coordinate. Nothing allocates and nothing can panic.

**Read this before use.**

- **The proofs cover the output, not timing or other side channels.** The library is not audited.
  Do not protect real secrets with it.
- **The shared secret is not a key.** Its bytes are not uniform. Put it through a key derivation
  function such as [`stack_hkdf`](../hkdf), together with both public keys, as RFC 7748 section 6.1
  says.
- **It does not tell you who is on the other side.** Someone in the middle can exchange keys with
  both. The public keys need a signature, or some other proof of whose they are.
- **Check the flag of `shared_secret`.** Some u-coordinates give zero for every scalar, so the other
  side can force that result. Stop if the flag is true.
- **No theorem here is about the curve.** The contracts say that the code computes the RFC's
  procedure. They do not say that the procedure multiplies points, that both sides get the same
  secret, or that the secret is hard to find.

## Functions

```rattle
use stack_x25519::{shared_secret, x25519, x25519_base};

let my_public = x25519_base(&my_secret);                       // send this
let (shared, is_zero) = shared_secret(&my_secret, &their_public);
if is_zero { return false; }                                   // refuse the other side's key
// now derive keys from shared, my_public and their_public

let raw = x25519(&my_secret, &their_public);                   // the same 32 bytes, without the flag
```

| Function | Contract |
|---|---|
| `x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32]` | `result ≡ specs.X25519 scalar.now u.now` |
| `x25519_base(scalar: &[u8; 32]) -> [u8; 32]` | `result ≡ specs.X25519 scalar.now specs.basepoint` |
| `shared_secret(scalar: &[u8; 32], u: &[u8; 32]) -> ([u8; 32], bool)` | `value`: `result.0 ≡ specs.X25519 scalar.now u.now`. `zero`: `result.1` is true exactly if those bytes are all zero |

There is no `requires`. Any 32 bytes are a scalar, since decoding sets and clears the bits that the
RFC fixes. Any 32 bytes are a u-coordinate: the highest bit is ignored, and a value from
2^255 - 19 to 2^255 - 1 counts as that value less 2^255 - 19, as the RFC demands.

The secret scalar should be 32 random bytes. This library does not make any.

## The definition

`specs/Defs.antt` follows the RFC's Python and pseudocode, with the same names:

- `decodeLittleEndian`, `decodeUCoordinate`, `decodeScalar25519`, `encodeUCoordinate`: section 5.
- `fadd`, `fsub`, `fmul`, `power`: arithmetic modulo `p`, which is 2^255 - 19. Subtraction of
  natural numbers stops at 0, so `fsub x y` is `(x + (p - y % p)) % p`.
- `cswap`, `ladder-step`: the conditional swap, and the body of the loop with A, AA, B, BB, E, C, D,
  DA and CB.
- `ladder`: the loop, for t = 254 down to 0. `ladder-start` and `ladder-end` are what comes before
  and after it. The end is `x_2 * z_2^(p - 2)`.
- `X25519 k u` puts them together. `basepoint` is 9 and 31 zero bytes, from section 6.1.
- `limbs` and `IsReduced` describe how the code holds a number. They are not in the RFC.

The definitions take lists of any length. They mean the RFC's function for two lists of 32 bytes,
which the types of the Rattle functions guarantee.

## Lemmas

Other crates may import these from `Rattle.stack_x25519.specs.Lemmas.Vectors`. Each is a result of
the RFC, computed from the definitions by the checker itself.

| Lemma | Statement |
|---|---|
| `X25519-5-2-1`, `X25519-5-2-2` | the two X25519 vectors of section 5.2 |
| `alice-public-is`, `bob-public-is` | the public keys of section 6.1 |
| `alice-shared-is`, `bob-shared-is` | the shared secret of section 6.1, from each side |

The checker cannot write out `z^(p - 2)`, so these lemmas first prove that repeated squaring gives
the same number. `Arithmetic` and `Bytes` hold steps of the proofs. No lemma states or uses that
2^255 - 19 is prime, or that `z^(p - 2)` is an inverse.

## How the code computes

A number is five 64-bit limbs of 51 bits, multiplied into 128-bit products. A product at 2^255 or
higher moves down 255 bits and counts 19 times. Every operation ends with the same carry, after
which each limb is below 2^51, except the second, which is below 2^51 + 2^16. That bound is an
invariant of the type `Fe`, and its model is the number modulo 2^255 - 19, so the contracts of the
field operations read `result ≡ specs.fmul x.now y.now`.

The power is a fixed chain of 254 squarings and 11 products. The last reduction computes one bit,
`over`, which says whether the limbs stand for 2^255 - 19 or more, and adds `19 * over`.

## What the contracts do not say

- Nothing about security, and nothing about the curve or its group.
- Nothing about timing. No branch, index, shift amount or division depends on the scalar, the
  u-coordinate or anything made from them. The loop always takes 255 turns, and a scalar bit is used
  only to make a mask of all ones or all zeros. That is how the source is written. It is not proved.
  A [timing test](https://github.com/rattle-stack/core/tree/main/timing) runs the compiled code with
  six secrets and compares every step.
- Copies of the scalar and of values made from it stay on the stack after a call. Nothing erases
  them.
- Nothing about speed.

## Tests

`python3 -B x25519/tests/reference.py` needs no compiler. It holds two models on Python's big
integers: one adds points of the curve with the chord and tangent formulas, and one is the RFC's
ladder. It checks both against the RFC's two vectors, public keys and shared secret, and the ladder
against the iterated test after 1 and 1,000 turns. The RFC's value after 1,000,000 turns is left
out, since it takes too long. The script then checks that `tests/src/cases.rt` is current. `--emit`
prints that file.

`tests/` builds `x25519_vectors`, which returns 0 or the number of the first failing case. It has
those results and 23 more cases from the models: u-coordinates from 2^255 - 19 on, u-coordinates with
the highest bit set, points of small order, which must give zero, and scalars whose fixed bits are
wrong. One function in `tests/src/main.rt` has a contract that names the RFC's first result, proved
from the lemma `X25519-5-2-1`.

`tests/wrong/` is a negative control. Its conditional swap makes the mask as swap - 1 in place of
0 - swap, and its trial must fail at the postcondition. `tests/negative.sh` checks that.
