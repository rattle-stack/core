# stack_p256

The check of ECDSA signatures on the curve P-256 with SHA-256. This is ES256 in JSON Web Tokens, and the
usual signature of passkeys and of many web certificates. Each public function is proved equal to a
definition written from the standards, or to satisfy one, for every input. Nothing allocates and nothing
can panic. SHA-256 comes from [`stack_sha256`](../sha256).

**Read this before use.**

- **The proofs cover the output, not timing or other side channels.** The library is not audited.
- **Only for verification.** All inputs of a verification are public, so the code is not written to run in
  constant time. It branches on the bits of its numbers. Do not reuse any part of it for signing, key
  generation or key agreement, where a secret would show in the time.
- **No theorem here is about security or about the curve.** The contracts say that the code computes the
  standard's procedure. They do not say that the points form a group, or that signatures are hard to forge.
- **A signature is not unique.** If (r, s) is a valid signature, then (r, n - s) is one too, and anyone can
  compute it. This library accepts both, as the standard does. Do not use a signature as an identifier.

## Functions

```rattle
use stack_p256::{decode_der, decode_uncompressed, verify, verify_digest};

// The key as a certificate or a passkey holds it: the byte 4, x and y.
let key = match decode_uncompressed(key_bytes) { None => return false, Some(key) => key };

// A signature of 64 bytes, as in a token with ES256.
if !verify(&key, message, &signature) { return false; }

// A signature in DER, as in a certificate.
let signature = match decode_der(der_bytes) { None => return false, Some(signature) => signature };

// The same check with a SHA-256 digest that you already have.
if !verify_digest(&key, &digest, &signature) { return false; }
```

| Function | Contract |
|---|---|
| `verify(public_key: &[u8; 64], message: &[u8], signature: &[u8; 64]) -> bool` | `result ≡ specs.verify public_key.now message.now signature.now` |
| `verify_digest(public_key: &[u8; 64], digest: &[u8; 32], signature: &[u8; 64]) -> bool` | `result ≡ specs.verify_digest public_key.now digest.now signature.now` |
| `decode_uncompressed(bytes: &[u8]) -> Option<[u8; 64]>` | `result ≡ specs.decode_uncompressed bytes.now` |
| `decode_der(bytes: &[u8]) -> Option<[u8; 64]>` | `Some(signature)` only if `bytes.now ≡ specs.der signature`, and `None` only if no signature of 64 bytes has that DER form |

There is no `requires`. The public key is x and then y, and the signature is r and then s. Each number has
32 bytes, the highest first. This is the form of RFC 7518 section 3.4.

`verify` takes a message of any length that a slice can have. The standard defines SHA-256 for fewer than
2^64 bits. For a longer message the definition here takes the length modulo 2^64, as `stack_sha256` says.

## What is accepted

- `verify` and `verify_digest` check the public key each time. A coordinate of p or more, or a point that
  is not on the curve, gives `false`. The point at infinity has no form of 64 bytes.
- r and s must be in the range 1 to n - 1.
- The digest may be any 32 bytes. For a longer hash, such as SHA-384, pass its first 32 bytes, as the
  standard says.
- `decode_uncompressed` takes 65 bytes that start with 4 and hold a valid key. It refuses the compressed
  and hybrid forms.
- `decode_der` takes one form for each signature, the DER form. It refuses a length in the long form, a
  zero byte that an INTEGER does not need, a negative INTEGER, an INTEGER of 2^256 or more, and any extra
  byte. It does not check the range of r and s. `verify` does that.

## The definition

`specs/Defs.antt` is written to be read next to the standards, with their section numbers:

- `p`, `n`, `a`, `b`, `G`: SP 800-186 section 3.2.1.3.
- `point_add`, `point_double`: the addition of SP 800-186 appendix A.1.1, with all its cases, on points that
  are O or a pair of coordinates. `inverse m x` is x^(m - 2) modulo m. It is proved to be the inverse for
  p and for n.
- `point_mul`: [k]P by doubling and adding from the highest bit down. This is taken as the definition.
- `is_public_key`: SP 800-186 appendix D.1.1.1. The last step of appendix D.1.1.2, [n]Q = O, is left out.
  The curve has n points, so each point passes it, but nothing here proves that.
- `check`, `verify_digest`, `verify`: FIPS 186-5 section 6.4.2.
- `decode_uncompressed`: SEC 1 section 2.3.4.
- `der`: the Ecdsa-Sig-Value of RFC 3279 section 2.2.3, by the rules of X.690.
- What follows the line "What follows describes how the code holds numbers" is not in the standards.

The definitions take lists of any length. They mean the standard's functions for the lengths that the
types of the Rattle functions guarantee.

## How the code computes

A number is four 64-bit words. Products modulo p and modulo n use Montgomery's method. A point is X, Y and
Z with x = X / Z^2 and y = Y / Z^3, so that a step needs no division. The lemmas in `Jacobian` prove that
each step gives the point of the definition, also for equal points, opposite points and the point at
infinity. One verification takes about 8,100 products of 256-bit numbers. There is no table, and a library
with tables is several times faster.

These proofs need division modulo p, so they need p to be prime. The library proves that p and n are prime
from certificates that the checker evaluates. It uses no axiom. Besides the Rattle and AnTT libraries it
relies on `bezout` and `cancel_coprime` from [`stack_numbers`](../numbers).

## Lemmas

Other crates may import these from `Rattle.stack_p256.specs.Lemmas`.

| Lemma | Statement |
|---|---|
| `Primes.p-is-prime`, `Primes.n-is-prime` | p and n are prime |
| `Field.inverse-p`, `Field.inverse-n` | `x * inverse m x` leaves 1 modulo m, for 0 < x < m |
| `Jacobian.double-is`, `Jacobian.add-apart`, `Jacobian.add-equal`, `Jacobian.add-opposite` | the formulas give the points of the definition |
| `Der.der-size` | a signature in DER has at most 72 bytes |
| `Vectors.verify-1` | `verify` is true for the signature of "sample" with SHA-256 in RFC 6979 appendix A.2.5 |

The checker computes the vector from the definitions, SHA-256 included.

## What the contracts do not say

- That the addition is associative, that [n]G is O, or that `point_mul` is the k-fold sum. The definition
  of `verify` uses doubling and adding, and the group law is why that gives [k]P.
- That a signature made by a correct signer is accepted. That needs the group law too. Test vectors
  cover it.
- That (r, n - s) is accepted when (r, s) is. This is a fact about the curve, and a test covers it.
- Anything about timing or speed.

## Tests

`python3 -B p256/tests/reference.py` needs no compiler. It holds a model on Python's integers that keeps
points as plain x and y. It checks the model against six signatures of RFC 6979 appendix A.2.5 and 142
Wycheproof cases, and then checks that `tests/src/cases.rt` is current. `--emit` prints that file. With
`--wycheproof` and the two full files it also runs over all their 746 cases, and the model agrees with each.
`tests/VECTORS.txt` says where the cases come from.

`tests/` builds `p256_vectors`, which returns 0 or the number of the first failing case. It has 199 cases:
those vectors, and cases of our own for the range of r and s, changed bits, equal and opposite multiples,
e = 0, keys and DER forms. One function in `tests/src/main.rt` has a contract that names the RFC's result,
proved from the lemma above.

`tests/wrong/` is a negative control. It is a range check that lets 0 through, and its trial must fail at
the postcondition. `tests/negative.sh` checks that.
