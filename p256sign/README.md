# stack_p256sign

ECDSA signatures on the curve P-256 with SHA-256, with the nonce of RFC 6979, and the public key of a secret.
This is ES256 in JSON Web Tokens and COSE. Each public function is proved equal to a definition written from
FIPS 186-5 and RFC 6979, for every input. Nothing allocates and nothing can panic.
[`stack_p256`](../p256) checks the signatures.

**Read this before use.**

- **The proofs cover the output, not timing or other side channels.** The library is not audited.
  Do not protect real secrets with it.
- **The secret must be random.** It is 32 bytes, the highest first, that stand for a number from 1 to n - 1. This library does not
  make one. If 32 random bytes give `None`, take 32 new ones.
- **No theorem here says that a signature is hard to forge.**
- **One secret, one use.** Use the secret for nothing but ECDSA on P-256. Do not use the same 32 bytes for key
  agreement, for another curve or for another kind of signature. RFC 6979 makes the nonce from the secret and the
  digest alone. So the same secret on P-256 and on secp256k1 gives both signatures of a message the same nonce, and
  whoever sees the two can compute the secret at once. We tried it, and got 50 of 50 secrets.
- **The nonce has no randomness, so a fault can give the secret away.** If the same message is signed twice and one
  bit of r is wrong the second time, the two signatures give the secret. Check each signature before you send it. See
  [below](#check-before-you-send).

## Functions

```rattle
use stack_p256sign::{public_key, sign, sign_digest};

let key = match public_key(&secret) { None => return false, Some(key) => key };
let signature = match sign(&secret, message) { None => return false, Some(signature) => signature };

// The same signature, from the SHA-256 digest of the message.
let signature = match sign_digest(&secret, &digest) { None => return false, Some(signature) => signature };
```

| Function | Contract |
|---|---|
| `public_key(secret: &[u8; 32]) -> Option<[u8; 64]>` | `result ≡ specs.public_key secret.now` |
| `sign(secret: &[u8; 32], message: &[u8]) -> Option<[u8; 64]>` | `result ≡ specs.sign secret.now message.now` |
| `sign_digest(secret: &[u8; 32], digest: &[u8; 32]) -> Option<[u8; 64]>` | `result ≡ specs.sign_digest secret.now digest.now` |

There is no `requires`. A public key is x and then y, and a signature is r and then s, 32 bytes each, the
highest first. `stack_p256` takes both forms.

A message may have any length that a slice can have. The standard defines SHA-256 for fewer than 2^64 bits.
For a longer message the definition takes the length modulo 2^64, as `stack_sha256` says.

The signature is r and s, 64 bytes, as in a token. X.509, TLS and most command line tools want DER, and this library
does not write it.

### Check before you send

```rattle
let signature = match sign(&secret, message) { None => return false, Some(signature) => signature };
if !stack_p256::verify(&stored_key, message, &signature) { return false; }
```

Take the public key that you stored when you made the secret, and send nothing if the check fails. In our test this
stopped all 50 attacks with a wrong r. It does not stop a fault that the check cannot see, such as one in the secret
before the key was made.

### When `None` comes back

- The secret is 0, or n or more. This holds for all three functions.
- `sign` and `sign_digest`: the first 8 candidates for the nonce are all refused. See the next section.
- `public_key`: nothing else. Each secret in range has a key, which `Agreement.key-of` of
  [`stack_p256dh`](../p256dh) proves.

The functions give the same answer each time, so do not try again with the same secret and message. Do not write a
result of your own in place of `None`.

### Candidates for the nonce

RFC 6979 makes numbers of 256 bits until one is in the range 1 to n - 1 and gives an r and an s that are not 0.
Its loop has no limit. This code stops after 8 candidates and gives `None`. If HMAC behaves like a random
function, a candidate is refused about once in 2^32, and 8 in a row about once in 2^256. That estimate is
not proved.

The proof says that a signature that does come back is the one of the loop without a limit. `Loop.Signs` is
that loop as a statement, `Loop.search-signs` is the proof, and `Loop.signs-once` says that the loop gives at
most one signature. So the limit can turn a signature into `None`, and can never change one.

FIPS 186-5 section 6.4.1 differs in two places. Its step 11 gives a failure if r or s is 0 with such a nonce, and this
code goes on to the next candidate. Nobody knows such a case. Its step 10 says to destroy the nonce and its inverse,
and this code does not.

The second turn is tested. For the message "wv[vnX" and the key of the RFC, the first candidate is above n.
`Vectors.sign-2` computes that signature from the definitions, and the compiled code gives it too.

### Digests

`sign_digest` is safe to offer because the nonce is made from the secret and the digest modulo n, and s uses the
digest only modulo n. Two digests with the same nonce for this reason also have the same signature, so nothing
about the key comes out. Pass only a digest that you computed yourself. Whoever chooses the digest gets a
signature on a message that you have not seen.

The first 32 bytes of a longer hash, such as SHA-384, give a signature that is valid, but not the bytes of the
RFC, which then uses HMAC with that longer hash.

### High and low s

s is what the standard says. It is not made small. About half of all signatures have s above n / 2, and the
RFC's own signature of "sample" is one (`Vectors.high-s-1`). (r, n - s) is accepted by `verify` as well, and
anyone can compute it. A protocol that demands low s, as Bitcoin does for its own curve, must replace s
by n - s itself. Do not use a signature as an identifier.

## How the secret is handled

`stack_p256` is written for public inputs. It branches on values in `reduce_once` and `sub_mod` (the last
subtraction), `equal`, `is_zero`, `in_range` and `is_public_key` (comparisons that stop early), `add_point`
(infinity, equal and opposite points), `point_mul` (each bit of the factor) and in the last steps of `verify`.
So signing is a library of its own, which uses the definitions and lemmas of `stack_p256` and none of its code. The
arithmetic and the multiplication of points are in [`stack_p256ct`](../p256ct), which key agreement uses too.

- **Multiplication by the secret or the nonce**: always 256 turns, each with one doubling and one addition. All
  cases of the addition are computed, and masks choose the result. The bit of the factor is a mask too. There
  is no table.
- **Inverse of the nonce**: the power n - 2, by repeated squaring. It branches on the bits of n - 2, which are
  public and always the same. The division by Z at the end is the power p - 2.
- **Arithmetic modulo p and n**: Montgomery's method on four 64-bit words. The last subtraction is always
  computed, and a mask chooses.
- **Tests that are branches on purpose**: whether the secret is in range, whether a candidate for the nonce is
  used, and whether a point is at infinity. The second shows how many candidates were refused. A refused
  candidate is never used for a signature.

That is how the source is written. It is not proved. It also relies on a multiplication of 64-bit words that
takes the same time for all values, which some small processors do not have. Copies of the secret, the
nonce and values made from them stay on the stack after a call. Nothing erases them.

The [timing test](../timing/) runs the proved and compiled code for x86_64 with six secrets, for two public keys and one
signature. All six take the same 17,102,363 steps, with the same addresses. Before the release we also traced 34 harder
secrets, in builds without proofs, and made 16 copies with one leak each. No leak was found in the library. 15 of the copies were caught by at
least one tool, and the last one only gives a multiplication smaller numbers. The [record](../docs/contract-attacks/round-7.md)
has the details.

## Speed

Measured on x86_64 in a container, 2,000 calls each: about 0.24 ms for `sign`, 0.22 ms for `public_key`, and
0.27 ms for `verify` of `stack_p256`. That is about 4,200 signatures in a second. OpenSSL 3.0.13 made 43,600 in
the same container, ten times as many. This is enough for tokens and devices, and slow for a busy server.

## The definition

`specs/Defs.antt` takes the curve, `point_mul`, `number` and `in_range` from `stack_p256`, and HMAC and SHA-256
from their libraries. It adds:

- `public_key`: FIPS 186-5 appendix A.2, as x and y of [d]G.
- `attempt`: FIPS 186-5 section 6.4.1 for one nonce. r is made in steps 5 to 8.
- `first_key`, `first_value`, `start_key`, `start_value`, `next_key`, `search`: steps b to h of RFC 6979 section
  3.2. `octets` is int2octets, and `octets 32 (e % n)` is bits2octets.
- `sign_digest` and `sign`.

`point_mul` is doubling and adding from the highest bit down, taken as the definition of [k]P.

## Does `verify` accept each signature?

Yes, and that is proved without a condition. `Accepted.accepted` says: if `public_key` gives a key and `sign` gives a
signature, then `verify` of `stack_p256` is true for them. `Accepted.digest-accepted` says the same for
`sign_digest` and `verify_digest`. This needs that the addition of points is associative, which
[`stack_p256ct`](../p256ct) proves. The tests check each signature with `verify` too.

## Lemmas

Other crates may import these from `Rattle.stack_p256sign.specs.Lemmas`.

| Lemma | Statement |
|---|---|
| `Vectors.public-key-1`, `Vectors.sign-1` | the public key, and the signature of "sample", in RFC 6979 appendix A.2.5 |
| `Vectors.refused-2`, `Vectors.sign-2` | "wv[vnX": the first candidate is refused, and the signature of the second |
| `Borders.secret-zero`, `Borders.secret-n`, `Borders.no-secret` | no key and no signature for 0, for n and for any number out of range |
| `Borders.secret-one`, `Borders.secret-last` | the secret 1 gives G, and n - 1 gives the same x with p - y |
| `Borders.candidate-zero`, `Borders.candidate-n` | 0 and n are refused as a nonce |
| `Borders.digest-reduced` | the nonce depends on the digest modulo n |
| `Loop.search-signs`, `Loop.signs-once` | the limit on candidates changes no signature |
| `Every.key-for-each` | each secret in range has the key [d]G, and none is left out |
| `Every.sign-through-digest`, `Every.eight-candidates` | each message is signed through its digest, and each digest with 8 candidates |
| `Every.r-reduced`, `Every.zero-r`, `Every.zero-s` | r is x modulo n, and a candidate with r = 0 or s = 0 is refused |
| `Accepted.key-is-valid`, `Accepted.accepted`, `Accepted.digest-accepted` | the section above |

The lemmas about points and the group law are in [`stack_p256ct`](../p256ct).

The checker computes the vectors from the definitions, HMAC and the nonce included.

## What the contracts do not say

- That one of 8 candidates is always taken.
- Anything about timing, speed, security or how the secret was made.

## Tests

`python3 -B p256sign/tests/reference.py` needs no compiler. It holds a model of its own, with another way to
multiply points, its own HMAC and a loop without a limit. It checks the model against three published
signatures, 10 key pairs of NIST and 15 signatures of NIST with their nonces, and then checks that
`tests/src/cases.rt` is current. `--emit` prints that file. `tests/VECTORS.txt` names the sources.

`tests/` builds `p256sign_vectors`, which returns 0 or the number of the first failing case. It has 80 cases:
the published ones, messages of several lengths, digests of 0, n - 1, n, n + 5 and 2^256 - 1, and secrets at
both ends of the range and outside it. Cases 1 and 2 have contracts that name the RFC's results, proved from
the lemmas above.

`tests/wrong/` is a negative control. It takes n itself as a nonce, and its trial must fail at the
postcondition. `tests/negative.sh` checks that.

No independent review.
