# stack_p256dh

ECDH key agreement on the curve P-256. Two sides exchange public keys, and each computes the same 32 bytes from its
own secret and the other side's key. This is the primitive of NIST SP 800-56A section 5.7.1.2. RFC 5903 (IKE) and
the ECDH-ES of RFC 7518 (JOSE) use the same shared secret, and TLS 1.3, Web Push and HPKE with P-256 start from it.
The function is proved equal to a definition written from the standard, for every input. Nothing allocates and
nothing can panic.

**Read this before use.**

- **The proofs cover the output, not timing or other side channels.** Nobody has audited the library. Do not protect
  real secrets with it.
- **The shared secret is not a key.** Its bytes are the x-coordinate of a point, and they are not uniform. Put it
  through a key derivation such as [`stack_hkdf`](../hkdf), together with both public keys, or through the one that
  your protocol names. JOSE has its own, the Concat KDF. Then forget the shared secret.
- **It does not tell you who is on the other side.** Someone in the middle can exchange keys with both. This library
  checks that a key is a point of the curve, and nothing more. Your protocol has to check that it belongs to the
  right person: by a signature, a certificate, or a key that you know already. Your own public key, sent back to you, is
  taken like any other. Refuse it if your protocol has two different sides.
- **Stop if `None` comes back.** Do not go on with zeros or with an old key.
- **The secret must be random.** This library does not make one.
- **One secret, one use.** Do not use the secret of a signature here, although the same function makes both public keys.
  SP 800-56A section 5.6.3.2 forbids it too.
- **A secret that is used more than once needs care.** See below.
- **No theorem here says that the shared secret is hard to find.**

## Function

```rattle
use stack_hkdf::{expand, extract};
use stack_p256dh::shared_secret;
use stack_p256sign::public_key;

let my_key = match public_key(&my_secret) { None => return false, Some(key) => key };   // send this
let shared = match shared_secret(&my_secret, their_key) { None => return false, Some(shared) => shared };
// Both sides need the same order: first the key of the side that began, then the other one.
let mut info = [0u8; 141];
info[..13].copy_from_slice(b"my protocol 1");
info[13..77].copy_from_slice(&first_key);
info[77..].copy_from_slice(&second_key);
let mut key = [0u8; 32];
if !expand(&extract(b"", &shared), &info, &mut key) { return false; }
```

| Function | Contract |
|---|---|
| `shared_secret(secret: &[u8; 32], their_key: &[u8]) -> Option<[u8; 32]>` | `result ≡ specs.shared_secret secret.now their_key.now` |

There is no `requires`. The secret is a number d from 1 to n - 1 in 32 bytes, the highest first. The result is the
x-coordinate of [d]Q in the same form, where Q is the other side's point. All 32 bytes come back, also if the first
ones are zero. [`stack_p256sign`](../p256sign) makes the public key of a secret.

The other side's key may have the two forms that [`stack_p256`](../p256) takes:

- 64 bytes, x and then y, 32 bytes each, as in RFC 5903;
- 65 bytes, the byte 4 and then x and y, as in TLS, Web Push and HPKE.

### When `None` comes back

- The secret is 0, or n or more. If 32 random bytes give that, take 32 new ones.
- The key has another length or form. Compressed and hybrid keys are refused, and so is the point at infinity.
- A coordinate is p or more, or the point is not on the curve. Without this check, the other side could send points
  of other curves and learn the secret bit by bit.
- [d]Q is the point at infinity. The curve has n points and n is prime, so that cannot happen for a key that is
  taken. The library proves this for each Q that is a multiple of G by a number from 1 to n - 1, which every honest
  public key is. It does not prove that the curve has no other points, so the definition keeps the case, as the
  standard does.

`None` does not say which of these it was. The time does: a secret out of range comes back first, and then a key that is
refused. It says nothing more about the secret.

A shared secret of 32 zero bytes is a real result, and is not refused: two points of the curve have x = 0. It does
not mean, as with X25519, that the other side chose a weak point.

## A secret that is used more than once

With a new secret for each exchange, an old conversation stays closed if a secret is lost later. With a static one
it does not. If you keep one:

- Each answer to a key that an attacker chose is a chance to measure. Most attacks that measure time
  need many runs with the same secret, and a static one gives them. This code is written against timing, but that is a
  test and not a proof.
- An attacker can choose a key for a guess of the first bits of your secret, so that the multiplication meets x = 0 if the
  guess is right. We traced 65 such keys, each with two secrets, and found no difference in the steps. Power and
  radiation can show it, and some attacks that measure those need only one run. This code does nothing against them.
- Two exchanges between the same two static secrets give the same shared secret. Put something new, such as a nonce
  or the keys of this session, into the key derivation.
- Do not tell the other side more than "failed", and never send the shared secret or a plain hash of it.

## How the secret is handled

The multiplication is in [`stack_p256ct`](../p256ct): always 256 turns, each with one doubling and one addition,
with masks in place of branches and no table. Its README has the details. Here two tests on the secret are branches
on purpose: whether it is in range, and whether the result is the point at infinity. The check of the other side's
key branches on its bytes, which are public.

That is how the source is written. It is not proved. It also relies on a multiplication of 64-bit words that takes
the same time for all values, which some small processors do not have. Copies of the secret and of the shared secret
stay on the stack after a call. Nothing erases them, though SP 800-56A asks for that.

The [timing test](../timing/) runs the proved and compiled code for x86_64 with six secrets and three public keys, two of them
chosen so that x = 0 comes up on the way or at the end. It also runs secrets that are refused. The steps and the addresses must be the same for
all six. We tried it on fourteen copies with one leak each, built without proofs, and it caught thirteen. It cannot see the other one, which shifts a
word by a number of bits that the secret gives. Only reading the source finds that.

One call takes about 0.22 ms on x86_64 in a container, from 2,000 calls.

## The definition

`specs/Defs.antt` takes the curve, `point_mul`, `in_range` and `decode_uncompressed` from `stack_p256`. It adds:

- `decode_key`: the two forms, as x || y. The check is the partial validation of SP 800-56A section 5.6.2.3.4. The
  full one also computes [n]Q. The standard asks for the full one if the other side's key is static. On P-256 both take
  the same keys, since the curve has n points and n is prime. Nothing here proves that.
- `shared_secret`, with `with_key` and `x_bytes`: SP 800-56A section 5.7.1.2. The cofactor of P-256 is 1.

`point_mul` is doubling and adding from the highest bit down, taken as the definition of [k]P. `Multiples.sum-is` in
`stack_p256ct` proves that it is the k-fold sum, for each point of the curve.

## Do both sides get the same secret?

Yes, and that is proved without a condition. `Agreement.agreement` says: if a and b are two secrets in range, then
both have a public key, `shared_secret` of a and the key of b gives 32 bytes, `shared_secret` of b and the key of a
gives the same ones, and this holds for both forms of the keys. So `None` cannot come back between two honest sides.
`Agreement.same-secret` is the plain equation.

This rests on the group law, that (P + Q) + R is P + (Q + R). `stack_p256ct` proves it in `Associative.associative`.

## Lemmas

Other crates may import these from `Rattle.stack_p256dh.specs.Lemmas`.

| Lemma | Statement |
|---|---|
| `Agreement.agreement`, `Agreement.same-secret` | the section above |
| `Agreement.key-of` | each secret in range has a public key, which is a point of the curve |
| `Vectors.shared-1` | the shared secret of RFC 5903 section 8.1, computed by the checker |
| `Borders.secret-one` | the secret 1 gives x of the key, for each point of the curve |
| `Borders.secret-zero`, `Borders.secret-n`, `Borders.no-secret` | 0, n and any number out of range give `None` |
| `Borders.last-in-range` | n - 1 is a secret |
| `Borders.invalid-point`, `Borders.off-the-curve` | a point that is not valid gives `None` in both forms, and one such point |
| `Borders.other-length` | every length but 64 and 65 gives `None` |
| `Every.other-form` | 65 bytes that do not start with 4 give `None` |
| `Every.infinity-refused` | if [d]Q is the point at infinity, the result is `None` and not zeros |
| `Keys.accepted-valid` | a key that is taken is below p in both coordinates and on the curve |

## What the contract does not say

- Anything about timing, speed, security, or how the secret was made.
- That [d]Q is never the point at infinity for a key that is not a multiple of G. No such key exists, but that is
  not proved.
- Whose key it was.

## Tests

`python3 -B p256dh/tests/reference.py` needs no compiler. It holds a model of its own, a ladder on x-coordinates
alone, which shares no formula with the code. It checks the model against RFC 5903 section 8.1 and RFC 7518 appendix
C from both sides and against the 25 P-256 cases of NIST's ECC CDH test, and then checks that `tests/src/cases.rt`
is current. `--emit` prints that file. `tests/VECTORS.txt` names the sources.

`tests/` builds `p256dh_vectors`, which returns 0 or the number of the first failing case. It has 104 cases: the
published ones, secrets at both ends of the range, keys with x = 0, results that are 0, points that are on another
curve (two of them of order 2 and 3), coordinates of p or more, wrong lengths and forms, and pairs whose keys
`stack_p256sign` makes. Each valid key runs in both forms. Case 1 has a contract that names the RFC's result, proved
from the lemma above.

`tests/wrong/` is a negative control. It takes p itself as a coordinate, and its trial must fail at the
postcondition. `tests/negative.sh` checks that.

No independent review.
