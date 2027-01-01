# stack_shamir

Split a secret into shares so that any k of them give it back and fewer say nothing (Shamir, "How to
share a secret", 1979). It works byte by byte over GF(2^8) with the AES polynomial
x^8 + x^4 + x^3 + x + 1. Nothing allocates and nothing can panic.

**Read this before use.**

- **You bring the random bytes, and everything rests on them.** They must be uniform, independent,
  secret and used for one secret only. No contract can check that. With predictable bytes, one share
  gives the secret away.
- **Nothing detects a wrong share.** A share can be damaged, or wrong on purpose. `combine` then
  returns true and some other bytes. The same happens with too few shares. If that matters, put a
  hash or a tag of the secret next to it, or authenticate the shares.
- **The proofs cover the output, not timing or other side channels.** The library is not audited.
  Do not protect real secrets with it.

## Functions

```rattle
use stack_shamir::{combine, share};

// A 16-byte secret, threshold 3. `random` holds (3 - 1) * 16 = 32 bytes.
let ok = share(&secret, &random, 3, 1, &mut first);    // the share at x = 1
let ok = share(&secret, &random, 3, 2, &mut second);   // the same random bytes for every share
let ok = share(&secret, &random, 3, 7, &mut third);

// The points, then the shares' bytes in the same order, one after the other: 48 bytes.
let ok = combine(&[1, 2, 7], &rows, &mut secret_again);
```

| Function | Contract |
|---|---|
| `gf_add(a, b) -> u8` | `result ≡ specs.add a b`, which is xor. Subtraction is the same. |
| `gf_mul(a, b) -> u8` | `result ≡ specs.mul a b` |
| `gf_inv(a) -> u8` | `result ≡ specs.inv a`, which is a^254. `inverse`: if a is not 0, `specs.mul a result ≡ 1`. For 0 the result is 0. |
| `share(secret, random, threshold, x, out) -> bool` | True exactly when x and the threshold are not 0, `out` is as long as the secret, and `random` holds threshold - 1 bytes for each byte of the secret. Then `out.new ≡ specs.share (threshold - 1) x secret.now random.now`. |
| `combine(xs, ys, out) -> bool` | True exactly when there is a share, the points are nonzero and all different, and `ys` holds one row as long as `out` for each. Then `out.new ≡ specs.combine (length out.old) xs.now ys.now`. |

If either returns false, `out` is unchanged. `combine` has one more clause, `recovers`: if `ys` holds
the shares that `specs.share` gives at `xs` for one secret and one list of random bytes, with a
threshold of at most the number of points, then `out.new` is the secret. More shares than the
threshold are fine.

A threshold of 1 takes no random bytes, and each share is the secret itself. The threshold is a `u8`,
because there are only 255 points.

## Layout of the shares

HashiCorp Vault's `shamir` package stores a share as its y bytes followed by one byte x. `share`
writes the y bytes. Append x to get a share that Vault can combine. To combine Vault's shares, take
the last byte of each as its point and pass the rest as the rows. Both directions were tried against
Vault's published Go source, 400 sharings each way, with this library's source compiled as Rust. That
trial is not part of `tests/`.

`random` is read in the secret's order: the first threshold - 1 bytes are the coefficients of x, x^2
and so on for the secret's first byte, and the next ones are for its second byte.

## What is proved

The definitions are in `specs/Defs.antt`. The field follows FIPS 197 section 4. Other crates may import
these theorems from `Rattle.stack_shamir.specs.Lemmas`.

**GF(2^8) is a field** (`Field`).

| Lemma | Statement |
|---|---|
| `mul_assoc`, `mul_comm` | the grouping and the order of a product do not matter |
| `mul-add_left`, `mul-add_right` | the product distributes over xor |
| `mul-one_right`, `mul-inv` | 1 is neutral, and `mul a (inv a) ≡ 1` for every nonzero byte |
| `cancel`, `mul-nonzero`, `inv-mul` | what follows for quotients |

Products are additive in each argument, so their laws hold for all bytes once they hold for the eight
bytes 2^i. The checker computes those cases, 512 for the grouping and 64 for the order. It computes the
inverses of all 255 nonzero bytes too.

**Enough shares give the secret back** (`Recovery.recover`). For every threshold k, every secret, every
list of random bytes and any k or more different nonzero points, `combine` of the shares is the secret.

**Fewer shares say nothing** (`Secrecy.perfect-secrecy`). Take any k - 1 different nonzero points and
any k - 1 strings as the shares there. For *every* secret of that length there is exactly one list of
random bytes that produces those shares. So k - 1 shares fit every secret, each in exactly one way.
If the random bytes are uniform, whoever holds those shares has learned nothing but the secret's length.

The theorem counts: one list exists, and no other. The step from there to probabilities, in the last
sentence above, is the usual argument and is not written in the proofs. `perfect-secrecy-two` is the case
of one byte and threshold 2. Both theorems come from `Polynomial`: through n different points there is
exactly one polynomial with n coefficients (`eval-through`, `determined`).

`Vectors` evaluates the definitions on the products of FIPS 197 section 4.2.

## What is not proved

- That the random bytes are uniform, independent or used once.
- That a share is right. See above.
- Anything about time. In the source, no branch, index or shift amount depends on a byte of the secret,
  the random bytes or the shares, and nothing divides. `gf_mul` always takes eight steps and turns bits
  into masks. A compiler may change that, so [`timing/shamir`](../timing/shamir/) runs the compiled code
  with six secrets and compares the steps. That is a test, not a proof. Lengths, the threshold and the
  points x are public, and the code does branch on them.
- Anything about memory. `combine` leaves the secret in `out`, and copies of secret bytes may stay on
  the stack. Nothing erases them.

## Tests

`python3 -B shamir/tests/reference.py` needs no compiler. Its model multiplies with logarithms to base
3 and combines by Gauss elimination, unlike the library. It compares all 65,536 products and all
inverses with the library's steps written in Python, counts that shares below the threshold take
every value once, and checks that `tests/src/cases.rt` is current. `--emit` prints that file.

`tests/` builds `shamir_vectors`, which returns 0 or the number of the first failing case. The cases
cover thresholds 1, 2, 3 and 5, every subset of just enough shares, all shares at once, another order,
too few shares, and each refusal. `two_of_two` in `tests/src/main.rt` has a contract of its own, proved
from those of `share` and `combine`: two shares with threshold 2 give back every byte.

`tests/wrong/` is a negative control. It is `two_of_two` with threshold 3, and its trial must fail
because the result need not be the secret. `tests/negative.sh` checks that.
