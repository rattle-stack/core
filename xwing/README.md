# stack_xwing

X-Wing, a key encapsulation that combines X25519 with the post-quantum ML-KEM-768. Two sides use it to agree on a
shared secret of 32 bytes. Both key agreements run, and SHA3-256 hashes both results into one secret. Each public
function is proved equal to a [definition](specs/Defs.antt) written from the document below, for every input. Nothing
allocates and nothing can panic. The parts come from [`stack_mlkem`](../mlkem), [`stack_x25519`](../x25519) and
[`stack_sha3`](../sha3), and the definition builds on theirs.

The document is **draft-connolly-cfrg-xwing-kem-11**, "X-Wing: general-purpose hybrid post-quantum KEM", an
Internet-Draft of 23 September 2026. **It is a draft and may change.** A later version can give other keys,
ciphertexts or secrets, and this library follows version 11 only.

**Read this before use.**

- **The proofs cover the output, not timing or other side channels.** The library is not audited, and there is
  no independent review. Do not protect real secrets with it.
- **The library makes no random bytes.** `generate_key_pair` takes 32 of them and `encapsulate` takes 64. They must
  be fresh for each call, secret, and from a generator that is approved for keys. Whoever knows the seed can open every
  ciphertext, and whoever knows the 64 bytes knows that shared secret. No contract can check this.
- **It does not tell you who is on the other side.** Anyone can encapsulate to a public key, and someone in
  the middle can exchange public keys. The public key needs a signature, or some other proof of whose it is.
- **Decapsulation does not say that a ciphertext was bad.** It gives another secret. The two sides notice
  when the first message under the secret does not open.
- **No theorem here is about security**, and none says that both sides get the same secret. See "What is not proved".
- **Secrets stay in memory.** This code does not overwrite its arrays on the stack.

## Use

```rattle
use stack_xwing::{decapsulate, encapsulate, generate_key_pair};

// One side. seed is 32 fresh random bytes. Keep it secret: it is the decapsulation key. Publish `public`.
let Some(public) = generate_key_pair(&seed) else { return false; };

// The other side. randomness is 64 fresh random bytes. Send `ct`, keep `secret`.
let mut ct = [0u8; 1120];
let Some(secret) = encapsulate(&public, &randomness, &mut ct) else { return false; };

// The first side again.
let Some(secret) = decapsulate(&seed, &ct) else { return false; };
```

The lengths are in the types, and no function has a `requires`.

| Function | Clauses |
|---|---|
| `generate_key_pair(seed: &[u8; 32]) -> Option<[u8; 1216]>` | `accepted`: on `Some(pk)`, `specs.GenerateKeyPairDerand 1008 seed.now ≡ some (seed.now, pk)`. `refused`: on `None`, it is `none` |
| `encapsulate(public_key: &[u8; 1216], randomness: &[u8; 64], ciphertext: &mut [u8; 1120]) -> Option<[u8; 32]>` | `accepted`: on `Some(ss)`, `specs.KeyCheck public_key.now` holds and `specs.EncapsulateDerand 1008 public_key.now randomness.now ≡ some (ss, ciphertext.new)`. `refused`: on `None`, the check fails or that is `none`. `kept`: on `None`, `ciphertext` is as it was |
| `decapsulate(seed: &[u8; 32], ciphertext: &[u8; 1120]) -> Option<[u8; 32]>` | `accepted`: on `Some(ss)`, `specs.Decapsulate 1008 ciphertext.now seed.now ≡ some ss`. `refused`: on `None`, that is `none`, and so is `specs.GenerateKeyPairDerand 1008 seed.now` |

`1008` is the limit that the next section explains. The draft's GenerateKeyPair and Encapsulate draw the random bytes
and then run the functions above, whose names in the draft end in `Derand`.

## What None means

ML-KEM makes its public matrix from the output of SHAKE128, which it reads until it has enough. `stack_mlkem`
stops after 1008 bytes for an entry, and [its README](../mlkem/README.md) explains why that is so rare. The draft has no such
limit. The definition here takes the limit as its first argument, and is `none` if the limit is too small.

- `generate_key_pair` returns `None` only at the limit. Try again with a new seed.
- `encapsulate` returns `None` at the limit, or if the ML-KEM part of the public key is not valid. Section 4 of the draft
  demands this check, which is the one of FIPS 203, section 7.2. Both depend on the public key alone, so the other side
  needs a new key. In TLS the draft asks for the alert `illegal_parameter` if the check fails.
- `decapsulate` returns `None` only if `generate_key_pair` does for the same seed. So a seed that gave a public key gives
  a secret for every ciphertext. ML-KEM's own check of a decapsulation key cannot fail here: the key is made from the
  seed each time, and the proof shows that such a key passes.

## What the draft fixes

- SHAKE256 expands the seed to 96 bytes: d and z for ML-KEM's key generation, and then the X25519 secret.
- The public key is pk_M, 1184 bytes, and then pk_X. The ciphertext is ct_M, 1088 bytes, and then ct_X.
- The first 32 random bytes of `encapsulate` are for ML-KEM, and the last 32 are the X25519 secret.
- The secret is SHA3-256 of ss_M, ss_X, ct_X, pk_X and the 6 bytes `5c2e2f2f5e5c`, in this order. ML-KEM's
  ciphertext is not hashed again. The draft warns that this is safe for ML-KEM-768 and not for any KEM.
- **An X25519 result of 32 zero bytes is not refused.** Some values of pk_X or ct_X give it for every secret. The draft
  says nothing about it, so this library computes the secret as for any other value. In that case the
  secret rests on ML-KEM alone.

The draft allows an implementation to keep the expanded key. This one does not: each `decapsulate` runs the key
generation of both parts again.

## Secrets and timing

Secret are the seed, the 64 random bytes, the shared secret, and all that is computed from them except the public key and
the ciphertext. In the source of this library no branch, index, shift amount, division or remainder depends on a
secret. It copies bytes at fixed places and calls the three other libraries. Its branches are on whether ML-KEM
found its matrix and whether the public key is valid, and both are public. A ciphertext that ML-KEM rejects takes the same
path as a good one.

This is a statement about the source, made by reading it. Nothing proves it, and a compiler may put a branch where the
source has none. So [`timing/xwing`](../timing/xwing/) runs the compiled code with six secrets in the 64 random bytes of
`encapsulate`. It compares every jump and every memory address, and refuses a division. It is a test of one build, and no
proof. It does not vary the seed: ML-KEM's public matrix comes from it, and the time to read the matrix depends on it.
The READMEs of the other libraries say what holds for theirs.

## Lemmas

Other crates may import these from `Rattle.stack_xwing.specs.Lemmas`.

| Lemma | Statement |
|---|---|
| `Keys.made-usable` | every key that ML-KEM.KeyGen_internal makes passes the check of FIPS 203, section 7.3, and decapsulation with it gives a key for every ciphertext |
| `Keys.Decapsulate-answers` | if a seed gives a key pair, then `Decapsulate` gives a secret for every ciphertext |
| `Steps.*` | the draft's functions from the results of their steps |
| `Example.key_pair`, `checked`, `encapsulated`, `decapsulated` | the draft's first test vector, evaluated by the checker |

## What is not proved

- That `decapsulate` gives back the secret of `encapsulate`. ML-KEM fails with a small probability, and nothing here is
  proved about the curve of X25519. Test vectors cover it.
- Anything about security: that the secret is hard to find, that it stays so if one of the two parts is broken, or
  the binding properties in section 6.1 of the draft.
- How likely the limit is, or that a larger limit gives the same X-Wing result. `stack_mlkem` proves the second for its part.
- That a key from `generate_key_pair` passes the check in `encapsulate`. Test vectors cover it.
- Anything about timing, memory that is left behind, or faults.

Not here: the encodings for X.509 in section 5.8, and DeriveKeyPair for HPKE in section 5.6.

## Tests

`python3 -B xwing/tests/reference.py` needs no compiler. It is X-Wing in Python, on `hashlib` and the models of
`mlkem/tests` and `x25519/tests`. It must give the answers in `tests/vectors.json`, and it checks the numbers in
`lemmas/Example.antt` and that `tests/src/cases.rt` is current. With `--draft FILE` it compares the cases with the text of
the draft.

`tests/` builds `xwing_vectors`, which returns 0 or the number of the first failing case. Cases 1 to 3 are the draft's
three test vectors, each with all three functions. The other ten come from the model: a changed bit in each part
of the ciphertext, an X25519 part of zero, of 1 or with its highest bit changed, and two public keys whose ML-KEM part is
not valid. The first vector is also proved to give its secret, from `Example.decapsulated`, and its failure would return
255. No test reaches the limit, since no seed is known that does.

`tests/VECTORS.txt` has the source and the licence of the vectors.

`tests/wrong/` is a negative control: the combiner with ct_X and pk_X swapped. Its trial must fail at the postcondition.
`tests/negative.sh` checks that.
