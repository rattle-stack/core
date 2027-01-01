# stack_mldsa

Checks ML-DSA-44, ML-DSA-65 and ML-DSA-87 signatures, the three parameter sets of the post-quantum signature
standard FIPS 204 (August 2024). Each function is proved against a definition written from the standard, for
every input. Nothing allocates and nothing can panic. SHAKE comes from [`stack_sha3`](../sha3).

**Read this before use.**

- **Verification only.** There is no key generation and no signing here.
- **The library is not audited, and there is no independent review.** The proofs cover the output, not timing
  or other side channels. Verification handles nothing secret, so there is no claim about timing.
  Do not protect anything of value with it.
- **No theorem here is about security.** The contract says that the code decides what the standard's
  procedure decides. It does not say that signatures are hard to forge.
- **Two loops of the standard have no bound, and here they have one.** See "The limits" below.

## Use

```rattle
use stack_mldsa::verify_65;

if !verify_65(&public_key, message, context, &signature) { return false; }
```

| Function | Set | `public_key` | `signature` |
|---|---|---|---|
| `verify` | ML-DSA-44 | `&[u8; 1312]` | `&[u8; 2420]` |
| `verify_65` | ML-DSA-65 | `&[u8; 1952]` | `&[u8; 3309]` |
| `verify_87` | ML-DSA-87 | `&[u8; 2592]` | `&[u8; 4627]` |

Each takes `(public_key, message: &[u8], context: &[u8], signature)`, returns a `bool` and has no `requires`.
The context is the empty string unless the signer used one. With more than 255 bytes of context the result is
false. The message has any length that a slice can have.

The three contracts have the same clauses, where `set` is `specs.ML-DSA-44`, `specs.ML-DSA-65` or
`specs.ML-DSA-87`:

| Clause | Statement |
|---|---|
| `value` | `result ≡ true ↔ specs.Verify_within set 1008 272 public_key.now message.now signature.now context.now` |
| `sound` | `result ≡ true → specs.Verify set public_key.now message.now signature.now context.now` |
| `complete` | `specs.Finishes set 1008 272 public_key.now signature.now → specs.Verify set .. → result ≡ true` |

This is ML-DSA.Verify, algorithm 3, for "pure" signatures. HashML-DSA (algorithm 5) is not covered. Line 5 of
algorithm 3 is

> 𝑀′ ← BytesToBits(IntegerToBytes(0, 1) ∥ IntegerToBytes(|𝑐𝑡𝑥|, 1) ∥ 𝑐𝑡𝑥) ∥ 𝑀

so the byte 0x00 and the length of the context stand before the context and the message. The byte is 0x01 in
HashML-DSA only. Lines 1 to 3 of algorithm 3 return ⊥ for a context that is too long. NIST's list of
planned corrections says that this should be false, and it is false here.

## The limits

RejNTTPoly (algorithm 30) makes a polynomial of the matrix, and SampleInBall (algorithm 29) makes the
challenge. Both read the output of SHAKE until they have enough, with no bound. This code makes a fixed
number of bytes, the same for each set, and stops there:

| Loop | Bytes here | Least limit in appendix C |
|---|---|---|
| RejNTTPoly | 1008 of SHAKE128, six blocks | 894 |
| SampleInBall | 272 of SHAKE256, two blocks | 221 |

Appendix C has one limit for all sets. The one for SampleInBall is computed for ML-DSA-87, where τ is largest.

If the bytes are not enough, the result is false. Appendix C says that implementations should not bound
these loops, and that one that does must not go below its limits. For its own limits it gives a probability
of about 2^-256 or less. That number is the standard's, and nothing here proves it.

The definition makes this explicit. `Verify_within set g h` is the algorithm with limits g and h, and `Verify`
holds if it holds for some limits. What is proved:

- `true` is always the standard's answer (`sound`).
- `false` is the standard's answer if both loops end within the limits for that key and signature
  (`complete`). For a key or signature where they do not end, the code returns false and the standard may not.
- A larger limit never changes a result other than "not enough" (`Lemmas.Limits`).

The longest run in the published vectors needs 783 bytes of SHAKE128.

## The definition

`specs/Defs.antt` is written to be read next to the standard, with its names and algorithm numbers:

- the three sets of table 1 as values of one record, `Parameters`, and the conversions of section 7.1 (algorithms 9 to 14, 16, 18, 19);
- `HintBitUnpack` (21), with its three checks: the places of a polynomial's ones increase, the counts do not
  fall or pass ω, and the unused bytes are zero;
- `pkDecode` (23), `sigDecode` (27) and `w1Encode` (28), one function for each part of the result;
- `SampleInBall` (29), `RejNTTPoly` (30) and `ExpandA` (32), each with a limit;
- `Decompose` (36), `UseHint` (40), `NTT` (41), `NTT⁻¹` (42), and the arithmetic of algorithms 44, 45 and 48;
- `Verify_internal` (8) and `Verify` (3), as records that state what has to hold for the result true.

There is one definition of each algorithm. Those that depend on the set take it, or the one or two numbers of it
that they need, as an argument. The record has β and not η, which only key generation and signing use.

A polynomial is the list of its 256 coefficients. The table of appendix B is computed from its formula. The
standard prints 0 at index 0, which no algorithm uses, and the formula gives 1.

## Lemmas

Other crates may import these from `Rattle.stack_mldsa.specs.Lemmas`.

| Lemma | Statement |
|---|---|
| `Limits.Verify_within-larger` | a signature that is valid within some limits is valid within larger ones |
| `Limits.Verify-finishes` | `Verify set` is `Verify_within set g h` if the loops end within g and h |
| `Limits.RejNTTPoly-larger`, `SampleInBall-larger` | the same for each sampler |
| `Hints.hinted` | UseHint by one division for γ₂ = 95232: with x = r mod q, r1 is x / 190464 rounded, modulo 44 |
| `Hints.hinted-16` | the same for γ₂ = 261888: r1 is x / 523776 rounded, modulo 16 |
| `Bits.bits_at-number` | a coefficient in a packed string is that many bits of the string's number |
| `Example44.valid`, `Example65.valid`, `Example87.valid` | one published signature of each set is valid by the definition, evaluated by the checker |
| `Vectors.*` | parts of the definition on the key of `Example44`, and `NTT⁻¹ (NTT w) ≡ w` for w = 0, 1, .., 255 |

## How the code computes

Coefficients are 32-bit words below q. `reduce` takes any 64-bit number modulo q = 2^23 - 2^13 + 1: it folds
the bits above 2^23 back five times and subtracts q once if needed. NTT and its inverse are the standard's
loops, in place. The matrix is made one polynomial at a time and is never stored.

The three functions call one private function, `check`, which takes the set as a value and is proved once. Two
steps have a version for each size of number: z has coefficients of 18 bits for ML-DSA-44 and 20 bits for the
others, and w'1 has 6 bits (UseHint modulo 44) or 4 bits (modulo 16).

The message can be long, so its hash must take it in pieces. `stack_sha3` takes a message as one slice and has
no function for pieces. `absorb` and `finish` here do that on its public permutation `keccak_f`, and are proved
equal to its `shake256`. The last hash uses them too, and takes each row of w'1 as soon as it is made.

**Stack.** The largest arrays are the hint (256 bytes for each of the k rows) and z (1 KB for each of its l
polynomials). The same source without contracts, compiled as Rust for a 64-bit Arm processor, touched:

| | with optimisation | without |
|---|---|---|
| `verify` | 11.6 KB | 16.8 KB |
| `verify_65` | 13.1 KB | 18.4 KB |
| `verify_87` | 15.7 KB | 20.9 KB |

The stack that Rattle's own compiler uses was not measured.

**Proof memory.** The checker evaluates a whole signature check for each set. A trial took about 3 GB.

## What is not proved

- That the samplers always end within the limits, or how likely that is.
- That NTT is an isomorphism of rings, or that `NTT⁻¹` undoes `NTT` for every polynomial. The code is equal to
  the standard's algorithms, and a contract needs no more.
- That two different strings of hint bytes never decode to the same hint. The checks that the standard has for
  that purpose are in the definition and in the code.
- That signatures made by ML-DSA.Sign are accepted. Test vectors cover it.

## Tests

`python3 -B mldsa/tests/reference.py` needs no compiler. It is a verifier on `hashlib` and plain integers,
without limits. It must give the published answer for the 91 cases in `tests/vectors.json`, and it checks the
table in `src/lib.rt`, the numbers in `lemmas/` and that the three files `tests/src/cases*.rt` are current. With
`--acvp FILE` and `--wycheproof FILE` it runs over the full files. It agrees with all cases for pure signatures in
the versions named below: 45 from ACVP for each set, and 180, 210 and 241 from Wycheproof for 44, 65 and 87.

`tests/` builds `mldsa_vectors`, which returns 0 or the number of the first failing case:

| Set | Cases | Valid |
|---|---|---|
| ML-DSA-44 | 28 | 8 |
| ML-DSA-65 | 31 | 11 |
| ML-DSA-87 | 32 | 11 |

The others have a changed message, commitment, z or hint, hints in reverse order, repeated hints, too many
hints, non-zero padding, a coefficient of z exactly at the bound, and a context of 256 bytes. One valid case
of each set is also proved to return true, from `Example44.valid` and the other two, and its failure would
return 255, 254 or 253.

The cases come from NIST's ACVP-Server and from C2SP's Wycheproof. `tests/VECTORS.txt` has the files, commits and
licence terms.

`tests/wrong/` has two negative controls, which must fail at the postcondition. One is a UseHint for ML-DSA-44 that
counts r0 = 0 as positive. The other is a UseHint for ML-DSA-65 and ML-DSA-87 that forgets the special case of
algorithm 36 and returns 16 where the standard has 0. `tests/negative.sh` checks both.
