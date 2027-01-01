# stack_mlkem

ML-KEM-768, the middle parameter set of the post-quantum key encapsulation standard FIPS 203 (August 2024): key
generation, encapsulation, decapsulation and the checks of the keys. Two sides use it to agree on a shared key
of 32 bytes. Each public function is proved equal to a [definition](specs/Defs.antt) written from the standard,
for every input. Nothing allocates and nothing can panic. The hashes come from [`stack_sha3`](../sha3), and the
comparison of ciphertexts from [`stack_tagcmp`](../tagcmp).

**Read this before use.**

- **The proofs cover the output, not timing or other side channels.** The library is not audited, and there is
  no independent review. Do not protect real secrets with it.
- **The library makes no random bytes.** `keygen` takes 64 of them and `encapsulate` takes 32. They must be
  fresh for each call, secret, and from a generator of at least 192 bits of security (section 3.3 of the
  standard). Whoever knows them knows the key. No contract can check this.
- **Use it together with X25519, not alone.** TLS does this with its group X25519MLKEM768: both key agreements
  run, and both results go into the key derivation. Then a mistake in one of them does not give the key away.
  [`stack_xwing`](../xwing) combines this library with [`stack_x25519`](../x25519) in another way, by a draft standard.
- **Decapsulation does not say that a ciphertext was bad.** It gives another key. See "Implicit rejection".
- **No theorem here is about security**, and none says that decapsulation gives back the encapsulated key. See
  "What is not proved".
- **Secrets stay in memory.** The standard demands that intermediate data is destroyed. This code does not
  overwrite its arrays on the stack.

## Use

```rattle
use stack_mlkem::{decapsulate, encapsulate, keygen};

// One side. d and z are 32 fresh random bytes each. Publish `ek`, keep `dk` secret.
let mut ek = [0u8; 1184];
let mut dk = [0u8; 2400];
if !keygen(&d, &z, &mut ek, &mut dk) { return false; }

// The other side. m is 32 fresh random bytes. Send `ct`, keep `key` secret.
let mut ct = [0u8; 1088];
let Some(key) = encapsulate(&ek, &m, &mut ct) else { return false; };

// The first side again.
let Some(key) = decapsulate(&dk, &ct) else { return false; };
```

The lengths are in the types, so the checks of lengths in sections 7.2 and 7.3 cannot fail here. No function has a
`requires`.

| Function | Clauses |
|---|---|
| `keygen(d, z, ek, dk) -> bool` | `accepted`: on true, `specs.KeyGen_internal 1008 d.now z.now ≡ some (ek.new, dk.new)`. `refused`: on false, it is `none`. `kept`: on false, `ek` and `dk` are as they were |
| `valid_encapsulation_key(ek) -> bool` | `accepted` and `complete`: true exactly if `specs.EncapsulationKeyCheck ek.now`, section 7.2 |
| `encapsulate(ek, m, ct) -> Option<[u8; 32]>` | `accepted`: on `Some(key)`, the check holds and `specs.Encaps_internal 1008 ek.now m.now ≡ some (key, ct.new)`. `refused`: on `None`, the check fails or that is `none`. `kept`: on `None`, `ct` is as it was |
| `decapsulate(dk, ct) -> Option<[u8; 32]>` | `accepted`: on `Some(key)`, `specs.DecapsulationKeyCheck dk.now`, section 7.3, holds and `specs.Decaps_internal 1008 dk.now ct.now ≡ some key`. `refused`: on `None`, the check fails or that is `none` |

`1008` is the limit that the next section explains.

The standard's ML-KEM.KeyGen, Encaps and Decaps (algorithms 19 to 21) draw the random bytes and then run the
functions above, whose names in the standard end in `_internal`.

K-PKE.KeyGen hashes 33 bytes, not 32. Line 1 of algorithm 13 is `(ρ, σ) ← G(d‖k)`, and its footnote says: "Byte 33
of the input to G is the module dimension k ∈ {2, 3, 4} ⊂ 𝔹. This is included to establish domain separation between
the three parameter sets." Keys from a seed by the draft of the standard or by Kyber are different.

## The limit

SampleNTT (algorithm 7) makes an entry of the public matrix. It reads the output of SHAKE128 until it has enough,
with no bound. This code makes 1008 bytes, six blocks, and stops there. Appendix B asks implementations not
to bound this loop if they can avoid it, and that a bound is not lower than 280 turns, 840 bytes. For that one it
gives a probability of 2^-261. Here it is 336 turns. The probability is the standard's, and nothing here proves it.

If the bytes are not enough, `keygen` returns false, and `encapsulate` and `decapsulate` return `None`. This
depends on the public seed in the key alone. After `keygen`, try again with new random bytes. For
`encapsulate`, another try does not help: the other side needs a new key.

The definition makes the limit explicit. `KeyGen_internal`, `Encaps_internal` and `Decaps_internal` take it as their
first argument, and give `none` if it is too small. `Lemmas.Limits` proves that a larger limit never changes a
result other than `none`, so two limits that give a result give the same one.

The longest run in the published vectors reads 585 bytes.

## Secrets and timing

Secret are `d`, `z`, `m`, `dk` without the encapsulation key in it, the shared key, and all that is computed from
them: the noise, the vectors s and y, the message that decapsulation finds, and whether the ciphertexts
were equal. Public are `ek`, `ct`, the seed ρ and the matrix.

No branch, index, shift amount, division or remainder in the source depends on a secret:

- The reduction modulo q and Compress multiply by 41285357 and shift by 37. The proof shows that this is the
  quotient by q for every number of 32 bits. A division here was the KyberSlash flaw of other
  implementations.
- ByteEncode finds the coefficient for each byte with a multiplication and a shift. Those numbers are public. It is
  done so that the compiled library has no division at all, which the test below can check.
- The noise is computed from its bits, with no table.
- SampleNTT branches, on the public matrix only.
- Decapsulation compares the whole ciphertext with `stack_tagcmp`, which has no early exit, and selects the key
  with a mask.

This is a statement about the source, made by reading it. Nothing proves it, and a compiler may put a branch
where the source has none. So [`timing/mlkem`](../timing/mlkem/) runs the compiled code with six secrets, as z, as
m and in the vectors of the decapsulation key, with right and with changed ciphertexts. It compares every jump and every
memory address, and refuses a division. It is a test of one build, and no proof. It does not vary the seed d of
`keygen`: the public matrix comes from d, and the time to read the matrix depends on it.

## Implicit rejection

Decapsulation encrypts the message that it finds again. If the result is not the ciphertext that came in, the key is
`J(z‖c)`: 32 bytes that depend on the secret z and the ciphertext. Section 6.3 says that the flag for this case
must not leave the function. So `decapsulate` returns `Some` of such a key and does not tell. The two sides notice when
the first message under the key does not open. `None` is only for a key whose hash is wrong, and for the limit.

## The definition

`specs/Defs.antt` is written to be read next to the standard, with its names and algorithm numbers:

- the conversions and compression of section 4.2.1: algorithms 3 to 6, and equations 4.7 and 4.8;
- `SampleNTT` (7), with a limit, and `SamplePolyCBD` (8);
- `NTT` (9), `NTT⁻¹` (10) and `MultiplyNTTs` (11, 12);
- K-PKE (13 to 15), and ML-KEM's `KeyGen_internal`, `Encaps_internal` and `Decaps_internal` (16 to 18);
- the checks of sections 7.2 and 7.3.

A polynomial is the list of its 256 coefficients. The tables of appendix A are computed from their formulas.

## Lemmas

Other crates may import these from `Rattle.stack_mlkem.specs.Lemmas`.

| Lemma | Statement |
|---|---|
| `Limits.SampleNTT-larger`, `KeyGen_internal-larger`, `Encaps_internal-larger`, `Decaps_internal-larger` | a larger limit gives the same result, if there was one |
| `Limits.KeyGen_internal-agree`, `Encaps_internal-agree`, `Decaps_internal-agree` | two limits that give a result give the same |
| `Numbers.quotient-is` | (x + 1) * 41285357 / 2^37 is x / 3329 for x below 2^32 |
| `Bits.two_bytes`, `Bits.two_coefficients` | where a packed number lies in the bytes, and a byte in the numbers |
| `Small.NTT-small` | NTT keeps coefficients below q |
| `Lists.same-is`, `Lists.same-self` | the definition's comparison says whether two strings are equal |
| `Example.*` | four of NIST's published cases, below, evaluated by the checker |

`Example` evaluates the whole definition on NIST's data: key generation (`made`), encapsulation (`encapsulated`),
decapsulation (`decapsulated`), and decapsulation of a changed ciphertext (`rejected`), with the checks of the keys.

## What is not proved

- That `decapsulate` gives back the key of `encapsulate`. This fails with a small probability, for
  which the standard gives 2^-164.8 (table 1), and a proof needs a bound on the noise. Test vectors cover it.
- That SampleNTT ends within the limit, or how likely that is.
- That NTT is an isomorphism of rings, or that `NTT⁻¹` undoes `NTT`. The code is equal to the standard's
  algorithms, and a contract needs no more.
- Anything about timing, memory that is left behind, or faults.

**Stack.** The arrays take about 8 KB in each of the three operations, by adding up their sizes. The stack that the
compiled code uses was not measured.

## Tests

`python3 -B mlkem/tests/reference.py` needs no compiler. It is ML-KEM-768 on `hashlib` and plain integers, without a
limit. It must give the published answer for the 17 cases in `tests/vectors.json`, and it checks the tables in
`src/lib.rt`, the numbers in `lemmas/Example.antt` and that `tests/src/cases.rt` is current. With `--acvp-keygen`,
`--acvp-encap` and `--wycheproof` it runs over the full files. It agrees with all 80 ML-KEM-768 cases of ACVP and all
575 cases of the four Wycheproof files for ML-KEM-768, in the versions that `tests/VECTORS.txt` names. Wrong
lengths are tested there only, since the types here rule them out.

`tests/` builds `mlkem_vectors`, which returns 0 or the number of the first failing case. Four cases have a
ciphertext that must be rejected, and expect the key made from z. Four encapsulation keys have a coefficient that
is not below q, and three decapsulation keys have a wrong hash or a changed encapsulation key.
One case is also proved to give its key, from `Example.decapsulated`, and its failure would return 255.

`tests/wrong/` is a negative control: Compress that rounds down. Its trial must fail at the postcondition.
`tests/negative.sh` checks that.
