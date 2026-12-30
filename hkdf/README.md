# HKDF-SHA-256

`//hkdf:stack_hkdf` derives keys with the extract and expand steps of
RFC 5869 and SHA-256. The [library](src/lib.rt) uses
[`hmac`](../hmac/README.md), writes to a slice that the caller owns and
allocates no storage.

**What the proofs do not cover.** They cover the output, not timing or
other side channels. This library is not audited. Do not protect real
secrets with it. Keys, states and blocks are not erased after use.

By construction, no branch, index or shift amount in the source depends
on the bytes of the salt, the input, the key or `info`. They depend on
lengths and counters only. No contract states this. A
[timing test](https://github.com/rattle-stack/core/tree/main/timing) runs
the compiled code with six secrets and compares every step.

## Extract

```rust
use stack_hkdf::extract;

let prk = extract(salt, input);
```

`input` is the secret to start from, such as the result of a key
exchange. The 32 bytes of `prk` are the key for `expand`. A salt is
optional: pass `&[]` for none. The RFC then uses 32 zero bytes, and the
lemma `extract-no_salt` proves that this is the same.

## Expand

```rust
use stack_hkdf::expand;

let mut keys = [0u8; 64];
let done = expand(&prk, b"my protocol v1", &mut keys);
```

`expand` fills the whole slice. It returns false, and leaves the slice
unchanged, if the slice has more than 255 * 32 = 8160 bytes. A shorter
output is the start of a longer one with the same `prk` and `info`, so
use a different `info` for each key.

## What the contracts promise

The [definition](specs/Defs.antt) is written to be read next to the RFC,
with T(1), T(2) and so on. In the table, `specs.extract` and
`specs.expand` are from that file.

| Function | Contract |
| --- | --- |
| `extract(salt, input)` | The result is `specs.extract salt input`, if the salt has fewer than 2^61 bytes and the input fewer than 2^61 - 64 |
| `expand(prk, info, out)` | It returns `true` exactly when `out` has at most 8160 bytes |
| | On `true`, `out` is `specs.expand prk info len`, where `len` is its length, if `info` has fewer than 2^61 - 97 bytes |
| | On `false`, `out` is unchanged |

Both functions end and never panic, for every input. The limits in 2^61
come from SHA-256: each block hashes 64 bytes of key block, 32 bytes of
the block before it, `info` and one counter byte. Past those limits no
contract says what the output is.

The contracts say that the output is the RFC's function. They say
nothing about how hard it is to guess a key. That is an assumption about
HMAC, SHA-256 and the input. HKDF is not made for passwords: it is fast,
so a guess at a weak password is cheap to try.

`expand` takes a `prk` of exactly 32 bytes. The RFC also allows a longer
one, and this library does not.

## For a proof that uses this library

Import the definitions with
`from Rattle.stack_hkdf.specs.Defs use expand, extract`. `derive` in the
[tests](tests/src/main.rt) does both steps, and its contract follows from
the two above.

`Rattle.stack_hkdf.specs.Lemmas.Blocks` has these lemmas, for every input:

- `length-T`: each block after T(0) has 32 bytes.
- `length-expand`: the output has the length asked for.
- `extract-no_salt`: an empty salt is the same as 32 zero bytes.

`Lemmas.Vectors` has both steps of appendix A.1 of the RFC. The checker
computes them from the definition.

## Check the examples

From the Core root, run `python3 -B hkdf/tests/reference.py`. It checks
the [generated cases](tests/src/cases.rt), the published keys and outputs
of appendices A.1 to A.3, and outputs of up to 8160 bytes. It compares
two models written from the RFC, both on Python's `hmac`. This step needs
no Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the actual
consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //hkdf/tests:hkdf_vectors
bash hkdf/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number
of the first that fails. It also checks the last of 255 blocks, and that
one byte more is refused. The negative control is a copy of the function
for one block that forgets to hash the block before it. Its first block
is right, and the prover has to refuse it for the later ones.
