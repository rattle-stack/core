# HKDF-SHA-512 and HKDF-SHA-384

`//hkdf512:stack_hkdf512` derives keys with the extract and expand steps
of RFC 5869, with SHA-512 and with SHA-384. The [library](src/lib.rt)
uses [`hmac512`](../hmac512/README.md), writes to a slice that the caller
owns and allocates no storage. For SHA-256 use
[`hkdf`](../hkdf/README.md).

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
use stack_hkdf512::extract_sha384;

let prk = extract_sha384(salt, input);
```

`input` is the secret to start from, such as the result of a key
exchange. The 48 bytes of `prk`, or 64 from `extract_sha512`, are the key
for the expand step. A salt is optional: pass `&[]` for none. The RFC
then uses 48 or 64 zero bytes, and the lemmas `extract_sha384-no_salt`
and `extract_sha512-no_salt` prove that this is the same.

## Expand

```rust
use stack_hkdf512::expand_sha384;

let mut keys = [0u8; 80];
let done = expand_sha384(&prk, b"my protocol v1", &mut keys);
```

It fills the whole slice. It returns false, and leaves the slice
unchanged, if the slice has more than 255 blocks: 255 * 64 = 16320 bytes
for SHA-512 and 255 * 48 = 12240 for SHA-384. Look at the answer before
you use the keys. An empty slice is allowed. A shorter output is the
start of a longer one with the same `prk` and `info`, so use a different
`info` for each key.

## What the contracts promise

The [definition](specs/Defs.antt) is written to be read next to the RFC,
with T(1), T(2) and so on. It states the blocks once, for any HMAC. In
the table, `specs.extract_sha512` and `specs.expand_sha512` are from that
file. The functions for SHA-384 have the same contracts with
`specs.extract_sha384`, `specs.expand_sha384` and 12240 bytes.

| Function | Contract |
| --- | --- |
| `extract_sha512(salt, input)` | The result is `specs.extract_sha512 salt input` |
| `expand_sha512(prk, info, out)` | It returns `true` exactly when `out` has at most 16320 bytes |
| | On `true`, `out` is `specs.expand_sha512 prk info len`, where `len` is its length |
| | On `false`, `out` is unchanged |

All four functions end and never panic, for every input. None has a
`requires`. The standard defines SHA-512 and SHA-384 for fewer than 2^125
bytes. A slice is always shorter than that, so no contract has a
condition on a length.

The contracts say that the output is the RFC's function. They say
nothing about how hard it is to guess a key. That is an assumption about
HMAC, the hash function and the input. HKDF is not made for passwords: it
is fast, so a guess at a weak password is cheap to try.

The expand step takes a `prk` of exactly 64 or 48 bytes. The RFC also
allows a longer one, and this library does not.

TLS 1.3 wraps `info` in a structure of its own (RFC 8446, section 7.1).
This library does not build it.

## For a proof that uses this library

Import the definitions with
`from Rattle.stack_hkdf512.specs.Defs use expand_sha384, extract_sha384`.
`derive384` in the [tests](tests/src/main.rt) does both steps, and its
contract follows from the two above.

`Rattle.stack_hkdf512.specs.Lemmas.Blocks` has these lemmas, for every
input, and the same for SHA-384:

- `length-T-sha512`: each block after T(0) has 64 bytes.
- `length-expand_sha512`: the output has the length asked for.
- `extract_sha512-no_salt`: an empty salt is the same as 64 zero bytes.

`Lemmas.Vectors` has both steps for the inputs of the RFC's appendix A.1.
The checker computes them from the definitions.

## Check the examples

RFC 5869 publishes values for SHA-256 and SHA-1 only. So
`python3 -B hkdf512/tests/reference.py`, run from the Core root, first
checks its model against the RFC's three cases for SHA-256. Then it runs
the same model with SHA-512 and SHA-384. It checks the
[generated cases](tests/src/cases.rt) and compares outputs of up to 16320
and 12240 bytes with a second way to compute them. HMAC is written out
from RFC 2104 and compared with Python's `hmac` on each call. This step
needs no Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the actual
consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //hkdf512/tests:hkdf512_vectors
bash hkdf512/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number
of the first that fails. It also checks the last of 255 blocks, and that
one byte more is refused. The negative control is a copy of the function
for one block that hashes `info` before the previous block. Its first
block is right, and the prover has to refuse it for the later ones.
