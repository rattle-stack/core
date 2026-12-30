# SHA-3

`//sha3:stack_sha3` computes SHA3-256, SHA3-512, SHAKE128 and SHAKE256 of
FIPS 202, over a whole slice. It also has their permutation,
KECCAK-f[1600]. The [library](src/lib.rt) needs no other Core crate and
allocates no storage.

**What the proofs do not cover.** They cover the output, not timing or
other side channels. This library is not audited. Do not protect real
secrets with it. State and buffers are not erased after use.

By construction, no branch, index, shift amount or division in the source
depends on the bytes of the message. They depend on lengths and counters
only, and every rotation is by a constant. No contract states this. A
[timing test](https://github.com/rattle-stack/core/tree/main/timing) runs
the compiled code with six secrets and compares every step.

## A digest

```rust
use stack_sha3::{sha3_256, sha3_512};

let digest = sha3_256(b"abc");
// 3a985da7 4fe225b2 045c172d 6bd390bd 855f086e 3e9d525b 46bfe245 11431532
let longer = sha3_512(b"abc");
// b751850b 1a57168a 5693cd92 4b6b096e .., 64 bytes
```

## Output of any length

```rust
use stack_sha3::{shake128, shake256};

let mut key = [0u8; 48];
shake128(b"label", &mut key);

let mut stream = [0u8; 1000];
shake256(b"label", &mut stream);
```

SHAKE fills the whole slice, whatever its length is, and an empty slice
is allowed. A shorter output is the start of a longer one for the same
message, so two outputs of different lengths are not independent.

## The permutation

```rust
use stack_sha3::keccak_f;

let next = keccak_f([0u64; 25]);
// next[0] is 0xf1258f7940e1dde7
```

Lane (x, y) of the standard is `state[5 * y + x]`. Use `keccak_f` only to
build something else that is defined by it. It is not a hash function.

## What the contracts promise

The [definition](specs/Defs.antt) is written to be read next to the
standard, with its section numbers. In the table, the names after
`specs` are from that file.

| Function | Contract |
| --- | --- |
| `keccak_f(state)` | The result is `specs.keccak_f state` |
| `sha3_256(input)` | The result is `specs.sha3_256 input` |
| `sha3_512(input)` | The result is `specs.sha3_512 input` |
| `shake128(input, out)` | Afterwards `out` is `specs.shake128 input d`, where `d` is its length |
| `shake256(input, out)` | Afterwards `out` is `specs.shake256 input d`, where `d` is its length |

All five end and never panic, for every input. The standard sets no limit
on the length of a message, and neither do the contracts.

The definition works on lanes and whole bytes, where the standard works
on single bits. Three choices connect the two, and a reader has to agree
with them:

- Bit z of lane (x, y) is the standard's bit A[x, y, z]. The lemma
  `bit_of_rotl` shows that the definition's rotation moves bits as ρ does.
- A byte's lowest bit comes first, as appendix B.1 says.
- The padding is written in bytes, as in table 6 of appendix B.2: 0x06 or
  0x1f, then zeros, then 0x80. If one byte is left, it is 0x86 or 0x9f.
  A message whose length in bits is not a multiple of eight has no
  definition here.

The contracts say that the output is the standard's function. They say
nothing about how hard it is to find a collision or a preimage. That is
an assumption about SHA-3 itself.

## What is missing

There is no hasher that takes a message in pieces, no reader that gives
SHAKE's output in pieces, and no SHA3-224, SHA3-384, cSHAKE or KMAC.

## For a proof that uses this library

Import the definitions with
`from Rattle.stack_sha3.specs.Defs use sha3_256`.
`Rattle.stack_sha3.specs.Lemmas.Blocks` has these lemmas, for every
message:

- `length-sha3_256`, `length-sha3_512`, `length-shake128` and
  `length-shake256`: the output has the length that it should.
- `shake128-prefix` and `shake256-prefix`: a shorter output is the start
  of a longer one.
- `absorb-append`: the state after some blocks depends on those blocks
  only.

`Lemmas.Constants` computes the round constants from the standard's shift
register (algorithm 5) and the offsets of ρ from its walk over the lanes
(algorithm 2). `Lemmas.Vectors` has six known answers, which the checker
computes from the definition. One is NIST's message of 1600 bits, which
takes two blocks.

## Speed

Each step of a round is a function of its own that copies the 25 lanes.
Whole blocks are read straight from the input. There is no SIMD. No speed
was measured.

## Check the examples

From the Core root, run `python3 -B sha3/tests/reference.py`. It checks
the [generated cases](tests/src/cases.rt), and every length up to 340
bytes with one of the four functions, against Python's `hashlib` and
against a second model, which works on single bits as the standard does.
It checks values from NIST's example
and validation files, and that the tables in the code and the definition
are those of algorithms 5 and 2. This step needs no Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the actual
consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //sha3/tests:sha3_vectors
bash sha3/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number
of the first that fails. The negative control pads with 0x01, the byte of
the original Keccak submission, in place of 0x06. The prover has to
refuse it.
