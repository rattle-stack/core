# SHA-256

`//sha256:stack_sha256` computes the SHA-256 hash of FIPS 180-4, over a
whole slice or over a message that arrives in pieces. The
[library](src/lib.rt) needs no other Core crate and allocates no storage.

**What the proofs do not cover.** They cover the output, not timing or
other side channels. This library is not audited. Do not protect real
secrets with it. State and buffers are not erased after use.

By construction, no branch, index or shift amount in the source depends
on the bytes of the message. They depend on lengths and counters only.
No contract states this. A
[timing test](https://github.com/rattle-stack/core/tree/main/timing) runs
the compiled code with six secrets and compares every step.

## One slice

```rust
use stack_sha256::sha256;

let digest = sha256(b"abc");
// ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad
```

## A message in pieces

```rust
use stack_sha256::Sha256;

let mut hasher = Sha256::new();
hasher.update(b"a");
hasher.update(b"bc");
let digest = hasher.finish();
```

Pieces may have any length, including zero. The digest is the same
however the message is cut. `Sha256` is `Copy`, so a hasher that has
taken in a common prefix can be copied and continued several times.

## One block

`compress(state, &block)` is the compression function alone, from eight
words and sixty-four bytes to eight words. It adds no padding. Use it
only to build something else that the standard defines by blocks.

## What the contracts promise

The [definition](specs/Defs.antt) is written to be read next to the
standard, with its section numbers. In the table, `specs.sha256` and
`specs.compress` are from that file.

| Function | Contract |
| --- | --- |
| `sha256(message)` | If the message has fewer than 2^61 bytes, the result is `specs.sha256 message` |
| `Sha256::new()` | The hasher represents the empty message |
| `hasher.update(bytes)` | If the hasher represented `seen`, it now represents `seen ++ bytes` |
| `hasher.finish()` | If the hasher represents `seen`, and `seen` has fewer than 2^61 bytes, the result is `specs.sha256 seen` |
| `compress(state, block)` | The result is `specs.compress state block` |

All five end and never panic, for every input. The limit of 2^61 bytes is
the standard's own, which allows fewer than 2^64 bits. Past it the
functions still return thirty-two bytes, and no contract says which.

`specs.Represents hasher seen` is defined in [Stream](specs/Stream.antt).
`seen` is a list in the proof only. The program never stores it.

The contracts say that the output is the standard's function. They say
nothing about how hard it is to find a collision or a preimage. That is
an assumption about SHA-256 itself.

## For a proof that uses this library

Import the definition with `from Rattle.stack_sha256.specs.Defs use sha256`.
To hash two slices without joining them, call `update` twice. The proof
is the contracts in order, as `sha256_of_two` in the
[tests](tests/src/main.rt) and its [answer](tests/proofs/Lib.antt) show:

```antt
known.finish.ensures.value (first ++ second)
  (known.update-2.ensures.appended first
    (known.update.ensures.appended [] known.new-hasher.ensures.empty)) short
```

`Rattle.stack_sha256.specs.Lemmas.Blocks` has these lemmas, for every message:

- `length-sha256`: a digest has 32 bytes.
- `all_bytes-sha256`: each of them is below 256.
- `length-pad`: a padded message is a whole number of blocks.
- `hash_blocks-append`: the hash value after some blocks depends on those
  blocks only.

`Lemmas.Vectors` has the digests of the empty message, of `abc` and of
NIST's 448-bit message. The checker computes them from the definition.

## Speed

`update` copies each byte into the buffer and compresses the buffer when
it is full. It has no path that reads whole blocks straight from the
input, and it uses no SIMD or SHA instructions. No speed was measured.

## Check the examples

From the Core root, run `python3 -B sha256/tests/reference.py`. It checks
the [generated cases](tests/src/cases.rt) and every length up to 300
bytes against Python's `hashlib` and against a second model written from
the standard. It checks NIST's published digests, and that the constants
in the code and in the definition come from the roots of the first primes.
This step needs no Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the actual
consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //sha256/tests:sha256_vectors
bash sha256/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number
of the first that fails. Its cases include NIST's message of a million
letters. The negative control is a copy of the function Ch without the
complement, which the prover has to refuse.
