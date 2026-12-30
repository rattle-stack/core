# SHA-512 and SHA-384

`//sha512:stack_sha512` computes the SHA-512 and SHA-384 hashes of FIPS
180-4, over a whole slice or over a message that arrives in pieces. The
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
use stack_sha512::{sha384, sha512};

let digest = sha512(b"abc");
// ddaf35a193617aba cc417349ae204131 12e6fa4e89a97ea2 0a9eeee64b55d39a
// 2192992a274fc1a8 36ba3c23a3feebbd 454d4423643ce80e 2a9ac94fa54ca49f

let shorter = sha384(b"abc");
// cb00753f45a35e8b b5a03d699ac65007 272c32ab0eded163
// 1a8b605a43ff5bed 8086072ba1e7cc23 58baeca134c825a7
```

## A message in pieces

```rust
use stack_sha512::Sha512;

let mut hasher = Sha512::new();
hasher.update(b"a");
hasher.update(b"bc");
let digest = hasher.finish();
```

`Sha384` has the same three methods. Pieces may have any length,
including zero. The digest is the same however the message is cut. Both
types are `Copy`, so a hasher that has taken in a common prefix can be
copied and continued several times.

## One block

`compress(state, &block)` is the compression function alone, from eight
words and 128 bytes to eight words. SHA-512 and SHA-384 share it. It adds
no padding. Use it only to build something else that the standard defines
by blocks.

## What the contracts promise

The [definition](specs/Defs.antt) is written to be read next to the
standard, with its section numbers. In the table, `specs.sha512`,
`specs.sha384` and `specs.compress` are from that file.

| Function | Contract |
| --- | --- |
| `sha512(message)` | The result is `specs.sha512 message` |
| `sha384(message)` | The result is `specs.sha384 message` |
| `Sha512::new()`, `Sha384::new()` | The hasher represents the empty message |
| `hasher.update(bytes)` | If the hasher represented `seen`, it now represents `seen ++ bytes` |
| `hasher.finish()` | If the hasher represents `seen`, and `seen` has fewer than 2^125 bytes, the result is the digest of `seen` |
| `compress(state, block)` | The result is `specs.compress state block` |

All of them end and never panic, for every input.

`specs.Represents hasher seen` and `specs.Represents384 hasher seen` are
defined in [Stream](specs/Stream.antt). `seen` is a list in the proof
only. The program never stores it.

The contracts say that the output is the standard's function. They say
nothing about how hard it is to find a collision or a preimage. That is
an assumption about the hash functions themselves.

## The limit on the length

The standard allows messages of fewer than 2^128 bits, which is 2^125
bytes, and writes the length as a 128-bit number. The hashers count bytes
in a `u128`, so the whole field is right, including its upper half.

A single slice has fewer than 2^63 bytes on every target, so `sha512` and
`sha384` need no condition. The proof derives this from the size of the
address space. A stream could in principle be longer, so `finish` states
the limit. Past it `finish` still returns a digest-sized array, and no
contract says which.

No test reaches a length whose upper 64 bits are not zero. Only the proof
covers that part of the field.

## For a proof that uses this library

Import the definitions with `from Rattle.stack_sha512.specs.Defs use sha384, sha512`.
To hash two slices without joining them, call `update` twice. The proof
is the contracts in order, as `sha512_of_two` in the
[tests](tests/src/main.rt) and its [answer](tests/proofs/Lib.antt) show:

```antt
known.finish.ensures.value (first ++ second)
  (known.update-2.ensures.appended first
    (known.update.ensures.appended [] known.new-hasher.ensures.empty)) short
```

`Rattle.stack_sha512.specs.Lemmas.Blocks` has these lemmas, for every message:

- `length-sha512` and `length-sha384`: a digest has 64 or 48 bytes.
- `all_bytes-sha512` and `all_bytes-sha384`: each of them is below 256.
- `length-pad`: a padded message is a whole number of 128-byte blocks.
- `hash_blocks-append`: the hash value after some blocks depends on those
  blocks and the initial value only.

`Lemmas.Vectors` has the SHA-512 digests of the empty message, of `abc`
and of NIST's 896-bit message, and the SHA-384 digest of `abc`. The
checker computes them from the definitions.

## Speed

`update` copies each byte into the buffer and compresses the buffer when
it is full. It has no path that reads whole blocks straight from the
input, and it uses no SIMD or SHA instructions. No speed was measured.

## Check the examples

From the Core root, run `python3 -B sha512/tests/reference.py`. It checks
the [generated cases](tests/src/cases.rt) and every length up to 600
bytes against Python's `hashlib` and against a second model written from
the standard. It checks NIST's published digests, and that the constants
in the code and in the definition come from the cube and square roots of
the first primes. This step needs no Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the actual
consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //sha512/tests:sha512_vectors
bash sha512/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number
of the first that fails. Its cases include NIST's message of a million
letters. The negative control is a copy of the function Σ1 with one of
SHA-256's rotation amounts left in, which the prover has to refuse.
