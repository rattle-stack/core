# BLAKE2s

`//blake2s:stack_blake2s` computes the BLAKE2s hash of RFC 7693, over a
whole slice or over a message that arrives in pieces, with or without a
key. The [library](src/lib.rt) needs no other Core crate and allocates
no storage.

It serves two purposes. Without a key it is a general hash with a digest
of up to 32 bytes, built from 32-bit additions, xors and rotations. With
a key it is a message authentication code by itself, so HMAC's two
nested hashes are not needed.

**What the proofs do not cover.** They cover the output, not timing or
other side channels. This library is not audited. Do not protect real
secrets with it. State, keys and buffers are not erased after use.

By construction, no branch, index or shift amount in the source depends
on the bytes of the key or the message. The indexes from the table SIGMA
are public constants, and the rest depends on lengths and counters only.
No contract states this. A
[timing test](https://github.com/rattle-stack/core/tree/main/timing) runs
the compiled code with six secrets and compares every step.

## One slice

```rust
use stack_blake2s::blake2s256;

let digest = blake2s256(b"abc");
// 508c5e8c 327c14e2 e1a72ba3 4eeb452f 37458b20 9ed63a29 4d999b4c 86675982
```

## With a key

```rust
use stack_blake2s::blake2s256_keyed;

match blake2s256_keyed(&key, message) {
    Some(tag) => { /* 32 bytes */ }
    None => { /* the key is longer than 32 bytes */ }
}
```

An empty key gives the unkeyed digest, as in the RFC. To check a tag that
someone sent, do not compare with `==`, which may stop at the first
difference. Accumulate the xor of every pair of bytes and test the sum,
as [tagcmp](../tagcmp/README.md) does.

## A shorter digest

```rust
use stack_blake2s::blake2s_into;

let mut tag = [0u8; 16];
let done = blake2s_into(&mut tag, &key, message);
```

The digest's length is `tag.len()`, from 1 to 32. The length is hashed
too, so a short digest is not a prefix of a longer one. The call returns
false, and leaves `tag` as it was, if the digest's or the key's length is
not allowed.

## A message in pieces

```rust
use stack_blake2s::Blake2s;

let mut hasher = Blake2s::new();
hasher.update(b"a");
hasher.update(b"bc");
let digest = hasher.finish();
```

`Blake2s::with_key(size, key)` starts a keyed hasher or one for a shorter
digest. Pieces may have any length, including zero. `Blake2s` is `Copy`,
so a hasher that has taken in a common prefix can be copied and continued
several times.

A block that is full stays in the buffer until another byte arrives. The
last block needs a flag that the others must not have, and a message may
end exactly at the end of a block.

## One block

`compress(state, &block, counter, last)` is the RFC's function F alone.
Use it only to build something else that is defined by blocks.

## What the contracts promise

The [definition](specs/Defs.antt) is written to be read next to the RFC,
with its section numbers. In the table, `specs.blake2s nn key message` is
from that file, and `nn` is the digest's length.

| Function | Contract |
| --- | --- |
| `blake2s256(message)` | The result is `specs.blake2s 32 [] message` |
| `blake2s256_keyed(key, message)` | `None` exactly if the key is longer than 32 bytes. Otherwise the digest is `specs.blake2s 32 key message` |
| `blake2s_into(out, key, message)` | True exactly if `out` has 1 to 32 bytes and the key at most 32. Then `out` is `specs.blake2s (length out) key message`. Otherwise `out` is unchanged |
| `Blake2s::new()` | The hasher represents the empty message, without a key, for 32 bytes |
| `Blake2s::with_key(size, key)` | `None` exactly if `size` is not 1 to 32 or the key is longer than 32 bytes. Otherwise the hasher represents the empty message under that key |
| `hasher.update(bytes)` | If the hasher represented `seen`, it now represents `seen ++ bytes`, within the limit below |
| `hasher.finish()` | If the hasher represents `seen`, the first `nn` bytes of the result are `specs.blake2s nn key seen`. For `nn` = 32 that is the whole result |
| `compress(state, block, counter, last)` | The result is `specs.F state block counter last` |

All of them end and never panic, for every input.

**Length limit.** The RFC allows fewer than 2^64 bytes of message. The
one-shot functions need no condition for this: a slice holds fewer than
2^63 bytes, which their proofs use. A streaming message can be longer
than any slice, so `update` has the condition `specs.Fits`: the message,
plus 64 bytes if there is a key, stays below 2^64 bytes. The RFC's
counter includes the key's block. For the last 64 lengths that the RFC
allows with a key, that counter would no longer fit, and nothing is
promised here.

`specs.Represents hasher nn key seen` is defined in
[Stream](specs/Stream.antt). `seen` is a list in the proof only. The
program never stores it.

The contracts say that the output is the RFC's function. They say nothing
about how hard it is to find a collision or to forge a tag. That is an
assumption about BLAKE2s itself.

## What is not here

- The parallel or tree modes BLAKE2sp and BLAKE2Xs. BLAKE2b has a
  [library of its own](../blake2b/README.md).
- The salt, the personalization and the other fields of the parameter
  block, which the RFC leaves at zero.
- A function that verifies a tag.
- SIMD, or a path that reads whole blocks straight from the input. `update`
  copies byte by byte. No speed was measured.

## For a proof that uses this library

Import the definition with `from Rattle.stack_blake2s.specs.Defs use blake2s`.
To hash two slices without joining them, call `update` twice, as
`blake2s_of_two` in the [tests](tests/src/main.rt) and its
[answer](tests/proofs/Lib.antt) show.

`Rattle.stack_blake2s.specs.Lemmas.Blocks` has these lemmas, among others:

- `length-blake2s`: a digest has the `nn` bytes that were asked for, if
  `nn` is at most 32.
- `chain-append`: the hash value after some whole blocks depends on those
  blocks only.
- `push_inside`, `push_first`, `push_after_full`: what one more byte does
  to a buffer that is partly filled, unused or full.

`Lemmas.Vectors` has the RFC's digest of `abc`, and digests of the empty
message with and without a key and of a message of exactly one block. The
checker computes them from the definition.

## Check the examples

From the Core root, run `python3 -B blake2s/tests/reference.py`. It checks
the [generated cases](tests/src/cases.rt), every length up to 300 bytes
with and without a key, and every pair of key and digest lengths, against
Python's `hashlib` and against a second model written from the RFC. It
checks the digest in the RFC's appendix B and the self-test value in its
appendix E, and both copies of the constants. This step needs no Rattle
compiler.

On a [Linux proof host](../README.md#build-and-check), run the actual
consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //blake2s/tests:blake2s_vectors
bash blake2s/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number
of the first that fails. Its cases include the RFC's self-test. The
negative control is a copy of the function that takes in one byte, which
compresses the buffer as soon as it is full. The prover has to refuse it.
