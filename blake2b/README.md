# BLAKE2b

`//blake2b:stack_blake2b` computes the BLAKE2b hash of RFC 7693, over a
whole slice or over a message that arrives in pieces, with or without a
key. The [library](src/lib.rt) needs no other Core crate and allocates
no storage.

It serves two purposes. Without a key it is a general hash with a digest
of up to 64 bytes, built from 64-bit additions, xors and rotations. With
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
use stack_blake2b::blake2b512;

let digest = blake2b512(b"abc");
// ba80a53f981c4d0d 6a2797b69f12f6e9 4c212f14685ac4b7 4b12bb6fdbffa2d1
// 7d87c5392aab792d c252d5de4533cc95 18d38aa8dbf1925a b92386edd4009923
```

## With a key

```rust
use stack_blake2b::blake2b512_keyed;

match blake2b512_keyed(&key, message) {
    Some(tag) => { /* 64 bytes */ }
    None => { /* the key is longer than 64 bytes */ }
}
```

An empty key gives the unkeyed digest, as in the RFC. To check a tag that
someone sent, do not compare with `==`, which may stop at the first
difference. Accumulate the xor of every pair of bytes and test the sum,
as [tagcmp](../tagcmp/README.md) does.

## A shorter digest

```rust
use stack_blake2b::blake2b_into;

let mut tag = [0u8; 32];
let done = blake2b_into(&mut tag, &key, message);
```

The digest's length is `tag.len()`, from 1 to 64. The length is hashed
too, so a short digest is not a prefix of a longer one. The call returns
false, and leaves `tag` as it was, if the digest's or the key's length is
not allowed.

## A message in pieces

```rust
use stack_blake2b::Blake2b;

let mut hasher = Blake2b::new();
hasher.update(b"a");
hasher.update(b"bc");
let digest = hasher.finish();
```

`Blake2b::with_key(size, key)` starts a keyed hasher or one for a shorter
digest. Pieces may have any length, including zero. `Blake2b` is `Copy`,
so a hasher that has taken in a common prefix can be copied and continued
several times.

A block that is full stays in the buffer until another byte arrives. The
last block needs a flag that the others must not have, and a message may
end exactly at the end of a block.

## A file

Read the file into a buffer of any size, and give `update` the part that
was filled, until a read returns zero bytes. The reading is yours: this
library does no input or output. In outline:

```rust
let mut hasher = Blake2b::new();
let mut buffer = [0u8; 4096];
loop {
    let count = read_some(&mut buffer);  // your own function, count <= 4096
    if count == 0 { break; }
    hasher.update(&buffer[..count]);
}
let digest = hasher.finish();
```

Pass `&buffer[..count]`, not `&buffer`: a short read leaves old bytes at
the end. A read that fails is not the end of the file, so keep the two
apart. A short read in the middle is harmless, since the digest does not
depend on the cuts. Memory use does not grow with the file.

In a proof, the loop's invariant is `specs.Represents hasher 64 [] seen`,
where `seen` is what the reads have returned so far. Each `update` extends
it, as long as `specs.Fits [] seen` holds: `seen` has fewer than 2^128
bytes. `finish` then gives `specs.blake2b 64 [] seen`.

The source of `update` has no division. It finds a byte's place in the buffer with a
mask, where `%` on the 128-bit counter would compile to a division for
every byte.

## One block

`compress(state, &block, counter, last)` is the RFC's function F alone.
Use it only to build something else that is defined by blocks.

## What the contracts promise

The [definition](specs/Defs.antt) is written to be read next to the RFC,
with its section numbers. In the table, `specs.blake2b nn key message` is
from that file, and `nn` is the digest's length.

| Function | Contract |
| --- | --- |
| `blake2b512(message)` | The result is `specs.blake2b 64 [] message` |
| `blake2b512_keyed(key, message)` | `None` exactly if the key is longer than 64 bytes. Otherwise the digest is `specs.blake2b 64 key message` |
| `blake2b_into(out, key, message)` | True exactly if `out` has 1 to 64 bytes and the key at most 64. Then `out` is `specs.blake2b (length out) key message`. Otherwise `out` is unchanged |
| `Blake2b::new()` | The hasher represents the empty message, without a key, for 64 bytes |
| `Blake2b::with_key(size, key)` | `None` exactly if `size` is not 1 to 64 or the key is longer than 64 bytes. Otherwise the hasher represents the empty message under that key |
| `hasher.update(bytes)` | If the hasher represented `seen`, it now represents `seen ++ bytes`, within the limit below |
| `hasher.finish()` | If the hasher represents `seen`, the first `nn` bytes of the result are `specs.blake2b nn key seen`. For `nn` = 64 that is the whole result |
| `compress(state, block, counter, last)` | The result is `specs.F state block counter last` |

All of them end and never panic, for every input.

**Length limit.** The RFC allows fewer than 2^128 bytes of message. The
one-shot functions need no condition for this, since a slice is far
shorter. A stream has no such bound, so `update` has the condition
`specs.Fits`: the message, plus 128 bytes if there is a key, stays below
2^128 bytes. The RFC's counter includes the key's block. For the last 128
lengths that the RFC allows with a key, that counter would no longer fit,
and nothing is promised here.

No test reaches a length whose upper 64 bits are not zero. Only the proof
covers that half of the counter.

`specs.Represents hasher nn key seen` is defined in
[Stream](specs/Stream.antt). `seen` is a list in the proof only. The
program never stores it.

The contracts say that the output is the RFC's function. They say nothing
about how hard it is to find a collision or to forge a tag. That is an
assumption about BLAKE2b itself.

## What is not here

- The parallel and tree modes BLAKE2bp and BLAKE2Xb. BLAKE2s has a
  [library of its own](../blake2s/README.md).
- The salt, the personalization and the other fields of the parameter
  block, which the RFC leaves at zero.
- A function that verifies a tag.
- SIMD, or a path that reads whole blocks straight from the input. `update`
  copies byte by byte. No speed was measured.

Related work: [blake2-rattle](https://github.com/jiayaoqijia/blake2-rattle) is an earlier proved BLAKE2b in Rattle, with the Rust crate's interface and the GPL-3.0 license.

## For a proof that uses this library

Import the definition with `from Rattle.stack_blake2b.specs.Defs use blake2b`.
To hash two slices without joining them, call `update` twice, as
`blake2b_of_two` in the [tests](tests/src/main.rt) and its
[answer](tests/proofs/Lib.antt) show.

`Rattle.stack_blake2b.specs.Lemmas.Blocks` has these lemmas, among others:

- `length-blake2b`: a digest has the `nn` bytes that were asked for, if
  `nn` is at most 64.
- `length-input`: the key's block adds at most 128 bytes, which helps to
  prove `specs.Fits`.
- `chain-append`: the hash value after some whole blocks depends on those
  blocks only.
- `push_inside`, `push_first`, `push_after_full`: what one more byte does
  to a buffer that is partly filled, unused or full.

`Lemmas.Vectors` has the RFC's digest of `abc`, and digests of the empty
message with and without a key, of a message of exactly one block, and of
129 bytes under a key with a digest of 48. The checker computes them from
the definition.

## Check the examples

From the Core root, run `python3 -B blake2b/tests/reference.py`. It checks
the [generated cases](tests/src/cases.rt), every length up to 600 bytes
with and without a key, and every pair of key and digest lengths, against
Python's `hashlib` and against a second model written from the RFC. It
checks the digest in the RFC's appendix A and the self-test value in its
appendix E, and both copies of the constants. This step needs no Rattle
compiler.

On a [Linux proof host](../README.md#build-and-check), run the actual
consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //blake2b/tests:blake2b_vectors
bash blake2b/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number
of the first that fails. Its cases include the RFC's self-test. The
negative control is a copy of the function that takes in one byte, which
compresses the buffer as soon as it is full. The prover has to refuse it.
