# Argon2id

`//argon2:stack_argon2` derives a key or a password hash from a password
with Argon2id, version 0x13 (RFC 9106). The [library](src/lib.rt) uses
[`blake2b`](../blake2b/README.md). The caller owns all memory, and
nothing is allocated.

**What the proofs do not cover.** They cover the output, not timing or
other side channels. This library is not audited. Do not protect real
secrets with it.

**Argon2id is not constant time, by design.** From the third slice of
the first pass on, the places of memory that `argon2id` reads depend on
the password. RFC 9106 defines it that way. Somebody who can watch the
cache of the same machine may learn something about the password. In the
first two slices the places come from public numbers only. Apart from
those reads, no branch, index, shift amount or division in the source
depends on a password, a salt, a secret, associated data or a block. They
depend on lengths, memory size, passes and lanes, which are public. No
contract states this. [`timing/argon2`](../timing/argon2/) runs the
compiled `long_hash`, `compress` and `permute` with six secrets and
compares the steps, which is a test and not a proof.

**The memory holds secrets afterwards.** What `argon2id` leaves in
`memory` comes from the password. The contract does not say what is
there. Wipe it, and do not show it to anyone. Blocks and states on the
stack are not erased either.

## Argon2id

```rust
use stack_argon2::{argon2id, memory_words};

// memory_words(1024, 1) is Some(131072), which is 1 MiB.
let mut memory = [0u64; 131072];
let mut tag = [0u8; 32];
let done = argon2id(password, salt, &[], &[], 1024, 3, 1, &mut memory, &mut tag);
```

The arguments are the password, the salt, a secret, associated data, the
memory size in KiB, the number of passes, the number of lanes, the
memory and the output. The RFC calls them P, S, K, X, m, t and p. The
secret and the associated data are optional, and an empty slice leaves
them out. The length of the output is the tag length T. It is hashed
too, so a shorter tag is not the start of a longer one.

1024 KiB keep the example small. That is too little for new passwords.
Section 4 of the RFC recommends 2 GiB with one pass and four lanes, or
64 MiB with three passes and four lanes, and a salt of 16 bytes.

`memory` needs `memory_words(memory_kib, lanes)` words of 64 bits, 128
for each KiB after the size is rounded down to a multiple of 4 * lanes.
A longer slice is fine. The code does not touch the rest of it, but no
contract states that. What it holds before the call does not matter.

The lanes are computed one after another on the calling thread. The
output is the same as with threads, but it takes as long as all the
lanes together.

`argon2id` returns false, and leaves the output unchanged, in these
cases:

- `lanes` is 0 or above 2^24 - 1.
- `memory_kib` is below 8 * lanes.
- `passes` is 0.
- The output has fewer than 4 bytes or more than 2^32 - 1.
- The password, the salt, the secret or the associated data has more
  than 2^32 - 1 bytes.
- `memory` is too short.

All but the last are the conditions of section 3.1, and `specs.Allowed`
states them. A short salt and a low cost are allowed there, so nothing
here refuses them.

Argon2d, Argon2i and version 0x10 are not here. The text
form `$argon2id$v=19$...`, and the check of a password against it, are in
[`phc`](../phc/README.md). [`tagcmp`](../tagcmp/README.md) compares two
tags without an early exit.

## The steps inside Argon2id

```rust
use stack_argon2::{compress, long_hash, permute};

let done = long_hash(text, &mut out);     // section 3.3, H' of any length
let block = compress(&left, &right);      // section 3.5, G on 128 words
permute(&mut state);                      // section 3.6, P on 16 words
```

`compress` and `permute` take 64-bit words. The RFC writes the same
blocks as octets, with the lowest byte of each word first. Neither is a
hash on its own. `long_hash` returns false, and leaves the output
unchanged, if the output is empty or has more than 2^32 - 1 bytes.

## What the contracts promise

[Defs.antt](specs/Defs.antt) is written to be read next to the RFC,
section by section, with the RFC's names. In the table, `specs.` stands
for those definitions.

| Function | Contract |
| --- | --- |
| `permute(v)` | `v` becomes `specs.P v` |
| `compress(x, y)` | The result is `specs.G x y` |
| `long_hash(text, out)` | It returns `true` exactly when `out` has between 1 and 2^32 - 1 bytes |
| | On `true`, `out` is `specs.H' len text` |
| `memory_words(memory_kib, lanes)` | `Some` has 128 times `specs.blocks memory_kib lanes`, and the RFC allows the two numbers |
| | On `None`, the RFC does not allow them, or the number does not fit a `usize` |
| `argon2id(...)` | It returns `true` exactly when `specs.Allowed` holds and `memory` has at least `128 * specs.blocks m p` words |
| | On `true`, `out` is `specs.argon2id P S K X p len m t` |

On `false`, the output of each function is unchanged. All functions end
and never panic, for every input.

Three points about the definitions:

- The blocks start as zeros, and the code writes those zeros first. The
  RFC does not say what a block holds before it is computed, because no
  step reads one. No lemma here proves that. In the Python model such a
  block is missing, so that reading it would stop the model.
- The lanes of a slice are defined in the order 0 to p - 1. The RFC
  allows any order. No lemma here proves that the order does not matter.
- P is applied to the rows and columns of a block in place, one after
  another. They share no register, so this is the RFC's Q and Z.

The contracts say that the output is the RFC's function. They say
nothing about how hard it is to guess a password.

## Divisions

J_2 mod p has a divisor that no compiler knows in advance, and J_2 can
depend on the password. The code computes it with a multiplication by
2^32 / p, a shift and one conditional subtraction, and the proof shows
that this is the remainder. The division 2^32 / p itself and the
division of the memory size by 4 * lanes use public numbers only. They
run a fixed number of times for each call, not for each block. Other
divisions are by powers of two.

## For a proof that uses this library

Import the definitions with
`from Rattle.stack_argon2.specs.Defs use argon2id`. These lemmas may be
useful elsewhere:

- `Lemmas.Parts`: the length of a list after a part was written, and
  joining two lists place by place.
- `Lemmas.Places`: a remainder by a multiplication, and bounds for block
  numbers.
- `Lemmas.Vectors`: the pre-hashing digest and the tag of RFC 9106,
  section 5.3. The checker computes both from the definitions.

## Check the examples

From the Core root, run `python3 -B argon2/tests/reference.py`. It checks
the [generated cases](tests/src/cases.rt) against a model written from
the RFC, and the model against the tags of sections 5.1 to 5.3. For
Argon2id it also compares the pre-hashing digest and the blocks that
section 5.3 prints after each pass. BLAKE2b comes from Python's
`hashlib`. This step needs no Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the actual
consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //argon2/tests:argon2_vectors
bash argon2/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number
of the first that fails. It puts a little over 1 MiB on the stack. It
also checks refused parameters, and that one word of memory less is
refused. The negative control forgets that the last block of W is left
out at the start of a segment, and the prover has to refuse it.
