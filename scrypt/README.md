# PBKDF2-HMAC-SHA-256 and scrypt

`//scrypt:stack_scrypt` derives a key from a password with
PBKDF2-HMAC-SHA-256 (RFC 8018, section 5.2) or scrypt (RFC 7914). The
[library](src/lib.rt) uses [`hmac`](../hmac/README.md). The caller owns
all memory, and nothing is allocated.

**What the proofs do not cover.** They cover the output, not timing or
other side channels. This library is not audited. Do not protect real
secrets with it.

**scrypt is not constant time, by design.** In `ro_mix` and `scrypt`, the
places of memory that are read depend on the password. RFC 7914 defines
it that way. Somebody who can watch the cache of the same machine may
learn something about the password. Apart from that, no branch, index,
shift amount or division in the source depends on a password, a salt or
a block. They depend on lengths, rounds, `n`, `r` and `p`, which are
public. No contract states this. [`timing/scrypt`](../timing/scrypt/)
runs the compiled `pbkdf2_sha256`, `salsa20_8` and `block_mix` with six
secrets and compares the steps, which is a test and not a proof.

**The memory holds secrets afterwards.** What `ro_mix` and `scrypt` leave
in `memory` comes from the password. The contracts do not say what is
there. Wipe it, and do not show it to anyone. Keys and states on the
stack are not erased either.

## PBKDF2

```rust
use stack_scrypt::pbkdf2_sha256;

let mut key = [0u8; 32];
let done = pbkdf2_sha256(password, salt, 600_000, &mut key);
```

It fills the whole slice. It returns false, and leaves the slice
unchanged, if `rounds` is 0 or the slice has more than
(2^32 - 1) * 32 bytes.

## scrypt

```rust
use stack_scrypt::{memory_words, scrypt};

// memory_words(1024, 8, 1) is Some(262656), which is about 1 MiB.
let mut memory = [0u32; 262656];
let mut key = [0u8; 32];
let done = scrypt(password, salt, 1024, 8, 1, &mut memory, &mut key);
```

`n` is the cost, `r` the block size and `p` the parallelization
parameter, called N, r and p in the RFC. N = 1024 keeps the example
small. It is too low for new passwords.

`memory` needs at least `32 * r * (n + 2)` words of 32 bits, which is
`128 * r * (n + 2)` bytes. `memory_words(n, r, p)` computes the number.
A longer slice is fine. The blocks B[0] to B[p - 1] are made and mixed
one after another, so the size does not grow with `p`, and nothing runs
in parallel.

`scrypt` returns false, and leaves the output unchanged, in these cases:

- `n` is not a power of two above 1, or not below 2^(16 * r).
- `r` or `p` is 0, or `r * p` is 2^30 or more.
- `memory` is too short.
- The output has more than (2^32 - 1) * 32 bytes.

The first two are the conditions of section 6, and `specs.Allowed` states
them in the RFC's words. The RFC asks for an output of at least one byte.
Both functions also accept an empty output and write nothing.

## The steps inside scrypt

```rust
use stack_scrypt::{block_mix, ro_mix, salsa20_8};

let mixed = salsa20_8(&words);                     // section 3, sixteen words
let done = block_mix(&block, &mut out);            // section 4, 32 * r words
let done = ro_mix(&mut block, 16, &mut memory);    // section 5, in place
```

They take 32-bit words. The RFC writes the same blocks as octets, with
the lowest byte of each word first. `block_mix` and `ro_mix` find `r`
from the length of the block. `ro_mix` needs (n + 1) times the length of
the block as memory. None of the three is made for use on its own:
Salsa20/8 is neither a cipher nor a collision-resistant hash.

## What the contracts promise

[Pbkdf2.antt](specs/Pbkdf2.antt) and [Defs.antt](specs/Defs.antt) are
written to be read next to the RFCs, section by section, with the RFC's
names. In the table, `specs.` stands for those definitions.

| Function | Contract |
| --- | --- |
| `pbkdf2_sha256(password, salt, rounds, out)` | It returns `true` exactly when `rounds` is above 0 and `out` has at most (2^32 - 1) * 32 bytes |
| | On `true`, `out` is `specs.pbkdf2 password salt rounds len` |
| `salsa20_8(input)` | The result is `specs.salsa20_8 input` |
| `block_mix(block, out)` | It returns `true` exactly when `block` has 32 * r words with r above 0, and `out` is as long |
| | On `true`, `out` is `specs.block_mix r block` |
| `ro_mix(block, n, memory)` | It returns `true` exactly when `block` has 32 * r words, `specs.Allowed n r 1` holds and `memory` has at least (n + 1) * 32 * r words |
| | On `true`, `block` becomes `specs.ro_mix r block n` |
| `memory_words(n, r, p)` | `Some` has `32 * r * (n + 2)`, and `specs.Allowed n r p` holds |
| | On `None`, the parameters are not allowed, or the number does not fit a `usize` |
| `scrypt(password, salt, n, r, p, memory, out)` | It returns `true` exactly when `specs.Allowed n r p` holds, `memory` has at least `32 * r * (n + 2)` words and `out` has at most (2^32 - 1) * 32 bytes |
| | On `true`, `out` is `specs.scrypt password salt n r p len` |

On `false`, the output of each function is unchanged. All functions end
and never panic, for every input. SHA-256 is defined for fewer than
2^61 bytes, and [its page](../sha256/README.md) says what happens from
there on.

The contracts say that the output is the RFC's function. They say
nothing about how hard it is to guess a password.

## For a proof that uses this library

Import the definitions with
`from Rattle.stack_scrypt.specs.Defs use scrypt` and
`from Rattle.stack_scrypt.specs.Pbkdf2 use pbkdf2`. These lemmas may be
useful elsewhere:

- `Lemmas.Bytes`: `length-pbkdf2`, the key has the length asked for.
- `Lemmas.Parts`: reading a part of a list after another part was
  written, and joining parts.
- `Lemmas.Octets`: words and octets, and where each block of PBKDF2
  stands in the output.
- `Lemmas.Vectors`: the test vectors of RFC 7914, sections 8, 9 and 10,
  and the first cases of sections 11 and 12. The checker computes them
  from the definitions.

## Check the examples

From the Core root, run `python3 -B scrypt/tests/reference.py`. It checks
the [generated cases](tests/src/cases.rt) and the vectors of sections 8
to 12, except the last one of section 12, which needs 1 GiB. It compares
a model written from the RFC with Python's `hashlib`. The published
cases with N = 1024 and N = 16384 are checked with `hashlib` only,
because the model is slow. The Rattle test has the first of these two.
This step needs no Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the actual
consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //scrypt/tests:scrypt_vectors
bash scrypt/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number
of the first that fails. It puts about 1 MiB on the stack. It also checks
refused parameters, and that one word of memory less is refused. The
negative control computes the second round of PBKDF2 from the wrong
state, one that has already seen the salt, and the prover has to refuse
it.
